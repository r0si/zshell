package server

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"runtime/debug"
	"sync"
	"time"

	"github.com/r0si/zshell/pkg/protocol"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

type ICMPBeaconListener struct {
	addr    string
	handler func(agentID string, reqJSON []byte) []byte
	conn    *icmp.PacketConn
	mu      sync.Mutex
	wg      sync.WaitGroup
	started bool
	asm     *protocol.ICMPAssembler
	stop    chan struct{}
	stopOne sync.Once
}

func NewICMPBeaconListener(addr string) *ICMPBeaconListener {
	if addr == "" {
		addr = "0.0.0.0"
	}
	return &ICMPBeaconListener{addr: addr, asm: protocol.NewICMPAssembler(), stop: make(chan struct{})}
}

func (l *ICMPBeaconListener) SetHandler(h func(agentID string, reqJSON []byte) []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.handler = h
}

func (l *ICMPBeaconListener) Start() error {
	l.mu.Lock()
	if l.started {
		l.mu.Unlock()
		return nil
	}
	conn, err := icmp.ListenPacket("ip4:icmp", l.addr)
	if err != nil {
		l.mu.Unlock()
		return err
	}
	l.conn = conn
	l.stop = make(chan struct{})
	l.stopOne = sync.Once{}
	l.started = true
	stopCh := l.stop
	l.wg.Add(2)
	l.mu.Unlock()

	slog.Info("ICMP C2 listener started", "addr", l.addr)

	go func() {
		defer l.wg.Done()
		l.serve(conn, stopCh)
	}()
	// Periodic sweep of expired fragment assemblies (same cadence as the DNS
	// listener): lazy TTL sweeping alone lets a stopped flood pin its
	// expired-but-unreaped entries in memory until the next Add.
	go func() {
		defer l.wg.Done()
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				l.asm.GC()
			}
		}
	}()
	return nil
}

// IsRunning reports whether the ICMP listener is currently serving packets.
func (l *ICMPBeaconListener) IsRunning() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.started && l.conn != nil
}

func (l *ICMPBeaconListener) Stop() {
	l.mu.Lock()
	conn := l.conn
	started := l.started
	l.conn = nil
	l.started = false
	if started {
		l.stopOne.Do(func() { close(l.stop) })
	}
	l.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	if started {
		l.wg.Wait()
	}
}

func (l *ICMPBeaconListener) Close() error {
	l.Stop()
	return nil
}

func (l *ICMPBeaconListener) serve(conn *icmp.PacketConn, stopCh <-chan struct{}) {
	buf := make([]byte, 8192)
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			select {
			case <-stopCh:
				return
			default:
			}
			if isTemporaryNetErr(err) {
				continue
			}
			slog.Error("ICMP read error (listener stopping)", "err", err)
			return
		}

		msg, err := icmp.ParseMessage(ipv4.ICMPTypeEcho.Protocol(), buf[:n])
		if err != nil {
			continue
		}
		if msg.Type != ipv4.ICMPTypeEcho {
			continue
		}
		echo, ok := msg.Body.(*icmp.Echo)
		if !ok || len(echo.Data) == 0 {
			continue
		}

		payload := echo.Data
		if !protocol.ICMPMaybePlain(payload) {
			msgID, total, index, chunk, ok := protocol.ICMPFragParse(payload)
			if !ok {
				continue
			}
			key := fmt.Sprintf("%s:%d:%d", peer.String(), echo.ID, msgID)
			assembled, err := l.asm.Add(key, total, index, chunk)
			if err != nil || assembled == nil {
				continue
			}
			payload = assembled
		}

		agentID := peer.String()
		l.mu.Lock()
		h := l.handler
		l.mu.Unlock()
		if h == nil {
			continue
		}
		respData := func() (resp []byte) {
			defer func() {
				if r := recover(); r != nil {
					slog.Error("ICMP handler panic", "err", r, "stack", string(debug.Stack()))
				}
			}()
			return h(agentID, payload)
		}()
		if respData == nil {
			continue
		}

		frags := protocol.ICMPFragSplit(respData)
		if len(frags) == 0 {
			frags = [][]byte{respData}
		}
		for i, f := range frags {
			reply := icmp.Message{
				Type: ipv4.ICMPTypeEchoReply,
				Code: 0,
				Body: &icmp.Echo{
					ID:   echo.ID,
					Seq:  echo.Seq + i,
					Data: f,
				},
			}
			rb, err := reply.Marshal(nil)
			if err != nil {
				continue
			}
			if _, err := conn.WriteTo(rb, peer); err != nil {
				slog.Debug("ICMP write reply failed", "peer", peer, "err", err)
			}
		}
	}
}
