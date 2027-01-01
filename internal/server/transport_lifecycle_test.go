package server

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/r0si/zshell/internal/config"
	"github.com/r0si/zshell/internal/db"
)

// TestTransportStartShutdownAndHealthProbeConcurrentSafety verifies that
// starting TCP/UDP listeners in boot goroutines concurrently with Shutdown()
// and udpListenerLive() health checks produces zero data races and exits cleanly.
func TestTransportStartShutdownAndHealthProbeConcurrentSafety(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Server.TCPAddr = "127.0.0.1:0"
	cfg.Server.UDPAddr = "127.0.0.1:0"
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{
		cfg:            cfg,
		ctx:            ctx,
		ctxCancel:      cancel,
		extraListeners: make(map[string]io.Closer),
	}

	var startWG sync.WaitGroup
	startWG.Add(2)
	go func() {
		defer startWG.Done()
		s.startTCPListener()
	}()
	go func() {
		defer startWG.Done()
		s.startUDPListener()
	}()

	// Poll UDP liveness concurrently while transports boot and shut down.
	probeDone := make(chan struct{})
	go func() {
		defer close(probeDone)
		row := &db.Listener{Host: "127.0.0.1", Port: 9999, Scheme: "udp"}
		for i := 0; i < 40; i++ {
			_ = s.udpListenerLive(row)
			time.Sleep(time.Millisecond)
		}
	}()

	time.Sleep(15 * time.Millisecond)
	s.Shutdown()

	done := make(chan struct{})
	go func() {
		startWG.Wait()
		<-probeDone
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("transport start/shutdown hung")
	}
}

// TestSMBListenerExitsPromptlyOnCloseWithoutSpinning verifies that closing the
// underlying listener exits startSMBListener cleanly on net.ErrClosed even
// before s.ctx is cancelled.
func TestSMBListenerExitsPromptlyOnCloseWithoutSpinning(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	origNewSMB := newSMBListener
	newSMBListener = func(string) (net.Listener, error) { return ln, nil }
	t.Cleanup(func() { newSMBListener = origNewSMB })

	cfg := config.DefaultConfig()
	cfg.Server.SMBPipe = "test-pipe"
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := &Server{
		cfg:       cfg,
		ctx:       ctx,
		ctxCancel: cancel,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		s.startSMBListener()
	}()

	// Wait for s.smbLn to be installed, then close it without cancelling ctx first.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		s.transportMu.Lock()
		installed := s.smbLn != nil
		s.transportMu.Unlock()
		if installed {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	_ = ln.Close()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("startSMBListener did not exit after listener close")
	}
}
