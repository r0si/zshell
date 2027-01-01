package server

// mqtt_listener.go — MQTT beacon channel.
//
// Wire shape (one encrypted envelope per MQTT message, no MQTT-level framing):
//   agent  publishes to   <prefix>/<agentUUID>/up
//   agent  subscribes     <prefix>/<agentUUID>/down
//   server publishes      <prefix>/<agentUUID>/down
//
// The payload bytes are exactly the v2 beacon envelope the HTTP/TCP listeners
// accept, so authentication, ECDH, sequence replay checks and response build
// are shared through makeBeaconHandler — the MQTT layer adds no second trust
// path. Embedded mode starts a local mochi-mqtt broker on its own TCP port;
// external mode connects as a client to an operator-run broker.

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	mqtt "github.com/eclipse/paho.mqtt.golang"
	mochi "github.com/mochi-mqtt/server/v2"
	"github.com/mochi-mqtt/server/v2/hooks/auth"
	"github.com/mochi-mqtt/server/v2/listeners"
)

const mqttTopicPrefix = "zshell"

// MQTTBeaconListener owns either an embedded broker or a client connection to
// an external broker, and bridges agent topics to the shared envelope handler.
type MQTTBeaconListener struct {
	addr     string
	embedded bool
	username string
	password string
	prefix   string
	handler  func(agentID string, reqJSON []byte) []byte
	client   mqtt.Client
	broker   *mochi.Server
	running  bool
	mu       sync.Mutex
}

// NewMQTTBeaconListener builds one MQTT channel. addr is host:port of the
// embedded broker bind address (embedded=true) or the external broker URL
// (tcp://host:port when embedded=false).
func NewMQTTBeaconListener(addr string, embedded bool, username, password, prefix string) *MQTTBeaconListener {
	if strings.TrimSpace(prefix) == "" {
		prefix = mqttTopicPrefix
	}
	return &MQTTBeaconListener{
		addr:     strings.TrimSpace(addr),
		embedded: embedded,
		username: username,
		password: password,
		prefix:   strings.TrimPrefix(strings.TrimSuffix(prefix, "/"), "/"),
	}
}

// SetHandler wires the envelope handler shared with every other listener.
func (l *MQTTBeaconListener) SetHandler(h func(agentID string, reqJSON []byte) []byte) {
	l.mu.Lock()
	l.handler = h
	l.mu.Unlock()
}

// Start binds the embedded broker (or dials the external one), subscribes to
// the agent inbound topic filter and returns a bind/connect error synchronously.
func (l *MQTTBeaconListener) Start() error {
	if l.addr == "" {
		return fmt.Errorf("mqtt listener addr is empty")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.handler == nil {
		return fmt.Errorf("mqtt listener has no envelope handler")
	}
	if l.running {
		return nil
	}
	brokerURL := l.addr
	if l.embedded {
		if !strings.Contains(l.addr, ":") {
			return fmt.Errorf("mqtt embedded addr %q must be host:port", l.addr)
		}
		broker := mochi.New(&mochi.Options{InlineClient: true, SysTopicResendInterval: 10})
		// Optional credentials: when a username is configured the broker's
		// auth ledger requires it for every client. Without credentials the
		// broker accepts clients from the bind address only — operator's
		// choice to bind loopback for that reason.
		if l.username != "" {
			ledger := &auth.Ledger{Auth: auth.AuthRules{{Username: auth.RString(l.username), Password: auth.RString(l.password), Allow: true}}}
			if err := broker.AddHook(new(auth.Hook), &auth.Options{Ledger: ledger}); err != nil {
				return fmt.Errorf("mqtt embedded auth hook: %w", err)
			}
		} else {
			// mochi denies every connection when no hook provides
			// OnConnectAuthenticate/OnACLCheck; credential-less embedded mode
			// is an explicit operator choice (bind loopback), so allow it
			// through the stock allow-all hook.
			if err := broker.AddHook(new(auth.AllowHook), nil); err != nil {
				return fmt.Errorf("mqtt embedded allow hook: %w", err)
			}
		}
		ln := listeners.NewTCP(listeners.Config{ID: "zshell-mqtt", Address: l.addr})
		if err := broker.AddListener(ln); err != nil {
			return fmt.Errorf("mqtt embedded listener: %w", err)
		}
		go func() {
			defer func() {
				if r := recover(); r != nil {
					slog.Error("mqtt embedded broker panicked", "recover", r)
				}
			}()
			if err := broker.Serve(); err != nil {
				slog.Error("mqtt embedded broker stopped", "addr", l.addr, "err", err)
			}
		}()
		l.broker = broker
		brokerURL = "tcp://" + l.addr
	}
	if !strings.Contains(brokerURL, "://") {
		brokerURL = "tcp://" + brokerURL
	}
	filter := l.prefix + "/+/up"
	opts := mqtt.NewClientOptions().
		AddBroker(brokerURL).
		SetClientID(fmt.Sprintf("zshell-mqtt-%d", time.Now().UnixNano())).
		SetCleanSession(true).
		SetAutoReconnect(true).
		SetConnectTimeout(10 * time.Second).
		SetKeepAlive(30 * time.Second).
		SetOrderMatters(false).
		SetOnConnectHandler(func(c mqtt.Client) {
			// CleanSession=true wipes broker-side subscriptions on reconnect;
			// re-subscribe here so transient broker restarts never blackhole beacons.
			stok := c.Subscribe(filter, 1, func(_ mqtt.Client, msg mqtt.Message) {
				l.handleInbound(msg.Topic(), msg.Payload())
			})
			if !stok.WaitTimeout(10*time.Second) || stok.Error() != nil {
				slog.Warn("mqtt resubscribe failed on connect", "filter", filter, "err", stok.Error())
			}
		})
	if l.username != "" {
		opts.SetUsername(l.username)
		opts.SetPassword(l.password)
	}
	client := mqtt.NewClient(opts)
	tok := client.Connect()
	if !tok.WaitTimeout(15*time.Second) || tok.Error() != nil {
		err := tok.Error()
		if err == nil {
			err = fmt.Errorf("connect timed out")
		}
		if l.broker != nil {
			_ = l.broker.Close()
			l.broker = nil
		}
		return fmt.Errorf("mqtt client connect: %w", err)
	}
	l.client = client
	// Subscribe synchronously on initial start so Start() fails fast on broker ACL errors.
	stok := client.Subscribe(filter, 1, func(_ mqtt.Client, msg mqtt.Message) {
		l.handleInbound(msg.Topic(), msg.Payload())
	})
	if !stok.WaitTimeout(10*time.Second) || stok.Error() != nil {
		subErr := stok.Error()
		if subErr == nil {
			subErr = fmt.Errorf("subscribe timed out")
		}
		l.client.Disconnect(250)
		l.client = nil
		if l.broker != nil {
			_ = l.broker.Close()
			l.broker = nil
		}
		return fmt.Errorf("mqtt subscribe %s: %w", filter, subErr)
	}
	l.running = true
	slog.Info("MQTT beacon listener started", "addr", l.addr, "embedded", l.embedded, "prefix", l.prefix)
	return nil
}

// handleInbound parses "<prefix>/<uuid>/up", hands the payload to the shared
// envelope handler and publishes the response to "<prefix>/<uuid>/down" when
// one is produced.
func (l *MQTTBeaconListener) handleInbound(topic string, payload []byte) {
	parts := strings.Split(topic, "/")
	// prefix may itself contain slashes; the last two segments are uuid/up.
	if len(parts) < 3 || parts[len(parts)-1] != "up" {
		return
	}
	agentUUID := parts[len(parts)-2]
	if agentUUID == "" {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			slog.Error("mqtt inbound handler panicked", "recover", r)
		}
	}()
	l.mu.Lock()
	handler := l.handler
	l.mu.Unlock()
	if handler == nil {
		return
	}
	resp := handler(agentUUID, payload)
	if len(resp) == 0 {
		return
	}
	l.mu.Lock()
	client := l.client
	l.mu.Unlock()
	if client == nil || !client.IsConnected() {
		return
	}
	down := l.prefix + "/" + agentUUID + "/down"
	ptok := client.Publish(down, 1, false, resp)
	if !ptok.WaitTimeout(10*time.Second) || ptok.Error() != nil {
		slog.Warn("mqtt publish failed", "topic", down, "err", ptok.Error())
	}
}

// Stop disconnects the client and closes the embedded broker.
func (l *MQTTBeaconListener) Stop() error {
	l.mu.Lock()
	client := l.client
	l.client = nil
	broker := l.broker
	l.broker = nil
	l.running = false
	l.mu.Unlock()
	if client != nil {
		// Always disconnect even when mid-reconnect (!IsConnected), otherwise
		// Paho's background auto-reconnect loop leaks indefinitely.
		client.Disconnect(250)
	}
	if broker != nil {
		if err := broker.Close(); err != nil {
			return err
		}
	}
	return nil
}

// Close implements io.Closer for the extraListeners registry.
func (l *MQTTBeaconListener) Close() error { return l.Stop() }

// IsRunning reports whether the client is connected (used by listener health).
func (l *MQTTBeaconListener) IsRunning() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.running && l.client != nil && l.client.IsConnected()
}

// PublishTask pushes one encrypted task frame to an agent's down topic.
// Used when a task is dispatched to an MQTT-connected beacon: the existing
// task push loop calls this instead of the HTTP API when transport == mqtt.
// The MQTT channel is poll-based in this implementation: the agent pulls by
// publishing an empty envelope; pushing unsolicited frames is not required
// for deliverability because the next beacon response carries queued tasks.
func (l *MQTTBeaconListener) PublishDown(agentUUID string, payload []byte) error {
	l.mu.Lock()
	client := l.client
	l.mu.Unlock()
	if client == nil || !client.IsConnected() {
		return fmt.Errorf("mqtt listener not connected")
	}
	down := l.prefix + "/" + agentUUID + "/down"
	tok := client.Publish(down, 1, false, payload)
	if !tok.WaitTimeout(10*time.Second) || tok.Error() != nil {
		return fmt.Errorf("mqtt publish: %w", tok.Error())
	}
	return nil
}

// startExtraMQTTListener runs an embedded broker on the listener row's
// host:port, or connects to the external broker URL recorded in Notes when
// it starts with mqtt:// or tcp://.
func (s *Server) startExtraMQTTListener(key string) error {
	// key format: "mqtt://host:port"
	addr := strings.TrimPrefix(key, "mqtt://")
	embedded := true
	brokerAddr := addr
	if strings.HasPrefix(addr, "tcp://") || strings.HasPrefix(addr, "mqtt://") {
		embedded = false
	}
	ml := NewMQTTBeaconListener(brokerAddr, embedded, "", "", mqttTopicPrefix)
	ml.SetHandler(s.makeBeaconHandler("mqtt"))
	if err := ml.Start(); err != nil {
		return fmt.Errorf("starting extra mqtt listener: %w", err)
	}
	if err := s.commitExtraListener(key, ml); err != nil {
		return err
	}
	slog.Info("Extra MQTT listener started", "addr", brokerAddr, "embedded", embedded)
	return nil
}
