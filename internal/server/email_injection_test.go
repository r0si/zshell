package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/r0si/zshell/internal/db"
)

// TestAlertEmailEscapesImplantControlledFields pins a real injection: the alert mail rendered
// Hostname, IP, OS and the event payload straight into HTML, and those values are reported by
// the IMPLANT. An attacker who controls a beacon controls what the operator's mail client
// renders - a plausible "re-authenticate here" link inside a mail the operator trusts, or a
// tracking pixel that fires on open.
func TestAlertEmailEscapesImplantControlledFields(t *testing.T) {
	evt := Event{
		Type:      "agent_online",
		AgentID:   "a1",
		AgentHost: `<img src=x onerror="alert(1)">`,
		AgentIP:   `10.0.0.1"><script>alert(2)</script>`,
		AgentOS:   `<b>windows</b>`,
		Timestamp: time.Date(2026, 10, 28, 12, 0, 0, 0, time.UTC),
		Data:      map[string]interface{}{"note": `<script>alert(3)</script>`},
	}

	body := formatEmailBody(evt)

	for _, raw := range []string{"<img src=x", "<script>alert(2)", "<b>windows</b>", "<script>alert(3)"} {
		if strings.Contains(body, raw) {
			t.Fatalf("raw markup reached the mail body: %q", raw)
		}
	}
	for _, escaped := range []string{"&lt;img src=x", "&lt;script&gt;alert(2)", "&lt;b&gt;windows&lt;/b&gt;"} {
		if !strings.Contains(body, escaped) {
			t.Fatalf("expected escaped form %q in the body", escaped)
		}
	}

	// The legitimate content is still readable, so escaping did not gut the template.
	if !strings.Contains(body, "10.0.0.1") {
		t.Fatal("the agent IP disappeared from the mail body")
	}
	if !strings.Contains(body, "Zshell Alert") {
		t.Fatal("the template lost its heading")
	}
}

// TestMIMEMessageCannotHaveHeadersSplit keeps a CR/LF out of the header block: a value that
// can end a header can add one (Bcc, Content-Type).
func TestMIMEMessageCannotHaveHeadersSplit(t *testing.T) {
	msg := string(buildMIMEMessage(
		"c2@example.test",
		"ops@example.test\r\nBcc: victim@example.test",
		"Zshell Alert: x\r\nX-Injected: 1",
		"<p>body</p>",
	))

	headerBlock := msg[:strings.Index(msg, "\r\n\r\n")]
	if strings.Contains(headerBlock, "Bcc:") {
		t.Fatalf("a second To value added a header: %q", headerBlock)
	}
	if strings.Contains(headerBlock, "X-Injected:") {
		t.Fatalf("the subject added a header: %q", headerBlock)
	}
	if !strings.Contains(headerBlock, "Subject: Zshell Alert: x") {
		t.Fatalf("the subject was mangled beyond recognition: %q", headerBlock)
	}
}

func TestEmailConfigAddrSupportsIPv6(t *testing.T) {
	cfg := EmailConfig{SMTPHost: "::1", SMTPPort: 2525}
	if got := cfg.addr(); got != "[::1]:2525" {
		t.Fatalf("addr() = %q, want [::1]:2525", got)
	}
}

func TestSendEmailWithRetryAbortsPromptlyOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	attempts := 0
	sendFn := func(context.Context, EmailConfig, []byte) error {
		attempts++
		cancel()
		return errors.New("smtp unreachable")
	}

	start := time.Now()
	err := sendEmailWithRetryWith(ctx, EmailConfig{SMTPHost: "127.0.0.1", SMTPPort: 25}, []byte("hi"), sendFn, []time.Duration{5 * time.Second})
	elapsed := time.Since(start)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1", attempts)
	}
	if elapsed > time.Second {
		t.Fatalf("retry cancel took %v, expected immediate exit", elapsed)
	}
}

func TestSendSMTPWithContextAbortsStalledServerOnCancel(t *testing.T) {
	// Simulate a blackholed SMTP listener that accepts TCP but never sends a banner.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	accepted := make(chan net.Conn, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			accepted <- conn
		}
	}()
	t.Cleanup(func() {
		select {
		case c := <-accepted:
			_ = c.Close()
		default:
		}
	})

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split addr: %v", err)
	}
	port, _ := strconv.Atoi(portStr)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	start := time.Now()
	err = sendSMTPWithContext(ctx, EmailConfig{
		SMTPHost: host,
		SMTPPort: port,
		From:     "c2@example.test",
		To:       "ops@example.test",
	}, []byte("Subject: test\r\n\r\nbody"))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected error from stalled SMTP server")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("stalled SMTP send took %v, want prompt cancel", elapsed)
	}
}

func TestTriggerEmailNotificationsIsNonBlockingOnStalledSMTP(t *testing.T) {
	s := mustTenantServer(t)
	s.ctx, s.ctxCancel = context.WithCancel(context.Background())
	t.Cleanup(s.ctxCancel)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		if c, aErr := ln.Accept(); aErr == nil {
			accepted <- c
		}
	}()
	t.Cleanup(func() {
		select {
		case c := <-accepted:
			_ = c.Close()
		default:
		}
	})

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	rawCfg, _ := json.Marshal(map[string]any{
		"email": EmailConfig{
			SMTPHost: host,
			SMTPPort: port,
			From:     "c2@example.test",
			To:       "ops@example.test",
		},
	})
	if err := s.db.Create(&db.ServerConfig{Key: "notification_targets", Value: string(rawCfg)}).Error; err != nil {
		t.Fatalf("seed notification_targets: %v", err)
	}

	start := time.Now()
	s.triggerEmailNotifications(Event{Type: EventAlertTriggered, AgentID: "a1", Timestamp: time.Now()})
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("triggerEmailNotifications blocked caller for %v", elapsed)
	}
	// Cancel server context and verify the background SMTP attempt exits promptly.
	s.ctxCancel()
	deadline := time.Now().Add(2 * time.Second)
	for len(s.emailSem) > 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(s.emailSem) != 0 {
		t.Fatalf("background SMTP worker still holding semaphore after cancel (len=%d)", len(s.emailSem))
	}
}
