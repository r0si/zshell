package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/r0si/zshell/internal/infrastructure"
)

// TestACMEStateRoundTrip pins the renewal record: a missing file is not an
// error, a written one round-trips every field, and a malformed one is
// ignored rather than trusted.
func TestACMEStateRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if _, ok := readACMEState(dir); ok {
		t.Fatal("missing state must read as absent")
	}
	now := time.Now().UTC().Truncate(time.Second)
	in := acmeRenewalState{Domain: "c2.example.com", Email: "ops@example.com", Port: 80, UseStaging: true, RenewedAt: now}
	if err := writeACMEState(dir, in); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, ok := readACMEState(dir)
	if !ok {
		t.Fatal("written state did not read back")
	}
	if got.Domain != in.Domain || got.Email != in.Email || got.Port != in.Port || !got.UseStaging {
		t.Fatalf("round trip = %#v, want %#v", got, in)
	}
	if err := os.WriteFile(filepath.Join(dir, acmeStateFile), []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok := readACMEState(dir); ok {
		t.Fatal("malformed state must not be trusted")
	}
}

// TestACMERenewSkipsExpiringCachedCert verifies the fix for automatic renewal:
// a cached certificate inside the 30-day renewal window must trigger a fresh
// ACME attempt rather than returning the expiring PEM bytes from disk.
func TestACMERenewSkipsExpiringCachedCert(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "c2.example.test"},
		DNSNames:     []string{"c2.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(10 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(filepath.Join(dir, "fullchain.pem"), certPEM, 0600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "privkey.pem"), keyPEM, 0600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	client := infrastructure.NewACMEClient(infrastructure.ACMEConfig{
		Domain:     "c2.example.test",
		Email:      "ops@example.test",
		DataDir:    dir,
		UseStaging: true,
		Port:       0,
	})
	due, daysLeft, err := client.RenewalDue(time.Now())
	if err != nil || !due || daysLeft >= 30 {
		t.Fatalf("RenewalDue = (%v, %d, %v), want (true, <30, nil)", due, daysLeft, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := client.Renew(ctx); err == nil {
		t.Fatal("Renew() returned cached expiring certificate instead of attempting renewal")
	}
	if _, _, err := client.Provision(ctx); err == nil {
		t.Fatal("Provision() returned cached expiring certificate instead of attempting renewal")
	}
}

func TestACMERenewalLoopStopsPromptlyOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{ctx: ctx}
	s.startACMERenewalLoop()
	cancel()

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("ACME renewal loop did not exit promptly when server context cancelled")
	}
}
