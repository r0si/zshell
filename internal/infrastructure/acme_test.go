package infrastructure

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeTestSelfSignedCert(t *testing.T, dir string, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "c2.example.test"},
		DNSNames:     []string{"c2.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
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
	return certPEM, keyPEM
}

// TestACMERenewAndProvisionSkipExpiringCache proves that a certificate inside
// the 30-day renewal window is NOT blindly returned from cache by Renew() or
// Provision(), while a fresh 60-day certificate still hits the cache.
func TestACMERenewAndProvisionSkipExpiringCache(t *testing.T) {
	dir := t.TempDir()
	client := NewACMEClient(ACMEConfig{
		Domain:     "c2.example.test",
		Email:      "ops@example.test",
		DataDir:    dir,
		UseStaging: true,
		Port:       0,
	})
	// Point ACME directory at a guaranteed-closed loopback address so any
	// non-cached renewal attempt fails quickly instead of hitting the internet.
	client.client.DirectoryURL = "http://127.0.0.1:1/directory"

	// 1. Fresh cert (60 days left): not due, Provision returns cached cert.
	wantCert, _ := writeTestSelfSignedCert(t, dir, time.Now().Add(60*24*time.Hour))
	if due, _, err := client.RenewalDue(time.Now()); err != nil || due {
		t.Fatalf("60d cert RenewalDue = (%v, %v), want (false, nil)", due, err)
	}
	gotCert, _, err := client.Provision(context.Background())
	if err != nil {
		t.Fatalf("Provision on fresh cached cert failed: %v", err)
	}
	if string(gotCert) != string(wantCert) {
		t.Fatal("Provision did not return cached fresh cert")
	}

	// Renew() forces renewal even for a fresh cert (must NOT return cache).
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := client.Renew(ctx); err == nil {
		t.Fatal("Renew() returned cached cert instead of attempting ACME order")
	}

	// 2. Expiring cert (10 days left, inside 30-day renewal window): RenewalDue
	// is true, and Provision/Renew must bypass cache instead of handing back the
	// expiring cert.
	writeTestSelfSignedCert(t, dir, time.Now().Add(10*24*time.Hour))
	if due, daysLeft, err := client.RenewalDue(time.Now()); err != nil || !due || daysLeft >= acmeRenewalWindowDays {
		t.Fatalf("10d cert RenewalDue = (%v, %d, %v), want (true, <30, nil)", due, daysLeft, err)
	}
	if _, _, err := client.Provision(ctx); err == nil {
		t.Fatal("Provision() returned expiring cached cert instead of renewing")
	}
	if _, _, err := client.Renew(ctx); err == nil {
		t.Fatal("Renew() returned expiring cached cert instead of renewing")
	}
}

// TestACMEChallengeServerReportsBindErrorSynchronously proves port-bind errors
// surface immediately from startChallengeServer instead of being dropped.
func TestACMEChallengeServerReportsBindErrorSynchronously(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer occupied.Close()
	port := occupied.Addr().(*net.TCPAddr).Port

	client := NewACMEClient(ACMEConfig{Port: port})
	stopCh := make(chan struct{})
	defer close(stopCh)
	errCh := make(chan error, 1)
	srv, err := client.startChallengeServer("tok", "keyauth", stopCh, errCh)
	if err == nil {
		srv.Close()
		// On dual-stack systems binding :port may succeed if occupied only bound
		// 127.0.0.1; verify against a wildcard listener in that case.
		wild, werr := net.Listen("tcp", ":0")
		if werr != nil {
			t.Fatalf("wildcard listen: %v", werr)
		}
		defer wild.Close()
		client2 := NewACMEClient(ACMEConfig{Port: wild.Addr().(*net.TCPAddr).Port})
		srv2, err2 := client2.startChallengeServer("tok", "keyauth", stopCh, errCh)
		if err2 == nil {
			srv2.Close()
			t.Fatal("expected synchronous bind error on occupied wildcard port")
		}
	}
}
