package server

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/r0si/zshell/internal/db"
)

// stubCloser records whether the registry closed a listener handle.
type stubCloser struct{ closed bool }

func (s *stubCloser) Close() error { s.closed = true; return nil }

// TestListenerUpdateStopsTheOldBind pins the restart ordering. The bind key was
// captured AFTER the request fields were applied to the row, so an address change
// stopped the key nothing was bound to yet and left the previous listener
// running: the row claimed the new address while the old socket stayed bound
// (and reusing that port later failed with "address already in use").
func TestListenerUpdateStopsTheOldBind(t *testing.T) {
	s := newListenerCRUDTestServer(t)
	listener := db.Listener{
		Name: "move-me", Scheme: "http", Type: "http", Protocol: "http",
		Host: "127.0.0.1", Port: 6060, Status: "stopped",
	}
	if err := s.db.Create(&listener).Error; err != nil {
		t.Fatalf("seed listener: %v", err)
	}

	oldKey := listenerKey(&listener)
	handle := &stubCloser{}
	s.extraListeners[oldKey] = handle

	w, c := newJSONRequest(http.MethodPut, "/", `{"host":"127.0.0.9","port":6061}`)
	c.Params = gin.Params{{Key: "id", Value: itoa(int(listener.ID))}}
	s.handleUpdateListener(c)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
	}

	if !handle.closed {
		t.Fatal("the listener bound at the old address was never closed")
	}
	if _, still := s.extraListeners[oldKey]; still {
		t.Fatalf("old bind %q is still registered after the address change", oldKey)
	}
	var stored db.Listener
	if err := s.db.First(&stored, listener.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if stored.Host != "127.0.0.9" || stored.Port != 6061 {
		t.Fatalf("stored listener = %+v, want the requested address", stored)
	}
}

// TestDeleteListenerCountsOnlyItsOwnTenant: the agent-count guard before a delete
// queried every tenant's agents, so another tenant's hosts refused the delete and
// their number was disclosed in the error message.
func TestDeleteListenerCountsOnlyItsOwnTenant(t *testing.T) {
	s := mustTenantServer(t)
	listener := db.Listener{
		TenantID: 1, Name: "mine", Scheme: "http", Type: "http", Protocol: "http",
		Host: "127.0.0.1", Port: 6100, Status: "stopped",
	}
	if err := s.db.Create(&listener).Error; err != nil {
		t.Fatalf("seed listener: %v", err)
	}
	// Only ANOTHER tenant's agents are attached. With the global count this
	// delete was refused ("2 agents still using this listener") and a foreign
	// tenant's fleet size leaked in the message; with the tenant scope there is
	// nothing of ours attached, so the delete goes through.
	for _, seed := range []struct {
		id       string
		tenantID uint
	}{{"ld-theirs-1", 2}, {"ld-theirs-2", 2}} {
		seedTenantAgent(t, s, seed.id, seed.tenantID)
		if err := s.db.Model(&db.Implant{}).Where("id = ?", seed.id).
			Update("listener_id", listener.ID).Error; err != nil {
			t.Fatalf("attach %s: %v", seed.id, err)
		}
	}

	c, w := tenantScopedAdminContext(s, t, "ln-op", 1)
	c.Params = gin.Params{{Key: "id", Value: itoa(int(listener.ID))}}
	c.Request = httptest.NewRequest(http.MethodDelete, "/", nil)
	s.handleDeleteListener(c)
	if w.Code == http.StatusBadRequest {
		t.Fatalf("a foreign tenant's agents blocked the delete: %s", w.Body.String())
	}
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
	}
	var remaining int64
	s.db.Model(&db.Listener{}).Where("id = ?", listener.ID).Count(&remaining)
	if remaining != 0 {
		t.Fatal("the listener was not deleted")
	}
}

// TestUDPHealthChecksTheRowsOwnAddress: udpListenerLive answered "alive" for
// every enabled udp row as soon as the MAIN udp socket existed, so a dead extra
// listener reported healthy -- the silent green this probe exists to prevent.
func TestUDPHealthChecksTheRowsOwnAddress(t *testing.T) {
	s := mustTenantServer(t)
	s.extraListeners = map[string]io.Closer{}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer pc.Close()
	s.udpConn = pc

	local, ok := pc.LocalAddr().(*net.UDPAddr)
	if !ok {
		t.Fatalf("unexpected local addr %T", pc.LocalAddr())
	}

	own := &db.Listener{ID: 1, Name: "own", Host: "127.0.0.1", Port: local.Port, Scheme: "udp", Enabled: true}
	if h := s.probeListener(context.Background(), own); !h.OK {
		t.Fatalf("the bound UDP row reported dead: %+v", h)
	}

	// Same server, different port: nothing is bound there.
	other := &db.Listener{ID: 2, Name: "other", Host: "127.0.0.1", Port: local.Port + 1, Scheme: "udp", Enabled: true}
	if h := s.probeListener(context.Background(), other); h.OK {
		t.Fatalf("a udp row on a port nothing is bound to reported healthy: %+v", h)
	}
}

// TestEnablingAnAlreadyBoundListenerKeepsRunningStatus: Enable on a listener this
// server already serves probed the port it owns, read "port not available" and
// persisted status "stopped" while the socket kept serving beacons.
func TestEnablingAnAlreadyBoundListenerKeepsRunningStatus(t *testing.T) {
	s := newListenerCRUDTestServer(t)

	// Occupy a real port so the availability probe is honest (the old code path
	// only failed when something actually held the socket).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	listener := db.Listener{
		Name: "re-enable", Scheme: "http", Type: "http", Protocol: "http",
		Host: "127.0.0.1", Port: port, Status: "running", Enabled: true,
	}
	if err := s.db.Create(&listener).Error; err != nil {
		t.Fatalf("seed listener: %v", err)
	}
	handle := &stubCloser{}
	s.extraListeners[listenerKey(&listener)] = handle

	w, c := newJSONRequest(http.MethodPost, "/", "")
	c.Params = gin.Params{{Key: "id", Value: itoa(int(listener.ID))}}
	s.handleEnableListener(c)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
	}

	var stored db.Listener
	if err := s.db.First(&stored, listener.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if stored.Status != "running" {
		t.Fatalf("status = %q, want running: the socket this server already holds is not a port conflict", stored.Status)
	}
	if handle.closed {
		t.Fatal("the live handle was closed by a re-enable")
	}
	if _, still := s.extraListeners[listenerKey(&listener)]; !still {
		t.Fatal("the registration was dropped by a re-enable")
	}
}

// TestUpdatingMetadataKeepsALiveListenerRunning: the update path restarted every
// enabled listener, so editing only the notes probed the port the row itself
// holds, read "port not available", and persisted "stopped" over a live
// listener.
func TestUpdatingMetadataKeepsALiveListenerRunning(t *testing.T) {
	s := newListenerCRUDTestServer(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	listener := db.Listener{
		Name: "metadata-only", Scheme: "http", Type: "http", Protocol: "http",
		Host: "127.0.0.1", Port: port, Status: "running", Enabled: true,
	}
	if err := s.db.Create(&listener).Error; err != nil {
		t.Fatalf("seed listener: %v", err)
	}
	handle := &stubCloser{}
	s.extraListeners[listenerKey(&listener)] = handle

	w, c := newJSONRequest(http.MethodPut, "/", `{"notes":"touched"}`)
	c.Params = gin.Params{{Key: "id", Value: itoa(int(listener.ID))}}
	s.handleUpdateListener(c)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
	}
	if handle.closed {
		t.Fatal("a metadata-only update closed the live socket")
	}
	var stored db.Listener
	if err := s.db.First(&stored, listener.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if stored.Status != "running" {
		t.Fatalf("status = %q, want running: nothing restart-relevant changed", stored.Status)
	}
	if stored.Notes != "touched" {
		t.Fatalf("notes = %q, want the edit applied", stored.Notes)
	}
}

// TestCreateListenerReportsTheRealStatus: when the bind fails the handler marked
// the row "stopped" in the database but answered with the pre-bind copy, so the
// console table (which renders exactly that object) showed a dead listener as
// running until the next reload.
func TestCreateListenerReportsTheRealStatus(t *testing.T) {
	s := newListenerCRUDTestServer(t)

	// Occupy the port so the bind genuinely fails.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	body := fmt.Sprintf(`{"name":"no-room","scheme":"http","host":"127.0.0.1","port":%d}`, port)
	w, c := newJSONRequest(http.MethodPost, "/", body)
	s.handleCreateListener(c)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d body = %s", w.Code, w.Body.String())
	}
	var resp struct {
		Listener db.Listener `json:"listener"`
	}
	unmarshalData(t, w.Body.Bytes(), &resp)
	if resp.Listener.Status != "stopped" {
		t.Fatalf("response status = %q, want stopped: the bind failed", resp.Listener.Status)
	}

	var stored db.Listener
	if err := s.db.First(&stored, resp.Listener.ID).Error; err != nil {
		t.Fatalf("reload: %v", err)
	}
	if stored.Status != "stopped" {
		t.Fatalf("stored status = %q, want stopped", stored.Status)
	}
}

// TestStartExtraListenerRefusesAnInFlightReservation: the duplicate-key guard
// tested `existing != nil`, but the reservation is stored as a nil placeholder,
// so a concurrent start for the same key slipped past it and raced the binder.
func TestStartExtraListenerRefusesAnInFlightReservation(t *testing.T) {
	s := newListenerCRUDTestServer(t)
	key := "tcp://127.0.0.1:9"
	s.extraListeners[key] = nil // in-flight reservation

	err := s.startExtraListener(&db.Listener{Name: "racing", Scheme: "tcp", Host: "127.0.0.1", Port: 9}, key, "tcp")
	if err == nil {
		t.Fatal("a key with an in-flight reservation was started a second time")
	}
	if !strings.Contains(err.Error(), "already") {
		t.Fatalf("error = %v, want the duplicate-key refusal (a raw bind error means the guard was skipped)", err)
	}
	if _, still := s.extraListeners[key]; !still {
		t.Fatal("the refusal dropped the reservation it did not own")
	}
}

// TestStartListenerForRecordTreatsMainAddressAsServed: the create path compared
// host:port literally while the startup path used the wildcard/loopback-aware
// helper, so a listener row spelling the main address differently (0.0.0.0 or
// localhost against a 127.0.0.1 bind) tried to bind a port the main server owns.
func TestStartListenerForRecordTreatsMainAddressAsServed(t *testing.T) {
	s := newListenerCRUDTestServer(t) // main bind: 127.0.0.1:8000

	for _, host := range []string{"0.0.0.0", "localhost", "127.0.0.1"} {
		l := &db.Listener{Name: "main-" + host, Scheme: "http", Type: "http", Host: host, Port: 8000}
		if !s.startListenerForRecord(l, "test") {
			t.Fatalf("host %q on the main port was not recognised as already served", host)
		}
	}
	if len(s.extraListeners) != 0 {
		t.Fatalf("the main address was bound as an extra listener: %v", s.extraListeners)
	}

	// A different port is not the main address, so it must try to bind.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	busy := &db.Listener{Name: "busy", Scheme: "http", Type: "http", Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port}
	if s.startListenerForRecord(busy, "test") {
		t.Fatal("a row on an occupied non-main port reported itself served")
	}
}

// TestAddrServesRow pins the wildcard rules the health check relies on.
func TestAddrServesRow(t *testing.T) {
	cases := []struct {
		name      string
		boundHost string
		boundPort int
		host      string
		port      int
		want      bool
	}{
		{"exact match", "127.0.0.1", 8000, "127.0.0.1", 8000, true},
		{"different port", "127.0.0.1", 8000, "127.0.0.1", 8001, false},
		{"different host", "127.0.0.1", 8000, "10.0.0.5", 8000, false},
		{"wildcard bind serves any host", "0.0.0.0", 8000, "10.0.0.5", 8000, true},
		{"wildcard row matches any bind on the port", "127.0.0.1", 8000, "0.0.0.0", 8000, true},
		{"zero port never matches", "127.0.0.1", 0, "127.0.0.1", 0, false},
	}
	for _, tc := range cases {
		if got := addrServesRow(tc.boundHost, tc.boundPort, tc.host, tc.port); got != tc.want {
			t.Fatalf("%s: addrServesRow(%q,%d,%q,%d) = %v, want %v",
				tc.name, tc.boundHost, tc.boundPort, tc.host, tc.port, got, tc.want)
		}
	}
}

// TestStopExtraListenerNilReservationDoesNotPanicAndAbortsCommit verifies that
// stopping a listener while its startup reservation placeholder is still nil
// neither panics nor allows the in-flight bind to leak into extraListeners.
func TestStopExtraListenerNilReservationDoesNotPanicAndAbortsCommit(t *testing.T) {
	s := newListenerCRUDTestServer(t)
	key := "tcp://127.0.0.1:19999"
	s.extraListeners[key] = nil // in-flight startup reservation

	if err := s.stopExtraListener(key); err != nil {
		t.Fatalf("stopExtraListener on nil reservation returned error: %v", err)
	}
	if _, exists := s.extraListeners[key]; exists {
		t.Fatal("reservation key remained in extraListeners after stopExtraListener")
	}

	handle := &stubCloser{}
	if err := s.commitExtraListener(key, handle); err == nil {
		t.Fatal("commitExtraListener succeeded despite stopExtraListener aborting the startup reservation")
	}
	if !handle.closed {
		t.Fatal("commitExtraListener leaked handle instead of closing it on aborted startup")
	}
	if _, exists := s.extraListeners[key]; exists {
		t.Fatal("aborted listener was left in extraListeners")
	}

	// A subsequent start clears the abort marker and commits cleanly.
	s.extraListenersMu.Lock()
	s.extraListeners[key] = nil
	delete(s.extraListenersAborted, key)
	s.extraListenersMu.Unlock()
	fresh := &stubCloser{}
	if err := s.commitExtraListener(key, fresh); err != nil {
		t.Fatalf("fresh commitExtraListener failed: %v", err)
	}
	if fresh.closed {
		t.Fatal("fresh handle was unexpectedly closed")
	}
	if got := s.extraListeners[key]; got != fresh {
		t.Fatalf("extraListeners[%q] = %v, want fresh handle", key, got)
	}
}

// TestRemoveExtraListenerIfMatchPreservesRestartedHandle verifies that a slow
// shutdown goroutine from a stopped listener cannot delete a freshly restarted
// replacement registered under the same key.
func TestRemoveExtraListenerIfMatchPreservesRestartedHandle(t *testing.T) {
	s := newListenerCRUDTestServer(t)
	key := "http://127.0.0.1:19998"
	oldHandle := &stubCloser{}
	newHandle := &stubCloser{}
	s.extraListeners[key] = newHandle

	s.removeExtraListenerIfMatch(key, oldHandle)
	if got := s.extraListeners[key]; got != newHandle {
		t.Fatalf("stale goroutine evicted replacement handle: got %v, want %v", got, newHandle)
	}
	s.removeExtraListenerIfMatch(key, newHandle)
	if _, exists := s.extraListeners[key]; exists {
		t.Fatal("matching handle was not removed")
	}
}

// TestCommitExtraListenerRefusesAfterShutdown ensures no racing extra listener
// startup can register or leak an open handle after shutdown begins.
func TestCommitExtraListenerRefusesAfterShutdown(t *testing.T) {
	s := newListenerCRUDTestServer(t)
	s.extraListenersMu.Lock()
	s.extraListenersClosed = true
	s.extraListenersMu.Unlock()

	handle := &stubCloser{}
	if err := s.commitExtraListener("tcp://127.0.0.1:19997", handle); err == nil {
		t.Fatal("commitExtraListener succeeded after shutdown")
	}
	if !handle.closed {
		t.Fatal("commitExtraListener did not close handle when refused after shutdown")
	}
}

// TestH2CListenerRestartPreservesRunningFlag ensures an old Serve() goroutine
// exiting cannot clear running=false on a newly restarted H2CBeaconListener.
func TestH2CListenerRestartPreservesRunningFlag(t *testing.T) {
	hl := NewH2CBeaconListener("127.0.0.1:0", http.NewServeMux())
	if err := hl.Start(); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	if err := hl.Stop(); err != nil {
		t.Fatalf("first Stop: %v", err)
	}
	if err := hl.Start(); err != nil {
		t.Fatalf("second Start: %v", err)
	}
	t.Cleanup(func() { _ = hl.Stop() })
	if !hl.IsRunning() {
		t.Fatal("restarted H2C listener reported not running")
	}
}

// TestICMPListenerStopIdempotentAndIsRunning verifies zero-start Stop safety
// and IsRunning reporting.
func TestICMPListenerStopIdempotentAndIsRunning(t *testing.T) {
	il := NewICMPBeaconListener("127.0.0.1")
	if il.IsRunning() {
		t.Fatal("unstarted ICMP listener reported running")
	}
	il.Stop()
	il.Stop()
}
