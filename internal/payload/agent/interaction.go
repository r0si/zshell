//go:build linux || windows || darwin
// +build linux windows darwin

package main

// Two-way remote chat task handlers (optional "interaction" module).
// A chat session is a topmost operator window on the target desktop with a
// read-only transcript, a single-line reply box and a Send button. Operator
// text is DISPLAYED, never executed. Everything here that can be unit-tested
// on any host (option parsing, text sanitisation, transcript bookkeeping and
// the task handlers) lives in this file; the Win32 window lives in
// interaction_windows.go and the honest non-Windows stub in
// interaction_other.go.

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	chatMaxTextBytes        = 1024
	chatMaxTranscriptLines  = 200
	chatOpenWaitTimeout     = 5 * time.Second
	chatCloseWaitTimeout    = 6 * time.Second
	chatRolesOperator       = "operator"
	chatRolesUser           = "user"
	chatSessionIDPrefix     = "chat-"
	chatDefaultWindowWidth  = 520
	chatDefaultWindowHeight = 420
	chatDefaultWindowTitle  = "Operator chat"
)

// chatLine is one transcript entry. Role is chatRolesOperator or chatRolesUser.
type chatLine struct {
	Role string
	Text string
}

// newChatSessionID returns a random 64-bit session identifier ("chat-…").
func newChatSessionID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%s%016x", chatSessionIDPrefix, time.Now().UnixNano())
	}
	return chatSessionIDPrefix + hex.EncodeToString(b[:])
}

// chatSessionIDOK reports whether id looks like an identifier this agent
// issues. It deliberately excludes "|" (the task field separator), whitespace,
// control characters and path separators.
func chatSessionIDOK(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_':
		default:
			return false
		}
	}
	return true
}

// sanitizeChatText canonicalises one chat message. Newlines/tabs become spaces
// (the reply box is single-line and task output is line-oriented), NUL and
// control characters are removed, invalid UTF-8 is dropped and the byte length
// is bounded to chatMaxTextBytes.
func sanitizeChatText(text string) (string, error) {
	cleaned := strings.ToValidUTF8(text, "")
	cleaned = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\t", " ").Replace(cleaned)
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	cleaned = strings.TrimSpace(b.String())
	if cleaned == "" {
		return "", fmt.Errorf("chat message text is required")
	}
	if len(cleaned) > chatMaxTextBytes {
		return "", fmt.Errorf("chat message text exceeds %d bytes", chatMaxTextBytes)
	}
	return cleaned, nil
}

// parseChatOpenCommand parses the optional remote_chat_open command. The only
// accepted option is lock=true|false (full-screen topmost popup).
func parseChatOpenCommand(command string) (lock bool, err error) {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return false, nil
	}
	for _, tok := range strings.FieldsFunc(trimmed, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		kv := strings.SplitN(strings.TrimSpace(tok), "=", 2)
		if len(kv) != 2 || !strings.EqualFold(strings.TrimSpace(kv[0]), "lock") {
			return false, fmt.Errorf("remote_chat_open: unsupported command field %q (want lock=true|false)", tok)
		}
		switch strings.ToLower(strings.TrimSpace(kv[1])) {
		case "true", "1", "yes":
			lock = true
		case "false", "0", "no":
			lock = false
		default:
			return false, fmt.Errorf("remote_chat_open: lock must be true or false")
		}
	}
	return lock, nil
}

// parseChatSendCommand splits and validates "session_id|text". Only the first
// "|" separates the fields, so an operator may type "|" inside the message.
func parseChatSendCommand(command string) (sessionID, text string, err error) {
	parts := strings.SplitN(command, "|", 2)
	if len(parts) != 2 {
		return "", "", fmt.Errorf("remote_chat_send: format session_id|text")
	}
	sessionID = strings.TrimSpace(parts[0])
	if !chatSessionIDOK(sessionID) {
		return "", "", fmt.Errorf("remote_chat_send: invalid session id")
	}
	text, err = sanitizeChatText(parts[1])
	if err != nil {
		return "", "", fmt.Errorf("remote_chat_send: %v", err)
	}
	return sessionID, text, nil
}

// chatSession is one live chat window. lines/cursor/closed are guarded by mu;
// hwnd and the ready/done channels are written by the window goroutine before
// the corresponding channel is closed, so handlers observe them safely after
// receiving from the channel.
type chatSession struct {
	id   string
	lock bool

	mu     sync.Mutex
	lines  []chatLine
	cursor int // index in lines of the first reply not yet returned to the operator
	closed bool
	hwnd   uintptr
	// hwndTranscript / hwndInput are the child controls of hwnd (Windows only;
	// written by the window goroutine before ready closes, read on that same
	// thread inside the window procedure).
	hwndTranscript uintptr //nolint:unused // dual-GOOS: the Win32 chat window in interaction_windows.go owns these controls; non-Windows builds never open a window.
	hwndInput      uintptr //nolint:unused // dual-GOOS: see hwndTranscript.
	hwndSend       uintptr //nolint:unused // dual-GOOS: see hwndTranscript.

	ready chan struct{}
	done  chan struct{}
	// doneOnce guards close(done): the window goroutine and the panic path
	// both end the session but only the first close is allowed.
	doneOnce sync.Once
	// initErr is set before ready is closed when window creation failed.
	initErr      error
	readyClosed  bool
	width        int
	height       int
	closedReason string
}

// finish closes done exactly once when the window goroutine ends.
func (s *chatSession) finish() {
	s.doneOnce.Do(func() { close(s.done) })
}

// appendLocked adds a line and enforces the transcript bound. When old lines
// are dropped, already-read lines are evicted first and unread user replies
// are preserved so no unread reply is lost under operator message flooding.
// Caller holds s.mu.
func (s *chatSession) appendLocked(role, text string) {
	s.lines = append(s.lines, chatLine{Role: role, Text: text})
	for len(s.lines) > chatMaxTranscriptLines {
		// 1. Prefer dropping the oldest already-read line.
		if s.cursor > 0 {
			s.lines = append([]chatLine(nil), s.lines[1:]...)
			s.cursor--
			continue
		}
		// 2. Among unread lines, drop the oldest non-user line so unread user
		// replies are never evicted by operator traffic.
		dropIdx := -1
		for i := range s.lines {
			if s.lines[i].Role != chatRolesUser {
				dropIdx = i
				break
			}
		}
		if dropIdx < 0 {
			dropIdx = 0
		}
		s.lines = append(s.lines[:dropIdx], s.lines[dropIdx+1:]...)
		if dropIdx < s.cursor {
			s.cursor--
		}
	}
}

// takeRepliesLocked returns the user lines appended since the previous call
// and advances the cursor past everything currently in the transcript. Caller
// holds s.mu.
func (s *chatSession) takeRepliesLocked() []string {
	if s.cursor > len(s.lines) {
		s.cursor = len(s.lines)
	}
	var replies []string
	for _, ln := range s.lines[s.cursor:] {
		if ln.Role == chatRolesUser {
			replies = append(replies, ln.Text)
		}
	}
	s.cursor = len(s.lines)
	return replies
}

func (s *chatSession) snapshotLinesLocked() []chatLine {
	out := make([]chatLine, len(s.lines))
	copy(out, s.lines)
	return out
}

// formatChatTranscript renders lines for the window (CRLF line breaks) or task
// output (useCRLF=false). Roles are prefixed so a reader can tell who spoke.
func formatChatTranscript(lines []chatLine, useCRLF bool) string {
	sep := "\n"
	if useCRLF {
		sep = "\r\n"
	}
	var b strings.Builder
	for _, ln := range lines {
		role := "Operator"
		if ln.Role == chatRolesUser {
			role = "User"
		}
		b.WriteString(role)
		b.WriteString(": ")
		b.WriteString(ln.Text)
		b.WriteString(sep)
	}
	return b.String()
}

func formatChatReplies(id string, replies []string) string {
	if len(replies) == 0 {
		return fmt.Sprintf("delivered to chat session %s; no new user replies", id)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "delivered to chat session %s; replies (%d):\n", id, len(replies))
	for _, r := range replies {
		b.WriteString("User: ")
		b.WriteString(r)
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

var (
	chatSessionsMu sync.Mutex
	chatSessions   = map[string]*chatSession{}
)

func chatSessionGet(id string) *chatSession {
	chatSessionsMu.Lock()
	defer chatSessionsMu.Unlock()
	return chatSessions[id]
}

func chatSessionRemove(s *chatSession) {
	chatSessionsMu.Lock()
	if cur := chatSessions[s.id]; cur == s {
		delete(chatSessions, s.id)
	}
	chatSessionsMu.Unlock()
}

// ── handlers ──────────────────────────────────────────────────────────────

func handleRemoteChatOpen(task Task, res *TaskResult) {
	lock, err := parseChatOpenCommand(task.Command)
	if err != nil {
		res.Error = err.Error()
		return
	}
	s := &chatSession{
		id:    newChatSessionID(),
		lock:  lock,
		ready: make(chan struct{}),
		done:  make(chan struct{}),
	}
	chatSessionsMu.Lock()
	chatSessions[s.id] = s
	chatSessionsMu.Unlock()

	go func() {
		defer func() {
			if r := recover(); r != nil {
				s.mu.Lock()
				s.closed = true
				if s.closedReason == "" {
					s.closedReason = fmt.Sprintf("chat window panic: %v", r)
				}
				needReady := !s.readyClosed
				s.mu.Unlock()
				if needReady {
					chatCloseReady(s, fmt.Errorf("chat window panic: %v", r))
				}
			}
			chatSessionRemove(s)
			s.finish()
		}()
		runChatSession(s)
	}()

	select {
	case <-s.ready:
	case <-time.After(chatOpenWaitTimeout):
		chatSessionRemove(s)
		runChatSessionShutdown(s)
		res.Error = "remote_chat_open: chat window did not become ready in time"
		return
	}
	if s.initErr != nil {
		res.Error = "remote_chat_open: " + s.initErr.Error()
		return
	}
	mode := "topmost window"
	if lock {
		mode = "full-screen topmost popup (not a system lock; Alt+F4 still closes it)"
	}
	res.Output = fmt.Sprintf("chat opened: id=%s\nwindow=%dx%d %s\ntitle=%q\nsend with remote_chat_send (command %s|<text>); close with remote_chat_close",
		s.id, s.width, s.height, mode, chatDefaultWindowTitle, s.id)
}

// chatCloseReady records the ready close under s.mu and closes the channel
// once. Passing a non-nil initErr records it for the waiting handler.
func chatCloseReady(s *chatSession, initErr error) {
	s.mu.Lock()
	if s.readyClosed {
		s.mu.Unlock()
		return
	}
	s.readyClosed = true
	if initErr != nil {
		s.initErr = initErr
	}
	s.mu.Unlock()
	close(s.ready)
}

// runChatSessionShutdown is the timeout fallback: ask the platform layer to
// close a window that may or may not exist yet.
func runChatSessionShutdown(s *chatSession) {
	s.mu.Lock()
	hwnd := s.hwnd
	s.mu.Unlock()
	if hwnd != 0 {
		chatCloseWindow(s)
	}
}

func handleRemoteChatSend(task Task, res *TaskResult) {
	sessionID, text, err := parseChatSendCommand(task.Command)
	if err != nil {
		res.Error = err.Error()
		return
	}
	s := chatSessionGet(sessionID)
	if s == nil {
		res.Error = fmt.Sprintf("remote_chat_send: chat session %s is not open", sessionID)
		return
	}
	s.mu.Lock()
	if s.closed {
		reason := s.closedReason
		s.mu.Unlock()
		if reason == "" {
			reason = "window was closed by the user"
		}
		res.Error = fmt.Sprintf("remote_chat_send: chat session %s is closed (%s)", sessionID, reason)
		return
	}
	s.appendLocked(chatRolesOperator, text)
	s.mu.Unlock()

	chatRefreshWindow(s)

	s.mu.Lock()
	replies := s.takeRepliesLocked()
	s.mu.Unlock()
	res.Output = formatChatReplies(s.id, replies)
}

func handleRemoteChatClose(task Task, res *TaskResult) {
	sessionID := strings.TrimSpace(task.Command)
	if !chatSessionIDOK(sessionID) {
		res.Error = "remote_chat_close: invalid session id"
		return
	}
	s := chatSessionGet(sessionID)
	if s == nil {
		res.Error = fmt.Sprintf("remote_chat_close: chat session %s is not open", sessionID)
		return
	}
	chatCloseWindow(s)
	select {
	case <-s.done:
	case <-time.After(chatCloseWaitTimeout):
		res.Error = fmt.Sprintf("remote_chat_close: chat session %s did not close in time", sessionID)
		return
	}
	s.mu.Lock()
	lines := s.snapshotLinesLocked()
	reason := s.closedReason
	s.mu.Unlock()
	out := fmt.Sprintf("chat closed: id=%s\n", s.id)
	if reason != "" {
		out += "closed_by=" + reason + "\n"
	}
	if len(lines) == 0 {
		out += "transcript: (empty)"
	} else {
		out += "transcript (" + strconv.Itoa(len(lines)) + " lines):\n" + formatChatTranscript(lines, false)
	}
	res.Output = strings.TrimRight(out, "\n")
}
