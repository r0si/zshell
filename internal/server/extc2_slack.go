package server

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/slack-go/slack"
)

type SlackExternalC2 struct {
	server    *Server
	botToken  string
	channelID string
	client    *slack.Client
	rtm       *slack.RTM
	mu        sync.Mutex
	running   bool
	stopCh    chan struct{}
}

func NewSlackExternalC2(s *Server, botToken, channelID string) *SlackExternalC2 {
	return &SlackExternalC2{
		server:    s,
		botToken:  botToken,
		channelID: channelID,
		stopCh:    make(chan struct{}),
	}
}

func (sc *SlackExternalC2) Start() error {
	sc.mu.Lock()
	if sc.running {
		sc.mu.Unlock()
		return nil
	}
	sc.running = true
	stopCh := make(chan struct{})
	sc.stopCh = stopCh
	sc.mu.Unlock()

	channelID := "extc2-slack-" + sc.channelID
	slog.Info("Slack External C2 starting", "channel_id", sc.channelID)
	if sc.server.cfg == nil || strings.TrimSpace(sc.server.cfg.Crypto.ExtC2Key) == "" {
		// Fail closed like Telegram/Discord: without the HMAC key, channel
		// membership alone cannot authenticate relayed results.
		slog.Error("Slack ExtC2 refused: crypto.extc2_key is empty, relayed results would be unauthenticated")
		sc.mu.Lock()
		sc.running = false
		sc.mu.Unlock()
		return errors.New("crypto.extc2_key is required for Slack External C2")
	}

	sc.client = slack.New(sc.botToken, slack.OptionHTTPClient(&http.Client{Timeout: 10 * time.Second}))

	sc.server.extC2ChannelsMu.Lock()
	sc.server.extC2Channels[channelID] = &extC2WSChannel{
		ID:        channelID,
		Type:      "slack",
		CreatedAt: time.Now(),
	}
	sc.server.extC2ChannelsMu.Unlock()

	go sc.runLoop(channelID, stopCh)
	return nil
}

func (sc *SlackExternalC2) runLoop(channelID string, stopCh <-chan struct{}) {
	wait := 5 * time.Second
	const maxWait = 60 * time.Second
	for {
		sc.connectAndRun(channelID, stopCh)
		select {
		case <-stopCh:
			slog.Info("Slack External C2 stopped", "channel_id", sc.channelID)
			return
		default:
			slog.Info("Slack External C2 reconnecting", "channel_id", sc.channelID, "wait", wait)
			timer := time.NewTimer(wait)
			select {
			case <-stopCh:
				timer.Stop()
				slog.Info("Slack External C2 stopped", "channel_id", sc.channelID)
				return
			case <-timer.C:
			}
			wait *= 2
			if wait > maxWait {
				wait = maxWait
			}
		}
	}
}

func (sc *SlackExternalC2) connectAndRun(channelID string, stopCh <-chan struct{}) {
	defer sc.cleanupChannel(channelID)
	rtm := sc.client.NewRTM()
	sc.mu.Lock()
	sc.rtm = rtm
	sc.mu.Unlock()
	defer func() {
		sc.mu.Lock()
		if sc.rtm == rtm {
			sc.rtm = nil
		}
		sc.mu.Unlock()
	}()
	go rtm.ManageConnection()

	connDone := make(chan struct{})
	var closeConnDoneOnce sync.Once
	closeConnDone := func() { closeConnDoneOnce.Do(func() { close(connDone) }) }
	taskSenderDone := make(chan struct{})

	func() {
		sc.server.extC2TaskMu.Lock()
		defer sc.server.extC2TaskMu.Unlock()
		if sc.server.extC2Notify == nil {
			sc.server.extC2Notify = make(map[string]chan struct{})
		}
		if sc.server.extC2TaskQueue == nil {
			sc.server.extC2TaskQueue = make(map[string][]extC2Task)
		}
		sc.server.extC2Notify[channelID] = make(chan struct{}, 1)
	}()

	go func() {
		defer close(taskSenderDone)
		ticker := time.NewTicker(2 * time.Second)
		defer ticker.Stop()
		for {
			// Snapshot under the lock: the notify map is mutated concurrently
			// by QueueExtC2Task and channel cleanup goroutines.
			sc.server.extC2TaskMu.Lock()
			notifyCh := sc.server.extC2Notify[channelID]
			sc.server.extC2TaskMu.Unlock()
			select {
			case <-stopCh:
				return
			case <-connDone:
				return
			case <-notifyCh:
			case <-ticker.C:
			}
			sc.server.extC2TaskMu.Lock()
			tasks := sc.server.extC2TaskQueue[channelID]
			sc.server.extC2TaskQueue[channelID] = nil
			sc.server.extC2TaskMu.Unlock()
			for i, task := range tasks {
				taskJSON, ok := marshalJSONSafe(task)
				if !ok {
					continue
				}
				_, _, err := sc.client.PostMessage(
					sc.channelID,
					slack.MsgOptionText(string(taskJSON), false),
				)
				if err != nil {
					slog.Error("Slack External C2 send failed, requeueing", "error", err)
					sc.server.requeueExtC2Tasks(channelID, tasks[i:])
					break
				}
			}
		}
	}()

	defer func() {
		closeConnDone()
		_ = rtm.Disconnect()
		<-taskSenderDone
	}()

	for {
		select {
		case <-stopCh:
			return
		case event, ok := <-rtm.IncomingEvents:
			if !ok {
				return
			}
			switch ev := event.Data.(type) {
			case *slack.MessageEvent:
				if ev.Channel != sc.channelID {
					continue
				}
				if ev.BotID != "" {
					continue
				}
				sc.processMessage(ev.Text)
			case *slack.ConnectedEvent:
				slog.Info("Slack External C2 connected", "channel_id", sc.channelID)
			case *slack.LatencyReport:
				slog.Debug("Slack External C2 latency", "latency", ev.Value)
			case *slack.DisconnectedEvent:
				slog.Warn("Slack External C2 disconnected", "cause", ev.Cause)
				return
			case *slack.AckErrorEvent:
				slog.Warn("Slack External C2 ack error", "error", ev.Error())
			case *slack.RTMError:
				slog.Warn("Slack External C2 RTM error", "error", ev.Error())
				return
			}
		}
	}
}

func (sc *SlackExternalC2) processMessage(text string) {
	var extMsg extC2WSMessage
	if err := json.Unmarshal([]byte(text), &extMsg); err != nil {
		return
	}
	if extMsg.Type == "result" {
		// Channel membership is not authentication: gate relayed results on
		// the extc2_key HMAC (mirrors the Discord path).
		if !sc.server.verifyExtC2ResultHMAC(extMsg.AgentID, extMsg.TaskID, extMsg.ResultID, extMsg.Result, extMsg.HMAC) {
			slog.Warn("Slack ExtC2 result dropped: HMAC verification failed", "agent_id", extMsg.AgentID, "task_id", extMsg.TaskID)
			return
		}
		sc.server.processExternalC2Result(extMsg.AgentID, extMsg.TaskID, extMsg.ResultID, extMsg.Result)
	}
}

func (sc *SlackExternalC2) cleanupChannel(channelID string) {
	sc.server.extC2TaskMu.Lock()
	if q, ok := sc.server.extC2TaskQueue[channelID]; ok && len(q) > 0 {
		slog.Warn("Slack ExtC2 channel closing with pending tasks", "channel", channelID, "count", len(q))
	}
	delete(sc.server.extC2TaskQueue, channelID)
	delete(sc.server.extC2Notify, channelID)
	sc.server.extC2TaskMu.Unlock()
}

func (sc *SlackExternalC2) Stop() {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if !sc.running {
		return
	}
	sc.running = false
	close(sc.stopCh)

	channelID := "extc2-slack-" + sc.channelID
	sc.server.extC2ChannelsMu.Lock()
	delete(sc.server.extC2Channels, channelID)
	sc.server.extC2ChannelsMu.Unlock()

	if sc.rtm != nil {
		sc.rtm.Disconnect()
	}
}

func (sc *SlackExternalC2) IsRunning() bool {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	return sc.running
}
