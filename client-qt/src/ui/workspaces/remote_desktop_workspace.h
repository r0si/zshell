#pragma once

#include "core/models.h"

#include <QByteArray>
#include <QJsonArray>
#include <QJsonObject>
#include <QString>
#include <QWidget>
#include <cstdint>

class QComboBox;
class QCheckBox;
class QFrame;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QTimer;
class QToolButton;

namespace zshell::core {
class AppState;
}

namespace zshell::net {
class TransportIface;
class LiveDesktopClient;
}

namespace zshell::ui {

class ScreenCanvasWidget;

class RemoteDesktopWorkspace : public QWidget {
    Q_OBJECT

public:
    explicit RemoteDesktopWorkspace(const core::Beacon& beacon,
                                    core::AppState* state,
                                    net::TransportIface* api,
                                    QWidget* parent = nullptr);
    ~RemoteDesktopWorkspace() override;

    const core::Beacon& beacon() const { return m_beacon; }
    bool isMonitoring() const { return m_monitoring; }
    bool isRecording() const { return m_recording; }
    bool isHiddenDesktopActive() const { return m_hiddenActive; }
    bool isChatActive() const { return m_chatActive; }
    /** True while this workspace owns a live tile desktop session (starting or connected). */
    bool isLiveModeActive() const { return m_liveActive; }
    /** The native live-desktop transport (tiles over the operator signaling socket). */
    net::LiveDesktopClient* liveClient() const { return m_liveClient; }
    /** Human-readable live desktop status text. */
    QString liveStatusText() const;
    /** Live clipboard (same signaling socket): status, last value, history. */
    QString clipboardStatusText() const;
    QString lastClipboardText() const { return m_lastClipboardText; }
    QString lastClipboardSource() const { return m_lastClipboardSource; }
    bool isClipboardSyncEnabled() const { return m_clipboardSyncEnabled; }
    int clipboardHistoryCount() const;
    QString chatSessionId() const { return m_chatSessionId; }
    QString chatTranscript() const;
    ScreenCanvasWidget* canvas() const { return m_canvas; }
    /** Human-readable status of the screen recording controls (empty while idle is "未录制"). */
    QString recordStatusText() const;
    /** Human-readable status of the hidden-desktop session controls. */
    QString hiddenDesktopStatusText() const;
    /** Human-readable status of the remote chat controls. */
    QString chatStatusText() const;

    bool saveScreenshotToFile(const QString& filePath, QString* errorOut = nullptr) const;

public slots:
    void startMonitoring();
    void stopMonitoring();
    /** Start / stop the native live desktop (change-only tiles, no ffmpeg). */
    void startLiveDesktop();
    void stopLiveDesktop();
    /** Send the clipboard editor text to the target clipboard (clipboard_set). */
    void pushClipboardToTarget();
    /** Ask the agent for the target's current clipboard (clipboard_get). */
    void pullClipboardFromTarget();
    /** Load the target clipboard history previews (clipboard_history). */
    void requestClipboardHistory();
    /** Copy the last received target value into the operator's local clipboard. */
    void copyTargetClipboardToLocal();
    /** Paste the operator's local clipboard into the editor. */
    void pasteLocalClipboardIntoEditor();
    void requestSingleScreenshot();
    void fetchLatestScreenshot();
    void saveScreenshot();
    /** Send the one-way operator notice composer to POST /agents/:id/remote_message. */
    void sendRemoteMessage();
    /** Start a server-side screen recording (POST /agents/:id/screen_record op=start). */
    void startScreenRecording();
    /** Stop the active recording and flush the MP4 trailer (op=stop). */
    void stopScreenRecording();
    /** Start a hidden desktop session (POST /agents/:id/hidden_desktop op=start). */
    void startHiddenDesktop();
    /** Stop the active hidden desktop (or one named by hd-N) and release its job. */
    void stopHiddenDesktop();
    /** Open a two-way remote chat window on the target (POST /agents/:id/remote_chat op=open). */
    void openRemoteChat();
    /** Send an operator line to the open chat session and fetch user replies. */
    void sendRemoteChat();
    /** Close the chat session window and collect the transcript. */
    void closeRemoteChat();
    /** Poll GET /agents/:id/tasks/:taskId for the in-flight chat request. */
    void pollChatTask();
    void clearErrorBanner();

private slots:
    void onInputToggled(bool checked);
    void onRemoteMouseEvent(const QString& action, int x, int y, int button);
    void onRemoteKeyEvent(const QString& action, const QString& key, int modifiers);
    void onScreenFrameReceived(const QString& beaconId, const QByteArray& imageBytes, const QString& rect);
    void onScreenStreamError(const QString& beaconId, const QString& errorMessage);
    void onTaskUpdated(const zshell::core::Task& task);
    void onCanvasFrameUpdated(const QSize& remoteSize, int decodedCount, int droppedCount);
    void onLiveToggled(bool checked);
    void onLiveTileFrame(const QJsonObject& signal);
    void onLiveStatusChanged(const QString& status);
    void onLiveSessionFailed(const QString& message);
    void onLiveSessionEnded(const QString& reason);
    void onLiveInputProblem(const QString& reason);
    void onLiveControlChanged(const QString& holder, bool you);
    void onClipboardReceived(const QString& text, const QString& source, bool truncated);
    void onClipboardHistoryReceived(const QJsonArray& items, int total);
    void onClipboardError(const QString& reason);
    void onClipboardSyncToggled(bool checked);
    void onClipboardHistoryActivated(int comboIndex);

private:
    void setupUi();
    void showErrorBanner(const QString& message);
    void updateToolbarState();
    void sendRemoteInput(const QJsonObject& payload);
    void setRecordStatus(const QString& text);
    void setHiddenDesktopStatus(const QString& text);
    void setChatStatus(const QString& text);
    void setLiveStatus(const QString& text);
    void syncLiveButton(bool checked);
    void setClipboardStatus(const QString& text);
    void updateClipboardControls();
    void resetClipboardPanel();
    void appendChatTranscript(const QString& line);
    void updateChatControls();
    QString agentPath(const QString& suffix) const;

    core::Beacon m_beacon;
    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    bool m_monitoring = false;
    bool m_recording = false;
    bool m_recordInFlight = false;
    bool m_hiddenActive = false;
    bool m_hiddenInFlight = false;
    bool m_chatActive = false;
    bool m_liveActive = false;
    bool m_pendingLiveStart = false;
    bool m_pollInFlight = false;
    bool m_chatPollInFlight = false;
    uint64_t m_monitorGen = 0;
    QString m_controlHolder;
    QString m_lastCaptureId;
    QSize m_lastRemoteSize;
    int m_decodedCount = 0;
    int m_droppedCount = 0;

    QPushButton* m_startBtn = nullptr;
    QToolButton* m_liveBtn = nullptr;
    QLabel* m_liveStatusLabel = nullptr;
    QToolButton* m_clipboardSyncBtn = nullptr;
    QPlainTextEdit* m_clipboardEdit = nullptr;
    QPushButton* m_clipboardSendBtn = nullptr;
    QPushButton* m_clipboardGetBtn = nullptr;
    QPushButton* m_clipboardLocalCopyBtn = nullptr;
    QPushButton* m_clipboardLocalPasteBtn = nullptr;
    QPushButton* m_clipboardHistoryBtn = nullptr;
    QComboBox* m_clipboardHistoryCombo = nullptr;
    QLabel* m_clipboardStatusLabel = nullptr;
    bool m_clipboardSyncEnabled = true;
    QString m_lastClipboardText;
    QString m_lastClipboardSource;
    QJsonArray m_clipboardHistory;
    QPushButton* m_stopBtn = nullptr;
    QPushButton* m_snapshotBtn = nullptr;
    QPushButton* m_msgSendBtn = nullptr;
    QPushButton* m_recordStartBtn = nullptr;
    QPushButton* m_recordStopBtn = nullptr;
    QPushButton* m_hiddenStartBtn = nullptr;
    QPushButton* m_hiddenStopBtn = nullptr;
    QComboBox* m_intervalCombo = nullptr;
    QComboBox* m_qualityCombo = nullptr;
    QToolButton* m_inputToggleBtn = nullptr;
    QPushButton* m_saveBtn = nullptr;
    QLabel* m_metaLabel = nullptr;
    QLabel* m_msgStatusLabel = nullptr;
    QLabel* m_recordStatusLabel = nullptr;
    QLabel* m_hiddenStatusLabel = nullptr;
    QLineEdit* m_hiddenProgramEdit = nullptr;
    QLineEdit* m_hiddenArgsEdit = nullptr;
    QLineEdit* m_hiddenDesktopIdEdit = nullptr;
    QCheckBox* m_chatLockCheck = nullptr;
    QPushButton* m_chatOpenBtn = nullptr;
    QPushButton* m_chatSendBtn = nullptr;
    QPushButton* m_chatCloseBtn = nullptr;
    QLineEdit* m_chatSessionEdit = nullptr;
    QLineEdit* m_chatInputEdit = nullptr;
    QPlainTextEdit* m_chatTranscriptEdit = nullptr;
    QLabel* m_chatStatusLabel = nullptr;
    QTimer* m_chatPollTimer = nullptr;
    QString m_chatSessionId;
    QString m_chatPendingTaskId;
    QString m_chatPendingOp;
    QString m_chatPendingText;
    QLineEdit* m_msgTitleEdit = nullptr;
    QPlainTextEdit* m_msgTextEdit = nullptr;

    QFrame* m_errorBanner = nullptr;
    QLabel* m_errorLabel = nullptr;

    ScreenCanvasWidget* m_canvas = nullptr;
    QTimer* m_pollTimer = nullptr;
    net::LiveDesktopClient* m_liveClient = nullptr;
};

} // namespace zshell::ui
