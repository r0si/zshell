#pragma once

#include "core/models.h"
#include "net/sse_parser.h"

#include <QList>
#include <QPointer>
#include <QString>
#include <QWidget>

class QComboBox;
class QEvent;
class QFrame;
class QLabel;
class QListWidget;
class QNetworkReply;
class QPlainTextEdit;
class QPushButton;
class QTextBrowser;

namespace zshell::core {
class AppState;
}

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

class AiConsoleView : public QWidget {
    Q_OBJECT

public:
    explicit AiConsoleView(core::AppState* state,
                           net::TransportIface* api,
                           QWidget* parent = nullptr);
    ~AiConsoleView() override;

    // Testing hooks
    void handleSseEvent(const net::SseEvent& ev);
    bool isToolApprovalVisible() const;
    void approvePendingTool(bool approved);
    QString renderedConversationText() const;
    void resetForServerSwitch();

public slots:
    void loadSessions();
    void createSession(const QString& title = {});
    void selectSession(const QString& sessionId);
    void deleteSession(const QString& sessionId);
    void sendPrompt();
    void stopGeneration();
    void refreshPendingIntents();

signals:
    void toolApprovalDecided(const QString& callId, bool approved);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private slots:
    void refreshBeaconContextList();
    void onSessionItemActivated();

private:
    struct PendingApproval {
        core::AiToolApproval approval;
        QString risk;
        QString requiredPermission;
    };

    void setupUi();
    void startRunWithSession(const QString& sessionId, const QString& prompt);
    void openRunEventStream(const QString& runId);
    void cleanupActiveReply();
    void setStreamingState(bool streaming);
    void renderConversation();
    void presentToolApproval(const PendingApproval& pending);
    void showNextPendingApprovalOrHide();
    void clearPendingApprovals();
    void rollbackOptimisticUserMessage(const QString& prompt);
    void showErrorBanner(const QString& message);
    void clearErrorBanner();

    static QString extractDeltaText(const QString& rawData);
    static QString formatJsonText(const QString& raw);

    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    QFrame* m_errorBanner = nullptr;
    QLabel* m_errorLabel = nullptr;

    // Left session sidebar (220px)
    QListWidget* m_sessionList = nullptr;
    QPushButton* m_newSessionBtn = nullptr;
    QPushButton* m_deleteSessionBtn = nullptr;

    // Center conversation + inline tool approval card
    QTextBrowser* m_conversationView = nullptr;
    QFrame* m_approvalCard = nullptr;
    QLabel* m_approvalRiskLabel = nullptr;
    QLabel* m_approvalToolLabel = nullptr;
    QLabel* m_approvalPermLabel = nullptr;
    QPlainTextEdit* m_approvalArgsView = nullptr;
    QPushButton* m_approveToolBtn = nullptr;
    QPushButton* m_rejectToolBtn = nullptr;

    // Bottom composer
    QComboBox* m_beaconCombo = nullptr;
    QLabel* m_streamStatusLabel = nullptr;
    QPlainTextEdit* m_promptEdit = nullptr;
    QPushButton* m_sendBtn = nullptr;
    QPushButton* m_stopBtn = nullptr;

    // State
    QList<core::AiSession> m_sessions;
    QString m_activeSessionId;
    QList<core::AiMessage> m_messages;
    QString m_streamingAssistant;
    QString m_streamingReasoning;
    QString m_activeRunId;
    quint64 m_sessionGen = 0;
    quint64 m_viewGen = 0;
    quint64 m_sessionsLoadGen = 0;
    bool m_streaming = false;
    bool m_approvalInFlight = false;

    net::SseParser m_sseParser;
    QPointer<QNetworkReply> m_activeReply;

    PendingApproval m_currentApproval;
    bool m_hasCurrentApproval = false;
    QList<PendingApproval> m_approvalQueue;
};

} // namespace zshell::ui
