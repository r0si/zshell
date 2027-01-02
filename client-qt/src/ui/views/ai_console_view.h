#pragma once

#include "core/models.h"
#include "net/sse_parser.h"

#include <QJsonObject>
#include <QList>
#include <QPointer>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QWidget>

class QCheckBox;
class QComboBox;
class QEvent;
class QFrame;
class QLabel;
class QLineEdit;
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

    // Cross-workspace public entry points (Phase 3 MainWindow integration)
    void focusBeaconContext(const QString& beaconId,
                            const QString& prefillPrompt = {},
                            bool autoSend = false);
    void analyzeTaskById(const QString& taskId, const QString& beaconId = {});
    void suggestNextStepsForBeacon(const QString& beaconId = {});

    // Session, RAG/Attachments, and tactical helpers (also directly testable)
    void renameSession(const QString& sessionId, const QString& newTitle);
    void branchActiveSession(const QString& title = {});
    void setContextDrawerVisible(bool visible);
    void refreshAttachments();
    void refreshKnowledgeCollections();
    void uploadAttachmentFile(const QString& filePath);
    void deleteAttachment(const QString& attachmentId);
    void promoteAttachmentToCollection(const QString& attachmentId, const QString& collectionId);
    void createKnowledgeCollection(const QString& name, bool shared = false);
    void deleteKnowledgeCollection(const QString& collectionId);
    void runNlQuery(const QString& question);
    void generatePlaybook(const QString& goal);
    void saveLastPlaybook();

    QStringList selectedAttachmentIds() const;
    QList<qint64> selectedKnowledgeCollectionIds() const;

public slots:
    void loadSessions();
    void loadProfiles();
    void createSession(const QString& title = {});
    void selectSession(const QString& sessionId);
    void deleteSession(const QString& sessionId);
    void sendPrompt();
    void stopGeneration();
    void refreshPendingIntents();
    void continueAfterApproval();

signals:
    void toolApprovalDecided(const QString& callId, bool approved);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private slots:
    void refreshBeaconContextList();
    void onSessionItemActivated();
    void onTrackedTaskUpdated(const zshell::core::Task& task);
    void onLowRiskAutoToggled(bool checked);

private:
    struct PendingApproval {
        core::AiToolApproval approval;
        QString risk;
        QString requiredPermission;
    };

    struct LiveToolStep {
        QString id;
        QString name;
        QString status; // running | done | failed | pending_approval
        QString summary;
    };

    struct AttachmentItem {
        QString id;
        QString filename;
        qint64 size = 0;
    };

    struct KnowledgeCollectionItem {
        QString id;
        QString name;
        bool shared = false;
    };

    void setupUi();
    void startRunWithSession(const QString& sessionId, const QString& prompt);
    void openRunEventStream(const QString& runId);
    void reconnectActiveRunForSession(const QString& sessionId, quint64 sessionGen);
    void syncSessionControls(const QString& sessionId);
    void applySessionFilter();
    void updateSessionActionButtons();
    quint64 lastPersistedMessageId() const;
    void rebuildAttachmentsList(const QSet<QString>& autoCheckIds = {});
    void rebuildCollectionsList();
    void updateDrawerBadgeCount();
    void selectBeaconInCombo(const QString& beaconId);
    void updateTokenUsageLabel();
    void resetTokenUsage();
    void clearContinueBanner();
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
    QLineEdit* m_sessionFilterEdit = nullptr;
    QListWidget* m_sessionList = nullptr;
    QPushButton* m_newSessionBtn = nullptr;
    QPushButton* m_renameSessionBtn = nullptr;
    QPushButton* m_branchSessionBtn = nullptr;
    QPushButton* m_deleteSessionBtn = nullptr;

    // Top control bar
    QComboBox* m_profileCombo = nullptr;
    QCheckBox* m_lowRiskAutoCheck = nullptr;
    QCheckBox* m_disableToolsCheck = nullptr;
    QCheckBox* m_showReasoningCheck = nullptr;
    QLabel* m_tokenUsageLabel = nullptr;
    QPushButton* m_drawerToggleBtn = nullptr;

    // Collapsible right Attachments & Knowledge Base (RAG) drawer
    QFrame* m_contextDrawer = nullptr;
    QListWidget* m_attachmentsList = nullptr;
    QPushButton* m_uploadAttachmentBtn = nullptr;
    QPushButton* m_promoteAttachmentBtn = nullptr;
    QPushButton* m_deleteAttachmentBtn = nullptr;
    QListWidget* m_collectionsList = nullptr;
    QPushButton* m_newCollectionBtn = nullptr;
    QPushButton* m_deleteCollectionBtn = nullptr;

    // Center conversation + inline tool approval & continuation banners
    QTextBrowser* m_conversationView = nullptr;
    QFrame* m_approvalCard = nullptr;
    QLabel* m_approvalRiskLabel = nullptr;
    QLabel* m_approvalToolLabel = nullptr;
    QLabel* m_approvalPermLabel = nullptr;
    QPlainTextEdit* m_approvalArgsView = nullptr;
    QPushButton* m_approveToolBtn = nullptr;
    QPushButton* m_rejectToolBtn = nullptr;

    QFrame* m_continueBar = nullptr;
    QLabel* m_continueStatusLabel = nullptr;
    QPushButton* m_continueAskBtn = nullptr;
    QPushButton* m_continueDismissBtn = nullptr;

    // Bottom composer & tactical quick-action bar
    QPushButton* m_quickSituationBtn = nullptr;
    QPushButton* m_quickSuggestBtn = nullptr;
    QPushButton* m_quickPlaybookBtn = nullptr;
    QPushButton* m_savePlaybookBtn = nullptr;
    QPushButton* m_quickNlQueryBtn = nullptr;
    QComboBox* m_beaconCombo = nullptr;
    QLabel* m_streamStatusLabel = nullptr;
    QPlainTextEdit* m_promptEdit = nullptr;
    QPushButton* m_sendBtn = nullptr;
    QPushButton* m_stopBtn = nullptr;

    // State
    QList<core::AiSession> m_sessions;
    QString m_activeSessionId;
    QList<core::AiMessage> m_messages;
    QList<LiveToolStep> m_liveToolSteps;
    QList<AttachmentItem> m_attachments;
    QList<KnowledgeCollectionItem> m_collections;
    QJsonObject m_lastDraftedPlaybook;
    QString m_streamingAssistant;
    QString m_streamingReasoning;
    QString m_activeRunId;
    qint64 m_promptTokens = 0;
    qint64 m_completionTokens = 0;
    QString m_trackedApprovalTaskId;
    QString m_trackedApprovalToolName;
    quint64 m_sessionGen = 0;
    quint64 m_viewGen = 0;
    quint64 m_sessionsLoadGen = 0;
    quint64 m_profilesLoadGen = 0;
    bool m_knowledgeLoaded = false;
    bool m_syncingSessionControls = false;
    bool m_streaming = false;
    bool m_approvalInFlight = false;

    net::SseParser m_sseParser;
    QPointer<QNetworkReply> m_activeReply;

    PendingApproval m_currentApproval;
    bool m_hasCurrentApproval = false;
    QList<PendingApproval> m_approvalQueue;
};

} // namespace zshell::ui
