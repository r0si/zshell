#pragma once

#include <QJsonObject>
#include <QList>
#include <QString>
#include <QWidget>
#include <cstdint>

class QCheckBox;
class QComboBox;
class QFrame;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;

namespace zshell::core {
class AppState;
}

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

class SettingsView : public QWidget {
    Q_OBJECT

public:
    explicit SettingsView(core::AppState* state,
                          net::TransportIface* api,
                          QWidget* parent = nullptr);
    ~SettingsView() override = default;

public slots:
    void refreshSettings();
    void refreshAiProfiles();
    void resetForServerSwitch();
    void saveServerConfig();
    void saveAgentConfig();
    void saveAiConfig();
    void reloadServerConfig();
    void createAiProfile(const QJsonObject& payload);
    void updateAiProfile(const QString& profileId, const QJsonObject& payload);
    void setDefaultAiProfile(const QString& profileId);
    void testAiProfile(const QString& profileId);
    void deleteAiProfile(const QString& profileId);

private slots:
    void refreshConnectionSummary();
    void openNewProfileDialog();
    void openEditProfileDialog();

private:
    struct AiProfileRow {
        QString id;
        QString name;
        QString provider;
        QString model;
        QString endpoint;
        bool supportsReasoning = false;
        bool supportsTools = true;
        bool enabled = true;
        bool isDefault = false;
        QString lastHealthStatus;
        QString lastHealthError;
        qint64 lastHealthLatencyMs = 0;
    };

    void setupUi();
    void rebuildAiProfilesTable();
    QString selectedProfileId() const;
    const AiProfileRow* findProfileById(const QString& profileId) const;
    void showErrorBanner(const QString& message);
    void clearErrorBanner();
    void showStatusFeedback(const QString& message);

    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    QFrame* m_errorBanner = nullptr;
    QLabel* m_errorLabel = nullptr;
    QLabel* m_statusLabel = nullptr;

    // Connection profile & local managed mode summary
    QLabel* m_connUrlLabel = nullptr;
    QLabel* m_connUserLabel = nullptr;
    QLabel* m_connWsLabel = nullptr;
    QLabel* m_savedProfilesLabel = nullptr;
    QLineEdit* m_localDataDirEdit = nullptr;

    // Teamserver server config (/settings & /settings/server)
    QLineEdit* m_serverAddrEdit = nullptr;
    QLabel* m_tlsBadgeLabel = nullptr;
    QComboBox* m_logLevelCombo = nullptr;
    QCheckBox* m_tcpEnabledCheck = nullptr;
    QLineEdit* m_tcpAddrEdit = nullptr;
    QSpinBox* m_offlineThresholdSpin = nullptr;
    QSpinBox* m_sessionMaxAgeSpin = nullptr;
    QSpinBox* m_cleanupRetentionSpin = nullptr;
    QPushButton* m_saveServerBtn = nullptr;
    QPushButton* m_reloadConfigBtn = nullptr;

    // Agent default config (/settings/agent)
    QSpinBox* m_agentIntervalSpin = nullptr;
    QSpinBox* m_agentJitterSpin = nullptr;
    QCheckBox* m_agentSkipTlsCheck = nullptr;
    QLineEdit* m_agentUaEdit = nullptr;
    QPushButton* m_saveAgentBtn = nullptr;

    // AI config (/ai & /ai/config)
    QCheckBox* m_aiEnabledCheck = nullptr;
    QComboBox* m_aiProviderCombo = nullptr;
    QLineEdit* m_aiModelEdit = nullptr;
    QLineEdit* m_aiEndpointEdit = nullptr;
    QLineEdit* m_aiApiKeyEdit = nullptr;
    QCheckBox* m_aiAllowExecuteCheck = nullptr;
    QPlainTextEdit* m_aiSystemPromptEdit = nullptr;
    QPlainTextEdit* m_aiNotesEdit = nullptr;
    QCheckBox* m_aiAutoSummarizeCheck = nullptr;
    QCheckBox* m_aiAutoTriageCheck = nullptr;
    QSpinBox* m_aiAutoCooldownSpin = nullptr;
    QSpinBox* m_aiAutoDailyLimitSpin = nullptr;
    QPushButton* m_saveAiBtn = nullptr;

    // AI multi-profile management (/api/ai/profiles)
    QTableWidget* m_aiProfilesTable = nullptr;
    QPushButton* m_newProfileBtn = nullptr;
    QPushButton* m_editProfileBtn = nullptr;
    QPushButton* m_defaultProfileBtn = nullptr;
    QPushButton* m_testProfileBtn = nullptr;
    QPushButton* m_deleteProfileBtn = nullptr;
    QList<AiProfileRow> m_aiProfiles;

    uint64_t m_refreshGeneration = 0;
};

} // namespace zshell::ui
