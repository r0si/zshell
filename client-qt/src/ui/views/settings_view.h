#pragma once

#include <QWidget>
#include <cstdint>

class QCheckBox;
class QComboBox;
class QFrame;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;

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
    void resetForServerSwitch();
    void saveServerConfig();
    void saveAgentConfig();
    void saveAiConfig();
    void reloadServerConfig();

private slots:
    void refreshConnectionSummary();

private:
    void setupUi();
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
    QPushButton* m_saveAiBtn = nullptr;
    QString m_aiSystemPrompt;
    QString m_aiEngagementNotes;
    uint64_t m_refreshGeneration = 0;
};

} // namespace zshell::ui
