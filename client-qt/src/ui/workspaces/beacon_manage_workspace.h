#pragma once

#include "core/models.h"

#include <QString>
#include <QWidget>
#include <QJsonObject>

class QCheckBox;
class QComboBox;
class QDateEdit;
class QFrame;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPoint;
class QPushButton;
class QSpinBox;
class QStandardItemModel;
class QTabWidget;
class QTableView;

namespace zshell::core {
class AppState;
}

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

class BeaconManageWorkspace : public QWidget {
    Q_OBJECT

public:
    explicit BeaconManageWorkspace(const core::Beacon& beacon,
                                   core::AppState* state,
                                   net::TransportIface* api,
                                   QWidget* parent = nullptr);
    ~BeaconManageWorkspace() override = default;

    const core::Beacon& beacon() const { return m_beacon; }

public slots:
    void loadAgentConfig();
    void applySleepJitter();
    void sendKeepAwake(int seconds);
    void setKillDate();
    void clearKillDate();
    void migrateTransport();

    void installPersistence();
    void removePersistence();
    void listPersistence();

    void refreshTokens();
    void listProcessTokens();
    void queryWhoami();
    void revertToken();
    void makeToken();
    void stealToken();
    void impersonateSelectedToken();
    void dropSelectedToken();

    void clearErrorBanner();

private slots:
    void onTaskUpdated(const zshell::core::Task& task);
    void onBeaconUpserted(const zshell::core::Beacon& beacon);
    void onTokenContextMenuRequested(const QPoint& pos);

private:
    void setupUi();
    QWidget* buildConfigTab(QWidget* parent);
    QWidget* buildPersistenceTab(QWidget* parent);
    QWidget* buildTokenTab(QWidget* parent);
    QWidget* buildSysadminTab(QWidget* parent);

    void showErrorBanner(const QString& message);
    void setStatusNotice(const QString& message);
    void sendPersistenceAction(const QString& action);
    void sendSysadminAction(const QString& path, const QJsonObject& payload, const QString& label);
    int selectedTokenId() const;
    QString agentPath(const QString& suffix) const;
    void updateHeaderMeta();

    core::Beacon m_beacon;
    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    QLabel* m_headerLabel = nullptr;
    QLabel* m_statusLabel = nullptr;
    QFrame* m_errorBanner = nullptr;
    QLabel* m_errorLabel = nullptr;
    QTabWidget* m_tabs = nullptr;

    // Tab 1: Config
    QSpinBox* m_sleepSpin = nullptr;
    QSpinBox* m_jitterSpin = nullptr;
    QPushButton* m_applySleepBtn = nullptr;
    QSpinBox* m_keepAwakeSpin = nullptr;
    QPushButton* m_keepAwakeBtn = nullptr;
    QPushButton* m_releaseAwakeBtn = nullptr;
    QDateEdit* m_killDateEdit = nullptr;
    QPushButton* m_setKillDateBtn = nullptr;
    QPushButton* m_clearKillDateBtn = nullptr;
    QComboBox* m_transportCombo = nullptr;
    QLineEdit* m_transportUrlEdit = nullptr;
    QPushButton* m_transportBtn = nullptr;

    // Tab 2: Persistence
    QComboBox* m_persistMethodCombo = nullptr;
    QLineEdit* m_persistPathEdit = nullptr;
    QPushButton* m_persistInstallBtn = nullptr;
    QPushButton* m_persistRemoveBtn = nullptr;
    QPushButton* m_persistListBtn = nullptr;
    QPlainTextEdit* m_persistOutput = nullptr;

    // Tab 3: Token
    QPushButton* m_tokenListProcsBtn = nullptr;
    QPushButton* m_tokenWhoamiBtn = nullptr;
    QPushButton* m_tokenRevertBtn = nullptr;
    QPushButton* m_tokenRefreshBtn = nullptr;
    QLineEdit* m_tokenMakeUserEdit = nullptr;
    QLineEdit* m_tokenMakePassEdit = nullptr;
    QComboBox* m_tokenLogonCombo = nullptr;
    QPushButton* m_tokenMakeBtn = nullptr;
    QSpinBox* m_tokenStealPidSpin = nullptr;
    QPushButton* m_tokenStealBtn = nullptr;
    QTableView* m_tokenTable = nullptr;
    QStandardItemModel* m_tokenModel = nullptr;
    QPushButton* m_tokenImpersonateBtn = nullptr;
    QPushButton* m_tokenDropBtn = nullptr;
    QPlainTextEdit* m_tokenOutput = nullptr;

    // Tab 4: System administration (optional "sysadmin" agent module)
    QComboBox* m_svcActionCombo = nullptr;
    QLineEdit* m_svcNameEdit = nullptr;
    QComboBox* m_svcStartTypeCombo = nullptr;
    QLineEdit* m_svcBinaryPathEdit = nullptr;
    QPushButton* m_svcManageBtn = nullptr;
    QCheckBox* m_proxyEnableCheck = nullptr;
    QLineEdit* m_proxyServerEdit = nullptr;
    QLineEdit* m_proxyOverrideEdit = nullptr;
    QPushButton* m_proxyApplyBtn = nullptr;
    QComboBox* m_hostsOpCombo = nullptr;
    QLineEdit* m_hostsIpEdit = nullptr;
    QLineEdit* m_hostsNameEdit = nullptr;
    QPushButton* m_hostsApplyBtn = nullptr;
    QPushButton* m_lockScreenBtn = nullptr;
    QPushButton* m_logoffBtn = nullptr;
    QPushButton* m_sleepBtn = nullptr;
    QPushButton* m_hibernateBtn = nullptr;
    QLineEdit* m_regListPathEdit = nullptr;
    QSpinBox* m_regListDepthSpin = nullptr;
    QPushButton* m_regListBtn = nullptr;
    QLineEdit* m_remoteMsgTitleEdit = nullptr;
    QPlainTextEdit* m_remoteMsgEdit = nullptr;
    QPushButton* m_remoteMsgSendBtn = nullptr;
    QPlainTextEdit* m_sysadminOutput = nullptr;

    quint64 m_configLoadGeneration = 0;
    quint64 m_tokenRefreshGeneration = 0;
};

} // namespace zshell::ui
