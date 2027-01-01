#pragma once

#include "core/models.h"
#include "net/api_client.h"

#include <QDialog>
#include <QList>
#include <QString>
#include <QUrl>

class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTabWidget;

namespace zshell::net {
class ServerLauncher;
} // namespace zshell::net

namespace zshell::ui {

class ConnectDialog : public QDialog {
    Q_OBJECT

public:
    explicit ConnectDialog(zshell::net::ApiClient* apiClient,
                           zshell::net::ServerLauncher* launcher,
                           QWidget* parent = nullptr);
    ~ConnectDialog() override;

    QUrl connectedUrl() const { return m_connectedUrl; }
    bool isLocalManaged() const { return m_isLocalManaged; }
    QString connectedProfileName() const { return m_connectedProfileName; }

    static QList<zshell::core::ConnectionProfile> loadSavedProfiles();
    static void saveProfiles(const QList<zshell::core::ConnectionProfile>& profiles);

public slots:
    void reject() override;

private slots:
    void onBrowseDataDir();
    void onUsePortableDataDir();
    void onBrowseServerExe();
    void onStartLocalClicked();
    void onLauncherReady(const QUrl& url);
    void onLauncherFailed(const QString& reason);

    void onProfileSelected(int index);
    void onDeleteProfileClicked();
    void onBrowseClientCert();
    void onBrowseClientKey();
    void onUrlTextChanged(const QString& text);
    void onConnectRemoteClicked();

    void onTlsUntrustedCertificate(const QString& host, const QString& actualFp);
    void onTlsCertificateMismatch(const QString& host,
                                  const QString& expectedFp,
                                  const QString& actualFp);
    void promptTofuAndRetry();

private:
    void setupUi();
    void refreshProfileCombo(const QString& selectName = {});
    void applyProfileToForm(const zshell::core::ConnectionProfile& profile);
    void setBusy(bool busy, const QString& statusText = {}, bool isError = false);
    void startRemoteLogin();
    void upsertCurrentRemoteProfile();

    zshell::net::ApiClient* m_apiClient = nullptr;
    zshell::net::ServerLauncher* m_launcher = nullptr;
    zshell::net::ApiClient::ConnectionSnapshot m_prevApiSnapshot;
    bool m_ownsApiClient = false;
    bool m_ownsLauncher = false;

    QTabWidget* m_tabs = nullptr;
    QLabel* m_statusLabel = nullptr;

    // Tab 1: Local Managed Mode
    QLineEdit* m_dataDirEdit = nullptr;
    QPushButton* m_portableDataDirBtn = nullptr;
    QPushButton* m_browseDataDirBtn = nullptr;
    QLineEdit* m_serverExeEdit = nullptr;
    QPushButton* m_browseExeBtn = nullptr;
    QPushButton* m_startLocalBtn = nullptr;

    // Tab 2: Remote Teamserver
    QComboBox* m_profileCombo = nullptr;
    QPushButton* m_deleteProfileBtn = nullptr;
    QLineEdit* m_profileNameEdit = nullptr;
    QLineEdit* m_urlEdit = nullptr;
    QLineEdit* m_usernameEdit = nullptr;
    QLineEdit* m_passwordEdit = nullptr;
    QLineEdit* m_certPathEdit = nullptr;
    QPushButton* m_browseCertBtn = nullptr;
    QLineEdit* m_keyPathEdit = nullptr;
    QPushButton* m_browseKeyBtn = nullptr;
    QLineEdit* m_certPassEdit = nullptr;
    QPushButton* m_connectRemoteBtn = nullptr;

    QList<zshell::core::ConnectionProfile> m_profiles;

    bool m_localLaunchInFlight = false;
    bool m_remoteLoginInFlight = false;
    bool m_restoredPrevConnection = false;
    int m_loginAttemptId = 0;

    bool m_awaitingTofuDecision = false;
    bool m_tlsMismatchAborted = false;
    QString m_pendingTofuHost;
    QString m_pendingTofuFp;
    QString m_pendingTrustedHost;
    QString m_pendingTrustedFingerprint;

    QUrl m_pendingRemoteUrl;
    QString m_pendingRemoteUser;
    QString m_pendingRemotePass;

    QUrl m_connectedUrl;
    bool m_isLocalManaged = false;
    QString m_connectedProfileName;
};

} // namespace zshell::ui
