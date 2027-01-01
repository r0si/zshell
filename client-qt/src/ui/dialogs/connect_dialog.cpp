#include "ui/dialogs/connect_dialog.h"

#include "net/api_client.h"
#include "net/server_launcher.h"
#include "ui/theme/svg_icon_provider.h"
#include "ui/theme/theme_tokens.h"

#include <QComboBox>
#include <QDir>
#include <QFileDialog>
#include <QFormLayout>
#include <QFrame>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMetaObject>
#include <QPointer>
#include <QPushButton>
#include <QSettings>
#include <QStringList>
#include <QStyle>
#include <QTabWidget>
#include <QVBoxLayout>

namespace zshell::ui {
namespace {

constexpr const char kSettingsOrg[] = "Zshell";
constexpr const char kSettingsApp[] = "ZshellQt";
constexpr const char kProfilesKey[] = "ConnectionProfiles/list";
constexpr const char kLocalDataDirKey[] = "LocalServer/dataDir";

void styleFormLabels(QFormLayout* form) {
    if (!form) {
        return;
    }
    form->setFieldGrowthPolicy(QFormLayout::ExpandingFieldsGrow);
    form->setLabelAlignment(Qt::AlignRight | Qt::AlignVCenter);
    form->setFormAlignment(Qt::AlignLeft | Qt::AlignTop);
    form->setHorizontalSpacing(12);
    form->setVerticalSpacing(10);
    for (int row = 0; row < form->rowCount(); ++row) {
        if (QLayoutItem* item = form->itemAt(row, QFormLayout::LabelRole)) {
            if (auto* label = qobject_cast<QLabel*>(item->widget())) {
                label->setProperty("role", QStringLiteral("secondary"));
                label->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
                label->setMinimumWidth(88);
            }
        }
    }
}

} // namespace

ConnectDialog::ConnectDialog(zshell::net::ApiClient* apiClient,
                               zshell::net::ServerLauncher* launcher,
                               QWidget* parent)
    : QDialog(parent),
      m_apiClient(apiClient),
      m_launcher(launcher) {
    if (!m_apiClient) {
        m_apiClient = new zshell::net::ApiClient(this);
        m_ownsApiClient = true;
    }
    if (!m_launcher) {
        m_launcher = new zshell::net::ServerLauncher(this);
        m_ownsLauncher = true;
    }
    m_prevApiSnapshot = m_apiClient->snapshotConnection();

    setWindowTitle(tr("连接 Zshell Teamserver"));
    setObjectName(QStringLiteral("connectDialog"));
    setModal(true);
    setMinimumWidth(560);

    setupUi();

    m_profiles = loadSavedProfiles();
    refreshProfileCombo();

    connect(m_launcher, &zshell::net::ServerLauncher::ready,
            this, &ConnectDialog::onLauncherReady);
    connect(m_launcher, &zshell::net::ServerLauncher::failed,
            this, &ConnectDialog::onLauncherFailed);

    connect(m_apiClient, &zshell::net::TransportIface::tlsUntrustedCertificate,
            this, &ConnectDialog::onTlsUntrustedCertificate);
    connect(m_apiClient, &zshell::net::TransportIface::tlsCertificateMismatch,
            this, &ConnectDialog::onTlsCertificateMismatch);
}

ConnectDialog::~ConnectDialog() {
    if (result() != QDialog::Accepted) {
        if (m_localLaunchInFlight && m_launcher) {
            m_localLaunchInFlight = false;
            m_launcher->stopGracefully(2000);
        }
        if (m_apiClient && !m_restoredPrevConnection) {
            m_restoredPrevConnection = true;
            m_apiClient->restoreConnection(m_prevApiSnapshot);
        }
    }
}

void ConnectDialog::reject() {
    if (m_localLaunchInFlight && m_launcher) {
        m_localLaunchInFlight = false;
        m_launcher->stopGracefully(2000);
    }
    m_remoteLoginInFlight = false;
    m_awaitingTofuDecision = false;
    m_tlsMismatchAborted = false;
    ++m_loginAttemptId;
    if (m_apiClient && !m_restoredPrevConnection) {
        m_restoredPrevConnection = true;
        m_apiClient->restoreConnection(m_prevApiSnapshot);
    }
    QDialog::reject();
}

QList<zshell::core::ConnectionProfile> ConnectDialog::loadSavedProfiles() {
    QSettings settings(QSettings::defaultFormat(), QSettings::UserScope,
                       QString::fromLatin1(kSettingsOrg), QString::fromLatin1(kSettingsApp));
    const QByteArray raw = settings.value(QString::fromLatin1(kProfilesKey)).toByteArray();
    if (raw.isEmpty()) {
        return {};
    }
    const QJsonDocument doc = QJsonDocument::fromJson(raw);
    if (!doc.isArray()) {
        return {};
    }
    QList<zshell::core::ConnectionProfile> result;
    const QJsonArray arr = doc.array();
    result.reserve(arr.size());
    for (const QJsonValue& val : arr) {
        if (val.isObject()) {
            const auto profile = zshell::core::ConnectionProfile::fromJson(val.toObject());
            if (!profile.url.isEmpty()) {
                result.append(profile);
            }
        }
    }
    return result;
}

void ConnectDialog::saveProfiles(const QList<zshell::core::ConnectionProfile>& profiles) {
    QJsonArray arr;
    for (const auto& p : profiles) {
        if (!p.isLocal && !p.url.isEmpty()) {
            arr.append(p.toJson());
        }
    }
    QSettings settings(QSettings::defaultFormat(), QSettings::UserScope,
                       QString::fromLatin1(kSettingsOrg), QString::fromLatin1(kSettingsApp));
    settings.setValue(QString::fromLatin1(kProfilesKey),
                      QJsonDocument(arr).toJson(QJsonDocument::Compact));
}

void ConnectDialog::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(22, 20, 22, 18);
    root->setSpacing(14);

    // Header
    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(12);

    auto* iconTile = new QLabel(this);
    iconTile->setObjectName(QStringLiteral("connectIconTile"));
    iconTile->setFixedSize(42, 42);
    iconTile->setAlignment(Qt::AlignCenter);
    iconTile->setProperty("role", QStringLiteral("connectIconTile"));
    iconTile->setPixmap(
        zshell::theme::svgIcon(QStringLiteral("lock"), zshell::theme::Tokens::accent, 20)
            .pixmap(20, 20));
    headerRow->addWidget(iconTile, 0, Qt::AlignTop);

    auto* titleCol = new QVBoxLayout();
    titleCol->setSpacing(2);
    auto* overline = new QLabel(QStringLiteral("ZSHELL CONSOLE"), this);
    overline->setProperty("role", QStringLiteral("overline"));
    QFont overlineFont = zshell::theme::Tokens::uiFont(7.5);
    overlineFont.setWeight(QFont::DemiBold);
    overlineFont.setLetterSpacing(QFont::AbsoluteSpacing, 1.4);
    overline->setFont(overlineFont);
    titleCol->addWidget(overline);
    auto* titleLabel = new QLabel(tr("连接到 Zshell Teamserver"), this);
    titleLabel->setProperty("role", QStringLiteral("pageTitle"));
    titleCol->addWidget(titleLabel);
    auto* subtitleLabel = new QLabel(
        tr("在本机一键启动受管 Teamserver，或通过 TLS / mTLS 连接远程 Teamserver。"), this);
    subtitleLabel->setProperty("role", QStringLiteral("secondary"));
    subtitleLabel->setWordWrap(true);
    titleCol->addWidget(subtitleLabel);
    headerRow->addLayout(titleCol, 1);
    root->addLayout(headerRow);

    m_tabs = new QTabWidget(this);
    m_tabs->setDocumentMode(true);
    root->addWidget(m_tabs, 1);

    // Tab 1: 本机一键启动
    auto* localTab = new QWidget(m_tabs);
    auto* localLayout = new QVBoxLayout(localTab);
    localLayout->setContentsMargins(16, 16, 16, 16);
    localLayout->setSpacing(12);

    auto* localForm = new QFormLayout();
    localForm->setSpacing(10);

    QSettings localSettings(QSettings::defaultFormat(), QSettings::UserScope,
                            QString::fromLatin1(kSettingsOrg), QString::fromLatin1(kSettingsApp));
    const QString savedDataDir =
        localSettings.value(QString::fromLatin1(kLocalDataDirKey)).toString().trimmed();
    const QString initialDataDir =
        savedDataDir.isEmpty() ? zshell::net::ServerLauncher::defaultDataDir() : savedDataDir;

    auto* dataDirRow = new QHBoxLayout();
    dataDirRow->setSpacing(6);
    m_dataDirEdit = new QLineEdit(initialDataDir, localTab);
    m_dataDirEdit->setPlaceholderText(zshell::net::ServerLauncher::defaultDataDir());
    m_dataDirEdit->setToolTip(
        tr("将自动复用此目录下的 config.yaml 与 data/db/zshell.db；如受安全软件限制可切换到便携目录或其他可写目录"));
    m_portableDataDirBtn = new QPushButton(tr("便携目录"), localTab);
    m_portableDataDirBtn->setToolTip(
        tr("使用客户端所在目录作为数据目录，避免写入 AppData 被安全软件拦截"));
    m_browseDataDirBtn = new QPushButton(tr("浏览..."), localTab);
    dataDirRow->addWidget(m_dataDirEdit, 1);
    dataDirRow->addWidget(m_portableDataDirBtn);
    dataDirRow->addWidget(m_browseDataDirBtn);
    localForm->addRow(tr("数据目录:"), dataDirRow);

    auto* exeRow = new QHBoxLayout();
    exeRow->setSpacing(6);
    m_serverExeEdit = new QLineEdit(zshell::net::ServerLauncher::defaultServerExePath(), localTab);
    m_serverExeEdit->setPlaceholderText(tr("自动检测同目录下的 zshell-server.exe"));
    m_browseExeBtn = new QPushButton(tr("浏览..."), localTab);
    exeRow->addWidget(m_serverExeEdit, 1);
    exeRow->addWidget(m_browseExeBtn);
    localForm->addRow(tr("服务端程序:"), exeRow);

    localLayout->addLayout(localForm);
    styleFormLabels(localForm);

    auto* localHintFrame = new QFrame(localTab);
    localHintFrame->setProperty("role", QStringLiteral("infoBanner"));
    auto* localHintLayout = new QHBoxLayout(localHintFrame);
    localHintLayout->setContentsMargins(12, 9, 12, 9);
    auto* localHint = new QLabel(
        tr("本机托管模式仅监听回环地址 (127.0.0.1)，使用免密单用户控制台并在退出时自动安全停止子进程。"),
        localHintFrame);
    localHint->setProperty("role", QStringLiteral("secondary"));
    localHint->setWordWrap(true);
    localHintLayout->addWidget(localHint);
    localLayout->addWidget(localHintFrame);

    auto* featureCard = new QFrame(localTab);
    featureCard->setProperty("panel", QStringLiteral("surface"));
    auto* featureLayout = new QVBoxLayout(featureCard);
    featureLayout->setContentsMargins(14, 12, 14, 12);
    featureLayout->setSpacing(8);
    auto* featureTitle = new QLabel(tr("本机受管模式"), featureCard);
    featureTitle->setProperty("role", QStringLiteral("sectionTitle"));
    featureLayout->addWidget(featureTitle);
    const QStringList features = {
        tr("自动复用数据目录下的 config.yaml 与 SQLite 数据库"),
        tr("仅监听回环地址 127.0.0.1，不对外暴露端口"),
        tr("退出客户端时自动安全停止 Teamserver 子进程"),
    };
    for (const QString& text : features) {
        auto* row = new QHBoxLayout();
        row->setSpacing(8);
        auto* tick = new QLabel(featureCard);
        tick->setPixmap(
            zshell::theme::svgIcon(QStringLiteral("check"), zshell::theme::Tokens::success, 14)
                .pixmap(14, 14));
        row->addWidget(tick, 0, Qt::AlignTop);
        auto* lbl = new QLabel(text, featureCard);
        lbl->setProperty("role", QStringLiteral("secondary"));
        lbl->setWordWrap(true);
        row->addWidget(lbl, 1);
        featureLayout->addLayout(row);
    }
    localLayout->addWidget(featureCard);
    localLayout->addStretch(1);

    auto* localBtnRow = new QHBoxLayout();
    localBtnRow->addStretch(1);
    m_startLocalBtn = new QPushButton(tr("启动并连接"), localTab);
    m_startLocalBtn->setProperty("variant", QStringLiteral("primary"));
    m_startLocalBtn->setFixedHeight(32);
    m_startLocalBtn->setDefault(true);
    localBtnRow->addWidget(m_startLocalBtn);
    localLayout->addLayout(localBtnRow);

    m_tabs->addTab(localTab, tr("本机一键启动"));

    // Tab 2: 连接远程 Teamserver
    auto* remoteTab = new QWidget(m_tabs);
    auto* remoteLayout = new QVBoxLayout(remoteTab);
    remoteLayout->setContentsMargins(16, 16, 16, 16);
    remoteLayout->setSpacing(12);

    auto* remoteForm = new QFormLayout();
    remoteForm->setSpacing(8);

    auto* profileRow = new QHBoxLayout();
    profileRow->setSpacing(6);
    m_profileCombo = new QComboBox(remoteTab);
    m_deleteProfileBtn = new QPushButton(tr("删除"), remoteTab);
    m_deleteProfileBtn->setProperty("variant", QStringLiteral("danger"));
    profileRow->addWidget(m_profileCombo, 1);
    profileRow->addWidget(m_deleteProfileBtn);
    remoteForm->addRow(tr("已保存配置:"), profileRow);

    m_profileNameEdit = new QLineEdit(remoteTab);
    m_profileNameEdit->setPlaceholderText(tr("例如: Prod-Teamserver (可选)"));
    remoteForm->addRow(tr("配置名称:"), m_profileNameEdit);

    m_urlEdit = new QLineEdit(remoteTab);
    m_urlEdit->setPlaceholderText(QStringLiteral("https://10.0.0.10:8000"));
    remoteForm->addRow(tr("服务器 URL:"), m_urlEdit);

    m_usernameEdit = new QLineEdit(remoteTab);
    m_usernameEdit->setPlaceholderText(tr("操作员用户名"));
    remoteForm->addRow(tr("用户名:"), m_usernameEdit);

    m_passwordEdit = new QLineEdit(remoteTab);
    m_passwordEdit->setEchoMode(QLineEdit::Password);
    m_passwordEdit->setPlaceholderText(tr("操作员密码"));
    remoteForm->addRow(tr("密码:"), m_passwordEdit);

    remoteLayout->addLayout(remoteForm);
    styleFormLabels(remoteForm);

    auto* mtlsBox = new QGroupBox(tr("mTLS 客户端证书 (可选)"), remoteTab);
    auto* mtlsForm = new QFormLayout(mtlsBox);
    mtlsForm->setContentsMargins(10, 14, 10, 10);
    mtlsForm->setSpacing(6);

    auto* certRow = new QHBoxLayout();
    certRow->setSpacing(6);
    m_certPathEdit = new QLineEdit(mtlsBox);
    m_certPathEdit->setPlaceholderText(tr("支持 .p12 / .pfx / .pem"));
    m_browseCertBtn = new QPushButton(tr("选择证书..."), mtlsBox);
    certRow->addWidget(m_certPathEdit, 1);
    certRow->addWidget(m_browseCertBtn);
    mtlsForm->addRow(tr("证书文件:"), certRow);

    auto* keyRow = new QHBoxLayout();
    keyRow->setSpacing(6);
    m_keyPathEdit = new QLineEdit(mtlsBox);
    m_keyPathEdit->setPlaceholderText(tr("分离的私钥文件 (.key/.pem，可选)"));
    m_browseKeyBtn = new QPushButton(tr("浏览..."), mtlsBox);
    keyRow->addWidget(m_keyPathEdit, 1);
    keyRow->addWidget(m_browseKeyBtn);
    mtlsForm->addRow(tr("私钥文件:"), keyRow);

    m_certPassEdit = new QLineEdit(mtlsBox);
    m_certPassEdit->setEchoMode(QLineEdit::Password);
    m_certPassEdit->setPlaceholderText(tr("证书密码 (如已加密)"));
    mtlsForm->addRow(tr("证书密码:"), m_certPassEdit);

    remoteLayout->addWidget(mtlsBox);
    styleFormLabels(mtlsForm);

    auto* remoteBtnRow = new QHBoxLayout();
    remoteBtnRow->addStretch(1);
    m_connectRemoteBtn = new QPushButton(tr("连接"), remoteTab);
    m_connectRemoteBtn->setProperty("variant", QStringLiteral("primary"));
    m_connectRemoteBtn->setFixedHeight(32);
    remoteBtnRow->addWidget(m_connectRemoteBtn);
    remoteLayout->addLayout(remoteBtnRow);

    m_tabs->addTab(remoteTab, tr("连接远程 Teamserver"));

    // Status footer
    m_statusLabel = new QLabel(this);
    m_statusLabel->setProperty("role", QStringLiteral("secondary"));
    m_statusLabel->setWordWrap(true);
    m_statusLabel->setVisible(false);
    root->addWidget(m_statusLabel);

    connect(m_portableDataDirBtn, &QPushButton::clicked, this, &ConnectDialog::onUsePortableDataDir);
    connect(m_browseDataDirBtn, &QPushButton::clicked, this, &ConnectDialog::onBrowseDataDir);
    connect(m_browseExeBtn, &QPushButton::clicked, this, &ConnectDialog::onBrowseServerExe);
    connect(m_startLocalBtn, &QPushButton::clicked, this, &ConnectDialog::onStartLocalClicked);

    connect(m_profileCombo, &QComboBox::currentIndexChanged,
            this, &ConnectDialog::onProfileSelected);
    connect(m_deleteProfileBtn, &QPushButton::clicked,
            this, &ConnectDialog::onDeleteProfileClicked);
    connect(m_browseCertBtn, &QPushButton::clicked, this, &ConnectDialog::onBrowseClientCert);
    connect(m_browseKeyBtn, &QPushButton::clicked, this, &ConnectDialog::onBrowseClientKey);
    connect(m_urlEdit, &QLineEdit::textChanged, this, &ConnectDialog::onUrlTextChanged);
    connect(m_connectRemoteBtn, &QPushButton::clicked,
            this, &ConnectDialog::onConnectRemoteClicked);
}

void ConnectDialog::refreshProfileCombo(const QString& selectName) {
    const QSignalBlocker blocker(m_profileCombo);
    m_profileCombo->clear();
    m_profileCombo->addItem(tr("-- 新建远程连接 --"), -1);
    int selectIdx = 0;
    for (int i = 0; i < m_profiles.size(); ++i) {
        const auto& p = m_profiles.at(i);
        const QString label = p.name.isEmpty() ? p.url : QStringLiteral("%1 (%2)").arg(p.name, p.url);
        m_profileCombo->addItem(label, i);
        if (!selectName.isEmpty() && p.name == selectName) {
            selectIdx = m_profileCombo->count() - 1;
        }
    }
    m_profileCombo->setCurrentIndex(selectIdx);
    m_deleteProfileBtn->setEnabled(selectIdx > 0);
}

void ConnectDialog::applyProfileToForm(const zshell::core::ConnectionProfile& profile) {
    m_profileNameEdit->setText(profile.name);
    {
        const QSignalBlocker blocker(m_urlEdit);
        m_urlEdit->setText(profile.url);
    }
    m_usernameEdit->setText(profile.username);
    m_passwordEdit->clear();
    m_certPathEdit->setText(profile.clientCertPath);
    m_keyPathEdit->clear();
    m_certPassEdit->clear();
    m_pendingTrustedFingerprint = profile.trustedFingerprint;
    m_pendingTrustedHost = QUrl::fromUserInput(profile.url).host().trimmed().toLower();
}

void ConnectDialog::setBusy(bool busy, const QString& statusText, bool isError) {
    m_startLocalBtn->setEnabled(!busy);
    m_portableDataDirBtn->setEnabled(!busy);
    m_browseDataDirBtn->setEnabled(!busy);
    m_dataDirEdit->setEnabled(!busy);
    m_browseExeBtn->setEnabled(!busy);
    m_serverExeEdit->setEnabled(!busy);

    m_connectRemoteBtn->setEnabled(!busy);
    m_profileCombo->setEnabled(!busy);
    m_deleteProfileBtn->setEnabled(!busy && m_profileCombo->currentIndex() > 0);
    m_profileNameEdit->setEnabled(!busy);
    m_urlEdit->setEnabled(!busy);
    m_usernameEdit->setEnabled(!busy);
    m_passwordEdit->setEnabled(!busy);
    m_certPathEdit->setEnabled(!busy);
    m_browseCertBtn->setEnabled(!busy);
    m_keyPathEdit->setEnabled(!busy);
    m_browseKeyBtn->setEnabled(!busy);
    m_certPassEdit->setEnabled(!busy);

    if (statusText.isEmpty()) {
        m_statusLabel->clear();
        m_statusLabel->setVisible(false);
    } else {
        m_statusLabel->setText(statusText);
        m_statusLabel->setProperty("role", isError ? QStringLiteral("error") : QStringLiteral("secondary"));
        m_statusLabel->style()->unpolish(m_statusLabel);
        m_statusLabel->style()->polish(m_statusLabel);
        m_statusLabel->setVisible(true);
    }
}

void ConnectDialog::onBrowseDataDir() {
    const QPointer<ConnectDialog> self(this);
    const QString selected = QFileDialog::getExistingDirectory(
        this,
        tr("选择 Zshell 本地数据目录"),
        m_dataDirEdit->text().trimmed());
    if (self && !selected.isEmpty() && self->m_dataDirEdit) {
        self->m_dataDirEdit->setText(selected);
    }
}

void ConnectDialog::onUsePortableDataDir() {
    const QString portableDir = zshell::net::ServerLauncher::portableDataDir();
    m_dataDirEdit->setText(portableDir);
    QString writeErr;
    if (zshell::net::ServerLauncher::testWritableDir(portableDir, &writeErr)) {
        setBusy(false, tr("已切换至便携目录（可写校验通过）: %1")
                           .arg(QDir::toNativeSeparators(portableDir)));
    } else {
        setBusy(false,
                tr("%1（请点击「浏览...」选择其他可写目录）").arg(writeErr),
                true);
    }
}

void ConnectDialog::onBrowseServerExe() {
    const QPointer<ConnectDialog> self(this);
    const QString selected = QFileDialog::getOpenFileName(
        this,
        tr("选择 zshell-server 可执行文件"),
        m_serverExeEdit->text(),
        tr("Executable (*.exe);;All Files (*)"));
    if (self && !selected.isEmpty() && self->m_serverExeEdit) {
        self->m_serverExeEdit->setText(selected);
    }
}

void ConnectDialog::onStartLocalClicked() {
    if (m_localLaunchInFlight || m_remoteLoginInFlight) {
        return;
    }
    const QString exePath = m_serverExeEdit->text().trimmed();
    if (exePath.isEmpty()) {
        setBusy(false, tr("请先选择或指定 zshell-server.exe 路径。"), true);
        return;
    }

    const QString dataDir = m_dataDirEdit->text().trimmed();
    if (!dataDir.isEmpty()) {
        QSettings localSettings(QSettings::defaultFormat(), QSettings::UserScope,
                                QString::fromLatin1(kSettingsOrg), QString::fromLatin1(kSettingsApp));
        localSettings.setValue(QString::fromLatin1(kLocalDataDirKey), dataDir);
    }

    m_localLaunchInFlight = true;
    m_remoteLoginInFlight = false;
    m_awaitingTofuDecision = false;
    m_tlsMismatchAborted = false;
    m_restoredPrevConnection = false;
    ++m_loginAttemptId;
    setBusy(true, tr("正在启动本地 Teamserver 并等待回环接口就绪..."));
    m_launcher->startLocalServer(exePath, dataDir);
}

void ConnectDialog::onLauncherReady(const QUrl& url) {
    if (!m_localLaunchInFlight) {
        return;
    }

    const QPointer<ConnectDialog> self(this);
    const int attemptId = m_loginAttemptId;
    m_apiClient->clearClientCertificate();
    const QString loopbackFp = m_launcher ? m_launcher->loopbackCertFingerprint() : QString();
    if (!loopbackFp.isEmpty()) {
        m_apiClient->trustHostFingerprint(url.host(), loopbackFp);
    }
    m_apiClient->setBaseUrl(url);
    m_apiClient->get(QStringLiteral("/api/me"),
                     [self, url, attemptId](const QByteArray&, int status, const QString& err) {
                         if (!self || !self->m_localLaunchInFlight || self->m_loginAttemptId != attemptId) {
                             return;
                         }
                         self->m_localLaunchInFlight = false;
                         if (!err.isEmpty() || status != 200) {
                             if (self->m_launcher) {
                                 self->m_launcher->stopGracefully(2000);
                             }
                             if (self->m_apiClient) {
                                 self->m_apiClient->restoreConnection(self->m_prevApiSnapshot);
                             }
                             self->setBusy(false,
                                           tr("本地 Teamserver 就绪检查失败: %1")
                                               .arg(err.isEmpty() ? QString::number(status) : err),
                                           true);
                             return;
                         }
                         self->m_connectedUrl = url;
                         self->m_isLocalManaged = true;
                         self->m_connectedProfileName = tr("本机托管");
                         self->setBusy(false);
                         self->accept();
                     });
}

void ConnectDialog::onLauncherFailed(const QString& reason) {
    if (!m_localLaunchInFlight) {
        return;
    }
    m_localLaunchInFlight = false;
    setBusy(false, reason, true);
}

void ConnectDialog::onProfileSelected(int index) {
    if (index <= 0) {
        m_deleteProfileBtn->setEnabled(false);
        applyProfileToForm({});
        return;
    }
    const int profileIdx = m_profileCombo->itemData(index).toInt();
    m_deleteProfileBtn->setEnabled(profileIdx >= 0 && profileIdx < m_profiles.size());
    if (profileIdx >= 0 && profileIdx < m_profiles.size()) {
        applyProfileToForm(m_profiles.at(profileIdx));
    }
}

void ConnectDialog::onDeleteProfileClicked() {
    const int idx = m_profileCombo->currentIndex();
    if (idx <= 0) {
        return;
    }
    const int profileIdx = m_profileCombo->itemData(idx).toInt();
    if (profileIdx < 0 || profileIdx >= m_profiles.size()) {
        return;
    }
    m_profiles.removeAt(profileIdx);
    saveProfiles(m_profiles);
    refreshProfileCombo();
    applyProfileToForm({});
}

void ConnectDialog::onBrowseClientCert() {
    const QPointer<ConnectDialog> self(this);
    const QString selected = QFileDialog::getOpenFileName(
        this,
        tr("选择 mTLS 客户端证书"),
        m_certPathEdit->text(),
        tr("Certificates (*.p12 *.pfx *.pem *.crt);;All Files (*)"));
    if (self && !selected.isEmpty() && self->m_certPathEdit) {
        self->m_certPathEdit->setText(selected);
    }
}

void ConnectDialog::onBrowseClientKey() {
    const QPointer<ConnectDialog> self(this);
    const QString selected = QFileDialog::getOpenFileName(
        this,
        tr("选择客户端私钥"),
        m_keyPathEdit->text(),
        tr("Keys (*.key *.pem);;All Files (*)"));
    if (self && !selected.isEmpty() && self->m_keyPathEdit) {
        self->m_keyPathEdit->setText(selected);
    }
}

void ConnectDialog::onUrlTextChanged(const QString& text) {
    if (m_pendingTrustedFingerprint.isEmpty() && m_pendingTrustedHost.isEmpty()) {
        return;
    }
    const QString editedHost = QUrl::fromUserInput(text.trimmed()).host().trimmed().toLower();
    if (editedHost != m_pendingTrustedHost) {
        m_pendingTrustedFingerprint.clear();
        m_pendingTrustedHost.clear();
    }
}

void ConnectDialog::onConnectRemoteClicked() {
    if (m_localLaunchInFlight || m_remoteLoginInFlight) {
        return;
    }
    const QUrl url = QUrl::fromUserInput(m_urlEdit->text().trimmed());
    const QString scheme = url.scheme().toLower();
    if (!url.isValid() || url.host().isEmpty() ||
        (scheme != QLatin1String("http") && scheme != QLatin1String("https"))) {
        setBusy(false, tr("请输入有效的 Teamserver URL (http:// 或 https://)。"), true);
        return;
    }

    const QString user = m_usernameEdit->text().trimmed();
    const QString pass = m_passwordEdit->text();
    if (user.isEmpty() || pass.isEmpty()) {
        setBusy(false, tr("请输入用户名和密码。"), true);
        return;
    }

    const QString certPath = m_certPathEdit->text().trimmed();
    if (!certPath.isEmpty()) {
        if (!m_apiClient->setClientCertificate(
                certPath, m_keyPathEdit->text().trimmed(), m_certPassEdit->text())) {
            setBusy(false, tr("加载 mTLS 客户端证书或私钥失败，请检查文件与密码。"), true);
            return;
        }
    } else {
        m_apiClient->clearClientCertificate();
    }

    const QString targetHost = url.host().trimmed().toLower();
    if (!m_pendingTrustedFingerprint.trimmed().isEmpty() &&
        targetHost == m_pendingTrustedHost) {
        m_apiClient->trustHostFingerprint(targetHost, m_pendingTrustedFingerprint);
    } else if (targetHost != m_pendingTrustedHost) {
        m_pendingTrustedFingerprint.clear();
        m_pendingTrustedHost.clear();
    }

    m_pendingRemoteUrl = url;
    m_pendingRemoteUser = user;
    m_pendingRemotePass = pass;
    m_localLaunchInFlight = false;
    m_awaitingTofuDecision = false;
    m_tlsMismatchAborted = false;

    startRemoteLogin();
}

void ConnectDialog::startRemoteLogin() {
    m_remoteLoginInFlight = true;
    m_restoredPrevConnection = false;
    const int attemptId = ++m_loginAttemptId;
    const QPointer<ConnectDialog> self(this);
    m_apiClient->setBaseUrl(m_pendingRemoteUrl);
    setBusy(true, tr("正在连接到 %1 ...").arg(m_pendingRemoteUrl.toString()));

    m_apiClient->login(
        m_pendingRemoteUser,
        m_pendingRemotePass,
        [self, attemptId](const QByteArray&, int status, const QString& err) {
            if (!self || !self->m_remoteLoginInFlight || attemptId != self->m_loginAttemptId) {
                return;
            }
            if (self->m_awaitingTofuDecision || self->m_tlsMismatchAborted) {
                return;
            }
            self->m_remoteLoginInFlight = false;
            if (!err.isEmpty() || status < 200 || status >= 300) {
                self->setBusy(false,
                              tr("连接失败: %1").arg(err.isEmpty() ? QString::number(status) : err),
                              true);
                return;
            }

            self->upsertCurrentRemoteProfile();
            self->m_connectedUrl = self->m_pendingRemoteUrl;
            self->m_isLocalManaged = false;
            const QString customName = self->m_profileNameEdit->text().trimmed();
            self->m_connectedProfileName =
                customName.isEmpty() ? self->m_pendingRemoteUrl.host() : customName;
            self->setBusy(false);
            self->accept();
        });
}

void ConnectDialog::onTlsUntrustedCertificate(const QString& host, const QString& actualFp) {
    if (!m_remoteLoginInFlight || m_awaitingTofuDecision) {
        return;
    }
    if (host.compare(m_pendingRemoteUrl.host(), Qt::CaseInsensitive) != 0) {
        return;
    }

    m_awaitingTofuDecision = true;
    m_pendingTofuHost = host;
    m_pendingTofuFp = actualFp;
    QMetaObject::invokeMethod(this, &ConnectDialog::promptTofuAndRetry, Qt::QueuedConnection);
}

void ConnectDialog::promptTofuAndRetry() {
    if (!m_remoteLoginInFlight || !m_awaitingTofuDecision) {
        return;
    }

    const QString message = tr(
        "服务器 %1 提供了尚未信任的 TLS 证书。\n\n"
        "SHA-256 指纹:\n%2\n\n"
        "是否信任并固定该证书指纹 (TOFU) 以继续连接？")
                                .arg(m_pendingTofuHost, m_pendingTofuFp);

    const QPointer<ConnectDialog> self(this);
    const auto reply = QMessageBox::question(
        this,
        tr("TLS 证书信任确认 (TOFU)"),
        message,
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (!self) {
        return;
    }

    m_awaitingTofuDecision = false;
    if (!m_remoteLoginInFlight) {
        return;
    }

    if (reply == QMessageBox::Yes) {
        m_apiClient->trustHostFingerprint(m_pendingTofuHost, m_pendingTofuFp);
        m_pendingTrustedHost = m_pendingTofuHost.trimmed().toLower();
        m_pendingTrustedFingerprint = m_pendingTofuFp;
        startRemoteLogin();
        return;
    }

    m_remoteLoginInFlight = false;
    setBusy(false, tr("已拒绝不受信任的 TLS 证书 (%1)。").arg(m_pendingTofuFp), true);
}

void ConnectDialog::onTlsCertificateMismatch(const QString& host,
                                             const QString& expectedFp,
                                             const QString& actualFp) {
    if (!m_remoteLoginInFlight) {
        return;
    }
    if (host.compare(m_pendingRemoteUrl.host(), Qt::CaseInsensitive) != 0) {
        return;
    }
    m_tlsMismatchAborted = true;
    m_remoteLoginInFlight = false;
    ++m_loginAttemptId;

    const QString msg = tr(
        "警告: 服务器 %1 的 TLS 证书指纹与已固定记录不匹配，连接已阻止！\n\n"
        "预期指纹: %2\n实际指纹: %3")
                            .arg(host, expectedFp, actualFp);
    setBusy(false, tr("TLS 证书指纹不匹配，已阻止连接。"), true);
    const QPointer<ConnectDialog> self(this);
    QMetaObject::invokeMethod(
        this,
        [self, msg]() {
            if (!self) {
                return;
            }
            QMessageBox::critical(self, tr("TLS 指纹不匹配"), msg);
        },
        Qt::QueuedConnection);
}

void ConnectDialog::upsertCurrentRemoteProfile() {
    zshell::core::ConnectionProfile profile;
    const QString enteredName = m_profileNameEdit->text().trimmed();
    profile.name = enteredName.isEmpty() ? m_pendingRemoteUrl.host() : enteredName;
    profile.url = m_pendingRemoteUrl.toString();
    profile.username = m_pendingRemoteUser;
    profile.isLocal = false;
    profile.trustedFingerprint = m_pendingTrustedFingerprint.isEmpty()
        ? m_apiClient->lookupExpectedFingerprint(m_pendingRemoteUrl.host())
        : m_pendingTrustedFingerprint;
    profile.clientCertPath = m_certPathEdit->text().trimmed();

    int existingIdx = -1;
    for (int i = 0; i < m_profiles.size(); ++i) {
        if (m_profiles[i].name == profile.name || m_profiles[i].url == profile.url) {
            existingIdx = i;
            break;
        }
    }
    if (existingIdx >= 0) {
        m_profiles[existingIdx] = profile;
    } else {
        m_profiles.append(profile);
    }
    saveProfiles(m_profiles);
    refreshProfileCombo(profile.name);
}

} // namespace zshell::ui
