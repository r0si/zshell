#include "ui/workspaces/beacon_manage_workspace.h"

#include "core/app_state.h"
#include "net/transport_iface.h"
#include "ui/theme/theme_tokens.h"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QComboBox>
#include <QDate>
#include <QDateEdit>
#include <QFormLayout>
#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QSpinBox>
#include <QSplitter>
#include <QStandardItem>
#include <QStandardItemModel>
#include <QStringList>
#include <QTabWidget>
#include <QTableView>
#include <QToolButton>
#include <QUrl>
#include <QUrlQuery>
#include <QVBoxLayout>

namespace zshell::ui {
namespace {

constexpr int kTokenIdRole = Qt::UserRole + 1;

QString formatHttpError(int status, const QString& err) {
    if (!err.isEmpty()) {
        return err;
    }
    return QObject::tr("HTTP %1").arg(status);
}

QByteArray encodeFormUrlParams(const QList<QPair<QString, QString>>& fields) {
    QUrlQuery q;
    for (const auto& pair : fields) {
        q.addQueryItem(pair.first, pair.second);
    }
    QByteArray encoded = q.toString(QUrl::FullyEncoded).toUtf8();
    encoded.replace("+", "%2B");
    return encoded;
}

QJsonDocument parseJsonDoc(const QByteArray& body) {
    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(body, &err);
    if (err.error != QJsonParseError::NoError) {
        return {};
    }
    return doc;
}

QJsonObject unwrapDataObject(const QByteArray& body) {
    const QJsonDocument doc = parseJsonDoc(body);
    if (!doc.isObject()) {
        return {};
    }
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("data")).isObject()) {
        return root.value(QStringLiteral("data")).toObject();
    }
    return root;
}

QJsonArray unwrapDataArray(const QByteArray& body) {
    const QJsonDocument doc = parseJsonDoc(body);
    if (doc.isArray()) {
        return doc.array();
    }
    if (doc.isObject()) {
        const QJsonObject root = doc.object();
        if (root.value(QStringLiteral("data")).isArray()) {
            return root.value(QStringLiteral("data")).toArray();
        }
    }
    return {};
}

QFrame* makeSectionCard(const QString& title, QWidget* parent, QVBoxLayout** bodyLayoutOut = nullptr) {
    auto* card = new QFrame(parent);
    card->setProperty("panel", QStringLiteral("surface"));
    auto* layout = new QVBoxLayout(card);
    layout->setContentsMargins(14, 12, 14, 12);
    layout->setSpacing(10);

    auto* lbl = new QLabel(title, card);
    lbl->setProperty("role", QStringLiteral("sectionTitle"));
    layout->addWidget(lbl);

    if (bodyLayoutOut) {
        *bodyLayoutOut = layout;
    }
    return card;
}

QFormLayout* makeAlignedForm(int labelWidth) {
    auto* form = new QFormLayout();
    form->setContentsMargins(0, 0, 0, 0);
    form->setFieldGrowthPolicy(QFormLayout::ExpandingFieldsGrow);
    form->setLabelAlignment(Qt::AlignRight | Qt::AlignVCenter);
    form->setFormAlignment(Qt::AlignLeft | Qt::AlignTop);
    form->setHorizontalSpacing(12);
    form->setVerticalSpacing(8);
    form->setProperty("zshellLabelWidth", labelWidth);
    return form;
}

void addAlignedRow(QFormLayout* form, QWidget* parent, const QString& labelText, QWidget* field) {
    auto* lbl = new QLabel(labelText, parent);
    lbl->setProperty("role", QStringLiteral("secondary"));
    lbl->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    const int w = form->property("zshellLabelWidth").toInt();
    if (w > 0) {
        lbl->setMinimumWidth(w);
    }
    form->addRow(lbl, field);
}

QFrame* makeDivider(QWidget* parent) {
    auto* line = new QFrame(parent);
    line->setFrameShape(QFrame::HLine);
    line->setProperty("role", QStringLiteral("divider"));
    line->setFixedHeight(1);
    return line;
}

} // namespace

BeaconManageWorkspace::BeaconManageWorkspace(const core::Beacon& beacon,
                                             core::AppState* state,
                                             net::TransportIface* api,
                                             QWidget* parent)
    : QWidget(parent),
      m_beacon(beacon),
      m_state(state),
      m_api(api) {
    setProperty("surface", QStringLiteral("canvas"));
    setMinimumHeight(280);

    setupUi();
    updateHeaderMeta();

    if (m_state) {
        connect(m_state, &core::AppState::taskUpdated,
                this, &BeaconManageWorkspace::onTaskUpdated);
        connect(m_state, &core::AppState::beaconUpserted,
                this, &BeaconManageWorkspace::onBeaconUpserted);
    }

    if (m_api && !m_beacon.id.isEmpty()) {
        loadAgentConfig();
        refreshTokens();
    }
}

void BeaconManageWorkspace::setupUi() {
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(16, 12, 16, 14);
    rootLayout->setSpacing(10);

    auto* headerBar = new QFrame(this);
    headerBar->setProperty("role", QStringLiteral("infoBanner"));
    auto* hdrLayout = new QHBoxLayout(headerBar);
    hdrLayout->setContentsMargins(12, 8, 12, 8);
    hdrLayout->setSpacing(10);

    m_headerLabel = new QLabel(headerBar);
    QFont hdrFont = theme::Tokens::uiFont(10.0);
    hdrFont.setWeight(QFont::DemiBold);
    m_headerLabel->setFont(hdrFont);
    hdrLayout->addWidget(m_headerLabel);

    hdrLayout->addStretch(1);

    m_statusLabel = new QLabel(tr("就绪"), headerBar);
    m_statusLabel->setObjectName(QStringLiteral("manageStatusLabel"));
    m_statusLabel->setProperty("role", QStringLiteral("muted"));
    m_statusLabel->setFont(theme::Tokens::monoFont(8.5));
    hdrLayout->addWidget(m_statusLabel);

    rootLayout->addWidget(headerBar);

    m_errorBanner = new QFrame(this);
    m_errorBanner->setObjectName(QStringLiteral("manageErrorBanner"));
    m_errorBanner->setProperty("role", QStringLiteral("errorBanner"));
    auto* errLayout = new QHBoxLayout(m_errorBanner);
    errLayout->setContentsMargins(12, 8, 10, 8);
    errLayout->setSpacing(8);
    m_errorLabel = new QLabel(m_errorBanner);
    m_errorLabel->setObjectName(QStringLiteral("manageErrorLabel"));
    m_errorLabel->setProperty("role", QStringLiteral("error"));
    m_errorLabel->setWordWrap(true);
    errLayout->addWidget(m_errorLabel, 1);
    auto* errCloseBtn = new QToolButton(m_errorBanner);
    errCloseBtn->setText(tr("关闭"));
    errCloseBtn->setProperty("role", QStringLiteral("errorLink"));
    connect(errCloseBtn, &QToolButton::clicked, this, &BeaconManageWorkspace::clearErrorBanner);
    errLayout->addWidget(errCloseBtn);
    m_errorBanner->hide();
    rootLayout->addWidget(m_errorBanner);

    m_tabs = new QTabWidget(this);
    m_tabs->setObjectName(QStringLiteral("manageTabs"));
    m_tabs->setDocumentMode(true);
    m_tabs->addTab(buildConfigTab(m_tabs), tr("配置"));
    m_tabs->addTab(buildPersistenceTab(m_tabs), tr("持久化"));
    m_tabs->addTab(buildTokenTab(m_tabs), tr("Token"));
    m_tabs->addTab(buildSysadminTab(m_tabs), tr("系统管理"));
    rootLayout->addWidget(m_tabs, 1);
}

QWidget* BeaconManageWorkspace::buildConfigTab(QWidget* parent) {
    auto* scroll = new QScrollArea(parent);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);

    auto* content = new QWidget(scroll);
    content->setObjectName(QStringLiteral("manageConfigTab"));
    content->setProperty("surface", QStringLiteral("canvas"));
    auto* grid = new QGridLayout(content);
    grid->setContentsMargins(0, 10, 4, 10);
    grid->setSpacing(12);
    grid->setColumnStretch(0, 1);
    grid->setColumnStretch(1, 1);

    // Card 1: Sleep & Jitter
    QVBoxLayout* sleepCardLayout = nullptr;
    QFrame* sleepCard = makeSectionCard(tr("心跳周期 (Sleep / Jitter)"), content, &sleepCardLayout);
    auto* sleepForm = makeAlignedForm(96);

    m_sleepSpin = new QSpinBox(sleepCard);
    m_sleepSpin->setObjectName(QStringLiteral("manageSleepSpin"));
    m_sleepSpin->setRange(1, 86400);
    m_sleepSpin->setSuffix(tr(" 秒"));
    m_sleepSpin->setFixedHeight(30);
    m_sleepSpin->setMaximumWidth(180);
    m_sleepSpin->setValue(m_beacon.sleepSec > 0 ? m_beacon.sleepSec : 5);
    addAlignedRow(sleepForm, sleepCard, tr("Sleep 间隔"), m_sleepSpin);

    m_jitterSpin = new QSpinBox(sleepCard);
    m_jitterSpin->setObjectName(QStringLiteral("manageJitterSpin"));
    m_jitterSpin->setRange(0, 100);
    m_jitterSpin->setSuffix(QStringLiteral(" %"));
    m_jitterSpin->setFixedHeight(30);
    m_jitterSpin->setMaximumWidth(180);
    m_jitterSpin->setValue(std::clamp(m_beacon.jitterPct, 0, 100));
    addAlignedRow(sleepForm, sleepCard, tr("Jitter 抖动"), m_jitterSpin);
    sleepCardLayout->addLayout(sleepForm);
    sleepCardLayout->addStretch(1);

    auto* sleepBtnRow = new QHBoxLayout();
    sleepBtnRow->setSpacing(8);
    auto* refreshCfgBtn = new QPushButton(tr("读取当前配置"), sleepCard);
    refreshCfgBtn->setFixedHeight(30);
    connect(refreshCfgBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::loadAgentConfig);
    sleepBtnRow->addWidget(refreshCfgBtn);

    m_applySleepBtn = new QPushButton(tr("应用 Sleep/Jitter"), sleepCard);
    m_applySleepBtn->setObjectName(QStringLiteral("manageApplySleepBtn"));
    m_applySleepBtn->setProperty("variant", QStringLiteral("primary"));
    m_applySleepBtn->setFixedHeight(30);
    connect(m_applySleepBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::applySleepJitter);
    sleepBtnRow->addWidget(m_applySleepBtn);
    sleepBtnRow->addStretch(1);
    sleepCardLayout->addLayout(sleepBtnRow);
    grid->addWidget(sleepCard, 0, 0);

    // Card 2: Keep-Awake
    QVBoxLayout* awakeCardLayout = nullptr;
    QFrame* awakeCard = makeSectionCard(tr("防止休眠 (Keep-Awake)"), content, &awakeCardLayout);
    auto* awakeForm = makeAlignedForm(96);
    m_keepAwakeSpin = new QSpinBox(awakeCard);
    m_keepAwakeSpin->setObjectName(QStringLiteral("manageKeepAwakeSpin"));
    m_keepAwakeSpin->setRange(1, 86400);
    m_keepAwakeSpin->setValue(300);
    m_keepAwakeSpin->setSuffix(tr(" 秒"));
    m_keepAwakeSpin->setFixedHeight(30);
    m_keepAwakeSpin->setMaximumWidth(180);
    addAlignedRow(awakeForm, awakeCard, tr("保持唤醒时长"), m_keepAwakeSpin);
    awakeCardLayout->addLayout(awakeForm);
    awakeCardLayout->addStretch(1);

    auto* awakeBtnRow = new QHBoxLayout();
    awakeBtnRow->setSpacing(8);
    m_keepAwakeBtn = new QPushButton(tr("开启 Keep-Awake"), awakeCard);
    m_keepAwakeBtn->setObjectName(QStringLiteral("manageKeepAwakeBtn"));
    m_keepAwakeBtn->setProperty("variant", QStringLiteral("primary"));
    m_keepAwakeBtn->setFixedHeight(30);
    connect(m_keepAwakeBtn, &QPushButton::clicked, this, [this]() {
        sendKeepAwake(m_keepAwakeSpin ? m_keepAwakeSpin->value() : 300);
    });
    awakeBtnRow->addWidget(m_keepAwakeBtn);

    m_releaseAwakeBtn = new QPushButton(tr("立即释放 (0s)"), awakeCard);
    m_releaseAwakeBtn->setObjectName(QStringLiteral("manageReleaseAwakeBtn"));
    m_releaseAwakeBtn->setFixedHeight(30);
    connect(m_releaseAwakeBtn, &QPushButton::clicked, this, [this]() { sendKeepAwake(0); });
    awakeBtnRow->addWidget(m_releaseAwakeBtn);
    awakeBtnRow->addStretch(1);
    awakeCardLayout->addLayout(awakeBtnRow);
    grid->addWidget(awakeCard, 0, 1);

    // Card 3: Kill Date
    QVBoxLayout* killCardLayout = nullptr;
    QFrame* killCard = makeSectionCard(tr("自毁截止日期 (Kill Date)"), content, &killCardLayout);
    auto* killForm = makeAlignedForm(96);
    m_killDateEdit = new QDateEdit(QDate::currentDate().addDays(30), killCard);
    m_killDateEdit->setObjectName(QStringLiteral("manageKillDateEdit"));
    m_killDateEdit->setCalendarPopup(true);
    m_killDateEdit->setDisplayFormat(QStringLiteral("yyyy-MM-dd"));
    m_killDateEdit->setFixedHeight(30);
    m_killDateEdit->setMaximumWidth(180);
    addAlignedRow(killForm, killCard, tr("截止日期"), m_killDateEdit);
    killCardLayout->addLayout(killForm);
    killCardLayout->addStretch(1);

    auto* killBtnRow = new QHBoxLayout();
    killBtnRow->setSpacing(8);
    m_setKillDateBtn = new QPushButton(tr("设置 Kill Date"), killCard);
    m_setKillDateBtn->setObjectName(QStringLiteral("manageSetKillDateBtn"));
    m_setKillDateBtn->setProperty("variant", QStringLiteral("primary"));
    m_setKillDateBtn->setFixedHeight(30);
    connect(m_setKillDateBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::setKillDate);
    killBtnRow->addWidget(m_setKillDateBtn);

    m_clearKillDateBtn = new QPushButton(tr("清除 Kill Date"), killCard);
    m_clearKillDateBtn->setObjectName(QStringLiteral("manageClearKillDateBtn"));
    m_clearKillDateBtn->setFixedHeight(30);
    connect(m_clearKillDateBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::clearKillDate);
    killBtnRow->addWidget(m_clearKillDateBtn);
    killBtnRow->addStretch(1);
    killCardLayout->addLayout(killBtnRow);
    grid->addWidget(killCard, 1, 0);

    // Card 4: Transport Migration
    QVBoxLayout* transCardLayout = nullptr;
    QFrame* transCard = makeSectionCard(tr("通信协议迁移 (Transport)"), content, &transCardLayout);
    auto* transForm = makeAlignedForm(96);

    m_transportCombo = new QComboBox(transCard);
    m_transportCombo->setObjectName(QStringLiteral("manageTransportCombo"));
    m_transportCombo->setFixedHeight(30);
    m_transportCombo->setMaximumWidth(180);
    m_transportCombo->addItems({
        QStringLiteral("https"),
        QStringLiteral("http"),
        QStringLiteral("tcp"),
        QStringLiteral("tls"),
        QStringLiteral("ws"),
        QStringLiteral("wss"),
        QStringLiteral("dns"),
        QStringLiteral("smb"),
        QStringLiteral("mqtt"),
    });
    addAlignedRow(transForm, transCard, tr("目标传输协议"), m_transportCombo);

    m_transportUrlEdit = new QLineEdit(transCard);
    m_transportUrlEdit->setObjectName(QStringLiteral("manageTransportUrlEdit"));
    m_transportUrlEdit->setFixedHeight(30);
    m_transportUrlEdit->setPlaceholderText(tr("可选 C2 URL，如 https://host:443"));
    addAlignedRow(transForm, transCard, tr("目标 C2 地址"), m_transportUrlEdit);
    transCardLayout->addLayout(transForm);
    transCardLayout->addStretch(1);

    auto* transBtnRow = new QHBoxLayout();
    transBtnRow->setSpacing(8);
    m_transportBtn = new QPushButton(tr("下发协议迁移"), transCard);
    m_transportBtn->setObjectName(QStringLiteral("manageTransportBtn"));
    m_transportBtn->setProperty("variant", QStringLiteral("primary"));
    m_transportBtn->setFixedHeight(30);
    connect(m_transportBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::migrateTransport);
    transBtnRow->addWidget(m_transportBtn);
    transBtnRow->addStretch(1);
    transCardLayout->addLayout(transBtnRow);
    grid->addWidget(transCard, 1, 1);

    grid->setRowStretch(2, 1);
    scroll->setWidget(content);
    return scroll;
}

QWidget* BeaconManageWorkspace::buildPersistenceTab(QWidget* parent) {
    auto* tab = new QWidget(parent);
    tab->setObjectName(QStringLiteral("managePersistenceTab"));
    tab->setProperty("surface", QStringLiteral("canvas"));

    auto* layout = new QVBoxLayout(tab);
    layout->setContentsMargins(0, 10, 0, 0);
    layout->setSpacing(10);

    auto* ctrlCard = new QFrame(tab);
    ctrlCard->setProperty("panel", QStringLiteral("surface"));
    auto* ctrlWrap = new QVBoxLayout(ctrlCard);
    ctrlWrap->setContentsMargins(12, 10, 12, 10);
    ctrlWrap->setSpacing(8);

    auto* row1 = new QHBoxLayout();
    row1->setSpacing(8);
    auto* methodLbl = new QLabel(tr("方式"), ctrlCard);
    methodLbl->setProperty("role", QStringLiteral("secondary"));
    row1->addWidget(methodLbl);

    m_persistMethodCombo = new QComboBox(ctrlCard);
    m_persistMethodCombo->setObjectName(QStringLiteral("managePersistMethodCombo"));
    m_persistMethodCombo->setFixedHeight(30);
    m_persistMethodCombo->setMinimumWidth(148);
    m_persistMethodCombo->addItems({
        QStringLiteral("registry"),
        QStringLiteral("scheduled_task"),
        QStringLiteral("startup_folder"),
        QStringLiteral("wmi"),
        QStringLiteral("service"),
        QStringLiteral("image_file"),
        QStringLiteral("com_hijack"),
        QStringLiteral("dll_search_order"),
        QStringLiteral("typelib"),
        QStringLiteral("logon_script"),
    });
    row1->addWidget(m_persistMethodCombo);

    auto* pathLbl = new QLabel(tr("目标路径"), ctrlCard);
    pathLbl->setProperty("role", QStringLiteral("secondary"));
    row1->addWidget(pathLbl);

    m_persistPathEdit = new QLineEdit(ctrlCard);
    m_persistPathEdit->setObjectName(QStringLiteral("managePersistPathEdit"));
    m_persistPathEdit->setFixedHeight(30);
    m_persistPathEdit->setPlaceholderText(tr("留空则使用当前植入体路径"));
    row1->addWidget(m_persistPathEdit, 1);
    ctrlWrap->addLayout(row1);

    ctrlWrap->addWidget(makeDivider(ctrlCard));

    auto* row2 = new QHBoxLayout();
    row2->setSpacing(8);
    m_persistInstallBtn = new QPushButton(tr("安装持久化"), ctrlCard);
    m_persistInstallBtn->setObjectName(QStringLiteral("managePersistInstallBtn"));
    m_persistInstallBtn->setProperty("variant", QStringLiteral("primary"));
    m_persistInstallBtn->setFixedHeight(28);
    connect(m_persistInstallBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::installPersistence);
    row2->addWidget(m_persistInstallBtn);

    m_persistRemoveBtn = new QPushButton(tr("移除"), ctrlCard);
    m_persistRemoveBtn->setObjectName(QStringLiteral("managePersistRemoveBtn"));
    m_persistRemoveBtn->setProperty("variant", QStringLiteral("danger"));
    m_persistRemoveBtn->setFixedHeight(28);
    connect(m_persistRemoveBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::removePersistence);
    row2->addWidget(m_persistRemoveBtn);

    m_persistListBtn = new QPushButton(tr("枚举已安装"), ctrlCard);
    m_persistListBtn->setObjectName(QStringLiteral("managePersistListBtn"));
    m_persistListBtn->setFixedHeight(28);
    connect(m_persistListBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::listPersistence);
    row2->addWidget(m_persistListBtn);
    row2->addStretch(1);
    ctrlWrap->addLayout(row2);

    layout->addWidget(ctrlCard);

    m_persistOutput = new QPlainTextEdit(tab);
    m_persistOutput->setObjectName(QStringLiteral("managePersistOutput"));
    m_persistOutput->setReadOnly(true);
    m_persistOutput->setMaximumBlockCount(2000);
    m_persistOutput->setFont(theme::Tokens::monoFont(9.0));
    m_persistOutput->setPlaceholderText(tr("持久化任务状态与返回结果将显示在此处..."));
    layout->addWidget(m_persistOutput, 1);

    return tab;
}

QWidget* BeaconManageWorkspace::buildTokenTab(QWidget* parent) {
    auto* tab = new QWidget(parent);
    tab->setObjectName(QStringLiteral("manageTokenTab"));
    tab->setProperty("surface", QStringLiteral("canvas"));

    auto* layout = new QVBoxLayout(tab);
    layout->setContentsMargins(0, 10, 0, 0);
    layout->setSpacing(10);

    // Top action toolbar
    auto* topBar = new QFrame(tab);
    topBar->setProperty("panel", QStringLiteral("surface"));
    auto* topLayout = new QVBoxLayout(topBar);
    topLayout->setContentsMargins(12, 10, 12, 10);
    topLayout->setSpacing(8);

    auto* quickRow = new QHBoxLayout();
    quickRow->setSpacing(8);
    m_tokenListProcsBtn = new QPushButton(tr("枚举进程 Token"), topBar);
    m_tokenListProcsBtn->setObjectName(QStringLiteral("manageTokenListProcsBtn"));
    m_tokenListProcsBtn->setFixedHeight(28);
    connect(m_tokenListProcsBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::listProcessTokens);
    quickRow->addWidget(m_tokenListProcsBtn);

    m_tokenWhoamiBtn = new QPushButton(tr("Whoami"), topBar);
    m_tokenWhoamiBtn->setObjectName(QStringLiteral("manageTokenWhoamiBtn"));
    m_tokenWhoamiBtn->setFixedHeight(28);
    connect(m_tokenWhoamiBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::queryWhoami);
    quickRow->addWidget(m_tokenWhoamiBtn);

    m_tokenRevertBtn = new QPushButton(tr("恢复原 Token (rev2self)"), topBar);
    m_tokenRevertBtn->setObjectName(QStringLiteral("manageTokenRevertBtn"));
    m_tokenRevertBtn->setFixedHeight(28);
    connect(m_tokenRevertBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::revertToken);
    quickRow->addWidget(m_tokenRevertBtn);

    m_tokenRefreshBtn = new QPushButton(tr("刷新 Vault"), topBar);
    m_tokenRefreshBtn->setObjectName(QStringLiteral("manageTokenRefreshBtn"));
    m_tokenRefreshBtn->setFixedHeight(28);
    connect(m_tokenRefreshBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::refreshTokens);
    quickRow->addWidget(m_tokenRefreshBtn);

    quickRow->addStretch(1);
    topLayout->addLayout(quickRow);

    topLayout->addWidget(makeDivider(topBar));

    auto* stealRow = new QHBoxLayout();
    stealRow->setSpacing(8);
    auto* stealLbl = new QLabel(tr("窃取 PID"), topBar);
    stealLbl->setProperty("role", QStringLiteral("secondary"));
    stealRow->addWidget(stealLbl);

    m_tokenStealPidSpin = new QSpinBox(topBar);
    m_tokenStealPidSpin->setObjectName(QStringLiteral("manageTokenStealPidSpin"));
    m_tokenStealPidSpin->setRange(1, 9999999);
    m_tokenStealPidSpin->setValue(4);
    m_tokenStealPidSpin->setFixedHeight(28);
    m_tokenStealPidSpin->setMaximumWidth(110);
    stealRow->addWidget(m_tokenStealPidSpin);

    m_tokenStealBtn = new QPushButton(tr("窃取 Token"), topBar);
    m_tokenStealBtn->setObjectName(QStringLiteral("manageTokenStealBtn"));
    m_tokenStealBtn->setFixedHeight(28);
    connect(m_tokenStealBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::stealToken);
    stealRow->addWidget(m_tokenStealBtn);
    stealRow->addStretch(1);
    topLayout->addLayout(stealRow);

    auto* makeRow = new QHBoxLayout();
    makeRow->setSpacing(8);
    auto* makeUserLbl = new QLabel(tr("Make Token 账号"), topBar);
    makeUserLbl->setProperty("role", QStringLiteral("secondary"));
    makeRow->addWidget(makeUserLbl);

    m_tokenMakeUserEdit = new QLineEdit(topBar);
    m_tokenMakeUserEdit->setObjectName(QStringLiteral("manageTokenMakeUserEdit"));
    m_tokenMakeUserEdit->setFixedHeight(28);
    m_tokenMakeUserEdit->setPlaceholderText(QStringLiteral("DOMAIN\\username"));
    makeRow->addWidget(m_tokenMakeUserEdit, 1);

    auto* makePassLbl = new QLabel(tr("密码"), topBar);
    makePassLbl->setProperty("role", QStringLiteral("secondary"));
    makeRow->addWidget(makePassLbl);

    m_tokenMakePassEdit = new QLineEdit(topBar);
    m_tokenMakePassEdit->setObjectName(QStringLiteral("manageTokenMakePassEdit"));
    m_tokenMakePassEdit->setFixedHeight(28);
    m_tokenMakePassEdit->setEchoMode(QLineEdit::Password);
    m_tokenMakePassEdit->setPlaceholderText(tr("明文密码"));
    makeRow->addWidget(m_tokenMakePassEdit, 1);

    m_tokenLogonCombo = new QComboBox(topBar);
    m_tokenLogonCombo->setObjectName(QStringLiteral("manageTokenLogonCombo"));
    m_tokenLogonCombo->setFixedHeight(28);
    m_tokenLogonCombo->setMinimumWidth(104);
    m_tokenLogonCombo->addItems({
        QStringLiteral("interactive"),
        QStringLiteral("network"),
        QStringLiteral("batch"),
        QStringLiteral("service"),
    });
    makeRow->addWidget(m_tokenLogonCombo);

    m_tokenMakeBtn = new QPushButton(tr("生成并模拟"), topBar);
    m_tokenMakeBtn->setObjectName(QStringLiteral("manageTokenMakeBtn"));
    m_tokenMakeBtn->setProperty("variant", QStringLiteral("primary"));
    m_tokenMakeBtn->setFixedHeight(28);
    connect(m_tokenMakeBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::makeToken);
    makeRow->addWidget(m_tokenMakeBtn);
    topLayout->addLayout(makeRow);

    layout->addWidget(topBar);

    auto* splitter = new QSplitter(Qt::Vertical, tab);
    splitter->setObjectName(QStringLiteral("manageTokenSplitter"));
    splitter->setChildrenCollapsible(false);

    auto* vaultPane = new QWidget(splitter);
    auto* vaultLayout = new QVBoxLayout(vaultPane);
    vaultLayout->setContentsMargins(0, 0, 0, 0);
    vaultLayout->setSpacing(6);

    // Token Vault table
    m_tokenModel = new QStandardItemModel(this);
    m_tokenModel->setHorizontalHeaderLabels({
        tr("ID"),
        tr("PID"),
        tr("进程"),
        tr("用户"),
        tr("完整性"),
        tr("来源"),
        tr("状态"),
    });

    m_tokenTable = new QTableView(vaultPane);
    m_tokenTable->setObjectName(QStringLiteral("manageTokenTable"));
    m_tokenTable->setModel(m_tokenModel);
    m_tokenTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_tokenTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_tokenTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_tokenTable->setAlternatingRowColors(true);
    m_tokenTable->verticalHeader()->hide();
    m_tokenTable->horizontalHeader()->setMinimumSectionSize(52);
    m_tokenTable->horizontalHeader()->setStretchLastSection(true);
    m_tokenTable->setColumnWidth(0, 56);
    m_tokenTable->setColumnWidth(1, 72);
    m_tokenTable->setColumnWidth(2, 130);
    m_tokenTable->setColumnWidth(3, 165);
    m_tokenTable->setColumnWidth(4, 92);
    m_tokenTable->setColumnWidth(5, 92);
    m_tokenTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_tokenTable, &QTableView::customContextMenuRequested,
            this, &BeaconManageWorkspace::onTokenContextMenuRequested);
    vaultLayout->addWidget(m_tokenTable, 1);

    auto* rowActionLayout = new QHBoxLayout();
    rowActionLayout->setSpacing(8);
    m_tokenImpersonateBtn = new QPushButton(tr("模拟选中 Token"), vaultPane);
    m_tokenImpersonateBtn->setObjectName(QStringLiteral("manageTokenImpersonateBtn"));
    m_tokenImpersonateBtn->setFixedHeight(28);
    connect(m_tokenImpersonateBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::impersonateSelectedToken);
    rowActionLayout->addWidget(m_tokenImpersonateBtn);

    m_tokenDropBtn = new QPushButton(tr("删除选中记录"), vaultPane);
    m_tokenDropBtn->setObjectName(QStringLiteral("manageTokenDropBtn"));
    m_tokenDropBtn->setProperty("variant", QStringLiteral("danger"));
    m_tokenDropBtn->setFixedHeight(28);
    connect(m_tokenDropBtn, &QPushButton::clicked, this, &BeaconManageWorkspace::dropSelectedToken);
    rowActionLayout->addWidget(m_tokenDropBtn);
    rowActionLayout->addStretch(1);
    vaultLayout->addLayout(rowActionLayout);

    splitter->addWidget(vaultPane);

    m_tokenOutput = new QPlainTextEdit(splitter);
    m_tokenOutput->setObjectName(QStringLiteral("manageTokenOutput"));
    m_tokenOutput->setReadOnly(true);
    m_tokenOutput->setMaximumBlockCount(2000);
    m_tokenOutput->setMinimumHeight(80);
    m_tokenOutput->setFont(theme::Tokens::monoFont(8.5));
    m_tokenOutput->setPlaceholderText(tr("Token 命令输出日志..."));
    splitter->addWidget(m_tokenOutput);

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes({240, 110});
    layout->addWidget(splitter, 1);

    return tab;
}

QString BeaconManageWorkspace::agentPath(const QString& suffix) const {
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id));
    return QStringLiteral("/agents/%1%2").arg(encodedId, suffix);
}

void BeaconManageWorkspace::updateHeaderMeta() {
    const QString host = m_beacon.hostname.isEmpty() ? m_beacon.id : m_beacon.hostname;
    if (m_headerLabel) {
        m_headerLabel->setText(tr("%1 (%2) · %3/%4 · %5")
                                   .arg(host,
                                        m_beacon.id,
                                        m_beacon.os.isEmpty() ? QStringLiteral("?") : m_beacon.os,
                                        m_beacon.arch.isEmpty() ? QStringLiteral("?") : m_beacon.arch,
                                        m_beacon.status.isEmpty() ? QStringLiteral("-") : m_beacon.status));
    }
}

void BeaconManageWorkspace::loadAgentConfig() {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();

    const quint64 gen = ++m_configLoadGeneration;
    QPointer<BeaconManageWorkspace> self(this);
    m_api->get(agentPath(QStringLiteral("/config")),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || gen != self->m_configLoadGeneration) {
                       return;
                   }
                   if (!err.isEmpty() || status >= 400) {
                       self->showErrorBanner(tr("读取 Beacon 配置失败: %1").arg(formatHttpError(status, err)));
                       return;
                   }
                   const QJsonObject data = unwrapDataObject(body);
                   const QJsonObject effective = data.value(QStringLiteral("effective")).toObject();
                   const int sleepVal = effective.value(QStringLiteral("sleep")).toInt();
                   const int jitterVal = effective.value(QStringLiteral("jitter")).toInt(-1);
                   if (sleepVal > 0 && self->m_sleepSpin) {
                       self->m_sleepSpin->setValue(sleepVal);
                   }
                   if (jitterVal >= 0 && self->m_jitterSpin) {
                       self->m_jitterSpin->setValue(std::clamp(jitterVal, 0, 100));
                   }
                   self->setStatusNotice(tr("已同步最新配置"));
               });
}

void BeaconManageWorkspace::applySleepJitter() {
    if (!m_api || m_beacon.id.isEmpty() || !m_sleepSpin || !m_jitterSpin) {
        return;
    }
    clearErrorBanner();
    const QJsonObject payload{
        {QStringLiteral("interval"), m_sleepSpin->value()},
        {QStringLiteral("jitter"), m_jitterSpin->value()},
    };

    QPointer<BeaconManageWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/set_sleep")),
                    payload,
                    [self, interval = m_sleepSpin->value(), jitter = m_jitterSpin->value()](
                        const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            self->showErrorBanner(tr("设置 Sleep/Jitter 失败: %1").arg(formatHttpError(status, err)));
                            return;
                        }
                        self->m_beacon.sleepSec = interval;
                        self->m_beacon.jitterPct = jitter;
                        self->updateHeaderMeta();
                        self->setStatusNotice(tr("已下发 Sleep=%1s Jitter=%2%").arg(interval).arg(jitter));
                    });
}

void BeaconManageWorkspace::sendKeepAwake(int seconds) {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();
    const QJsonObject payload{{QStringLiteral("seconds"), seconds}};

    QPointer<BeaconManageWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/keep_awake")),
                    payload,
                    [self, seconds](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            self->showErrorBanner(tr("Keep-Awake 请求失败: %1").arg(formatHttpError(status, err)));
                            return;
                        }
                        self->setStatusNotice(seconds == 0 ? tr("已下发释放 Keep-Awake")
                                                           : tr("已下发 Keep-Awake (%1s)").arg(seconds));
                    });
}

void BeaconManageWorkspace::setKillDate() {
    if (!m_api || m_beacon.id.isEmpty() || !m_killDateEdit) {
        return;
    }
    clearErrorBanner();
    const QString dateStr = m_killDateEdit->date().toString(QStringLiteral("yyyy-MM-dd"));
    const QJsonObject payload{{QStringLiteral("kill_date"), dateStr}};

    QPointer<BeaconManageWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/kill_date")),
                    payload,
                    [self, dateStr](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            self->showErrorBanner(tr("设置 Kill Date 失败: %1").arg(formatHttpError(status, err)));
                            return;
                        }
                        self->setStatusNotice(tr("已设置 Kill Date: %1").arg(dateStr));
                    });
}

void BeaconManageWorkspace::clearKillDate() {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();

    QPointer<BeaconManageWorkspace> self(this);
    m_api->deleteReq(agentPath(QStringLiteral("/kill_date")),
                     [self](const QByteArray&, int status, const QString& err) {
                         if (!self) {
                             return;
                         }
                         if (!err.isEmpty() || status >= 400) {
                             self->showErrorBanner(tr("清除 Kill Date 失败: %1").arg(formatHttpError(status, err)));
                             return;
                         }
                         self->setStatusNotice(tr("已清除 Kill Date"));
                     });
}

void BeaconManageWorkspace::migrateTransport() {
    if (!m_api || m_beacon.id.isEmpty() || !m_transportCombo) {
        return;
    }
    clearErrorBanner();

    const QString transport = m_transportCombo->currentText().trimmed();
    const QString c2Url = m_transportUrlEdit ? m_transportUrlEdit->text().trimmed() : QString();
    QJsonObject payload{{QStringLiteral("transport"), transport}};
    if (!c2Url.isEmpty()) {
        payload.insert(QStringLiteral("c2_url"), c2Url);
    }

    QPointer<BeaconManageWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/transport")),
                    payload,
                    [self, transport](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            self->showErrorBanner(tr("下发协议迁移失败: %1").arg(formatHttpError(status, err)));
                            return;
                        }
                        self->setStatusNotice(tr("已排队协议迁移: %1").arg(transport));
                    });
}

void BeaconManageWorkspace::sendPersistenceAction(const QString& action) {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();

    const QString method = m_persistMethodCombo ? m_persistMethodCombo->currentText().trimmed() : QString();
    const QString binPath = m_persistPathEdit ? m_persistPathEdit->text().trimmed() : QString();
    QList<QPair<QString, QString>> form{{QStringLiteral("action"), action}};
    if (action != QLatin1String("list")) {
        form.append({QStringLiteral("method"), method});
        if (!binPath.isEmpty()) {
            form.append({QStringLiteral("binary_path"), binPath});
        }
    }

    QPointer<BeaconManageWorkspace> self(this);
    m_api->postRaw(agentPath(QStringLiteral("/persistence")),
                   encodeFormUrlParams(form),
                   QStringLiteral("application/x-www-form-urlencoded"),
                   [self, action, method](const QByteArray&, int status, const QString& err) {
                       if (!self) {
                           return;
                       }
                       if (!err.isEmpty() || status >= 400) {
                           self->showErrorBanner(tr("持久化请求失败: %1").arg(formatHttpError(status, err)));
                           return;
                       }
                       if (self->m_persistOutput) {
                           self->m_persistOutput->appendPlainText(
                               tr("[已排队] action=%1 method=%2").arg(action, method));
                       }
                       self->setStatusNotice(tr("已下发持久化任务 (%1)").arg(action));
                   });
}

void BeaconManageWorkspace::installPersistence() {
    sendPersistenceAction(QStringLiteral("add"));
}

void BeaconManageWorkspace::removePersistence() {
    sendPersistenceAction(QStringLiteral("remove"));
}

void BeaconManageWorkspace::listPersistence() {
    sendPersistenceAction(QStringLiteral("list"));
}

void BeaconManageWorkspace::refreshTokens() {
    if (!m_api || m_beacon.id.isEmpty() || !m_tokenModel) {
        return;
    }
    clearErrorBanner();

    const quint64 gen = ++m_tokenRefreshGeneration;
    QPointer<BeaconManageWorkspace> self(this);
    m_api->get(agentPath(QStringLiteral("/token/list")),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || gen != self->m_tokenRefreshGeneration || !self->m_tokenModel) {
                       return;
                   }
                   if (!err.isEmpty() || status >= 400) {
                       self->showErrorBanner(tr("获取 Token 列表失败: %1").arg(formatHttpError(status, err)));
                       return;
                   }
                   self->m_tokenModel->removeRows(0, self->m_tokenModel->rowCount());
                   const QJsonArray arr = unwrapDataArray(body);
                   for (const QJsonValue& val : arr) {
                       if (!val.isObject()) {
                           continue;
                       }
                       const QJsonObject o = val.toObject();
                       const int id = o.value(QStringLiteral("id")).toInt();
                       const int pid = o.value(QStringLiteral("pid")).toInt();
                       const QString proc = o.value(QStringLiteral("process_name")).toString();
                       const QString domain = o.value(QStringLiteral("domain")).toString();
                       const QString user = o.value(QStringLiteral("username")).toString();
                       const QString fullUser = domain.isEmpty() ? user : QStringLiteral("%1\\%2").arg(domain, user);
                       const QString integrity = o.value(QStringLiteral("integrity")).toString();
                       const QString source = o.value(QStringLiteral("source")).toString();
                       const bool active = o.value(QStringLiteral("active")).toBool();

                       auto* idItem = new QStandardItem(QString::number(id));
                       idItem->setData(id, kTokenIdRole);
                       idItem->setFont(theme::Tokens::monoFont(9.0));
                       auto* pidItem = new QStandardItem(QString::number(pid));
                       pidItem->setFont(theme::Tokens::monoFont(9.0));
                       auto* procItem = new QStandardItem(proc.isEmpty() ? QStringLiteral("-") : proc);
                       auto* userItem = new QStandardItem(fullUser.isEmpty() ? QStringLiteral("-") : fullUser);
                       auto* intItem = new QStandardItem(integrity.isEmpty() ? QStringLiteral("-") : integrity);
                       auto* srcItem = new QStandardItem(source.isEmpty() ? QStringLiteral("-") : source);
                       auto* actItem = new QStandardItem(active ? tr("活动中") : tr("已保存"));

                       QList<QStandardItem*> row{idItem, pidItem, procItem, userItem, intItem, srcItem, actItem};
                       for (QStandardItem* it : row) {
                           it->setEditable(false);
                       }
                       self->m_tokenModel->appendRow(row);
                   }
               });
}

void BeaconManageWorkspace::listProcessTokens() {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();
    QPointer<BeaconManageWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/token/list_procs")),
                    QJsonObject{},
                    [self](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            self->showErrorBanner(tr("枚举进程 Token 失败: %1").arg(formatHttpError(status, err)));
                            return;
                        }
                        self->setStatusNotice(tr("已排队 token_list_procs"));
                    });
}

void BeaconManageWorkspace::queryWhoami() {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();
    QPointer<BeaconManageWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/token/whoami")),
                    QJsonObject{},
                    [self](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            self->showErrorBanner(tr("查询 Whoami 失败: %1").arg(formatHttpError(status, err)));
                            return;
                        }
                        self->setStatusNotice(tr("已排队 token_whoami"));
                    });
}

void BeaconManageWorkspace::revertToken() {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();
    QPointer<BeaconManageWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/token/revert")),
                    QJsonObject{},
                    [self](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            self->showErrorBanner(tr("rev2self 失败: %1").arg(formatHttpError(status, err)));
                            return;
                        }
                        self->setStatusNotice(tr("已排队 rev2self"));
                        self->refreshTokens();
                    });
}

void BeaconManageWorkspace::makeToken() {
    if (!m_api || m_beacon.id.isEmpty() || !m_tokenMakeUserEdit) {
        return;
    }
    const QString user = m_tokenMakeUserEdit->text().trimmed();
    if (user.isEmpty()) {
        showErrorBanner(tr("请填写 DOMAIN\\user 或 user@domain。"));
        return;
    }
    clearErrorBanner();
    const QString password = m_tokenMakePassEdit ? m_tokenMakePassEdit->text() : QString();
    const QString logonType = m_tokenLogonCombo ? m_tokenLogonCombo->currentText() : QStringLiteral("interactive");

    const QList<QPair<QString, QString>> form{
        {QStringLiteral("user"), user},
        {QStringLiteral("password"), password},
        {QStringLiteral("logon_type"), logonType},
    };

    QPointer<BeaconManageWorkspace> self(this);
    m_api->postRaw(agentPath(QStringLiteral("/token/make")),
                   encodeFormUrlParams(form),
                   QStringLiteral("application/x-www-form-urlencoded"),
                   [self, user](const QByteArray&, int status, const QString& err) {
                       if (!self) {
                           return;
                       }
                       if (!err.isEmpty() || status >= 400) {
                           self->showErrorBanner(tr("Make Token 失败: %1").arg(formatHttpError(status, err)));
                           return;
                       }
                       if (self->m_tokenMakePassEdit) {
                           self->m_tokenMakePassEdit->clear();
                       }
                       self->setStatusNotice(tr("已排队 make_token: %1").arg(user));
                   });
}

void BeaconManageWorkspace::stealToken() {
    if (!m_api || m_beacon.id.isEmpty() || !m_tokenStealPidSpin) {
        return;
    }
    clearErrorBanner();
    const QString pidStr = QString::number(m_tokenStealPidSpin->value());
    const QList<QPair<QString, QString>> form{{QStringLiteral("pid"), pidStr}};

    QPointer<BeaconManageWorkspace> self(this);
    m_api->postRaw(agentPath(QStringLiteral("/token/steal")),
                   encodeFormUrlParams(form),
                   QStringLiteral("application/x-www-form-urlencoded"),
                   [self, pidStr](const QByteArray&, int status, const QString& err) {
                       if (!self) {
                           return;
                        }
                       if (!err.isEmpty() || status >= 400) {
                           self->showErrorBanner(tr("窃取 Token 失败: %1").arg(formatHttpError(status, err)));
                           return;
                       }
                       self->setStatusNotice(tr("已排队 token_steal PID %1").arg(pidStr));
                   });
}

int BeaconManageWorkspace::selectedTokenId() const {
    if (!m_tokenTable || !m_tokenTable->selectionModel()) {
        return 0;
    }
    const QModelIndexList rows = m_tokenTable->selectionModel()->selectedRows();
    if (rows.isEmpty()) {
        return 0;
    }
    return rows.first().siblingAtColumn(0).data(kTokenIdRole).toInt();
}

void BeaconManageWorkspace::impersonateSelectedToken() {
    const int tokenId = selectedTokenId();
    if (tokenId <= 0 || !m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();

    QPointer<BeaconManageWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/token/%1/impersonate").arg(tokenId)),
                    QJsonObject{},
                    [self, tokenId](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            self->showErrorBanner(tr("模拟 Token 失败: %1").arg(formatHttpError(status, err)));
                            return;
                        }
                        self->setStatusNotice(tr("已排队模拟 Token #%1").arg(tokenId));
                    });
}

void BeaconManageWorkspace::dropSelectedToken() {
    const int tokenId = selectedTokenId();
    if (tokenId <= 0 || !m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();

    QPointer<BeaconManageWorkspace> self(this);
    m_api->deleteReq(agentPath(QStringLiteral("/token/%1").arg(tokenId)),
                     [self](const QByteArray&, int status, const QString& err) {
                         if (!self) {
                             return;
                         }
                         if (!err.isEmpty() || status >= 400) {
                             self->showErrorBanner(tr("删除 Token 失败: %1").arg(formatHttpError(status, err)));
                             return;
                         }
                         self->refreshTokens();
                     });
}

void BeaconManageWorkspace::onTokenContextMenuRequested(const QPoint& pos) {
    if (!m_tokenTable || selectedTokenId() <= 0) {
        return;
    }
    QMenu menu(this);
    QAction* impAct = menu.addAction(tr("模拟此 Token"));
    QAction* dropAct = menu.addAction(tr("从 Vault 删除"));
    QPointer<BeaconManageWorkspace> self(this);
    QAction* chosen = menu.exec(m_tokenTable->viewport()->mapToGlobal(pos));
    if (!self || !chosen) {
        return;
    }
    if (chosen == impAct) {
        impersonateSelectedToken();
    } else if (chosen == dropAct) {
        dropSelectedToken();
    }
}

void BeaconManageWorkspace::onTaskUpdated(const core::Task& task) {
    if (task.beaconId != m_beacon.id) {
        return;
    }
    // System-administration results/status updates land in the tab's output.
    static const QStringList sysadminTypes{
        QStringLiteral("service_manage"), QStringLiteral("proxy_set"), QStringLiteral("proxy_clear"),
        QStringLiteral("hosts_get"), QStringLiteral("hosts_add"), QStringLiteral("hosts_remove"),
        QStringLiteral("reg_list"), QStringLiteral("lock_screen"), QStringLiteral("logoff"),
        QStringLiteral("sleep"), QStringLiteral("hibernate"), QStringLiteral("remote_message"),
    };
    if (sysadminTypes.contains(task.type)) {
        if (m_sysadminOutput) {
            const QString text = task.output;
            if (!text.isEmpty()) {
                m_sysadminOutput->appendPlainText(QStringLiteral("[%1] %2\n%3")
                                                     .arg(task.type, task.status, text));
            }
        }
        return;
    }
    if (task.type.startsWith(QLatin1String("persistence"))) {
        if (m_persistOutput && !task.output.isEmpty()) {
            m_persistOutput->appendPlainText(QStringLiteral("[%1] %2\n%3")
                                                 .arg(task.type, task.status, task.output));
        }
        return;
    }
    if (task.type.startsWith(QLatin1String("token_"))) {
        if (m_tokenOutput && !task.output.isEmpty()) {
            m_tokenOutput->appendPlainText(QStringLiteral("[%1] %2\n%3")
                                               .arg(task.type, task.status, task.output));
        }
        const QString statusLower = task.status.trimmed().toLower();
        const bool completed = (statusLower == QLatin1String("completed") ||
                                statusLower == QLatin1String("success") ||
                                statusLower == QLatin1String("succeeded"));
        if (completed &&
            (task.type == QLatin1String("token_steal") ||
             task.type == QLatin1String("token_make") ||
             task.type == QLatin1String("token_revert"))) {
            refreshTokens();
        }
    }
}

void BeaconManageWorkspace::onBeaconUpserted(const core::Beacon& beacon) {
    if (beacon.id != m_beacon.id) {
        return;
    }
    m_beacon = beacon;
    updateHeaderMeta();
}

QWidget* BeaconManageWorkspace::buildSysadminTab(QWidget* parent) {
    auto* tab = new QWidget(parent);
    tab->setObjectName(QStringLiteral("manageSysadminTab"));
    tab->setProperty("surface", QStringLiteral("canvas"));
    auto* tabLayout = new QVBoxLayout(tab);
    tabLayout->setContentsMargins(0, 10, 0, 0);
    tabLayout->setSpacing(0);

    auto* splitter = new QSplitter(Qt::Vertical, tab);
    splitter->setObjectName(QStringLiteral("manageSysadminSplitter"));
    splitter->setChildrenCollapsible(false);

    auto* scroll = new QScrollArea(splitter);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);

    auto* content = new QWidget(scroll);
    content->setProperty("surface", QStringLiteral("canvas"));
    auto* contentOuter = new QHBoxLayout(content);
    contentOuter->setContentsMargins(0, 0, 4, 8);
    contentOuter->setSpacing(0);

    auto* columnHost = new QWidget(content);
    columnHost->setMaximumWidth(920);
    auto* layout = new QVBoxLayout(columnHost);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(12);

    // Card 1: Service control (approval-gated server-side when enabled).
    QVBoxLayout* svcLayout = nullptr;
    QFrame* svcCard = makeSectionCard(tr("服务管理 (Service Control Manager / systemctl)"), columnHost, &svcLayout);
    auto* svcForm = makeAlignedForm(136);
    m_svcActionCombo = new QComboBox(svcCard);
    m_svcActionCombo->setObjectName(QStringLiteral("manageSysadminSvcActionCombo"));
    m_svcActionCombo->setFixedHeight(30);
    m_svcActionCombo->setMaximumWidth(200);
    m_svcActionCombo->addItems({QStringLiteral("start"), QStringLiteral("stop"), QStringLiteral("restart"),
                                QStringLiteral("pause"), QStringLiteral("resume"), QStringLiteral("config"),
                                QStringLiteral("delete")});
    addAlignedRow(svcForm, svcCard, tr("操作"), m_svcActionCombo);
    m_svcNameEdit = new QLineEdit(svcCard);
    m_svcNameEdit->setObjectName(QStringLiteral("manageSysadminSvcNameEdit"));
    m_svcNameEdit->setFixedHeight(30);
    m_svcNameEdit->setPlaceholderText(tr("服务名，如 Spooler / ssh.service"));
    addAlignedRow(svcForm, svcCard, tr("服务"), m_svcNameEdit);
    m_svcStartTypeCombo = new QComboBox(svcCard);
    m_svcStartTypeCombo->setObjectName(QStringLiteral("manageSysadminSvcStartTypeCombo"));
    m_svcStartTypeCombo->setFixedHeight(30);
    m_svcStartTypeCombo->setMaximumWidth(200);
    m_svcStartTypeCombo->addItems({QString(), QStringLiteral("auto"), QStringLiteral("demand"),
                                   QStringLiteral("disabled"), QStringLiteral("delayed")});
    addAlignedRow(svcForm, svcCard, tr("启动类型 (仅 config)"), m_svcStartTypeCombo);
    m_svcBinaryPathEdit = new QLineEdit(svcCard);
    m_svcBinaryPathEdit->setObjectName(QStringLiteral("manageSysadminSvcBinaryPathEdit"));
    m_svcBinaryPathEdit->setFixedHeight(30);
    m_svcBinaryPathEdit->setPlaceholderText(tr("绝对路径，可留空"));
    addAlignedRow(svcForm, svcCard, tr("二进制路径 (仅 config)"), m_svcBinaryPathEdit);
    svcLayout->addLayout(svcForm);
    auto* svcBtnRow = new QHBoxLayout();
    m_svcManageBtn = new QPushButton(tr("下发服务操作"), svcCard);
    m_svcManageBtn->setObjectName(QStringLiteral("manageSysadminSvcBtn"));
    m_svcManageBtn->setProperty("variant", QStringLiteral("primary"));
    m_svcManageBtn->setFixedHeight(30);
    connect(m_svcManageBtn, &QPushButton::clicked, this, [this]() {
        QJsonObject payload;
        payload.insert(QStringLiteral("action"), m_svcActionCombo->currentText());
        payload.insert(QStringLiteral("service"), m_svcNameEdit->text().trimmed());
        const QString st = m_svcStartTypeCombo->currentText();
        if (!st.isEmpty()) {
            payload.insert(QStringLiteral("start_type"), st);
        }
        const QString bin = m_svcBinaryPathEdit->text().trimmed();
        if (!bin.isEmpty()) {
            payload.insert(QStringLiteral("binary_path"), bin);
        }
        sendSysadminAction(QStringLiteral("/service_manage"), payload, tr("服务管理"));
    });
    svcBtnRow->addWidget(m_svcManageBtn);
    svcBtnRow->addStretch(1);
    svcLayout->addLayout(svcBtnRow);
    layout->addWidget(svcCard);

    // Card 2: WinINET system proxy.
    QVBoxLayout* proxyLayout = nullptr;
    QFrame* proxyCard = makeSectionCard(tr("系统代理 (WinINET)"), columnHost, &proxyLayout);
    auto* proxyForm = makeAlignedForm(136);
    m_proxyEnableCheck = new QCheckBox(tr("启用系统代理"), proxyCard);
    m_proxyEnableCheck->setObjectName(QStringLiteral("manageSysadminProxyEnableCheck"));
    m_proxyEnableCheck->setChecked(true);
    addAlignedRow(proxyForm, proxyCard, tr("状态"), m_proxyEnableCheck);
    m_proxyServerEdit = new QLineEdit(proxyCard);
    m_proxyServerEdit->setObjectName(QStringLiteral("manageSysadminProxyServerEdit"));
    m_proxyServerEdit->setFixedHeight(30);
    m_proxyServerEdit->setPlaceholderText(tr("host:port，如 10.0.0.5:8080"));
    addAlignedRow(proxyForm, proxyCard, tr("代理地址"), m_proxyServerEdit);
    m_proxyOverrideEdit = new QLineEdit(proxyCard);
    m_proxyOverrideEdit->setObjectName(QStringLiteral("manageSysadminProxyOverrideEdit"));
    m_proxyOverrideEdit->setFixedHeight(30);
    m_proxyOverrideEdit->setPlaceholderText(tr("可选绕过列表，如 <local>;*.corp.local"));
    addAlignedRow(proxyForm, proxyCard, tr("绕过"), m_proxyOverrideEdit);
    proxyLayout->addLayout(proxyForm);
    auto* proxyBtnRow = new QHBoxLayout();
    m_proxyApplyBtn = new QPushButton(tr("应用代理设置"), proxyCard);
    m_proxyApplyBtn->setObjectName(QStringLiteral("manageSysadminProxyBtn"));
    m_proxyApplyBtn->setFixedHeight(30);
    connect(m_proxyApplyBtn, &QPushButton::clicked, this, [this]() {
        QJsonObject payload;
        payload.insert(QStringLiteral("enable"), m_proxyEnableCheck->isChecked());
        if (m_proxyEnableCheck->isChecked()) {
            payload.insert(QStringLiteral("server"), m_proxyServerEdit->text().trimmed());
            payload.insert(QStringLiteral("override"), m_proxyOverrideEdit->text().trimmed());
        }
        sendSysadminAction(QStringLiteral("/proxy"), payload,
                           m_proxyEnableCheck->isChecked() ? tr("设置系统代理") : tr("清除系统代理"));
    });
    proxyBtnRow->addWidget(m_proxyApplyBtn);
    proxyBtnRow->addStretch(1);
    proxyLayout->addLayout(proxyBtnRow);
    layout->addWidget(proxyCard);

    // Card 3: Hosts file.
    QVBoxLayout* hostsLayout = nullptr;
    QFrame* hostsCard = makeSectionCard(tr("Hosts 文件"), columnHost, &hostsLayout);
    auto* hostsForm = makeAlignedForm(136);
    m_hostsOpCombo = new QComboBox(hostsCard);
    m_hostsOpCombo->setObjectName(QStringLiteral("manageSysadminHostsOpCombo"));
    m_hostsOpCombo->setFixedHeight(30);
    m_hostsOpCombo->setMaximumWidth(200);
    m_hostsOpCombo->addItems({QStringLiteral("get"), QStringLiteral("add"), QStringLiteral("remove")});
    addAlignedRow(hostsForm, hostsCard, tr("操作"), m_hostsOpCombo);
    m_hostsIpEdit = new QLineEdit(hostsCard);
    m_hostsIpEdit->setObjectName(QStringLiteral("manageSysadminHostsIpEdit"));
    m_hostsIpEdit->setFixedHeight(30);
    m_hostsIpEdit->setPlaceholderText(tr("IP 地址，如 10.0.0.9 (get 时忽略)"));
    addAlignedRow(hostsForm, hostsCard, tr("IP"), m_hostsIpEdit);
    m_hostsNameEdit = new QLineEdit(hostsCard);
    m_hostsNameEdit->setObjectName(QStringLiteral("manageSysadminHostsNameEdit"));
    m_hostsNameEdit->setFixedHeight(30);
    m_hostsNameEdit->setPlaceholderText(tr("主机名，如 files.corp.local"));
    addAlignedRow(hostsForm, hostsCard, tr("主机名"), m_hostsNameEdit);
    hostsLayout->addLayout(hostsForm);
    auto* hostsBtnRow = new QHBoxLayout();
    m_hostsApplyBtn = new QPushButton(tr("执行 Hosts 操作"), hostsCard);
    m_hostsApplyBtn->setObjectName(QStringLiteral("manageSysadminHostsBtn"));
    m_hostsApplyBtn->setFixedHeight(30);
    connect(m_hostsApplyBtn, &QPushButton::clicked, this, [this]() {
        QJsonObject payload;
        payload.insert(QStringLiteral("op"), m_hostsOpCombo->currentText());
        payload.insert(QStringLiteral("ip"), m_hostsIpEdit->text().trimmed());
        payload.insert(QStringLiteral("hostname"), m_hostsNameEdit->text().trimmed());
        sendSysadminAction(QStringLiteral("/hosts"), payload, tr("Hosts 操作"));
    });
    hostsBtnRow->addWidget(m_hostsApplyBtn);
    hostsBtnRow->addStretch(1);
    hostsLayout->addLayout(hostsBtnRow);
    layout->addWidget(hostsCard);

    // Card 4: Power / session.
    QVBoxLayout* powerLayout = nullptr;
    QFrame* powerCard = makeSectionCard(tr("电源与会话"), columnHost, &powerLayout);
    auto* powerRow = new QHBoxLayout();
    powerRow->setSpacing(8);
    m_lockScreenBtn = new QPushButton(tr("锁屏"), powerCard);
    m_lockScreenBtn->setObjectName(QStringLiteral("manageSysadminLockBtn"));
    m_lockScreenBtn->setFixedHeight(30);
    connect(m_lockScreenBtn, &QPushButton::clicked, this, [this]() {
        sendSysadminAction(QStringLiteral("/power"), QJsonObject{{QStringLiteral("action"), QStringLiteral("lock_screen")}}, tr("锁屏"));
    });
    powerRow->addWidget(m_lockScreenBtn);
    m_logoffBtn = new QPushButton(tr("注销"), powerCard);
    m_logoffBtn->setObjectName(QStringLiteral("manageSysadminLogoffBtn"));
    m_logoffBtn->setFixedHeight(30);
    connect(m_logoffBtn, &QPushButton::clicked, this, [this]() {
        sendSysadminAction(QStringLiteral("/power"), QJsonObject{{QStringLiteral("action"), QStringLiteral("logoff")}}, tr("注销"));
    });
    powerRow->addWidget(m_logoffBtn);
    m_sleepBtn = new QPushButton(tr("睡眠"), powerCard);
    m_sleepBtn->setObjectName(QStringLiteral("manageSysadminSleepBtn"));
    m_sleepBtn->setFixedHeight(30);
    connect(m_sleepBtn, &QPushButton::clicked, this, [this]() {
        sendSysadminAction(QStringLiteral("/power"), QJsonObject{{QStringLiteral("action"), QStringLiteral("sleep")}}, tr("睡眠"));
    });
    powerRow->addWidget(m_sleepBtn);
    m_hibernateBtn = new QPushButton(tr("休眠"), powerCard);
    m_hibernateBtn->setObjectName(QStringLiteral("manageSysadminHibernateBtn"));
    m_hibernateBtn->setFixedHeight(30);
    connect(m_hibernateBtn, &QPushButton::clicked, this, [this]() {
        sendSysadminAction(QStringLiteral("/power"), QJsonObject{{QStringLiteral("action"), QStringLiteral("hibernate")}}, tr("休眠"));
    });
    powerRow->addWidget(m_hibernateBtn);
    powerRow->addStretch(1);
    powerLayout->addLayout(powerRow);
    layout->addWidget(powerCard);

    // Card 5: Bounded registry listing (Windows only).
    QVBoxLayout* regLayout = nullptr;
    QFrame* regCard = makeSectionCard(tr("注册表浏览 (reg_list, 只读)"), columnHost, &regLayout);
    auto* regForm = makeAlignedForm(136);
    m_regListPathEdit = new QLineEdit(regCard);
    m_regListPathEdit->setObjectName(QStringLiteral("manageSysadminRegPathEdit"));
    m_regListPathEdit->setFixedHeight(30);
    m_regListPathEdit->setPlaceholderText(tr("HKLM\\Software\\Microsoft"));
    addAlignedRow(regForm, regCard, tr("路径"), m_regListPathEdit);
    m_regListDepthSpin = new QSpinBox(regCard);
    m_regListDepthSpin->setObjectName(QStringLiteral("manageSysadminRegDepthSpin"));
    m_regListDepthSpin->setRange(0, 3);
    m_regListDepthSpin->setValue(0);
    m_regListDepthSpin->setFixedHeight(30);
    m_regListDepthSpin->setMaximumWidth(140);
    addAlignedRow(regForm, regCard, tr("递归深度"), m_regListDepthSpin);
    regLayout->addLayout(regForm);
    auto* regRow = new QHBoxLayout();
    m_regListBtn = new QPushButton(tr("读取注册表项"), regCard);
    m_regListBtn->setObjectName(QStringLiteral("manageSysadminRegBtn"));
    m_regListBtn->setFixedHeight(30);
    connect(m_regListBtn, &QPushButton::clicked, this, [this]() {
        QJsonObject payload;
        payload.insert(QStringLiteral("path"), m_regListPathEdit->text().trimmed());
        payload.insert(QStringLiteral("depth"), m_regListDepthSpin->value());
        sendSysadminAction(QStringLiteral("/reg_list"), payload, tr("注册表浏览"));
    });
    regRow->addWidget(m_regListBtn);
    regRow->addStretch(1);
    regLayout->addLayout(regRow);
    layout->addWidget(regCard);

    // Card 6: One-way operator notice/message.
    QVBoxLayout* msgLayout = nullptr;
    QFrame* msgCard = makeSectionCard(tr("向目标发送消息 (remote_message)"), columnHost, &msgLayout);
    auto* msgForm = makeAlignedForm(136);
    m_remoteMsgTitleEdit = new QLineEdit(msgCard);
    m_remoteMsgTitleEdit->setObjectName(QStringLiteral("manageSysadminMsgTitleEdit"));
    m_remoteMsgTitleEdit->setFixedHeight(30);
    m_remoteMsgTitleEdit->setPlaceholderText(tr("可选标题 (最多 128 字节)"));
    addAlignedRow(msgForm, msgCard, tr("标题"), m_remoteMsgTitleEdit);
    m_remoteMsgEdit = new QPlainTextEdit(msgCard);
    m_remoteMsgEdit->setObjectName(QStringLiteral("manageSysadminMsgEdit"));
    m_remoteMsgEdit->setPlaceholderText(tr("消息正文 (最多 1024 字节)"));
    m_remoteMsgEdit->setFixedHeight(68);
    addAlignedRow(msgForm, msgCard, tr("正文"), m_remoteMsgEdit);
    msgLayout->addLayout(msgForm);
    auto* msgRow = new QHBoxLayout();
    m_remoteMsgSendBtn = new QPushButton(tr("发送通知"), msgCard);
    m_remoteMsgSendBtn->setObjectName(QStringLiteral("manageSysadminMsgBtn"));
    m_remoteMsgSendBtn->setFixedHeight(30);
    connect(m_remoteMsgSendBtn, &QPushButton::clicked, this, [this]() {
        QJsonObject payload;
        payload.insert(QStringLiteral("text"), m_remoteMsgEdit->toPlainText().trimmed());
        payload.insert(QStringLiteral("title"), m_remoteMsgTitleEdit->text().trimmed());
        sendSysadminAction(QStringLiteral("/remote_message"), payload, tr("发送通知"));
    });
    msgRow->addWidget(m_remoteMsgSendBtn);
    msgRow->addStretch(1);
    msgLayout->addLayout(msgRow);
    layout->addWidget(msgCard);

    layout->addStretch(1);
    contentOuter->addWidget(columnHost, 1);
    contentOuter->addStretch(0);
    scroll->setWidget(content);
    splitter->addWidget(scroll);

    // Output area: pinned below the scrollable cards via a vertical splitter.
    m_sysadminOutput = new QPlainTextEdit(splitter);
    m_sysadminOutput->setObjectName(QStringLiteral("manageSysadminOutput"));
    m_sysadminOutput->setReadOnly(true);
    m_sysadminOutput->setMaximumBlockCount(2000);
    m_sysadminOutput->setMinimumHeight(80);
    m_sysadminOutput->setFont(theme::Tokens::monoFont(8.5));
    m_sysadminOutput->setPlaceholderText(tr("系统管理任务输出将显示在此处..."));
    splitter->addWidget(m_sysadminOutput);

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes({340, 110});
    tabLayout->addWidget(splitter, 1);
    return tab;
}

void BeaconManageWorkspace::sendSysadminAction(const QString& path, const QJsonObject& payload, const QString& label) {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();
    if (m_sysadminOutput) {
        m_sysadminOutput->appendPlainText(tr("[下发] %1: %2").arg(label, QString::fromUtf8(QJsonDocument(payload).toJson(QJsonDocument::Compact))));
    }
    QPointer<BeaconManageWorkspace> self(this);
    m_api->postJson(agentPath(path), payload,
                    [self, label](const QByteArray& body, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("%1 失败: %2").arg(label, formatHttpError(status, err)));
                            return;
                        }
                        const QJsonObject data = unwrapDataObject(body);
                        const qint64 taskId = data.value(QStringLiteral("task_id")).toInteger(-1);
                        if (self->m_sysadminOutput) {
                            self->m_sysadminOutput->appendPlainText(
                                taskId >= 0 ? tr("[已排队] %1 (task #%2)").arg(label).arg(taskId)
                                            : tr("[已排队] %1").arg(label));
                        }
                        self->setStatusNotice(tr("已下发: %1").arg(label));
                    });
}

void BeaconManageWorkspace::showErrorBanner(const QString& message) {
    if (m_errorLabel && m_errorBanner) {
        m_errorLabel->setText(message);
        m_errorBanner->show();
    }
}

void BeaconManageWorkspace::clearErrorBanner() {
    if (m_errorBanner) {
        m_errorBanner->hide();
    }
    if (m_errorLabel) {
        m_errorLabel->clear();
    }
}

void BeaconManageWorkspace::setStatusNotice(const QString& message) {
    if (m_statusLabel) {
        m_statusLabel->setText(message);
    }
}

} // namespace zshell::ui
