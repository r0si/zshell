#include "ui/views/ops_loot_view.h"

#include "core/app_state.h"
#include "net/transport_iface.h"
#include "ui/theme/page_header.h"
#include "ui/theme/pill_delegate.h"
#include "ui/theme/style_property.h"
#include "ui/theme/svg_icon_provider.h"
#include "ui/theme/theme_tokens.h"

#include <QAbstractItemView>
#include <QButtonGroup>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QGuiApplication>
#include <QSignalBlocker>
#include <QSplitter>
#include <QStackedWidget>
#include <QStandardItem>
#include <QStandardItemModel>
#include <QTableView>
#include <QGridLayout>
#include <QToolButton>
#include <QUrl>
#include <QUrlQuery>
#include <QVBoxLayout>

namespace zshell::ui {
namespace {

constexpr int kPillKindRole = Qt::UserRole + 1;
constexpr int kRecordIdRole = Qt::UserRole + 2;
constexpr int kSecretRawRole = Qt::UserRole + 3;

QJsonObject unwrapObj(const QByteArray& body, bool* ok = nullptr) {
    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (ok) *ok = false;
        return {};
    }
    if (ok) *ok = true;
    const QJsonObject root = doc.object();
    const QJsonValue data = root.value(QStringLiteral("data"));
    return data.isObject() ? data.toObject() : root;
}

QString jsonId(const QJsonValue& val) {
    if (val.isString()) return val.toString();
    if (val.isDouble()) return QString::number(val.toInteger());
    return {};
}

// Delivery landing URLs are handed to the QR encoder server-side; mirror its
// client-side contract (http/https absolute, single line, <=271 bytes) so an
// obviously bad link is refused locally without a request.
bool deliveryLandingUrlOk(const QString& url) {
    const QByteArray raw = url.toUtf8();
    if (raw.isEmpty() || raw.size() > 271) return false;
    for (QChar ch : url) {
        if (ch.unicode() <= 0x20 || ch.unicode() == 0x7f) return false;
    }
    const QUrl parsed(url, QUrl::StrictMode);
    if (!parsed.isValid() || parsed.host().isEmpty()) return false;
    const QString scheme = parsed.scheme().toLower();
    return scheme == QLatin1String("http") || scheme == QLatin1String("https");
}

} // namespace

OpsLootView::OpsLootView(core::AppState* state,
                         net::TransportIface* api,
                         QWidget* parent)
    : QWidget(parent),
      m_state(state),
      m_api(api) {
    setProperty("surface", QStringLiteral("canvas"));
    setupUi();
}

void OpsLootView::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(16, 14, 16, 14);
    root->setSpacing(10);

    m_header = new PageHeader(QString(), QString(), QString(), this);
    root->addWidget(m_header);

    m_errorBanner = new QFrame(this);
    m_errorBanner->setObjectName(QStringLiteral("opsErrorBanner"));
    m_errorBanner->setProperty("role", QStringLiteral("errorBanner"));
    auto* errLayout = new QHBoxLayout(m_errorBanner);
    errLayout->setContentsMargins(12, 8, 10, 8);
    errLayout->setSpacing(8);
    m_errorLabel = new QLabel(m_errorBanner);
    m_errorLabel->setObjectName(QStringLiteral("opsErrorLabel"));
    m_errorLabel->setProperty("role", QStringLiteral("error"));
    m_errorLabel->setWordWrap(true);
    errLayout->addWidget(m_errorLabel, 1);
    auto* errClose = new QToolButton(m_errorBanner);
    errClose->setText(tr("关闭"));
    errClose->setProperty("role", QStringLiteral("errorLink"));
    connect(errClose, &QToolButton::clicked, this, &OpsLootView::clearErrorBanner);
    errLayout->addWidget(errClose);
    m_errorBanner->hide();
    root->addWidget(m_errorBanner);

    m_pages = new QStackedWidget(this);
    m_pages->setObjectName(QStringLiteral("opsPages"));
    m_pages->addWidget(createCredentialsPage());
    m_pages->addWidget(createLootPage());
    m_pages->addWidget(createBofPage());
    m_pages->addWidget(createPivotingPage());
    m_pages->addWidget(createOpsecPage());
    root->addWidget(m_pages, 1);
    setActiveSection(Section::Credentials);
}

void OpsLootView::setActiveSection(Section section) {
    const int idx = static_cast<int>(section);
    if (!m_pages || idx < 0 || idx >= m_pages->count()) {
        return;
    }
    m_activeSection = section;
    m_pages->setCurrentIndex(idx);
    switch (section) {
    case Section::Credentials:
        m_header->setTexts(QStringLiteral("POST-EXPLOITATION · CREDENTIALS"),
                           tr("凭据库"),
                           tr("收集、确认并管理从各 Beacon 回传的登录凭据"));
        break;
    case Section::Loot:
        m_header->setTexts(QStringLiteral("POST-EXPLOITATION · LOOT"),
                           tr("战果与截屏"),
                           tr("汇总屏幕截图、键盘记录、文件下载与传输等战果"));
        break;
    case Section::Bof:
        m_header->setTexts(QStringLiteral("POST-EXPLOITATION · BOF"),
                           tr("BOF 模块"),
                           tr("上传、在 Beacon 上执行 Beacon Object File 并查看结果"));
        break;
    case Section::Pivoting:
        m_header->setTexts(QStringLiteral("POST-EXPLOITATION · PIVOTING"),
                           tr("代理与转发"),
                           tr("管理 SOCKS5 代理会话与反向端口转发隧道"));
        break;
    case Section::Opsec:
        m_header->setTexts(QStringLiteral("POST-EXPLOITATION · OPSEC"),
                           tr("OPSEC 检查"),
                           tr("按规则执行行动前风险预检并查看当前规则库"));
        break;
    }
    clearErrorBanner();
}

QWidget* OpsLootView::createCredentialsPage() {
    auto* page = new QWidget(this);
    page->setObjectName(QStringLiteral("opsCredentialsPage"));
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 6, 0, 0);
    layout->setSpacing(10);

    auto* barCard = new QFrame(page);
    barCard->setProperty("panel", QStringLiteral("surface"));
    auto* bar = new QHBoxLayout(barCard);
    bar->setContentsMargins(12, 8, 12, 8);
    bar->setSpacing(8);
    auto* addBtn = new QPushButton(tr("新增凭据"), barCard);
    addBtn->setProperty("variant", QStringLiteral("primary"));
    addBtn->setIcon(theme::svgIcon(QStringLiteral("plus"), QColor(QStringLiteral("#FFFFFF")), 14));
    addBtn->setIconSize(QSize(14, 14));
    connect(addBtn, &QPushButton::clicked, this, &OpsLootView::onAddCredentialClicked);
    bar->addWidget(addBtn);

    auto* confirmBtn = new QPushButton(tr("切换确认状态"), barCard);
    connect(confirmBtn, &QPushButton::clicked, this, &OpsLootView::onConfirmCredentialClicked);
    bar->addWidget(confirmBtn);

    auto* delBtn = new QPushButton(tr("删除"), barCard);
    delBtn->setProperty("variant", QStringLiteral("danger"));
    connect(delBtn, &QPushButton::clicked, this, &OpsLootView::onDeleteCredentialClicked);
    bar->addWidget(delBtn);

    auto* showCheck = new QCheckBox(tr("显示明文/Hash"), barCard);
    connect(showCheck, &QCheckBox::toggled, this, &OpsLootView::onToggleSecretVisibility);
    bar->addWidget(showCheck);

    bar->addStretch(1);
    auto* refreshBtn = new QPushButton(tr("刷新"), barCard);
    refreshBtn->setIcon(theme::svgIcon(QStringLiteral("refresh"), theme::Tokens::textSecondary, 14));
    refreshBtn->setIconSize(QSize(14, 14));
    connect(refreshBtn, &QPushButton::clicked, this, &OpsLootView::refreshCredentials);
    bar->addWidget(refreshBtn);
    layout->addWidget(barCard);

    m_credsModel = new QStandardItemModel(0, 7, page);
    m_credsModel->setHorizontalHeaderLabels({
        tr("ID"), tr("域 / 主机"), tr("用户名"), tr("类型"), tr("凭据内容"), tr("来源"), tr("状态")
    });

    m_credsTable = new QTableView(page);
    m_credsTable->setModel(m_credsModel);
    m_credsTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_credsTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_credsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_credsTable->setAlternatingRowColors(true);
    m_credsTable->setShowGrid(false);
    m_credsTable->verticalHeader()->setVisible(false);
    m_credsTable->verticalHeader()->setDefaultSectionSize(32);
    m_credsTable->horizontalHeader()->setStretchLastSection(true);
    m_credsTable->setColumnWidth(0, 60);
    m_credsTable->setColumnWidth(1, 160);
    m_credsTable->setColumnWidth(2, 140);
    m_credsTable->setColumnWidth(3, 100);
    m_credsTable->setColumnWidth(4, 240);
    m_credsTable->setColumnWidth(5, 140);
    m_credsTable->setItemDelegateForColumn(6, new theme::PillDelegate(m_credsTable));
    layout->addWidget(m_credsTable, 1);
    return page;
}

QWidget* OpsLootView::createLootPage() {
    auto* page = new QWidget(this);
    page->setObjectName(QStringLiteral("opsLootPage"));
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 6, 0, 0);
    layout->setSpacing(10);

    auto* barCard = new QFrame(page);
    barCard->setProperty("panel", QStringLiteral("surface"));
    auto* bar = new QHBoxLayout(barCard);
    bar->setContentsMargins(12, 8, 12, 8);
    bar->setSpacing(8);
    auto* delBtn = new QPushButton(tr("批量删除选中"), barCard);
    delBtn->setProperty("variant", QStringLiteral("danger"));
    connect(delBtn, &QPushButton::clicked, this, &OpsLootView::onLootBulkDeleteClicked);
    bar->addWidget(delBtn);
    bar->addStretch(1);
    auto* refreshBtn = new QPushButton(tr("刷新战果"), barCard);
    refreshBtn->setIcon(theme::svgIcon(QStringLiteral("refresh"), theme::Tokens::textSecondary, 14));
    refreshBtn->setIconSize(QSize(14, 14));
    connect(refreshBtn, &QPushButton::clicked, this, &OpsLootView::refreshLoot);
    bar->addWidget(refreshBtn);
    layout->addWidget(barCard);

    auto* lootSplitter = new QSplitter(Qt::Vertical, page);
    lootSplitter->setObjectName(QStringLiteral("opsLootSplitter"));
    lootSplitter->setChildrenCollapsible(false);

    m_lootModel = new QStandardItemModel(0, 5, lootSplitter);
    m_lootModel->setHorizontalHeaderLabels({
        tr("类型"), tr("Beacon"), tr("名称 / 命令"), tr("大小 / 摘要"), tr("时间")
    });

    m_lootTable = new QTableView(lootSplitter);
    m_lootTable->setModel(m_lootModel);
    m_lootTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_lootTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_lootTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_lootTable->setAlternatingRowColors(true);
    m_lootTable->setShowGrid(false);
    m_lootTable->verticalHeader()->setVisible(false);
    m_lootTable->verticalHeader()->setDefaultSectionSize(32);
    m_lootTable->horizontalHeader()->setStretchLastSection(true);
    m_lootTable->setMinimumHeight(140);
    m_lootTable->setColumnWidth(0, 100);
    m_lootTable->setColumnWidth(1, 160);
    m_lootTable->setColumnWidth(2, 300);
    m_lootTable->setColumnWidth(3, 160);
    lootSplitter->addWidget(m_lootTable);

    // Lower segmented drawer keeps both stored agent uploads and P5 delivery
    // instrumentation wide and resizable without crushing the primary loot table,
    // while keeping OpsLootView free of nested QTabWidgets.
    auto* subDrawer = new QWidget(lootSplitter);
    subDrawer->setObjectName(QStringLiteral("opsLootDrawer"));
    auto* subDrawerLayout = new QVBoxLayout(subDrawer);
    subDrawerLayout->setContentsMargins(0, 6, 0, 0);
    subDrawerLayout->setSpacing(8);

    auto* subHeader = new QHBoxLayout();
    subHeader->setContentsMargins(0, 0, 0, 0);
    subHeader->setSpacing(8);

    auto* segHost = new QFrame(subDrawer);
    segHost->setProperty("role", QStringLiteral("segmented"));
    auto* segLayout = new QHBoxLayout(segHost);
    segLayout->setContentsMargins(2, 2, 2, 2);
    segLayout->setSpacing(2);

    auto* subGroup = new QButtonGroup(subDrawer);
    subGroup->setExclusive(true);

    auto* uploadsTabBtn = new QToolButton(segHost);
    uploadsTabBtn->setObjectName(QStringLiteral("opsLootUploadsTabBtn"));
    uploadsTabBtn->setProperty("segment", true);
    uploadsTabBtn->setText(tr("已回传文件"));
    uploadsTabBtn->setCheckable(true);
    uploadsTabBtn->setChecked(true);
    uploadsTabBtn->setFixedHeight(24);

    auto* deliveryTabBtn = new QToolButton(segHost);
    deliveryTabBtn->setObjectName(QStringLiteral("opsLootDeliveryTabBtn"));
    deliveryTabBtn->setProperty("segment", true);
    deliveryTabBtn->setText(tr("投递事件"));
    deliveryTabBtn->setCheckable(true);
    deliveryTabBtn->setFixedHeight(24);

    subGroup->addButton(uploadsTabBtn, 0);
    subGroup->addButton(deliveryTabBtn, 1);
    segLayout->addWidget(uploadsTabBtn);
    segLayout->addWidget(deliveryTabBtn);
    subHeader->addWidget(segHost);
    subHeader->addStretch(1);
    subDrawerLayout->addLayout(subHeader);

    auto* subStack = new QStackedWidget(subDrawer);
    subStack->setObjectName(QStringLiteral("opsLootSubStack"));
    connect(subGroup, &QButtonGroup::idClicked, subStack, &QStackedWidget::setCurrentIndex);

    // Stored agent uploads: files the implant pushed into the uploads store
    // (telegram_pack auto-exfil archives). Per-agent list, save and delete via
    // GET /agents/:id/uploads[/:filename] and POST /loot/bulk-delete.
    m_uploadsCard = new QFrame(subStack);
    m_uploadsCard->setObjectName(QStringLiteral("opsUploadsCard"));
    m_uploadsCard->setProperty("panel", QStringLiteral("surface"));
    auto* uploadsLayout = new QVBoxLayout(m_uploadsCard);
    uploadsLayout->setContentsMargins(12, 10, 12, 10);
    uploadsLayout->setSpacing(8);

    auto* uploadsBar = new QHBoxLayout();
    uploadsBar->setSpacing(8);
    auto* uploadsTitle = new QLabel(tr("目标 Beacon:"), m_uploadsCard);
    uploadsTitle->setProperty("role", QStringLiteral("secondary"));
    uploadsBar->addWidget(uploadsTitle);
    m_uploadsAgentCombo = new QComboBox(m_uploadsCard);
    m_uploadsAgentCombo->setObjectName(QStringLiteral("opsUploadsAgentCombo"));
    m_uploadsAgentCombo->setMinimumWidth(180);
    m_uploadsAgentCombo->setMaximumWidth(320);
    connect(m_uploadsAgentCombo, QOverload<int>::of(&QComboBox::currentIndexChanged),
            this, &OpsLootView::onUploadsAgentChanged);
    uploadsBar->addWidget(m_uploadsAgentCombo);
    uploadsBar->addStretch(1);

    auto* saveUploadBtn = new QPushButton(tr("保存选中"), m_uploadsCard);
    saveUploadBtn->setObjectName(QStringLiteral("opsUploadsSaveBtn"));
    connect(saveUploadBtn, &QPushButton::clicked, this, &OpsLootView::onSaveUploadClicked);
    uploadsBar->addWidget(saveUploadBtn);

    auto* deleteUploadBtn = new QPushButton(tr("删除选中"), m_uploadsCard);
    deleteUploadBtn->setObjectName(QStringLiteral("opsUploadsDeleteBtn"));
    deleteUploadBtn->setProperty("variant", QStringLiteral("danger"));
    connect(deleteUploadBtn, &QPushButton::clicked, this, &OpsLootView::onDeleteUploadClicked);
    uploadsBar->addWidget(deleteUploadBtn);

    auto* refreshUploadsBtn = new QPushButton(tr("刷新回传"), m_uploadsCard);
    refreshUploadsBtn->setObjectName(QStringLiteral("opsUploadsRefreshBtn"));
    connect(refreshUploadsBtn, &QPushButton::clicked, this, [this]() {
        if (m_uploadsAgentCombo) onUploadsAgentChanged(m_uploadsAgentCombo->currentIndex());
    });
    uploadsBar->addWidget(refreshUploadsBtn);
    uploadsLayout->addLayout(uploadsBar);

    m_uploadsStatus = new QLabel(tr("尚未加载已回传文件"), m_uploadsCard);
    m_uploadsStatus->setObjectName(QStringLiteral("opsUploadsStatus"));
    m_uploadsStatus->setProperty("role", QStringLiteral("secondary"));
    m_uploadsStatus->setWordWrap(true);
    uploadsLayout->addWidget(m_uploadsStatus);

    m_uploadsModel = new QStandardItemModel(0, 3, m_uploadsCard);
    m_uploadsModel->setHorizontalHeaderLabels({tr("文件名"), tr("大小"), tr("时间")});
    m_uploadsTable = new QTableView(m_uploadsCard);
    m_uploadsTable->setObjectName(QStringLiteral("opsUploadsTable"));
    m_uploadsTable->setModel(m_uploadsModel);
    m_uploadsTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_uploadsTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_uploadsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_uploadsTable->setAlternatingRowColors(true);
    m_uploadsTable->setShowGrid(false);
    m_uploadsTable->verticalHeader()->setVisible(false);
    m_uploadsTable->verticalHeader()->setDefaultSectionSize(28);
    m_uploadsTable->horizontalHeader()->setStretchLastSection(true);
    m_uploadsTable->setColumnWidth(0, 260);
    m_uploadsTable->setColumnWidth(1, 110);
    m_uploadsTable->setMinimumHeight(96);
    uploadsLayout->addWidget(m_uploadsTable, 1);
    subStack->addWidget(m_uploadsCard);

    // Delivery instrumentation (P5 §7.2): recent landing-page opens and
    // payload downloads recorded in memory by the server, plus clipboard
    // actions for the landing link and its QR SVG.
    auto* deliveryCard = new QFrame(subStack);
    deliveryCard->setObjectName(QStringLiteral("opsDeliveryCard"));
    deliveryCard->setProperty("panel", QStringLiteral("surface"));
    auto* deliveryLayout = new QVBoxLayout(deliveryCard);
    deliveryLayout->setContentsMargins(12, 10, 12, 10);
    deliveryLayout->setSpacing(8);

    auto* landingRow = new QHBoxLayout();
    landingRow->setSpacing(8);
    m_landingEdit = new QLineEdit(deliveryCard);
    m_landingEdit->setObjectName(QStringLiteral("opsDeliveryLandingEdit"));
    m_landingEdit->setPlaceholderText(tr("落地页 URL（http/https，≤271 字节，如 https://example.com/landing）"));
    landingRow->addWidget(m_landingEdit, 1);
    auto* copyLinkBtn = new QPushButton(tr("复制落地页链接"), deliveryCard);
    copyLinkBtn->setObjectName(QStringLiteral("opsDeliveryCopyLinkBtn"));
    connect(copyLinkBtn, &QPushButton::clicked, this, &OpsLootView::copyLandingLink);
    landingRow->addWidget(copyLinkBtn);
    auto* copyQrBtn = new QPushButton(tr("复制二维码 SVG"), deliveryCard);
    copyQrBtn->setObjectName(QStringLiteral("opsDeliveryCopyQrBtn"));
    connect(copyQrBtn, &QPushButton::clicked, this, &OpsLootView::copyLandingQR);
    landingRow->addWidget(copyQrBtn);
    auto* deliveryRefreshBtn = new QPushButton(tr("刷新投递事件"), deliveryCard);
    deliveryRefreshBtn->setObjectName(QStringLiteral("opsDeliveryRefreshBtn"));
    connect(deliveryRefreshBtn, &QPushButton::clicked, this, &OpsLootView::refreshDeliveryEvents);
    landingRow->addWidget(deliveryRefreshBtn);
    deliveryLayout->addLayout(landingRow);

    m_deliveryStatus = new QLabel(tr("尚未刷新投递事件"), deliveryCard);
    m_deliveryStatus->setObjectName(QStringLiteral("opsDeliveryStatus"));
    m_deliveryStatus->setProperty("role", QStringLiteral("secondary"));
    m_deliveryStatus->setWordWrap(true);
    deliveryLayout->addWidget(m_deliveryStatus);

    m_deliveryModel = new QStandardItemModel(0, 5, deliveryCard);
    m_deliveryModel->setHorizontalHeaderLabels({
        tr("类型"), tr("来源"), tr("载荷 ID"), tr("文件 / 地址"), tr("时间")
    });
    m_deliveryTable = new QTableView(deliveryCard);
    m_deliveryTable->setObjectName(QStringLiteral("opsDeliveryTable"));
    m_deliveryTable->setModel(m_deliveryModel);
    m_deliveryTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_deliveryTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_deliveryTable->setAlternatingRowColors(true);
    m_deliveryTable->setShowGrid(false);
    m_deliveryTable->verticalHeader()->setVisible(false);
    m_deliveryTable->verticalHeader()->setDefaultSectionSize(28);
    m_deliveryTable->horizontalHeader()->setStretchLastSection(true);
    m_deliveryTable->setColumnWidth(0, 90);
    m_deliveryTable->setColumnWidth(1, 110);
    m_deliveryTable->setColumnWidth(2, 180);
    m_deliveryTable->setColumnWidth(3, 220);
    m_deliveryTable->setMinimumHeight(96);
    deliveryLayout->addWidget(m_deliveryTable, 1);
    subStack->addWidget(deliveryCard);

    subDrawerLayout->addWidget(subStack, 1);
    lootSplitter->addWidget(subDrawer);
    lootSplitter->setStretchFactor(0, 3);
    lootSplitter->setStretchFactor(1, 2);
    lootSplitter->setSizes({340, 240});
    layout->addWidget(lootSplitter, 1);
    return page;
}

QWidget* OpsLootView::createBofPage() {
    auto* page = new QWidget(this);
    page->setObjectName(QStringLiteral("opsBofPage"));
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 6, 0, 0);
    layout->setSpacing(10);

    auto* barCard = new QFrame(page);
    barCard->setProperty("panel", QStringLiteral("surface"));
    auto* bar = new QHBoxLayout(barCard);
    bar->setContentsMargins(12, 8, 12, 8);
    bar->setSpacing(8);
    auto* runBtn = new QPushButton(tr("在 Beacon 上执行"), barCard);
    runBtn->setProperty("variant", QStringLiteral("primary"));
    connect(runBtn, &QPushButton::clicked, this, &OpsLootView::onRunBofClicked);
    bar->addWidget(runBtn);

    auto* delBtn = new QPushButton(tr("删除 BOF"), barCard);
    delBtn->setObjectName(QStringLiteral("opsBofDeleteBtn"));
    delBtn->setProperty("variant", QStringLiteral("danger"));
    connect(delBtn, &QPushButton::clicked, this, &OpsLootView::onDeleteBofClicked);
    bar->addWidget(delBtn);

    bar->addStretch(1);
    auto* refreshBtn = new QPushButton(tr("刷新 BOF"), barCard);
    refreshBtn->setIcon(theme::svgIcon(QStringLiteral("refresh"), theme::Tokens::textSecondary, 14));
    refreshBtn->setIconSize(QSize(14, 14));
    connect(refreshBtn, &QPushButton::clicked, this, &OpsLootView::refreshBofs);
    bar->addWidget(refreshBtn);
    layout->addWidget(barCard);

    auto* splitter = new QSplitter(Qt::Vertical, page);
    splitter->setChildrenCollapsible(false);

    m_bofModel = new QStandardItemModel(0, 5, splitter);
    m_bofModel->setHorizontalHeaderLabels({
        tr("ID"), tr("名称"), tr("大小"), tr("描述"), tr("创建时间")
    });

    m_bofTable = new QTableView(splitter);
    m_bofTable->setObjectName(QStringLiteral("opsBofTable"));
    m_bofTable->setModel(m_bofModel);
    m_bofTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_bofTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_bofTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_bofTable->setAlternatingRowColors(true);
    m_bofTable->setShowGrid(false);
    m_bofTable->verticalHeader()->setVisible(false);
    m_bofTable->verticalHeader()->setDefaultSectionSize(32);
    m_bofTable->horizontalHeader()->setStretchLastSection(true);
    m_bofTable->setColumnWidth(0, 64);
    m_bofTable->setColumnWidth(1, 180);
    m_bofTable->setColumnWidth(2, 90);
    m_bofTable->setColumnWidth(3, 280);

    m_bofResultsView = new QPlainTextEdit(splitter);
    m_bofResultsView->setReadOnly(true);
    m_bofResultsView->setMaximumBlockCount(5000);
    m_bofResultsView->setFont(theme::Tokens::monoFont(9.0));
    m_bofResultsView->setPlaceholderText(tr("BOF 最近执行结果将显示在此..."));

    splitter->addWidget(m_bofTable);
    splitter->addWidget(m_bofResultsView);
    splitter->setStretchFactor(0, 2);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes({320, 180});
    layout->addWidget(splitter, 1);
    return page;
}

QWidget* OpsLootView::createPivotingPage() {
    auto* page = new QWidget(this);
    page->setObjectName(QStringLiteral("opsPivotingPage"));
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 6, 0, 0);
    layout->setSpacing(10);

    auto* barCard = new QFrame(page);
    barCard->setProperty("panel", QStringLiteral("surface"));
    auto* bar = new QHBoxLayout(barCard);
    bar->setContentsMargins(12, 8, 12, 8);
    bar->setSpacing(8);
    auto* descLbl = new QLabel(tr("SOCKS5 代理与反向端口转发会话"), barCard);
    descLbl->setProperty("role", QStringLiteral("secondary"));
    bar->addWidget(descLbl);
    bar->addStretch(1);
    auto* refreshBtn = new QPushButton(tr("刷新隧道状态"), barCard);
    refreshBtn->setIcon(theme::svgIcon(QStringLiteral("refresh"), theme::Tokens::textSecondary, 14));
    refreshBtn->setIconSize(QSize(14, 14));
    connect(refreshBtn, &QPushButton::clicked, this, &OpsLootView::refreshPivoting);
    bar->addWidget(refreshBtn);
    layout->addWidget(barCard);

    auto* splitter = new QSplitter(Qt::Vertical, page);
    splitter->setChildrenCollapsible(false);

    auto* socksCard = new QFrame(splitter);
    socksCard->setProperty("panel", QStringLiteral("surface"));
    auto* socksLayout = new QVBoxLayout(socksCard);
    socksLayout->setContentsMargins(12, 10, 12, 10);
    socksLayout->setSpacing(6);
    auto* socksTitle = new QLabel(tr("SOCKS5 代理会话"), socksCard);
    socksTitle->setProperty("role", QStringLiteral("sectionTitle"));
    socksLayout->addWidget(socksTitle);

    m_socksModel = new QStandardItemModel(0, 5, socksCard);
    m_socksModel->setHorizontalHeaderLabels({
        tr("ID"), tr("Beacon"), tr("监听地址"), tr("活跃连接"), tr("状态")
    });
    m_socksTable = new QTableView(socksCard);
    m_socksTable->setProperty("embedded", true);
    m_socksTable->setModel(m_socksModel);
    m_socksTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_socksTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_socksTable->setAlternatingRowColors(true);
    m_socksTable->setShowGrid(false);
    m_socksTable->verticalHeader()->setVisible(false);
    m_socksTable->verticalHeader()->setDefaultSectionSize(30);
    m_socksTable->horizontalHeader()->setStretchLastSection(true);
    m_socksTable->setColumnWidth(0, 72);
    m_socksTable->setColumnWidth(1, 160);
    m_socksTable->setColumnWidth(2, 180);
    m_socksTable->setColumnWidth(3, 100);
    m_socksTable->setItemDelegateForColumn(4, new theme::PillDelegate(m_socksTable));
    socksLayout->addWidget(m_socksTable, 1);

    auto* rpfCard = new QFrame(splitter);
    rpfCard->setProperty("panel", QStringLiteral("surface"));
    auto* rpfLayout = new QVBoxLayout(rpfCard);
    rpfLayout->setContentsMargins(12, 10, 12, 10);
    rpfLayout->setSpacing(6);
    auto* rpfTitle = new QLabel(tr("反向端口转发 (rportfwd)"), rpfCard);
    rpfTitle->setProperty("role", QStringLiteral("sectionTitle"));
    rpfLayout->addWidget(rpfTitle);

    m_rportfwdModel = new QStandardItemModel(0, 4, rpfCard);
    m_rportfwdModel->setHorizontalHeaderLabels({
        tr("Beacon"), tr("本地端口"), tr("转发目标"), tr("状态")
    });
    m_rportfwdTable = new QTableView(rpfCard);
    m_rportfwdTable->setProperty("embedded", true);
    m_rportfwdTable->setModel(m_rportfwdModel);
    m_rportfwdTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_rportfwdTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_rportfwdTable->setAlternatingRowColors(true);
    m_rportfwdTable->setShowGrid(false);
    m_rportfwdTable->verticalHeader()->setVisible(false);
    m_rportfwdTable->verticalHeader()->setDefaultSectionSize(30);
    m_rportfwdTable->horizontalHeader()->setStretchLastSection(true);
    m_rportfwdTable->setColumnWidth(0, 160);
    m_rportfwdTable->setColumnWidth(1, 120);
    m_rportfwdTable->setColumnWidth(2, 240);
    m_rportfwdTable->setItemDelegateForColumn(3, new theme::PillDelegate(m_rportfwdTable));
    rpfLayout->addWidget(m_rportfwdTable, 1);

    splitter->addWidget(socksCard);
    splitter->addWidget(rpfCard);
    splitter->setStretchFactor(0, 1);
    splitter->setStretchFactor(1, 1);
    splitter->setSizes({260, 260});
    layout->addWidget(splitter, 1);
    return page;
}

QWidget* OpsLootView::createOpsecPage() {
    auto* page = new QWidget(this);
    page->setObjectName(QStringLiteral("opsOpsecPage"));
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 6, 0, 0);
    layout->setSpacing(10);

    auto* checkCard = new QFrame(page);
    checkCard->setProperty("panel", QStringLiteral("surface"));
    auto* cardLayout = new QVBoxLayout(checkCard);
    cardLayout->setContentsMargins(14, 12, 14, 12);
    cardLayout->setSpacing(10);

    // 2x2 responsive grid prevents horizontal squashing at 960px window width.
    auto* inputsGrid = new QGridLayout();
    inputsGrid->setContentsMargins(0, 0, 0, 0);
    inputsGrid->setHorizontalSpacing(10);
    inputsGrid->setVerticalSpacing(8);

    auto addLabeledField = [checkCard, inputsGrid](int row, int colBase, const QString& label, QWidget* field) {
        auto* lbl = new QLabel(label, checkCard);
        lbl->setProperty("role", QStringLiteral("secondary"));
        inputsGrid->addWidget(lbl, row, colBase);
        inputsGrid->addWidget(field, row, colBase + 1);
    };

    m_opsecAgentEdit = new QLineEdit(checkCard);
    m_opsecAgentEdit->setPlaceholderText(tr("Beacon ID (可选)"));
    addLabeledField(0, 0, tr("Beacon"), m_opsecAgentEdit);

    m_opsecTaskTypeEdit = new QLineEdit(checkCard);
    m_opsecTaskTypeEdit->setPlaceholderText(tr("任务类型，如 shell / inject / creds"));
    addLabeledField(0, 2, tr("任务类型"), m_opsecTaskTypeEdit);

    m_opsecUserEdit = new QLineEdit(checkCard);
    m_opsecUserEdit->setPlaceholderText(tr("用户名"));
    addLabeledField(1, 0, tr("用户名"), m_opsecUserEdit);

    m_opsecHostEdit = new QLineEdit(checkCard);
    m_opsecHostEdit->setPlaceholderText(tr("主机名"));
    addLabeledField(1, 2, tr("主机名"), m_opsecHostEdit);

    inputsGrid->setColumnStretch(1, 1);
    inputsGrid->setColumnStretch(3, 1);
    cardLayout->addLayout(inputsGrid);

    auto* actionsRow = new QHBoxLayout();
    actionsRow->setContentsMargins(0, 0, 0, 0);
    actionsRow->setSpacing(8);

    m_opsecDaCheck = new QCheckBox(tr("域管 (DA)"), checkCard);
    actionsRow->addWidget(m_opsecDaCheck);
    actionsRow->addStretch(1);

    auto* checkBtn = new QPushButton(tr("执行 OPSEC 预检"), checkCard);
    checkBtn->setProperty("variant", QStringLiteral("primary"));
    connect(checkBtn, &QPushButton::clicked, this, &OpsLootView::onRunOpsecCheckClicked);
    actionsRow->addWidget(checkBtn);

    auto* refreshRulesBtn = new QPushButton(tr("刷新规则"), checkCard);
    refreshRulesBtn->setIcon(theme::svgIcon(QStringLiteral("refresh"), theme::Tokens::textSecondary, 14));
    refreshRulesBtn->setIconSize(QSize(14, 14));
    connect(refreshRulesBtn, &QPushButton::clicked, this, &OpsLootView::refreshOpsecRules);
    actionsRow->addWidget(refreshRulesBtn);
    cardLayout->addLayout(actionsRow);

    auto* divider = new QFrame(checkCard);
    divider->setProperty("role", QStringLiteral("divider"));
    divider->setFixedHeight(1);
    cardLayout->addWidget(divider);

    m_opsecResultLabel = new QLabel(tr("尚未运行 OPSEC 检查"), checkCard);
    m_opsecResultLabel->setObjectName(QStringLiteral("opsecResultLabel"));
    m_opsecResultLabel->setProperty("role", QStringLiteral("secondary"));
    m_opsecResultLabel->setWordWrap(true);
    cardLayout->addWidget(m_opsecResultLabel);

    layout->addWidget(checkCard);

    m_opsecRulesModel = new QStandardItemModel(0, 4, page);
    m_opsecRulesModel->setHorizontalHeaderLabels({
        tr("规则名称"), tr("风险等级"), tr("状态"), tr("描述")
    });
    m_opsecRulesTable = new QTableView(page);
    m_opsecRulesTable->setModel(m_opsecRulesModel);
    m_opsecRulesTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_opsecRulesTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_opsecRulesTable->setAlternatingRowColors(true);
    m_opsecRulesTable->setShowGrid(false);
    m_opsecRulesTable->verticalHeader()->setVisible(false);
    m_opsecRulesTable->verticalHeader()->setDefaultSectionSize(30);
    m_opsecRulesTable->horizontalHeader()->setStretchLastSection(true);
    m_opsecRulesTable->setColumnWidth(0, 180);
    m_opsecRulesTable->setColumnWidth(1, 100);
    m_opsecRulesTable->setColumnWidth(2, 100);
    m_opsecRulesTable->setItemDelegateForColumn(2, new theme::PillDelegate(m_opsecRulesTable));
    layout->addWidget(m_opsecRulesTable, 1);

    return page;
}

void OpsLootView::resetForServerSwitch() {
    ++m_viewGen;
    ++m_uploadsGeneration;
    if (m_credsModel) m_credsModel->removeRows(0, m_credsModel->rowCount());
    if (m_lootModel) m_lootModel->removeRows(0, m_lootModel->rowCount());
    if (m_uploadsModel) m_uploadsModel->removeRows(0, m_uploadsModel->rowCount());
    if (m_uploadsAgentCombo) {
        const QSignalBlocker blocker(m_uploadsAgentCombo);
        m_uploadsAgentCombo->clear();
    }
    if (m_deliveryModel) m_deliveryModel->removeRows(0, m_deliveryModel->rowCount());
    if (m_bofModel) m_bofModel->removeRows(0, m_bofModel->rowCount());
    if (m_bofResultsView) m_bofResultsView->clear();
    if (m_socksModel) m_socksModel->removeRows(0, m_socksModel->rowCount());
    if (m_rportfwdModel) m_rportfwdModel->removeRows(0, m_rportfwdModel->rowCount());
    if (m_opsecRulesModel) m_opsecRulesModel->removeRows(0, m_opsecRulesModel->rowCount());
    if (m_opsecResultLabel) m_opsecResultLabel->clear();
    if (m_deliveryStatus) m_deliveryStatus->clear();
    setUploadsStatus(QString());
    m_lastSavedUploadPath.clear();
    m_lastDeliveryQrSvg.clear();
    m_lastCopied.clear();
    m_deliveryCounts.clear();
    clearErrorBanner();
}

void OpsLootView::refreshCredentials() {
    if (!m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    m_api->get(QStringLiteral("/credentials?format=json"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("加载凭据库失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapObj(body, &ok);
                   if (!ok) {
                       self->showErrorBanner(tr("解析凭据库响应失败"));
                       return;
                   }
                   self->clearErrorBanner();
                   QJsonArray arr = obj.value(QStringLiteral("VaultEntries")).toArray();
                   if (arr.isEmpty()) arr = obj.value(QStringLiteral("vault_entries")).toArray();
                   self->m_credsModel->removeRows(0, self->m_credsModel->rowCount());
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject c = v.toObject();
                       const QString id = jsonId(c.value(QStringLiteral("id")));
                       QString secret = c.value(QStringLiteral("password")).toString();
                       if (secret.isEmpty()) secret = c.value(QStringLiteral("hash")).toString();
                       if (secret.isEmpty()) secret = c.value(QStringLiteral("secret")).toString();

                       auto* idItem = new QStandardItem(id);
                       idItem->setData(id, kRecordIdRole);
                       idItem->setFont(theme::Tokens::monoFont(9.0));
                       auto* domItem = new QStandardItem(c.value(QStringLiteral("domain")).toString());
                       auto* userItem = new QStandardItem(c.value(QStringLiteral("username")).toString());
                       auto* typeItem = new QStandardItem(c.value(QStringLiteral("type")).toString());
                       auto* secItem = new QStandardItem(self->m_showSecrets ? secret : QStringLiteral("********"));
                       secItem->setData(secret, kSecretRawRole);
                       secItem->setFont(theme::Tokens::monoFont(9.0));
                       auto* srcItem = new QStandardItem(c.value(QStringLiteral("source")).toString());

                       const bool confirmed = c.value(QStringLiteral("confirmed")).toBool();
                       auto* statusItem = new QStandardItem(confirmed ? tr("已确认") : tr("未确认"));
                       statusItem->setData(QVariant::fromValue(confirmed ? theme::PillKind::Online : theme::PillKind::Neutral), kPillKindRole);
                       statusItem->setTextAlignment(Qt::AlignCenter);

                       self->m_credsModel->appendRow({idItem, domItem, userItem, typeItem, secItem, srcItem, statusItem});
                   }
               });
}

void OpsLootView::refreshLoot() {
    if (!m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    m_api->get(QStringLiteral("/loot?format=json"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("加载战果失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapObj(body, &ok);
                   if (!ok) {
                       self->showErrorBanner(tr("解析战果响应失败"));
                       return;
                   }
                   self->clearErrorBanner();
                   // Listed beacons drive the uploads picker; its own request
                   // runs after the loot render so a refusal there surfaces.
                   self->syncUploadAgents();
                   self->m_lootModel->removeRows(0, self->m_lootModel->rowCount());

                   const QJsonArray shots = obj.value(QStringLiteral("Screenshots")).toArray();
                   for (const QJsonValue& v : shots) {
                       if (!v.isObject()) continue;
                       const QJsonObject s = v.toObject();
                       const QString agentId = s.value(QStringLiteral("agent_id")).toString();
                       const QString filename = s.value(QStringLiteral("filename")).toString();
                       const QString compositeId = QStringLiteral("screenshot:%1:%2").arg(agentId, filename);
                       auto* kindItem = new QStandardItem(tr("屏幕截图"));
                       kindItem->setData(compositeId, kRecordIdRole);
                       self->m_lootModel->appendRow({
                           kindItem,
                           new QStandardItem(agentId),
                           new QStandardItem(filename),
                           new QStandardItem(s.value(QStringLiteral("url")).toString()),
                           new QStandardItem(s.value(QStringLiteral("mod_time")).toString()),
                       });
                   }

                   auto appendTaskLoot = [self](const QJsonArray& arr, const QString& label, const QString& prefix) {
                       for (const QJsonValue& v : arr) {
                           if (!v.isObject()) continue;
                           const QJsonObject t = v.toObject();
                           const QString tid = jsonId(t.value(QStringLiteral("id")));
                           auto* kindItem = new QStandardItem(label);
                           kindItem->setData(QStringLiteral("%1:%2").arg(prefix, tid), kRecordIdRole);
                           self->m_lootModel->appendRow({
                               kindItem,
                               new QStandardItem(t.value(QStringLiteral("agent_id")).toString()),
                               new QStandardItem(t.value(QStringLiteral("command")).toString()),
                               new QStandardItem(t.value(QStringLiteral("result")).toString().left(120)),
                               new QStandardItem(t.value(QStringLiteral("created_at")).toString()),
                           });
                       }
                   };
                   appendTaskLoot(obj.value(QStringLiteral("KeylogTasks")).toArray(), tr("键盘记录"), QStringLiteral("keylog"));
                   appendTaskLoot(obj.value(QStringLiteral("DownloadTasks")).toArray(), tr("文件下载"), QStringLiteral("download"));
                   appendTaskLoot(obj.value(QStringLiteral("CompletedTransfers")).toArray(), tr("文件传输"), QStringLiteral("download:transfer"));
    });
}

void OpsLootView::syncUploadAgents() {
    if (!m_uploadsAgentCombo) return;
    QStringList ids;
    QStringList labels;
    if (m_state) {
        for (const core::Beacon& b : m_state->beacons()) {
            ids.append(b.id);
            const QString host = b.hostname.trimmed();
            labels.append(host.isEmpty() ? b.id : QStringLiteral("%1 (%2)").arg(host, b.id));
        }
    }
    // Keep the current choice across refreshes when that beacon is still listed.
    QString preserve;
    if (m_uploadsAgentCombo->count() > 0) {
        const int cur = m_uploadsAgentCombo->currentIndex();
        if (cur >= 0) preserve = m_uploadsAgentCombo->itemData(cur).toString();
    }
    {
        const QSignalBlocker blocker(m_uploadsAgentCombo);
        m_uploadsAgentCombo->clear();
        for (int i = 0; i < ids.size(); ++i) {
            m_uploadsAgentCombo->addItem(labels.at(i), ids.at(i));
        }
        const int restore = preserve.isEmpty() ? -1 : ids.indexOf(preserve);
        if (restore >= 0) m_uploadsAgentCombo->setCurrentIndex(restore);
    }
    if (ids.isEmpty()) {
        if (m_uploadsModel) m_uploadsModel->removeRows(0, m_uploadsModel->rowCount());
        setUploadsStatus(tr("暂无可用 Beacon，无法查询已回传文件"));
        return;
    }
    onUploadsAgentChanged(m_uploadsAgentCombo->currentIndex());
}

void OpsLootView::onUploadsAgentChanged(int index) {
    const quint64 gen = ++m_uploadsGeneration;
    if (!m_api || !m_uploadsAgentCombo) return;
    if (index < 0 || index >= m_uploadsAgentCombo->count()) {
        if (m_uploadsModel) m_uploadsModel->removeRows(0, m_uploadsModel->rowCount());
        setUploadsStatus(tr("请选择一个 Beacon 查看已回传文件"));
        return;
    }
    const QString agentId = m_uploadsAgentCombo->itemData(index).toString();
    if (agentId.isEmpty()) return;
    const QString encodedAgentId = QString::fromLatin1(QUrl::toPercentEncoding(agentId));
    QPointer<OpsLootView> self(this);
    m_api->get(QStringLiteral("/agents/%1/uploads").arg(encodedAgentId),
               [self, agentId, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_uploadsGeneration != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       const QString msg = tr("加载已回传文件失败：%1").arg(detail);
                       self->showErrorBanner(msg);
                       self->setUploadsStatus(msg);
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapObj(body, &ok);
                   if (!ok) {
                       self->showErrorBanner(tr("解析已回传文件响应失败"));
                       self->setUploadsStatus(tr("解析已回传文件响应失败"));
                       return;
                   }
                   if (!self->m_uploadsModel) return;
                   self->clearErrorBanner();
                   const QJsonArray arr = obj.value(QStringLiteral("uploads")).toArray();
                   self->m_uploadsModel->removeRows(0, self->m_uploadsModel->rowCount());
                   qint64 total = 0;
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject u = v.toObject();
                       const QString filename = u.value(QStringLiteral("filename")).toString();
                       if (filename.isEmpty()) continue;
                       const qint64 size = u.value(QStringLiteral("size")).toInteger();
                       total += size;
                       auto* nameItem = new QStandardItem(filename);
                       nameItem->setData(QStringLiteral("upload:%1:%2").arg(agentId, filename), kRecordIdRole);
                       nameItem->setFont(theme::Tokens::monoFont(9.0));
                       self->m_uploadsModel->appendRow({
                           nameItem,
                           new QStandardItem(QString::number(size)),
                           new QStandardItem(u.value(QStringLiteral("created_at")).toString()),
                       });
                   }
                   self->setUploadsStatus(arr.isEmpty()
                                              ? tr("Beacon %1 暂无已回传文件").arg(agentId)
                                              : tr("Beacon %1：%2 个已回传文件，合计 %3 字节")
                                                    .arg(agentId)
                                                    .arg(arr.size())
                                                    .arg(total));
               });
}

QStringList OpsLootView::selectedUploadIds() const {
    QStringList ids;
    if (!m_uploadsTable || !m_uploadsModel) return ids;
    const auto rows = m_uploadsTable->selectionModel()->selectedRows();
    for (const QModelIndex& idx : rows) {
        if (const QStandardItem* item = m_uploadsModel->item(idx.row(), 0)) {
            const QString composite = item->data(kRecordIdRole).toString();
            if (!composite.isEmpty()) ids.append(composite);
        }
    }
    return ids;
}

void OpsLootView::setUploadsStatus(const QString& text) {
    if (m_uploadsStatus) m_uploadsStatus->setText(text);
}

void OpsLootView::onSaveUploadClicked() {
    const QString filename = selectedUploadFilename();
    if (filename.isEmpty()) {
        showErrorBanner(tr("请先选择一个已回传文件"));
        return;
    }
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    const QString savePath = QFileDialog::getSaveFileName(this, tr("保存已回传文件"), filename);
    if (!self || self->m_viewGen != gen || savePath.isEmpty()) return;
    self->saveSelectedUploadTo(savePath);
}

QString OpsLootView::uploadsStatusText() const {
    return m_uploadsStatus ? m_uploadsStatus->text() : QString();
}

int OpsLootView::uploadCount() const {
    return m_uploadsModel ? m_uploadsModel->rowCount() : 0;
}

QString OpsLootView::selectedUploadFilename() const {
    if (!m_uploadsTable || !m_uploadsModel) return {};
    const auto rows = m_uploadsTable->selectionModel()->selectedRows();
    if (rows.isEmpty()) return {};
    const QStandardItem* item = m_uploadsModel->item(rows.first().row(), 0);
    return item ? item->text() : QString();
}

void OpsLootView::saveSelectedUploadTo(const QString& savePath) {
    if (!m_api || !m_uploadsTable || !m_uploadsModel || !m_uploadsAgentCombo || savePath.isEmpty()) return;
    const QString filename = selectedUploadFilename();
    const int cur = m_uploadsAgentCombo->currentIndex();
    const QString agentId = cur >= 0 ? m_uploadsAgentCombo->itemData(cur).toString() : QString();
    if (filename.isEmpty() || agentId.isEmpty()) {
        showErrorBanner(tr("请先选择一个已回传文件"));
        return;
    }
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    const QString path = QStringLiteral("/agents/%1/uploads/%2")
                             .arg(QString::fromLatin1(QUrl::toPercentEncoding(agentId)),
                                  QString::fromLatin1(QUrl::toPercentEncoding(filename)));
    m_api->get(path, [self, savePath, filename, gen](const QByteArray& body, int status, const QString& err) {
        if (!self || self->m_viewGen != gen) return;
        if (status < 200 || status >= 300 || !err.isEmpty()) {
            const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
            const QString msg = tr("保存已回传文件失败：%1").arg(detail);
            self->showErrorBanner(msg);
            self->setUploadsStatus(msg);
            return;
        }
        QFile file(savePath);
        if (!file.open(QIODevice::WriteOnly)) {
            const QString msg = tr("写入本地文件失败：%1").arg(file.errorString());
            self->showErrorBanner(msg);
            self->setUploadsStatus(msg);
            return;
        }
        const qint64 written = file.write(body);
        file.close();
        if (written != body.size()) {
            const QString msg = tr("写入本地文件不完整（%1/%2 字节）").arg(written).arg(body.size());
            self->showErrorBanner(msg);
            self->setUploadsStatus(msg);
            return;
        }
        self->m_lastSavedUploadPath = savePath;
        self->clearErrorBanner();
        self->setUploadsStatus(tr("已保存 %1（%2 字节）到 %3").arg(filename).arg(body.size()).arg(savePath));
    });
}

void OpsLootView::onDeleteUploadClicked() {
    if (!m_api) return;
    const QStringList ids = selectedUploadIds();
    if (ids.isEmpty()) {
        showErrorBanner(tr("请先选择要删除的已回传文件"));
        return;
    }
    QJsonArray array;
    for (const QString& id : ids) array.append(id);
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    m_api->postJson(QStringLiteral("/loot/bulk-delete"),
                    QJsonObject{{QStringLiteral("ids"), array}},
                    [self, gen](const QByteArray&, int status, const QString& err) {
                        if (!self || self->m_viewGen != gen) return;
                        if (status < 200 || status >= 300 || !err.isEmpty()) {
                            const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                            const QString msg = tr("删除已回传文件失败：%1").arg(detail);
                            self->showErrorBanner(msg);
                            self->setUploadsStatus(msg);
                            return;
                        }
                        self->clearErrorBanner();
                        if (self->m_uploadsAgentCombo) {
                            self->onUploadsAgentChanged(self->m_uploadsAgentCombo->currentIndex());
                        }
                    });
}

void OpsLootView::refreshBofs() {
    if (!m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    m_api->get(QStringLiteral("/api/bof/list"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("加载 BOF 模块失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapObj(body, &ok);
                   if (!ok) {
                       self->showErrorBanner(tr("解析 BOF 列表响应失败"));
                       return;
                   }
                   self->clearErrorBanner();
                   const QJsonArray arr = obj.value(QStringLiteral("bofs")).toArray();
                   self->m_bofModel->removeRows(0, self->m_bofModel->rowCount());
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject b = v.toObject();
                       const QString id = jsonId(b.value(QStringLiteral("id")));
                       auto* idItem = new QStandardItem(id);
                       idItem->setData(id, kRecordIdRole);
                       idItem->setFont(theme::Tokens::monoFont(9.0));
                       self->m_bofModel->appendRow({
                           idItem,
                           new QStandardItem(b.value(QStringLiteral("name")).toString()),
                           new QStandardItem(QString::number(b.value(QStringLiteral("size")).toInteger())),
                           new QStandardItem(b.value(QStringLiteral("description")).toString()),
                           new QStandardItem(b.value(QStringLiteral("created_at")).toString()),
                       });
                   }
               });

    m_api->get(QStringLiteral("/api/bof/results"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("加载 BOF 结果失败：%1").arg(detail));
                       return;
                   }
                   self->m_bofResultsView->setPlainText(QString::fromUtf8(body));
               });
}

void OpsLootView::refreshPivoting() {
    if (!m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    m_api->get(QStringLiteral("/socks/sessions"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("加载 SOCKS 会话失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapObj(body, &ok);
                   if (!ok) return;
                   self->clearErrorBanner();
                   const QJsonArray arr = obj.value(QStringLiteral("sessions")).toArray();
                   self->m_socksModel->removeRows(0, self->m_socksModel->rowCount());
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject s = v.toObject();
                       const bool active = s.value(QStringLiteral("active")).toBool();
                       auto* stItem = new QStandardItem(active ? tr("活跃") : tr("停止"));
                       stItem->setData(QVariant::fromValue(active ? theme::PillKind::Online : theme::PillKind::Offline), kPillKindRole);
                       stItem->setTextAlignment(Qt::AlignCenter);
                       self->m_socksModel->appendRow({
                           new QStandardItem(jsonId(s.value(QStringLiteral("id")))),
                           new QStandardItem(s.value(QStringLiteral("agent_id")).toString()),
                           new QStandardItem(QString::number(s.value(QStringLiteral("port")).toInt())),
                           new QStandardItem(QString::number(s.value(QStringLiteral("active_conn")).toInt())),
                           stItem,
                       });
                   }
               });

    m_api->get(QStringLiteral("/rportfwd/sessions"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("加载端口转发失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapObj(body, &ok);
                   if (!ok) return;
                   const QJsonArray arr = obj.value(QStringLiteral("sessions")).toArray();
                   self->m_rportfwdModel->removeRows(0, self->m_rportfwdModel->rowCount());
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject r = v.toObject();
                       const bool active = r.value(QStringLiteral("active")).toBool();
                       auto* stItem = new QStandardItem(active ? tr("活跃") : tr("停止"));
                       stItem->setData(QVariant::fromValue(active ? theme::PillKind::Online : theme::PillKind::Offline), kPillKindRole);
                       stItem->setTextAlignment(Qt::AlignCenter);
                       self->m_rportfwdModel->appendRow({
                           new QStandardItem(r.value(QStringLiteral("agent_id")).toString()),
                           new QStandardItem(QString::number(r.value(QStringLiteral("local_port")).toInt())),
                           new QStandardItem(r.value(QStringLiteral("forward_to")).toString()),
                           stItem,
                       });
                   }
               });
}

void OpsLootView::refreshOpsecRules() {
    if (!m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    m_api->get(QStringLiteral("/api/opsec/rules"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("加载 OPSEC 规则失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapObj(body, &ok);
                   if (!ok) return;
                   self->clearErrorBanner();
                   const QJsonArray arr = obj.value(QStringLiteral("rules")).toArray();
                   self->m_opsecRulesModel->removeRows(0, self->m_opsecRulesModel->rowCount());
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject r = v.toObject();
                       const bool enabled = r.value(QStringLiteral("enabled")).toBool(true);
                       auto* stItem = new QStandardItem(enabled ? tr("启用") : tr("禁用"));
                       stItem->setData(QVariant::fromValue(enabled ? theme::PillKind::Online : theme::PillKind::Neutral), kPillKindRole);
                       stItem->setTextAlignment(Qt::AlignCenter);
                       self->m_opsecRulesModel->appendRow({
                           new QStandardItem(r.value(QStringLiteral("name")).toString()),
                           new QStandardItem(QString::number(r.value(QStringLiteral("risk_level")).toInt())),
                           stItem,
                           new QStandardItem(r.value(QStringLiteral("description")).toString()),
                       });
                   }
    });
}

int OpsLootView::deliveryEventCount() const {
    return m_deliveryModel ? m_deliveryModel->rowCount() : 0;
}

QString OpsLootView::deliveryStatusText() const {
    return m_deliveryStatus ? m_deliveryStatus->text() : QString();
}

void OpsLootView::setDeliveryLandingUrl(const QString& url) {
    if (m_landingEdit) m_landingEdit->setText(url.trimmed());
}

void OpsLootView::refreshDeliveryEvents() {
    if (!m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    m_api->get(QStringLiteral("/api/payloads/events?limit=100"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("加载投递事件失败：%1").arg(detail));
                       if (self->m_deliveryStatus) {
                           self->m_deliveryStatus->setText(tr("加载投递事件失败：%1").arg(detail));
                       }
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapObj(body, &ok);
                   if (!ok) {
                       self->showErrorBanner(tr("解析投递事件响应失败"));
                       if (self->m_deliveryStatus) self->m_deliveryStatus->setText(tr("解析投递事件响应失败"));
                       return;
                   }
                   self->clearErrorBanner();
                   const QJsonArray arr = obj.value(QStringLiteral("events")).toArray();
                   const QJsonObject counts = obj.value(QStringLiteral("counts")).toObject();
                   const int opens = counts.value(QStringLiteral("open")).toInt();
                   const int downloads = counts.value(QStringLiteral("download")).toInt();
                   const bool running = obj.value(QStringLiteral("payload_host_running")).toBool();
                   const int retention = obj.value(QStringLiteral("retention_hours")).toInt();
                   self->m_deliveryModel->removeRows(0, self->m_deliveryModel->rowCount());
                   self->m_deliveryModel->setRowCount(0);
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject e = v.toObject();
                       const QString kind = e.value(QStringLiteral("kind")).toString();
                       const QString via = e.value(QStringLiteral("via")).toString();
                       const QString payloadId = e.value(QStringLiteral("payload_id")).toString();
                       const QString filename = e.value(QStringLiteral("filename")).toString();
                       const QString detail = filename.isEmpty() ? e.value(QStringLiteral("remote_ip")).toString() : filename;
                       auto* kindItem = new QStandardItem(kind == QLatin1String("download") ? tr("载荷下载")
                                                                                              : (kind == QLatin1String("open") ? tr("落地页打开") : kind));
                       auto* viaItem = new QStandardItem(via == QLatin1String("payload_host") ? tr("独立载荷端口")
                                                                                               : (via == QLatin1String("panel") ? tr("面板路由") : via));
                       auto* idItem = new QStandardItem(payloadId);
                       idItem->setFont(theme::Tokens::monoFont(9.0));
                       auto* detailItem = new QStandardItem(detail);
                       auto* atItem = new QStandardItem(e.value(QStringLiteral("at")).toString());
                       self->m_deliveryModel->appendRow({kindItem, viaItem, idItem, detailItem, atItem});
                   }
                   self->m_deliveryCounts = tr("%1 打开 / %2 下载").arg(opens).arg(downloads);
                   if (self->m_deliveryStatus) {
                       self->m_deliveryStatus->setText(tr("投递事件 %1 条（%2；保留 %3 小时；独立载荷端口%4）")
                                                           .arg(arr.size())
                                                           .arg(self->m_deliveryCounts)
                                                           .arg(retention)
                                                           .arg(running ? tr("运行中") : tr("未运行")));
                   }
               });
}

void OpsLootView::copyLandingLink() {
    const QString raw = m_landingEdit ? m_landingEdit->text().trimmed() : QString();
    if (!deliveryLandingUrlOk(raw)) {
        const QString msg = tr("落地页 URL 无效：需要 http/https 绝对地址，单行且不超过 271 字节");
        showErrorBanner(msg);
        if (m_deliveryStatus) m_deliveryStatus->setText(msg);
        return;
    }
    m_lastCopied = raw;
    if (QClipboard* clip = QGuiApplication::clipboard()) clip->setText(raw);
    clearErrorBanner();
    if (m_deliveryStatus) m_deliveryStatus->setText(tr("已复制落地页链接（%1 字节）").arg(raw.toUtf8().size()));
}

void OpsLootView::copyLandingQR() {
    if (!m_api) return;
    const QString raw = m_landingEdit ? m_landingEdit->text().trimmed() : QString();
    if (!deliveryLandingUrlOk(raw)) {
        const QString msg = tr("落地页 URL 无效：需要 http/https 绝对地址，单行且不超过 271 字节");
        showErrorBanner(msg);
        if (m_deliveryStatus) m_deliveryStatus->setText(msg);
        return;
    }
    QUrlQuery q;
    q.addQueryItem(QStringLiteral("url"), raw);
    q.addQueryItem(QStringLiteral("format"), QStringLiteral("svg"));
    const QString path = QStringLiteral("/api/payloads/qr?") + q.toString(QUrl::FullyEncoded).replace(QLatin1Char('+'), QStringLiteral("%2B"));
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    m_api->get(path, [self, gen](const QByteArray& body, int status, const QString& err) {
        if (!self || self->m_viewGen != gen) return;
        if (status < 200 || status >= 300 || !err.isEmpty()) {
            const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
            self->showErrorBanner(tr("获取二维码失败：%1").arg(detail));
            if (self->m_deliveryStatus) self->m_deliveryStatus->setText(tr("获取二维码失败：%1").arg(detail));
            return;
        }
        const QString svg = QString::fromUtf8(body);
        if (svg.trimmed().isEmpty()) {
            const QString msg = tr("二维码 SVG 为空");
            self->showErrorBanner(msg);
            if (self->m_deliveryStatus) self->m_deliveryStatus->setText(msg);
            return;
        }
        self->m_lastDeliveryQrSvg = svg;
        self->m_lastCopied = svg;
        if (QClipboard* clip = QGuiApplication::clipboard()) clip->setText(svg);
        self->clearErrorBanner();
        if (self->m_deliveryStatus) self->m_deliveryStatus->setText(tr("已复制二维码 SVG（%1 字节）").arg(body.size()));
    });
}

void OpsLootView::onAddCredentialClicked() {
    QDialog dlg(this);
    dlg.setWindowTitle(tr("新增凭据"));
    auto* form = new QFormLayout(&dlg);
    auto* domEdit = new QLineEdit(&dlg);
    auto* userEdit = new QLineEdit(&dlg);
    auto* passEdit = new QLineEdit(&dlg);
    auto* hashEdit = new QLineEdit(&dlg);
    auto* typeCombo = new QComboBox(&dlg);
    typeCombo->addItems({QStringLiteral("cleartext"), QStringLiteral("ntlm"), QStringLiteral("kerberos"), QStringLiteral("token")});
    form->addRow(tr("域 / 主机"), domEdit);
    form->addRow(tr("用户名"), userEdit);
    form->addRow(tr("明文密码"), passEdit);
    form->addRow(tr("Hash"), hashEdit);
    form->addRow(tr("类型"), typeCombo);
    auto* btns = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    connect(btns, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(btns, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    form->addRow(btns);

    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    if (dlg.exec() != QDialog::Accepted || !self || self->m_viewGen != gen || !self->m_api) return;

    QUrlQuery q;
    q.addQueryItem(QStringLiteral("domain"), domEdit->text().trimmed());
    q.addQueryItem(QStringLiteral("username"), userEdit->text().trimmed());
    q.addQueryItem(QStringLiteral("password"), passEdit->text());
    q.addQueryItem(QStringLiteral("hash"), hashEdit->text().trimmed());
    q.addQueryItem(QStringLiteral("type"), typeCombo->currentText());

    self->m_api->postRaw(QStringLiteral("/credentials/add"),
                         q.toString(QUrl::FullyEncoded).toUtf8().replace("+", "%2B"),
                         QStringLiteral("application/x-www-form-urlencoded"),
                         [self, gen](const QByteArray&, int status, const QString& err) {
                             if (!self || self->m_viewGen != gen) return;
                             if (status < 200 || status >= 300 || !err.isEmpty()) {
                                 const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                                 self->showErrorBanner(tr("添加凭据失败：%1").arg(detail));
                                 return;
                             }
                             self->clearErrorBanner();
                             self->refreshCredentials();
                         });
}

void OpsLootView::onConfirmCredentialClicked() {
    const QString id = selectedRowId(m_credsTable, m_credsModel);
    if (id.isEmpty() || !m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    m_api->postJson(QStringLiteral("/credentials/%1/confirm").arg(QString::fromLatin1(QUrl::toPercentEncoding(id))), QJsonObject{},
                    [self, gen](const QByteArray&, int status, const QString& err) {
                        if (!self || self->m_viewGen != gen) return;
                        if (status < 200 || status >= 300 || !err.isEmpty()) {
                            const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                            self->showErrorBanner(tr("更新凭据状态失败：%1").arg(detail));
                            return;
                        }
                        self->clearErrorBanner();
                        self->refreshCredentials();
                    });
}

void OpsLootView::onDeleteCredentialClicked() {
    const QString id = selectedRowId(m_credsTable, m_credsModel);
    if (id.isEmpty() || !m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    m_api->deleteReq(QStringLiteral("/credentials/%1").arg(QString::fromLatin1(QUrl::toPercentEncoding(id))),
                     [self, gen](const QByteArray&, int status, const QString& err) {
                         if (!self || self->m_viewGen != gen) return;
                         if (status < 200 || status >= 300 || !err.isEmpty()) {
                             const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                             self->showErrorBanner(tr("删除凭据失败：%1").arg(detail));
                             return;
                         }
                         self->clearErrorBanner();
                         self->refreshCredentials();
                     });
}

void OpsLootView::onToggleSecretVisibility(bool show) {
    m_showSecrets = show;
    for (int r = 0; r < m_credsModel->rowCount(); ++r) {
        if (QStandardItem* item = m_credsModel->item(r, 4)) {
            const QString raw = item->data(kSecretRawRole).toString();
            item->setText(show ? raw : QStringLiteral("********"));
        }
    }
}

void OpsLootView::onLootBulkDeleteClicked() {
    if (!m_api) return;
    const auto rows = m_lootTable->selectionModel()->selectedRows();
    if (rows.isEmpty()) return;

    QJsonArray ids;
    for (const QModelIndex& idx : rows) {
        if (QStandardItem* item = m_lootModel->item(idx.row(), 0)) {
            const QString id = item->data(kRecordIdRole).toString();
            if (!id.isEmpty()) ids.append(id);
        }
    }
    if (ids.isEmpty()) return;

    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    m_api->postJson(QStringLiteral("/loot/bulk-delete"),
                    QJsonObject{{QStringLiteral("ids"), ids}},
                    [self, gen](const QByteArray&, int status, const QString& err) {
                        if (!self || self->m_viewGen != gen) return;
                        if (status < 200 || status >= 300 || !err.isEmpty()) {
                            const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                            self->showErrorBanner(tr("批量删除战果失败：%1").arg(detail));
                            return;
                        }
                        self->clearErrorBanner();
                        self->refreshLoot();
                    });
}

void OpsLootView::onRunBofClicked() {
    const QString bofId = selectedRowId(m_bofTable, m_bofModel);
    if (bofId.isEmpty() || !m_api) return;

    QStringList beaconIds;
    if (m_state) {
        for (const core::Beacon& b : m_state->beacons()) {
            beaconIds.append(b.id);
        }
    }
    if (beaconIds.isEmpty()) {
        showErrorBanner(tr("当前没有可用 Beacon"));
        return;
    }

    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    bool ok = false;
    const QString agentId = QInputDialog::getItem(this, tr("执行 BOF"), tr("目标 Beacon："),
                                                  beaconIds, 0, true, &ok);
    if (!self || self->m_viewGen != gen || !ok || agentId.trimmed().isEmpty()) return;
    const QString args = QInputDialog::getText(self, tr("执行 BOF"), tr("BOF 参数（可选）："),
                                               QLineEdit::Normal, QString(), &ok);
    if (!self || self->m_viewGen != gen || !self->m_api || !ok) return;

    QUrlQuery q;
    q.addQueryItem(QStringLiteral("agent_id"), agentId.trimmed());
    q.addQueryItem(QStringLiteral("args"), args);

    const QString encodedBofId = QString::fromLatin1(QUrl::toPercentEncoding(bofId));
    self->m_api->postRaw(QStringLiteral("/api/bof/%1/run").arg(encodedBofId),
                         q.toString(QUrl::FullyEncoded).toUtf8().replace("+", "%2B"),
                         QStringLiteral("application/x-www-form-urlencoded"),
                         [self, gen](const QByteArray&, int status, const QString& err) {
                             if (!self || self->m_viewGen != gen) return;
                             if (status < 200 || status >= 300 || !err.isEmpty()) {
                                 const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                                 self->showErrorBanner(tr("执行 BOF 失败：%1").arg(detail));
                                 return;
                             }
                             self->clearErrorBanner();
                             self->refreshBofs();
                         });
}

void OpsLootView::onDeleteBofClicked() {
    const QString bofId = selectedRowId(m_bofTable, m_bofModel);
    if (bofId.isEmpty() || !m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    const QString encodedBofId = QString::fromLatin1(QUrl::toPercentEncoding(bofId));
    m_api->deleteReq(QStringLiteral("/api/bof/%1").arg(encodedBofId),
                     [self, gen](const QByteArray&, int status, const QString& err) {
                         if (!self || self->m_viewGen != gen) return;
                         if (status < 200 || status >= 300 || !err.isEmpty()) {
                             const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                             self->showErrorBanner(tr("删除 BOF 失败：%1").arg(detail));
                             return;
                         }
                         self->clearErrorBanner();
                         self->refreshBofs();
                     });
}

void OpsLootView::onRunOpsecCheckClicked() {
    if (!m_api) return;
    const QJsonObject payload{
        {QStringLiteral("agent_id"), m_opsecAgentEdit->text().trimmed()},
        {QStringLiteral("task_type"), m_opsecTaskTypeEdit->text().trimmed()},
        {QStringLiteral("username"), m_opsecUserEdit->text().trimmed()},
        {QStringLiteral("hostname"), m_opsecHostEdit->text().trimmed()},
        {QStringLiteral("is_da"), m_opsecDaCheck->isChecked()},
    };

    const quint64 gen = m_viewGen;
    QPointer<OpsLootView> self(this);
    m_api->postJson(QStringLiteral("/api/opsec/check"), payload,
                    [self, gen](const QByteArray& body, int status, const QString& err) {
                        if (!self || self->m_viewGen != gen) return;
                        if (status < 200 || status >= 300 || !err.isEmpty()) {
                            const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                            self->showErrorBanner(tr("OPSEC 预检失败：%1").arg(detail));
                            return;
                        }
                        bool ok = false;
                        const QJsonObject obj = unwrapObj(body, &ok);
                        if (!ok) return;
                        self->clearErrorBanner();
                        const bool allowed = obj.value(QStringLiteral("allowed")).toBool();
                        const QString msgs = obj.value(QStringLiteral("messages")).toString();
                        self->m_opsecResultLabel->setText(
                            allowed ? tr("预检通过：%1").arg(msgs.isEmpty() ? tr("无风险告警") : msgs)
                                    : tr("预检拦截：%1").arg(msgs));
                        theme::setStyleProperty(self->m_opsecResultLabel, "role",
                                                allowed ? QStringLiteral("success") : QStringLiteral("error"));
                    });
}

QString OpsLootView::selectedRowId(QTableView* table, QStandardItemModel* model) const {
    if (!table || !model) return {};
    const auto rows = table->selectionModel()->selectedRows();
    if (rows.isEmpty()) return {};
    const QStandardItem* item = model->item(rows.first().row(), 0);
    return item ? item->data(kRecordIdRole).toString() : QString();
}

void OpsLootView::showErrorBanner(const QString& message) {
    if (!m_errorBanner || !m_errorLabel) return;
    m_errorLabel->setText(message);
    m_errorBanner->show();
}

void OpsLootView::clearErrorBanner() {
    if (!m_errorBanner) return;
    m_errorBanner->hide();
    if (m_errorLabel) m_errorLabel->clear();
}

} // namespace zshell::ui
