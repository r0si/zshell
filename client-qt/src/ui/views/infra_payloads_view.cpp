#include "ui/views/infra_payloads_view.h"

#include "core/app_state.h"
#include "net/transport_iface.h"
#include "ui/dialogs/listener_dialog.h"
#include "ui/dialogs/payload_dialog.h"
#include "ui/theme/page_header.h"
#include "ui/theme/pill_delegate.h"
#include "ui/theme/svg_icon_provider.h"
#include "ui/theme/theme_tokens.h"

#include <QAbstractItemView>
#include <QComboBox>
#include <QFile>
#include <QFileDialog>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStackedWidget>
#include <QStandardItem>
#include <QStandardItemModel>
#include <QTableView>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QUrlQuery>
#include <QVBoxLayout>

namespace zshell::ui {
namespace {

constexpr int kPillKindRole = Qt::UserRole + 1;
constexpr int kRecordIdRole = Qt::UserRole + 2;

QJsonObject unwrapObject(const QByteArray& body, bool* ok = nullptr) {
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

theme::PillKind listenerStatusPill(const QString& status) {
    const QString s = status.trimmed().toLower();
    if (s == QLatin1String("stopped") || s == QLatin1String("offline") || s == QLatin1String("error")) {
        return theme::PillKind::Offline;
    }
    if (s == QLatin1String("starting") || s == QLatin1String("stopping")) {
        return theme::PillKind::Sleep;
    }
    return theme::PillKind::Online;
}

theme::PillKind buildStatusPill(const QString& status) {
    const QString s = status.trimmed().toLower();
    if (s == QLatin1String("success") || s == QLatin1String("completed") ||
        s == QLatin1String("succeeded")) return theme::PillKind::Online;
    if (s == QLatin1String("building") || s == QLatin1String("pending") ||
        s == QLatin1String("queued") || s == QLatin1String("running")) return theme::PillKind::Sleep;
    if (s == QLatin1String("failed") || s == QLatin1String("error") ||
        s == QLatin1String("cancelled") || s == QLatin1String("canceled")) return theme::PillKind::Offline;
    return theme::PillKind::Neutral;
}

} // namespace

InfraPayloadsView::InfraPayloadsView(core::AppState* state,
                                     net::TransportIface* api,
                                     QWidget* parent)
    : QWidget(parent),
      m_state(state),
      m_api(api) {
    setProperty("surface", QStringLiteral("canvas"));
    setupUi();

    if (m_state) {
        connect(m_state, &core::AppState::listenersChanged, this, &InfraPayloadsView::syncListenersFromState);
        connect(m_state, &core::AppState::listenersChanged, this, &InfraPayloadsView::syncQuickListeners);
        syncListenersFromState();
        syncQuickListeners();
    }
}

void InfraPayloadsView::syncQuickListeners() {
    if (!m_quickListenerCombo || !m_state) return;
    const QString previous = m_quickListenerCombo->currentData().toString();
    QSignalBlocker blocker(m_quickListenerCombo);
    m_quickListenerCombo->clear();
    for (const core::Listener& l : m_state->listeners()) {
        QString title = l.name.isEmpty() ? l.id : l.name;
        if (!l.protocol.isEmpty()) title += QStringLiteral(" · %1").arg(l.protocol);
        if (l.port > 0) title += QStringLiteral(":%1").arg(l.port);
        m_quickListenerCombo->addItem(title, l.id);
    }
    const int idx = m_quickListenerCombo->findData(previous);
    if (idx >= 0) m_quickListenerCombo->setCurrentIndex(idx);
}

void InfraPayloadsView::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(16, 14, 16, 14);
    root->setSpacing(10);

    m_header = new PageHeader(QString(), QString(), QString(), this);
    root->addWidget(m_header);

    m_errorBanner = new QFrame(this);
    m_errorBanner->setObjectName(QStringLiteral("infraErrorBanner"));
    m_errorBanner->setProperty("role", QStringLiteral("errorBanner"));
    auto* errLayout = new QHBoxLayout(m_errorBanner);
    errLayout->setContentsMargins(12, 8, 10, 8);
    errLayout->setSpacing(8);
    m_errorLabel = new QLabel(m_errorBanner);
    m_errorLabel->setObjectName(QStringLiteral("infraErrorLabel"));
    m_errorLabel->setProperty("role", QStringLiteral("error"));
    m_errorLabel->setWordWrap(true);
    errLayout->addWidget(m_errorLabel, 1);
    auto* errClose = new QToolButton(m_errorBanner);
    errClose->setText(tr("关闭"));
    errClose->setProperty("role", QStringLiteral("errorLink"));
    connect(errClose, &QToolButton::clicked, this, &InfraPayloadsView::clearErrorBanner);
    errLayout->addWidget(errClose);
    m_errorBanner->hide();
    root->addWidget(m_errorBanner);

    m_pages = new QStackedWidget(this);
    m_pages->setObjectName(QStringLiteral("infraPages"));
    m_pages->addWidget(createListenersPage());
    m_pages->addWidget(createPayloadsPage());
    root->addWidget(m_pages, 1);
    setActiveSection(Section::Listeners);
}

void InfraPayloadsView::setActiveSection(Section section) {
    const int idx = static_cast<int>(section);
    if (!m_pages || idx < 0 || idx >= m_pages->count()) {
        return;
    }
    m_activeSection = section;
    m_pages->setCurrentIndex(idx);
    switch (section) {
    case Section::Listeners:
        m_header->setTexts(QStringLiteral("INFRASTRUCTURE · LISTENERS"),
                           tr("监听器"),
                           tr("管理 HTTP/HTTPS/TCP/MQTT 等监听器，启停并监控运行状态"));
        break;
    case Section::Payloads:
        m_header->setTexts(QStringLiteral("INFRASTRUCTURE · PAYLOADS"),
                           tr("载荷生成"),
                           tr("按监听器与目标平台生成载荷，跟踪构建历史并下载构建产物"));
        break;
    }
    clearErrorBanner();
}

QWidget* InfraPayloadsView::createListenersPage() {
    auto* page = new QWidget(this);
    page->setObjectName(QStringLiteral("infraListenersPage"));
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 6, 0, 0);
    layout->setSpacing(10);

    auto* barCard = new QFrame(page);
    barCard->setProperty("panel", QStringLiteral("surface"));
    auto* bar = new QHBoxLayout(barCard);
    bar->setContentsMargins(12, 8, 12, 8);
    bar->setSpacing(8);
    auto* newBtn = new QPushButton(tr("新建监听器"), barCard);
    newBtn->setObjectName(QStringLiteral("listenerNewBtn"));
    newBtn->setProperty("variant", QStringLiteral("primary"));
    newBtn->setIcon(theme::svgIcon(QStringLiteral("plus"), QColor(QStringLiteral("#FFFFFF")), 14));
    newBtn->setIconSize(QSize(14, 14));
    connect(newBtn, &QPushButton::clicked, this, &InfraPayloadsView::onCreateListenerClicked);
    bar->addWidget(newBtn);

    auto* startBtn = new QPushButton(tr("启动"), barCard);
    connect(startBtn, &QPushButton::clicked, this, &InfraPayloadsView::onStartListenerClicked);
    bar->addWidget(startBtn);

    auto* stopBtn = new QPushButton(tr("停止"), barCard);
    connect(stopBtn, &QPushButton::clicked, this, &InfraPayloadsView::onStopListenerClicked);
    bar->addWidget(stopBtn);

    auto* delBtn = new QPushButton(tr("删除"), barCard);
    delBtn->setProperty("variant", QStringLiteral("danger"));
    connect(delBtn, &QPushButton::clicked, this, &InfraPayloadsView::onDeleteListenerClicked);
    bar->addWidget(delBtn);

    bar->addStretch(1);

    auto* refreshBtn = new QPushButton(tr("刷新"), barCard);
    refreshBtn->setIcon(theme::svgIcon(QStringLiteral("refresh"), theme::Tokens::textSecondary, 14));
    refreshBtn->setIconSize(QSize(14, 14));
    connect(refreshBtn, &QPushButton::clicked, this, &InfraPayloadsView::refreshListeners);
    bar->addWidget(refreshBtn);
    layout->addWidget(barCard);

    m_listenersModel = new QStandardItemModel(0, 6, page);
    m_listenersModel->setHorizontalHeaderLabels({
        tr("ID"), tr("名称"), tr("协议"), tr("绑定地址"), tr("端口"), tr("状态")
    });

    m_listenersTable = new QTableView(page);
    m_listenersTable->setModel(m_listenersModel);
    m_listenersTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_listenersTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_listenersTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_listenersTable->setAlternatingRowColors(true);
    m_listenersTable->setShowGrid(false);
    m_listenersTable->verticalHeader()->setVisible(false);
    m_listenersTable->verticalHeader()->setDefaultSectionSize(32);
    m_listenersTable->horizontalHeader()->setStretchLastSection(true);
    m_listenersTable->setColumnWidth(0, 64);
    m_listenersTable->setColumnWidth(1, 180);
    m_listenersTable->setColumnWidth(2, 96);
    m_listenersTable->setColumnWidth(3, 165);
    m_listenersTable->setColumnWidth(4, 80);
    m_listenersTable->setItemDelegateForColumn(5, new theme::PillDelegate(m_listenersTable));
    layout->addWidget(m_listenersTable, 1);

    return page;
}

QWidget* InfraPayloadsView::createPayloadsPage() {
    auto* page = new QWidget(this);
    page->setObjectName(QStringLiteral("infraPayloadsPage"));
    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(0, 6, 0, 0);
    layout->setSpacing(10);

    auto* barCard = new QFrame(page);
    barCard->setProperty("panel", QStringLiteral("surface"));
    auto* bar = new QHBoxLayout(barCard);
    bar->setContentsMargins(12, 8, 12, 8);
    bar->setSpacing(8);
    auto* genBtn = new QPushButton(tr("生成新载荷"), barCard);
    genBtn->setObjectName(QStringLiteral("payloadOpenDialogBtn"));
    genBtn->setProperty("variant", QStringLiteral("primary"));
    genBtn->setIcon(theme::svgIcon(QStringLiteral("plus"), QColor(QStringLiteral("#FFFFFF")), 14));
    genBtn->setIconSize(QSize(14, 14));
    connect(genBtn, &QPushButton::clicked, this, &InfraPayloadsView::onGeneratePayloadClicked);
    bar->addWidget(genBtn);

    auto* downloadBtn = new QPushButton(tr("下载选中载荷"), barCard);
    downloadBtn->setIcon(theme::svgIcon(QStringLiteral("folder"), theme::Tokens::textSecondary, 14));
    downloadBtn->setIconSize(QSize(14, 14));
    connect(downloadBtn, &QPushButton::clicked, this, &InfraPayloadsView::onDownloadBuildClicked);
    bar->addWidget(downloadBtn);

    bar->addStretch(1);

    auto* refreshBtn = new QPushButton(tr("刷新构建历史"), barCard);
    refreshBtn->setIcon(theme::svgIcon(QStringLiteral("refresh"), theme::Tokens::textSecondary, 14));
    refreshBtn->setIconSize(QSize(14, 14));
    connect(refreshBtn, &QPushButton::clicked, this, &InfraPayloadsView::refreshBuilds);
    bar->addWidget(refreshBtn);
    layout->addWidget(barCard);

    // Quick build card: two clean rows so fields stay readable at 960px width.
    auto* quickCard = new QFrame(page);
    quickCard->setObjectName(QStringLiteral("infraQuickBuildCard"));
    quickCard->setProperty("panel", QStringLiteral("surface"));
    auto* quickVBox = new QVBoxLayout(quickCard);
    quickVBox->setContentsMargins(12, 10, 12, 10);
    quickVBox->setSpacing(8);

    auto* quickHeaderRow = new QHBoxLayout();
    quickHeaderRow->setContentsMargins(0, 0, 0, 0);
    quickHeaderRow->setSpacing(8);
    auto* quickTitle = new QLabel(tr("快速构建"), quickCard);
    quickTitle->setProperty("role", QStringLiteral("sectionTitle"));
    quickHeaderRow->addWidget(quickTitle);
    m_quickStatusLabel = new QLabel(tr("快速构建：就绪"), quickCard);
    m_quickStatusLabel->setObjectName(QStringLiteral("infraQuickStatus"));
    m_quickStatusLabel->setProperty("role", QStringLiteral("secondary"));
    m_quickStatusLabel->setWordWrap(true);
    quickHeaderRow->addWidget(m_quickStatusLabel, 1);
    quickVBox->addLayout(quickHeaderRow);

    auto* quickRow1 = new QHBoxLayout();
    quickRow1->setContentsMargins(0, 0, 0, 0);
    quickRow1->setSpacing(8);
    auto* lLbl = new QLabel(tr("监听器"), quickCard);
    lLbl->setProperty("role", QStringLiteral("secondary"));
    quickRow1->addWidget(lLbl);
    m_quickListenerCombo = new QComboBox(quickCard);
    m_quickListenerCombo->setObjectName(QStringLiteral("infraQuickListenerCombo"));
    m_quickListenerCombo->setMinimumWidth(150);
    m_quickListenerCombo->setToolTip(tr("监听器（来自 /api/listeners 与 AppState::listeners）"));
    quickRow1->addWidget(m_quickListenerCombo, 2);

    auto* fLbl = new QLabel(tr("格式"), quickCard);
    fLbl->setProperty("role", QStringLiteral("secondary"));
    quickRow1->addWidget(fLbl);
    m_quickFormatCombo = new QComboBox(quickCard);
    m_quickFormatCombo->setObjectName(QStringLiteral("infraQuickFormatCombo"));
    m_quickFormatCombo->addItems({
        QStringLiteral("exe"), QStringLiteral("dll"), QStringLiteral("shellcode"),
        QStringLiteral("ps1"), QStringLiteral("linux"),
    });
    m_quickFormatCombo->setToolTip(tr("输出格式：exe/dll/shellcode/ps1 → POST /generate/<格式>；linux → POST /generate/linux"));
    quickRow1->addWidget(m_quickFormatCombo);

    auto* aLbl = new QLabel(tr("架构"), quickCard);
    aLbl->setProperty("role", QStringLiteral("secondary"));
    quickRow1->addWidget(aLbl);
    m_quickArchCombo = new QComboBox(quickCard);
    m_quickArchCombo->setObjectName(QStringLiteral("infraQuickArchCombo"));
    m_quickArchCombo->addItems({QStringLiteral("amd64"), QStringLiteral("386"), QStringLiteral("arm64")});
    quickRow1->addWidget(m_quickArchCombo);

    auto* dLbl = new QLabel(tr("伪装"), quickCard);
    dLbl->setProperty("role", QStringLiteral("secondary"));
    quickRow1->addWidget(dLbl);
    m_quickDisguiseCombo = new QComboBox(quickCard);
    m_quickDisguiseCombo->setObjectName(QStringLiteral("infraQuickDisguiseCombo"));
    m_quickDisguiseCombo->addItem(tr("无伪装"), QString());
    m_quickDisguiseCombo->addItem(tr("ZIP (.zip.exe)"), QStringLiteral("zip"));
    m_quickDisguiseCombo->addItem(tr("PDF (.pdf.exe)"), QStringLiteral("pdf"));
    m_quickDisguiseCombo->addItem(tr("Word (.docx.exe)"), QStringLiteral("doc"));
    m_quickDisguiseCombo->addItem(tr("Excel (.xlsx.exe)"), QStringLiteral("xls"));
    m_quickDisguiseCombo->addItem(tr("JPG (.jpg.exe)"), QStringLiteral("jpg"));
    m_quickDisguiseCombo->addItem(tr("PNG (.png.exe)"), QStringLiteral("png"));
    m_quickDisguiseCombo->addItem(tr("TXT (.txt.exe)"), QStringLiteral("txt"));
    m_quickDisguiseCombo->addItem(tr("文件夹图标"), QStringLiteral("folder"));
    m_quickDisguiseCombo->addItem(tr("Chrome 安装包"), QStringLiteral("chrome"));
    m_quickDisguiseCombo->setToolTip(tr("仅 Windows EXE 生效：伪装文件名/图标/版本信息（如 invoice.zip.exe）"));
    quickRow1->addWidget(m_quickDisguiseCombo, 1);
    quickVBox->addLayout(quickRow1);

    auto* quickRow2 = new QHBoxLayout();
    quickRow2->setContentsMargins(0, 0, 0, 0);
    quickRow2->setSpacing(8);
    auto* nLbl = new QLabel(tr("文件名"), quickCard);
    nLbl->setProperty("role", QStringLiteral("secondary"));
    quickRow2->addWidget(nLbl);
    m_quickFilenameEdit = new QLineEdit(quickCard);
    m_quickFilenameEdit->setObjectName(QStringLiteral("infraQuickFilenameEdit"));
    m_quickFilenameEdit->setPlaceholderText(tr("文件名（可选），如 beacon.exe"));
    quickRow2->addWidget(m_quickFilenameEdit, 2);

    auto* vLbl = new QLabel(tr("版本"), quickCard);
    vLbl->setProperty("role", QStringLiteral("secondary"));
    quickRow2->addWidget(vLbl);
    m_quickBuildVersionEdit = new QLineEdit(quickCard);
    m_quickBuildVersionEdit->setObjectName(QStringLiteral("infraQuickBuildVersionEdit"));
    m_quickBuildVersionEdit->setPlaceholderText(tr("构建版本（可选）"));
    m_quickBuildVersionEdit->setMaximumWidth(180);
    quickRow2->addWidget(m_quickBuildVersionEdit, 1);

    m_quickBuildBtn = new QPushButton(tr("快速构建"), quickCard);
    m_quickBuildBtn->setObjectName(QStringLiteral("infraQuickBuildBtn"));
    m_quickBuildBtn->setProperty("variant", QStringLiteral("primary"));
    connect(m_quickBuildBtn, &QPushButton::clicked, this, &InfraPayloadsView::quickBuild);
    quickRow2->addWidget(m_quickBuildBtn);

    m_quickSaveBtn = new QPushButton(tr("保存产物"), quickCard);
    m_quickSaveBtn->setObjectName(QStringLiteral("infraQuickSaveBtn"));
    m_quickSaveBtn->setEnabled(false);
    connect(m_quickSaveBtn, &QPushButton::clicked, this, &InfraPayloadsView::saveQuickBuild);
    quickRow2->addWidget(m_quickSaveBtn);
    quickVBox->addLayout(quickRow2);

    layout->addWidget(quickCard);

    m_quickPollTimer = new QTimer(this);
    m_quickPollTimer->setInterval(1200);
    connect(m_quickPollTimer, &QTimer::timeout, this, &InfraPayloadsView::pollQuickBuild);

    m_buildsModel = new QStandardItemModel(0, 6, page);
    m_buildsModel->setHorizontalHeaderLabels({
        tr("Build ID"), tr("平台"), tr("格式"), tr("文件名"), tr("状态"), tr("创建时间")
    });

    m_buildsTable = new QTableView(page);
    m_buildsTable->setModel(m_buildsModel);
    m_buildsTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_buildsTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_buildsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_buildsTable->setAlternatingRowColors(true);
    m_buildsTable->setShowGrid(false);
    m_buildsTable->verticalHeader()->setVisible(false);
    m_buildsTable->verticalHeader()->setDefaultSectionSize(32);
    m_buildsTable->horizontalHeader()->setStretchLastSection(true);
    m_buildsTable->setColumnWidth(0, 100);
    m_buildsTable->setColumnWidth(1, 100);
    m_buildsTable->setColumnWidth(2, 100);
    m_buildsTable->setColumnWidth(3, 240);
    m_buildsTable->setColumnWidth(4, 100);
    m_buildsTable->setItemDelegateForColumn(4, new theme::PillDelegate(m_buildsTable));
    layout->addWidget(m_buildsTable, 1);

    return page;
}

void InfraPayloadsView::syncListenersFromState() {
    m_listenersModel->removeRows(0, m_listenersModel->rowCount());
    if (!m_state) return;

    for (const core::Listener& l : m_state->listeners()) {
        auto* idItem = new QStandardItem(l.id);
        idItem->setData(l.id, kRecordIdRole);
        idItem->setFont(theme::Tokens::monoFont(9.0));

        auto* nameItem = new QStandardItem(l.name);
        auto* protoItem = new QStandardItem(l.protocol);
        auto* hostItem = new QStandardItem(l.host);
        hostItem->setFont(theme::Tokens::monoFont(9.0));
        auto* portItem = new QStandardItem(QString::number(l.port));
        portItem->setFont(theme::Tokens::monoFont(9.0));

        const QString statusText = l.status.isEmpty() ? QStringLiteral("running") : l.status;
        auto* statusItem = new QStandardItem(statusText);
        statusItem->setData(QVariant::fromValue(listenerStatusPill(statusText)), kPillKindRole);
        statusItem->setTextAlignment(Qt::AlignCenter);

        m_listenersModel->appendRow({idItem, nameItem, protoItem, hostItem, portItem, statusItem});
    }
}

void InfraPayloadsView::resetForServerSwitch() {
    ++m_viewGen;
    if (m_quickPollTimer) m_quickPollTimer->stop();
    m_quickPollInFlight = false;
    m_quickSubmitInFlight = false;
    m_openingPayloadDialog = false;
    m_quickBuildId.clear();
    m_quickFilename.clear();
    if (m_quickBuildBtn) m_quickBuildBtn->setEnabled(true);
    if (m_quickSaveBtn) m_quickSaveBtn->setEnabled(false);
    setQuickStatus(QString());
    if (m_listenersModel) m_listenersModel->removeRows(0, m_listenersModel->rowCount());
    if (m_buildsModel) m_buildsModel->removeRows(0, m_buildsModel->rowCount());
    clearErrorBanner();
}

void InfraPayloadsView::refreshListeners() {
    if (!m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<InfraPayloadsView> self(this);
    m_api->get(QStringLiteral("/api/listeners"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("加载监听器失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapObject(body, &ok);
                   if (!ok) {
                       self->showErrorBanner(tr("解析监听器列表失败"));
                       return;
                   }
                   self->clearErrorBanner();
                   const QJsonArray arr = obj.value(QStringLiteral("listeners")).toArray();
                   QList<core::Listener> list;
                   list.reserve(arr.size());
                   for (const QJsonValue& val : arr) {
                       if (val.isObject()) {
                           list.append(core::Listener::fromJson(val.toObject()));
                       }
                   }
                   if (self->m_state) {
                       self->m_state->setListeners(list);
                   }
               });
}

void InfraPayloadsView::refreshBuilds() {
    if (!m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<InfraPayloadsView> self(this);
    m_api->get(QStringLiteral("/builds?format=json"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("加载构建日志失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapObject(body, &ok);
                   if (!ok) {
                       self->showErrorBanner(tr("解析构建日志响应失败"));
                       return;
                   }
                   self->clearErrorBanner();
                   QJsonArray logs = obj.value(QStringLiteral("Logs")).toArray();
                   if (logs.isEmpty()) {
                       logs = obj.value(QStringLiteral("logs")).toArray();
                   }
                   self->m_buildsModel->removeRows(0, self->m_buildsModel->rowCount());
                   for (const QJsonValue& val : logs) {
                       if (!val.isObject()) continue;
                       const QJsonObject r = val.toObject();
                       const QString bid = QString::number(r.value(QStringLiteral("id")).toInteger());
                       auto* idItem = new QStandardItem(bid);
                       idItem->setData(bid, kRecordIdRole);
                       idItem->setFont(theme::Tokens::monoFont(9.0));
                       auto* platItem = new QStandardItem(r.value(QStringLiteral("platform")).toString());
                       auto* fmtItem = new QStandardItem(r.value(QStringLiteral("format")).toString());
                       auto* fileItem = new QStandardItem(r.value(QStringLiteral("filename")).toString());
                       const QString st = r.value(QStringLiteral("status")).toString();
                       auto* statusItem = new QStandardItem(st);
                       statusItem->setData(QVariant::fromValue(buildStatusPill(st)), kPillKindRole);
                       statusItem->setTextAlignment(Qt::AlignCenter);
                       auto* tsItem = new QStandardItem(r.value(QStringLiteral("created_at")).toString());
                       self->m_buildsModel->appendRow({idItem, platItem, fmtItem, fileItem, statusItem, tsItem});
                   }
               });
}

QString InfraPayloadsView::selectedListenerId() const {
    const auto rows = m_listenersTable->selectionModel()->selectedRows();
    if (rows.isEmpty()) return {};
    return m_listenersModel->item(rows.first().row(), 0)->data(kRecordIdRole).toString();
}

QString InfraPayloadsView::selectedBuildId() const {
    const auto rows = m_buildsTable->selectionModel()->selectedRows();
    if (rows.isEmpty()) return {};
    return m_buildsModel->item(rows.first().row(), 0)->data(kRecordIdRole).toString();
}

void InfraPayloadsView::onCreateListenerClicked() {
    if (!m_api) return;
    openCreateListenerDialog();
}

void InfraPayloadsView::openCreateListenerDialog() {
    if (!m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<InfraPayloadsView> self(this);
    ListenerDialog dlg(this);
    if (dlg.exec() != QDialog::Accepted) return;
    if (!self || self->m_viewGen != gen || !self->m_api) return;

    self->m_api->postJson(QStringLiteral("/api/listeners"), dlg.requestPayload(),
                          [self, gen](const QByteArray&, int status, const QString& err) {
                              if (!self || self->m_viewGen != gen) return;
                              if (status < 200 || status >= 300 || !err.isEmpty()) {
                                  const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                                  self->showErrorBanner(tr("创建监听器失败：%1").arg(detail));
                                  return;
                              }
                              self->clearErrorBanner();
                              self->refreshListeners();
                          });
}

void InfraPayloadsView::onStartListenerClicked() {
    const QString id = selectedListenerId();
    if (id.isEmpty() || !m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<InfraPayloadsView> self(this);
    m_api->postJson(QStringLiteral("/api/listeners/%1/enable").arg(QString::fromLatin1(QUrl::toPercentEncoding(id))), QJsonObject{},
                    [self, gen](const QByteArray&, int status, const QString& err) {
                        if (!self || self->m_viewGen != gen) return;
                        if (status < 200 || status >= 300 || !err.isEmpty()) {
                            const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                            self->showErrorBanner(tr("启动监听器失败：%1").arg(detail));
                            return;
                        }
                        self->clearErrorBanner();
                        self->refreshListeners();
                    });
}

void InfraPayloadsView::onStopListenerClicked() {
    const QString id = selectedListenerId();
    if (id.isEmpty() || !m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<InfraPayloadsView> self(this);
    m_api->postJson(QStringLiteral("/api/listeners/%1/disable").arg(QString::fromLatin1(QUrl::toPercentEncoding(id))), QJsonObject{},
                    [self, gen](const QByteArray&, int status, const QString& err) {
                        if (!self || self->m_viewGen != gen) return;
                        if (status < 200 || status >= 300 || !err.isEmpty()) {
                            const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                            self->showErrorBanner(tr("停止监听器失败：%1").arg(detail));
                            return;
                        }
                        self->clearErrorBanner();
                        self->refreshListeners();
                    });
}

void InfraPayloadsView::onDeleteListenerClicked() {
    const QString id = selectedListenerId();
    if (id.isEmpty() || !m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<InfraPayloadsView> self(this);
    if (QMessageBox::question(this, tr("删除监听器"), tr("确定删除选中的监听器 #%1 吗？").arg(id)) != QMessageBox::Yes) {
        return;
    }
    if (!self || self->m_viewGen != gen || !self->m_api) return;
    self->m_api->deleteReq(QStringLiteral("/api/listeners/%1").arg(QString::fromLatin1(QUrl::toPercentEncoding(id))),
                           [self, gen](const QByteArray&, int status, const QString& err) {
                               if (!self || self->m_viewGen != gen) return;
                               if (status < 200 || status >= 300 || !err.isEmpty()) {
                                   const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                                   self->showErrorBanner(tr("删除监听器失败：%1").arg(detail));
                                   return;
                               }
                               self->clearErrorBanner();
                               self->refreshListeners();
                           });
}

void InfraPayloadsView::onGeneratePayloadClicked() {
    if (!m_api || m_openingPayloadDialog) return;
    m_openingPayloadDialog = true;
    const quint64 gen = m_viewGen;
    QPointer<InfraPayloadsView> self(this);
    // The Payloads destination only loads build history; listeners are needed
    // only by the payload dialog, so refresh them on demand right before it.
    m_api->get(QStringLiteral("/api/listeners"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   if (err.isEmpty() && status >= 200 && status < 300) {
                       bool ok = false;
                       const QJsonObject obj = unwrapObject(body, &ok);
                       if (ok && self->m_state) {
                           const QJsonArray arr = obj.value(QStringLiteral("listeners")).toArray();
                           QList<core::Listener> list;
                           list.reserve(arr.size());
                           for (const QJsonValue& val : arr) {
                               if (val.isObject()) {
                                   list.append(core::Listener::fromJson(val.toObject()));
                               }
                           }
                           self->m_state->setListeners(list);
                       }
                   }
                   PayloadDialog dlg(self->m_state, self->m_api, self);
                   connect(&dlg, &PayloadDialog::buildSubmitted, self, [self, gen](const QString&) {
                       if (self && self->m_viewGen == gen) self->refreshBuilds();
                   });
                   dlg.exec();
                   if (self && self->m_viewGen == gen) self->m_openingPayloadDialog = false;
               });
}

void InfraPayloadsView::onDownloadBuildClicked() {
    const QString id = selectedBuildId();
    if (id.isEmpty() || !m_api) return;
    const quint64 gen = m_viewGen;
    QPointer<InfraPayloadsView> self(this);
    const QString savePath = QFileDialog::getSaveFileName(this, tr("保存构建产物"), QStringLiteral("build-%1.bin").arg(id));
    if (!self || self->m_viewGen != gen || !self->m_api || savePath.isEmpty()) return;

    self->m_api->get(QStringLiteral("/builds/%1/download").arg(QString::fromLatin1(QUrl::toPercentEncoding(id))),
                     [self, savePath, gen](const QByteArray& body, int status, const QString& err) {
                         if (!self || self->m_viewGen != gen) return;
                         if (status < 200 || status >= 300 || !err.isEmpty()) {
                             const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                             self->showErrorBanner(tr("下载构建产物失败：%1").arg(detail));
                             return;
                         }
                         QFile file(savePath);
                         if (!file.open(QIODevice::WriteOnly)) {
                             self->showErrorBanner(tr("保存文件失败：%1").arg(file.errorString()));
                             return;
                         }
                         if (file.write(body) != body.size() || !file.flush()) {
                             self->showErrorBanner(tr("写入构建产物失败：%1").arg(file.errorString()));
                             return;
                         }
                         self->clearErrorBanner();
                     });
}

QString InfraPayloadsView::quickBuildStatusText() const {
    return m_quickStatusLabel ? m_quickStatusLabel->text() : QString{};
}

void InfraPayloadsView::quickBuild() {
    if (!m_api || !m_quickListenerCombo || m_quickSubmitInFlight) return;
    const QString listenerId = m_quickListenerCombo->currentData().toString();
    if (listenerId.isEmpty()) {
        showErrorBanner(tr("快速构建需要先选择监听器（列表为空时先创建或刷新监听器）"));
        return;
    }
    const QString fmt = m_quickFormatCombo->currentText().toLower();
    const QString arch = m_quickArchCombo->currentText();
    const QString filename = m_quickFilenameEdit->text().trimmed();
    const QString version = m_quickBuildVersionEdit->text().trimmed();
    QString endpoint = QStringLiteral("/generate/%1").arg(fmt);
    QUrlQuery form;
    form.addQueryItem(QStringLiteral("listener_id"), listenerId);
    form.addQueryItem(QStringLiteral("architecture"), arch);
    if (fmt == QLatin1String("linux")) {
        // /generate/linux builds a linux executable; payload_type is implied.
        endpoint = QStringLiteral("/generate/linux");
    } else {
        form.addQueryItem(QStringLiteral("payload_type"), fmt);
    }
    if (!filename.isEmpty()) form.addQueryItem(QStringLiteral("filename"), filename);
    if (!version.isEmpty()) form.addQueryItem(QStringLiteral("build_version"), version);
    if (fmt == QLatin1String("exe") && m_quickDisguiseCombo) {
        const QString disguise = m_quickDisguiseCombo->currentData().toString();
        if (!disguise.isEmpty()) form.addQueryItem(QStringLiteral("disguise_as"), disguise);
    }

    clearErrorBanner();
    m_quickSubmitInFlight = true;
    m_quickBuildBtn->setEnabled(false);
    m_quickSaveBtn->setEnabled(false);
    // Stop watching the previous build while the new one is being submitted:
    // a pending tick for the old id would otherwise fire during the submit
    // round-trip and could re-enable "保存产物" for a stale artifact.
    if (m_quickPollTimer) m_quickPollTimer->stop();
    m_quickPollInFlight = false;
    m_quickBuildId.clear();
    m_quickFilename = filename;
    setQuickStatus(tr("快速构建：正在提交 %1/%2...").arg(fmt, arch));

    const quint64 gen = m_viewGen;
    QPointer<InfraPayloadsView> self(this);
    m_api->postRaw(endpoint,
                   form.toString(QUrl::FullyEncoded).toUtf8().replace("+", "%2B"),
                   QStringLiteral("application/x-www-form-urlencoded"),
                   [self, fmt, gen](const QByteArray& body, int status, const QString& err) {
                       if (!self || self->m_viewGen != gen) return;
                       self->m_quickSubmitInFlight = false;
                       self->m_quickBuildBtn->setEnabled(true);
                       if (status < 200 || status >= 300 || !err.isEmpty()) {
                           const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                           self->setQuickStatus(tr("快速构建：失败（%1）").arg(detail));
                           self->showErrorBanner(tr("快速构建失败：%1").arg(detail));
                           return;
                       }
                       bool ok = false;
                       const QJsonObject obj = unwrapObject(body, &ok);
                       if (!ok) {
                           self->setQuickStatus(tr("快速构建：解析响应失败"));
                           return;
                       }
                       QString bid;
                       const QJsonValue bidVal = obj.value(QStringLiteral("build_id"));
                       if (bidVal.isString()) bid = bidVal.toString();
                       else if (bidVal.isDouble()) bid = QString::number(bidVal.toInteger());
                       if (bid.isEmpty()) {
                           const QJsonValue idVal = obj.value(QStringLiteral("id"));
                           if (idVal.isString()) bid = idVal.toString();
                           else if (idVal.isDouble()) bid = QString::number(idVal.toInteger());
                       }
                       if (bid.isEmpty() || bid == QLatin1String("0")) {
                           self->setQuickStatus(tr("快速构建：响应中没有 build_id（%1）").arg(fmt));
                           return;
                       }
                       self->m_quickBuildId = bid;
                       const QString st = obj.value(QStringLiteral("status")).toString().toLower();
                       if (st == QLatin1String("completed") || st == QLatin1String("ready") ||
                           st == QLatin1String("success")) {
                           self->setQuickStatus(tr("快速构建：完成（ID %1）").arg(bid));
                           self->m_quickSaveBtn->setEnabled(true);
                       } else {
                           self->setQuickStatus(tr("快速构建：构建中（ID %1）...").arg(bid));
                           self->m_quickPollTimer->start();
                       }
                       self->refreshBuilds();
                   });
}

void InfraPayloadsView::pollQuickBuild() {
    if (!m_api || m_quickBuildId.isEmpty()) {
        m_quickPollTimer->stop();
        return;
    }
    if (m_quickPollInFlight) {
        return;
    }
    m_quickPollInFlight = true;
    const QString bid = m_quickBuildId;
    const quint64 gen = m_viewGen;
    QPointer<InfraPayloadsView> self(this);
    m_api->get(QStringLiteral("/generate/builds/%1").arg(QString::fromLatin1(QUrl::toPercentEncoding(bid))),
               [self, bid, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   // Ignore a late poll response for a build that has since
                   // been replaced by a newer quick build.
                   if (self->m_quickBuildId != bid) {
                       return;
                   }
                   self->m_quickPollInFlight = false;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       self->m_quickPollTimer->stop();
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->setQuickStatus(tr("快速构建：状态查询失败（%1）").arg(detail));
                       self->showErrorBanner(tr("查询构建进度失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapObject(body, &ok);
                   if (!ok) return;
                   const QString st = obj.value(QStringLiteral("status")).toString().toLower();
                   if (st == QLatin1String("success") || st == QLatin1String("completed") ||
                       st == QLatin1String("ready")) {
                       self->m_quickPollTimer->stop();
                       self->setQuickStatus(tr("快速构建：完成（ID %1）").arg(bid));
                       self->m_quickSaveBtn->setEnabled(true);
                       self->refreshBuilds();
                   } else if (st == QLatin1String("failed") || st == QLatin1String("error")) {
                       self->m_quickPollTimer->stop();
                       const QString bErr = obj.value(QStringLiteral("error")).toString();
                       self->setQuickStatus(tr("快速构建：失败（ID %1）").arg(bid));
                       self->showErrorBanner(bErr.isEmpty() ? tr("构建失败") : bErr);
                   }
               });
}

void InfraPayloadsView::saveQuickBuild() {
    if (!m_api || m_quickBuildId.isEmpty()) return;
    const quint64 gen = m_viewGen;
    const QString expectedBid = m_quickBuildId;
    QPointer<InfraPayloadsView> self(this);
    const QString defaultName = m_quickFilename.isEmpty()
        ? QStringLiteral("build-%1.bin").arg(m_quickBuildId)
        : m_quickFilename;
    const QString savePath = QFileDialog::getSaveFileName(this, tr("保存构建产物"), defaultName);
    if (!self || self->m_viewGen != gen || self->m_quickBuildId != expectedBid || savePath.isEmpty()) return;
    self->saveQuickBuildTo(savePath);
}

void InfraPayloadsView::saveQuickBuildTo(const QString& savePath) {
    if (!m_api || m_quickBuildId.isEmpty() || savePath.isEmpty()) return;
    const QString bid = m_quickBuildId;
    const quint64 gen = m_viewGen;
    QPointer<InfraPayloadsView> self(this);
    m_api->get(QStringLiteral("/generate/builds/%1/download").arg(QString::fromLatin1(QUrl::toPercentEncoding(bid))),
               [self, savePath, bid, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("下载构建产物失败：%1").arg(detail));
                       return;
                   }
                   QFile file(savePath);
                   if (!file.open(QIODevice::WriteOnly)) {
                       self->showErrorBanner(tr("保存文件失败：%1").arg(file.errorString()));
                       return;
                   }
                   if (file.write(body) != body.size() || !file.flush()) {
                       self->showErrorBanner(tr("写入构建产物失败：%1").arg(file.errorString()));
                       return;
                   }
                   self->clearErrorBanner();
                   self->setQuickStatus(tr("快速构建：已保存 %1（%2 字节，ID %3）")
                                            .arg(savePath).arg(body.size()).arg(bid));
               });
}

void InfraPayloadsView::showErrorBanner(const QString& message) {
    if (!m_errorBanner || !m_errorLabel) return;
    m_errorLabel->setText(message);
    m_errorBanner->show();
}

void InfraPayloadsView::setQuickStatus(const QString& text) {
    if (m_quickStatusLabel) m_quickStatusLabel->setText(text);
}

void InfraPayloadsView::clearErrorBanner() {
    if (!m_errorBanner) return;
    m_errorBanner->hide();
    if (m_errorLabel) m_errorLabel->clear();
}

} // namespace zshell::ui
