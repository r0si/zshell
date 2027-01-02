#include "ui/views/sessions_view.h"

#include "core/app_state.h"
#include "models/beacon_table_model.h"
#include "net/transport_iface.h"
#include "ui/theme/page_header.h"
#include "ui/theme/pill_delegate.h"
#include "ui/theme/svg_icon_provider.h"
#include "ui/theme/theme_tokens.h"

#include <QAbstractItemView>
#include <QButtonGroup>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QItemSelectionModel>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLayout>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QSpinBox>
#include <QStackedWidget>
#include <QTableView>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

namespace zshell::ui {
namespace {

QToolButton* makeFilterChip(const QString& text, const QString& objectName, QWidget* parent) {
    auto* btn = new QToolButton(parent);
    btn->setObjectName(objectName);
    btn->setProperty("chip", true);
    btn->setText(text);
    btn->setCheckable(true);
    btn->setAutoRaise(false);
    btn->setFixedHeight(28);
    return btn;
}

} // namespace

SessionsView::SessionsView(core::AppState* state,
                           net::TransportIface* api,
                           QWidget* parent)
    : QWidget(parent),
      m_state(state),
      m_api(api) {
    setProperty("surface", QStringLiteral("canvas"));

    m_model = new models::BeaconTableModel(this);
    m_proxyModel = new models::BeaconFilterProxyModel(this);
    m_proxyModel->setSourceModel(m_model);

    setupUi();
    wireState();

    if (m_state) {
        m_model->setBeacons(m_state->beacons());
    }
    updateSummaryCount();
    // Surface tasks that were already waiting for approval when the page
    // opens, instead of waiting for the first manual refresh.
    QTimer::singleShot(0, this, &SessionsView::refreshAgentTasks);
}

void SessionsView::setupUi() {
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(16, 14, 16, 14);
    rootLayout->setSpacing(10);

    auto* pageHeader = new PageHeader(
        QStringLiteral("SESSIONS"),
        tr("会话管理"),
        tr("管理在线 Beacon、查看当前窗口，并通过右键菜单打开独立工作区"),
        this);
    auto* workspaceHint = new QLabel(tr("右键会话 · 独立窗口工作区"), pageHeader);
    workspaceHint->setObjectName(QStringLiteral("sessionsWorkspaceHint"));
    workspaceHint->setProperty("role", QStringLiteral("hintPill"));
    workspaceHint->setAlignment(Qt::AlignCenter);
    pageHeader->addAction(workspaceHint);
    rootLayout->addWidget(pageHeader);

    // Top toolbar bar (2 tidy rows so nothing overflows at 960px window width)
    auto* toolbarFrame = new QFrame(this);
    toolbarFrame->setObjectName(QStringLiteral("sessionsToolbarCard"));
    toolbarFrame->setProperty("panel", QStringLiteral("surface"));
    auto* toolbarVBox = new QVBoxLayout(toolbarFrame);
    toolbarVBox->setContentsMargins(12, 8, 12, 8);
    toolbarVBox->setSpacing(8);

    auto* primaryRow = new QHBoxLayout();
    primaryRow->setContentsMargins(0, 0, 0, 0);
    primaryRow->setSpacing(6);

    // [列表 | 拓扑] segmented toggle
    auto* toggleHost = new QFrame(toolbarFrame);
    toggleHost->setProperty("role", QStringLiteral("segmented"));
    auto* toggleLayout = new QHBoxLayout(toggleHost);
    toggleLayout->setContentsMargins(2, 2, 2, 2);
    toggleLayout->setSpacing(2);

    m_viewToggleGroup = new QButtonGroup(this);
    m_viewToggleGroup->setExclusive(true);

    m_listToggleBtn = new QToolButton(toggleHost);
    m_listToggleBtn->setObjectName(QStringLiteral("viewToggleList"));
    m_listToggleBtn->setProperty("segment", true);
    m_listToggleBtn->setText(tr("列表"));
    m_listToggleBtn->setIcon(theme::svgIcon(QStringLiteral("sessions"), theme::Tokens::textSecondary, 14));
    m_listToggleBtn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    m_listToggleBtn->setCheckable(true);
    m_listToggleBtn->setChecked(true);
    m_listToggleBtn->setFixedHeight(24);

    m_topoToggleBtn = new QToolButton(toggleHost);
    m_topoToggleBtn->setObjectName(QStringLiteral("viewToggleTopology"));
    m_topoToggleBtn->setProperty("segment", true);
    m_topoToggleBtn->setText(tr("拓扑"));
    m_topoToggleBtn->setIcon(theme::svgIcon(QStringLiteral("topology"), theme::Tokens::textSecondary, 14));
    m_topoToggleBtn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    m_topoToggleBtn->setCheckable(true);
    m_topoToggleBtn->setFixedHeight(24);

    m_viewToggleGroup->addButton(m_listToggleBtn, 0);
    m_viewToggleGroup->addButton(m_topoToggleBtn, 1);
    toggleLayout->addWidget(m_listToggleBtn);
    toggleLayout->addWidget(m_topoToggleBtn);
    primaryRow->addWidget(toggleHost);

    // Search input
    m_searchEdit = new QLineEdit(toolbarFrame);
    m_searchEdit->setObjectName(QStringLiteral("sessionsSearchEdit"));
    m_searchEdit->setPlaceholderText(tr("搜索主机名、IP、用户、当前窗口、备注或标签..."));
    m_searchEdit->setClearButtonEnabled(true);
    m_searchEdit->setMinimumWidth(160);
    m_searchEdit->setMaximumWidth(460);
    primaryRow->addWidget(m_searchEdit, 1);

    primaryRow->addStretch(1);

    m_countLabel = new QLabel(tr("0 台会话"), toolbarFrame);
    m_countLabel->setProperty("role", QStringLiteral("muted"));
    primaryRow->addWidget(m_countLabel);

    m_refreshBtn = new QPushButton(tr("刷新"), toolbarFrame);
    m_refreshBtn->setObjectName(QStringLiteral("sessionsRefreshBtn"));
    m_refreshBtn->setIcon(theme::svgIcon(QStringLiteral("refresh"), theme::Tokens::textSecondary, 14));
    m_refreshBtn->setIconSize(QSize(14, 14));
    m_refreshBtn->setFixedHeight(28);
    connect(m_refreshBtn, &QPushButton::clicked, this, &SessionsView::refreshBeacons);
    primaryRow->addWidget(m_refreshBtn);

    toolbarVBox->addLayout(primaryRow);

    auto* toolbarDivider = new QFrame(toolbarFrame);
    toolbarDivider->setProperty("role", QStringLiteral("divider"));
    toolbarDivider->setFixedHeight(1);
    toolbarVBox->addWidget(toolbarDivider);

    auto* quickRow = new QHBoxLayout();
    quickRow->setContentsMargins(0, 0, 0, 0);
    quickRow->setSpacing(6);

    // Status filter chips
    m_statusChipGroup = new QButtonGroup(this);
    m_statusChipGroup->setExclusive(true);

    struct ChipSpec {
        const char* objectName;
        const char* label;
        const char* statusValue;
    };
    const ChipSpec chips[] = {
        {"statusChipAll", QT_TR_NOOP("全部"), ""},
        {"statusChipOnline", QT_TR_NOOP("在线"), "online"},
        {"statusChipSleep", QT_TR_NOOP("休眠"), "sleep"},
        {"statusChipOffline", QT_TR_NOOP("离线"), "offline"},
    };

    for (int i = 0; i < 4; ++i) {
        auto* chip = makeFilterChip(tr(chips[i].label), QString::fromLatin1(chips[i].objectName), toolbarFrame);
        if (i == 0) {
            chip->setChecked(true);
        }
        m_statusChipGroup->addButton(chip, i);
        quickRow->addWidget(chip);

        const QString statusVal = QString::fromLatin1(chips[i].statusValue);
        connect(chip, &QToolButton::clicked, this, [this, statusVal]() {
            m_proxyModel->setStatusFilter(statusVal);
            updateSummaryCount();
        });
    }

    auto* groupSep = new QFrame(toolbarFrame);
    groupSep->setFrameShape(QFrame::VLine);
    groupSep->setProperty("role", QStringLiteral("statusSeparator"));
    groupSep->setFixedHeight(18);
    quickRow->addWidget(groupSep);

    m_browserHistoryBtn = new QPushButton(tr("获取浏览器历史"), toolbarFrame);
    m_browserHistoryBtn->setObjectName(QStringLiteral("sessionsBrowserHistoryBtn"));
    m_browserHistoryBtn->setIcon(theme::svgIcon(QStringLiteral("events"), theme::Tokens::textSecondary, 14));
    m_browserHistoryBtn->setIconSize(QSize(14, 14));
    m_browserHistoryBtn->setFixedHeight(28);
    m_browserHistoryBtn->setToolTip(tr("对选中的会话下发 browser_history 任务（browser=all），读取目标本机 Chromium/Firefox/Safari 浏览历史"));
    connect(m_browserHistoryBtn, &QPushButton::clicked, this, &SessionsView::collectBrowserHistory);
    quickRow->addWidget(m_browserHistoryBtn);

    m_qqContactsBtn = new QPushButton(tr("获取 QQ 联系人"), toolbarFrame);
    m_qqContactsBtn->setObjectName(QStringLiteral("sessionsQQContactsBtn"));
    m_qqContactsBtn->setIcon(theme::svgIcon(QStringLiteral("profile"), theme::Tokens::textSecondary, 14));
    m_qqContactsBtn->setIconSize(QSize(14, 14));
    m_qqContactsBtn->setFixedHeight(28);
    m_qqContactsBtn->setToolTip(tr("对选中的会话下发 qq_contacts 任务，读取目标本机已登录 QQ 的好友与群列表"));
    connect(m_qqContactsBtn, &QPushButton::clicked, this, &SessionsView::collectQQContacts);
    quickRow->addWidget(m_qqContactsBtn);

    m_wechatContactsBtn = new QPushButton(tr("获取微信联系人"), toolbarFrame);
    m_wechatContactsBtn->setObjectName(QStringLiteral("sessionsWechatContactsBtn"));
    m_wechatContactsBtn->setIcon(theme::svgIcon(QStringLiteral("profile"), theme::Tokens::textSecondary, 14));
    m_wechatContactsBtn->setIconSize(QSize(14, 14));
    m_wechatContactsBtn->setFixedHeight(28);
    m_wechatContactsBtn->setToolTip(tr("对选中的会话下发 wechat_history 任务（filter=contacts），读取目标本机微信联系人"));
    connect(m_wechatContactsBtn, &QPushButton::clicked, this, &SessionsView::collectWechatContacts);
    quickRow->addWidget(m_wechatContactsBtn);
    quickRow->addStretch(1);

    toolbarVBox->addLayout(quickRow);

    rootLayout->addWidget(toolbarFrame);

    // Inline error banner (hidden unless a request fails)
    m_errorBanner = new QFrame(this);
    m_errorBanner->setObjectName(QStringLiteral("sessionsErrorBanner"));
    m_errorBanner->setProperty("role", QStringLiteral("errorBanner"));
    auto* errLayout = new QHBoxLayout(m_errorBanner);
    errLayout->setContentsMargins(12, 8, 10, 8);
    errLayout->setSpacing(8);
    m_errorLabel = new QLabel(m_errorBanner);
    m_errorLabel->setObjectName(QStringLiteral("sessionsErrorLabel"));
    m_errorLabel->setProperty("role", QStringLiteral("error"));
    m_errorLabel->setWordWrap(true);
    errLayout->addWidget(m_errorLabel, 1);
    auto* errCloseBtn = new QToolButton(m_errorBanner);
    errCloseBtn->setText(tr("关闭"));
    errCloseBtn->setProperty("role", QStringLiteral("errorLink"));
    connect(errCloseBtn, &QToolButton::clicked, this, &SessionsView::clearErrorBanner);
    errLayout->addWidget(errCloseBtn);
    m_errorBanner->hide();
    rootLayout->addWidget(m_errorBanner);

    // Direct action feedback for the right-click interaction actions: results
    // are shown on the sessions page itself, without opening a workspace.
    m_actionNoticeBanner = new QFrame(this);
    m_actionNoticeBanner->setObjectName(QStringLiteral("sessionsActionNotice"));
    m_actionNoticeBanner->setProperty("role", QStringLiteral("infoBanner"));
    auto* noticeLayout = new QHBoxLayout(m_actionNoticeBanner);
    noticeLayout->setContentsMargins(12, 6, 12, 6);
    noticeLayout->setSpacing(8);
    m_actionNoticeLabel = new QLabel(m_actionNoticeBanner);
    m_actionNoticeLabel->setObjectName(QStringLiteral("sessionsActionNoticeLabel"));
    m_actionNoticeLabel->setWordWrap(true);
    noticeLayout->addWidget(m_actionNoticeLabel, 1);
    m_actionNoticeTimer = new QTimer(this);
    m_actionNoticeTimer->setSingleShot(true);
    connect(m_actionNoticeTimer, &QTimer::timeout, this, &SessionsView::clearActionNotice);
    m_actionNoticeBanner->hide();
    rootLayout->addWidget(m_actionNoticeBanner);

    // Pending-approval tasks panel (hidden while nothing awaits approval).
    m_pendingTasksPanel = new QFrame(this);
    m_pendingTasksPanel->setObjectName(QStringLiteral("sessionsPendingTasksPanel"));
    m_pendingTasksPanel->setProperty("panel", QStringLiteral("surface"));
    auto* pendingLayout = new QVBoxLayout(m_pendingTasksPanel);
    pendingLayout->setContentsMargins(12, 8, 12, 8);
    pendingLayout->setSpacing(6);
    m_pendingTasksLabel = new QLabel(tr("待审批任务"), m_pendingTasksPanel);
    m_pendingTasksLabel->setObjectName(QStringLiteral("sessionsPendingTasksLabel"));
    pendingLayout->addWidget(m_pendingTasksLabel);
    m_pendingTasksHost = new QWidget(m_pendingTasksPanel);
    m_pendingTasksHost->setObjectName(QStringLiteral("sessionsPendingTasksHost"));
    auto* pendingHostLayout = new QVBoxLayout(m_pendingTasksHost);
    pendingHostLayout->setContentsMargins(0, 0, 0, 0);
    pendingHostLayout->setSpacing(4);
    pendingLayout->addWidget(m_pendingTasksHost);
    m_pendingTasksPanel->hide();
    rootLayout->addWidget(m_pendingTasksPanel);

    // Stacked main area (0: Table, 1: Topology)
    m_stack = new QStackedWidget(this);

    m_tableView = new QTableView(m_stack);
    m_tableView->setObjectName(QStringLiteral("sessionsTableView"));
    m_tableView->setModel(m_proxyModel);
    m_tableView->setAlternatingRowColors(true);
    m_tableView->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_tableView->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_tableView->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_tableView->setSortingEnabled(true);
    m_tableView->setShowGrid(false);
    m_tableView->setWordWrap(false);
    m_tableView->setContextMenuPolicy(Qt::CustomContextMenu);

    m_tableView->verticalHeader()->hide();
    m_tableView->verticalHeader()->setSectionResizeMode(QHeaderView::Fixed);
    m_tableView->verticalHeader()->setDefaultSectionSize(34);

    auto* header = m_tableView->horizontalHeader();
    header->setStretchLastSection(true);
    header->setHighlightSections(false);
    header->setSectionResizeMode(QHeaderView::Interactive);
    header->setMinimumSectionSize(60);
    header->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);

    auto* pillDelegate = new theme::PillDelegate(m_tableView);
    m_tableView->setItemDelegateForColumn(models::BeaconTableModel::ColStatus, pillDelegate);
    m_tableView->setItemDelegateForColumn(models::BeaconTableModel::ColUser, pillDelegate);

    m_tableView->setColumnWidth(models::BeaconTableModel::ColStatus, 74);
    m_tableView->setColumnWidth(models::BeaconTableModel::ColHostname, 120);
    m_tableView->setColumnWidth(models::BeaconTableModel::ColIp, 130);
    m_tableView->setColumnWidth(models::BeaconTableModel::ColUser, 120);
    m_tableView->setColumnWidth(models::BeaconTableModel::ColOsArch, 110);
    m_tableView->setColumnWidth(models::BeaconTableModel::ColProcess, 165);
    m_tableView->setColumnWidth(models::BeaconTableModel::ColSleep, 92);
    m_tableView->setColumnWidth(models::BeaconTableModel::ColActiveWindow, 240);
    m_tableView->setColumnWidth(models::BeaconTableModel::ColLastSeen, 135);
    // 备注 is the trailing elastic column; 当前窗口 keeps a generous fixed
    // width so the operator's foreground window stays readable.
    m_tableView->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
    m_tableView->setMouseTracking(true);

    m_stack->addWidget(m_tableView);

    // Index 1 placeholder for Task 11 TopologyView
    auto* topoPlaceholder = new QFrame(m_stack);
    topoPlaceholder->setProperty("panel", QStringLiteral("surface"));
    auto* topoLayout = new QVBoxLayout(topoPlaceholder);
    topoLayout->setAlignment(Qt::AlignCenter);
    auto* topoLabel = new QLabel(tr("拓扑视图将在后续任务中加载"), topoPlaceholder);
    topoLabel->setProperty("role", QStringLiteral("muted"));
    topoLayout->addWidget(topoLabel);
    m_topologyWidget = topoPlaceholder;
    m_stack->addWidget(m_topologyWidget);

    rootLayout->addWidget(m_stack, 1);

    connect(m_viewToggleGroup, &QButtonGroup::idClicked, m_stack, &QStackedWidget::setCurrentIndex);
    connect(m_searchEdit, &QLineEdit::textChanged, this, [this](const QString& text) {
        m_proxyModel->setSearchText(text);
        updateSummaryCount();
    });
    connect(m_tableView->selectionModel(), &QItemSelectionModel::selectionChanged,
            this, &SessionsView::onSelectionChanged);
    connect(m_tableView, &QTableView::customContextMenuRequested,
            this, &SessionsView::onTableContextMenuRequested);
    if (m_state) {
        connect(m_state, &core::AppState::taskUpdated, this, [this](const core::Task& task) {
            if (task.status == QLatin1String("pending_approval") || !m_pendingTasks.isEmpty()) {
                refreshAgentTasks();
            }
        });
    }
}

void SessionsView::wireState() {
    if (!m_state) {
        return;
    }
    connect(m_state, &core::AppState::beaconsReset, this, [this]() {
        m_model->setBeacons(m_state->beacons());
        updateSummaryCount();
    });
    connect(m_state, &core::AppState::beaconUpserted, this, [this](const core::Beacon& b) {
        m_model->upsertBeacon(b);
        updateSummaryCount();
    });
    connect(m_state, &core::AppState::beaconRemoved, this, [this](const QString& id) {
        m_model->removeBeacon(id);
        updateSummaryCount();
    });
    connect(m_proxyModel, &QAbstractItemModel::rowsInserted, this, [this]() { updateSummaryCount(); });
    connect(m_proxyModel, &QAbstractItemModel::rowsRemoved, this, [this]() { updateSummaryCount(); });
    connect(m_proxyModel, &QAbstractItemModel::modelReset, this, [this]() { updateSummaryCount(); });
}

void SessionsView::setTopologyWidget(QWidget* widget) {
    if (!widget || widget == m_topologyWidget) {
        return;
    }
    const int currentIdx = m_stack->currentIndex();
    if (m_topologyWidget) {
        m_stack->removeWidget(m_topologyWidget);
        m_topologyWidget->deleteLater();
    }
    m_topologyWidget = widget;
    m_stack->insertWidget(1, m_topologyWidget);
    m_stack->setCurrentIndex(currentIdx);
}

void SessionsView::selectBeaconById(const QString& id) {
    if (id.isEmpty()) {
        return;
    }
    const int srcRow = m_model->rowForId(id);
    if (srcRow < 0) {
        return;
    }
    const QModelIndex srcIdx = m_model->index(srcRow, 0);
    const QModelIndex proxyIdx = m_proxyModel->mapFromSource(srcIdx);
    if (!proxyIdx.isValid()) {
        return;
    }
    m_tableView->selectRow(proxyIdx.row());
    m_tableView->scrollTo(proxyIdx, QAbstractItemView::EnsureVisible);
    if (const core::Beacon* b = m_model->beaconAt(srcRow)) {
        emit beaconSelected(*b);
    }
}

QList<core::Beacon> SessionsView::selectedBeacons() const {
    QList<core::Beacon> out;
    if (!m_tableView->selectionModel()) {
        return out;
    }
    const QModelIndexList rows = m_tableView->selectionModel()->selectedRows();
    out.reserve(rows.size());
    for (const QModelIndex& proxyIdx : rows) {
        if (const core::Beacon* b = beaconForProxyIndex(proxyIdx)) {
            out.append(*b);
        }
    }
    return out;
}

void SessionsView::resetForServerSwitch() {
    ++m_refreshGen;
    m_tasksRefreshInFlight = false;
    m_pendingTasks.clear();
    if (m_refreshBtn) {
        m_refreshBtn->setEnabled(true);
    }
    clearErrorBanner();
    clearActionNotice();
    rebuildPendingTasksPanel();
}

void SessionsView::refreshBeacons() {
    if (!m_api || !m_state) {
        return;
    }
    clearErrorBanner();
    m_refreshBtn->setEnabled(false);
    const quint64 gen = m_refreshGen;
    QPointer<SessionsView> guard(this);
    m_api->get(QStringLiteral("/api/agents"), [guard, gen](const QByteArray& body, int status, const QString& err) {
        if (!guard || guard->m_refreshGen != gen) {
            return;
        }
        guard->m_refreshBtn->setEnabled(true);
        if (!err.isEmpty() || status < 200 || status >= 300) {
            const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
            guard->showErrorBanner(tr("刷新会话列表失败: %1").arg(reason));
            return;
        }
        if (guard->m_state) {
            guard->m_state->setBeacons(core::parseBeaconsResponse(body));
        }
        guard->refreshAgentTasks();
    });
}

void SessionsView::collectQQContacts() {
    if (!m_api) {
        return;
    }
    const QList<core::Beacon> targets = selectedBeacons();
    if (targets.isEmpty()) {
        showErrorBanner(tr("请先选择至少一台会话，再获取 QQ 联系人。"));
        return;
    }
    clearErrorBanner();
    QPointer<SessionsView> guard(this);
    for (const core::Beacon& b : targets) {
        const QString host = b.hostname.isEmpty() ? b.id : b.hostname;
        const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(b.id));
        m_api->postJson(
            QStringLiteral("/agents/%1/qq_contacts").arg(encodedId),
            QJsonObject{{QStringLiteral("filter"), QStringLiteral("contacts")}},
            [guard, host](const QByteArray& body, int status, const QString& err) {
                if (!guard) {
                    return;
                }
                if (!err.isEmpty() || status < 200 || status >= 300) {
                    const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                    guard->showErrorBanner(tr("获取 %1 的 QQ 联系人失败: %2").arg(host, reason));
                    return;
                }
                QJsonObject root = QJsonDocument::fromJson(body).object();
                QJsonObject data = root.value(QStringLiteral("data")).toObject();
                if (data.isEmpty()) {
                    data = root;
                }
                const QString taskId = data.value(QStringLiteral("task_id")).toVariant().toString();
                const QString taskStatus = data.value(QStringLiteral("status")).toString();
                if (taskStatus == QLatin1String("pending_approval")) {
                    guard->showActionNotice(
                        tr("获取 %1 的 QQ 联系人已提交审批（任务 #%2）。").arg(host, taskId));
                } else {
                    guard->showActionNotice(
                        tr("已下发获取 %1 的 QQ 联系人（任务 #%2），结果可在交互终端查看。")
                            .arg(host, taskId));
                }
                guard->refreshAgentTasks();
            });
    }
}

void SessionsView::collectBrowserHistory() {
    if (!m_api) {
        return;
    }
    const QList<core::Beacon> targets = selectedBeacons();
    if (targets.isEmpty()) {
        showErrorBanner(tr("请先选择至少一台会话，再获取浏览器历史。"));
        return;
    }
    clearErrorBanner();
    QPointer<SessionsView> guard(this);
    for (const core::Beacon& b : targets) {
        const QString host = b.hostname.isEmpty() ? b.id : b.hostname;
        const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(b.id));
        m_api->postJson(
            QStringLiteral("/agents/%1/browser_history").arg(encodedId),
            QJsonObject{{QStringLiteral("browser"), QStringLiteral("all")}},
            [guard, host](const QByteArray& body, int status, const QString& err) {
                if (!guard) {
                    return;
                }
                if (!err.isEmpty() || status < 200 || status >= 300) {
                    const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                    guard->showErrorBanner(tr("获取 %1 的浏览器历史失败: %2").arg(host, reason));
                    return;
                }
                QJsonObject root = QJsonDocument::fromJson(body).object();
                QJsonObject data = root.value(QStringLiteral("data")).toObject();
                if (data.isEmpty()) {
                    data = root;
                }
                const QString taskId = data.value(QStringLiteral("task_id")).toVariant().toString();
                const QString taskStatus = data.value(QStringLiteral("status")).toString();
                if (taskStatus == QLatin1String("pending_approval")) {
                    guard->showActionNotice(
                        tr("获取 %1 的浏览器历史已提交审批（任务 #%2）。").arg(host, taskId));
                } else {
                    guard->showActionNotice(
                        tr("已下发获取 %1 的浏览器历史（任务 #%2），结果可在交互终端查看。")
                            .arg(host, taskId));
                }
                guard->refreshAgentTasks();
            });
    }
}

void SessionsView::collectWechatContacts() {
    if (!m_api) {
        return;
    }
    const QList<core::Beacon> targets = selectedBeacons();
    if (targets.isEmpty()) {
        showErrorBanner(tr("请先选择至少一台会话，再获取微信联系人。"));
        return;
    }
    clearErrorBanner();
    QPointer<SessionsView> guard(this);
    for (const core::Beacon& b : targets) {
        const QString host = b.hostname.isEmpty() ? b.id : b.hostname;
        const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(b.id));
        m_api->postJson(
            QStringLiteral("/agents/%1/wechat_history").arg(encodedId),
            QJsonObject{{QStringLiteral("filter"), QStringLiteral("contacts")}},
            [guard, host](const QByteArray& body, int status, const QString& err) {
                if (!guard) {
                    return;
                }
                if (!err.isEmpty() || status < 200 || status >= 300) {
                    const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                    guard->showErrorBanner(tr("获取 %1 的微信联系人失败: %2").arg(host, reason));
                    return;
                }
                QJsonObject root = QJsonDocument::fromJson(body).object();
                QJsonObject data = root.value(QStringLiteral("data")).toObject();
                if (data.isEmpty()) {
                    data = root;
                }
                const QString taskId = data.value(QStringLiteral("task_id")).toVariant().toString();
                const QString taskStatus = data.value(QStringLiteral("status")).toString();
                if (taskStatus == QLatin1String("pending_approval")) {
                    guard->showActionNotice(
                        tr("获取 %1 的微信联系人已提交审批（任务 #%2）。").arg(host, taskId));
                } else {
                    guard->showActionNotice(
                        tr("已下发获取 %1 的微信联系人（任务 #%2），结果可在交互终端查看。")
                            .arg(host, taskId));
                }
                guard->refreshAgentTasks();
            });
    }
}

// refreshAgentTasks polls the task list for tasks waiting in pending_approval.
// Read-only; failures are silent because the panel is an aid, not a hard
// dependency of the sessions page.
void SessionsView::refreshAgentTasks() {
    if (!m_api || m_tasksRefreshInFlight) {
        return;
    }
    m_tasksRefreshInFlight = true;
    const quint64 gen = m_refreshGen;
    QPointer<SessionsView> guard(this);
    m_api->get(QStringLiteral("/tasks?status=pending_approval&page_size=50"),
               [guard, gen](const QByteArray& body, int status, const QString&) {
                   if (!guard || guard->m_refreshGen != gen) {
                       return;
                   }
                   guard->m_tasksRefreshInFlight = false;
                   if (status < 200 || status >= 300) {
                       return;
                   }
                   QList<core::Task> pending;
                   const QJsonObject root = QJsonDocument::fromJson(body).object();
                   QJsonArray rows = root.value(QStringLiteral("tasks")).toArray();
                   if (rows.isEmpty() && root.value(QStringLiteral("data")).isObject()) {
                       rows = root.value(QStringLiteral("data")).toObject().value(QStringLiteral("tasks")).toArray();
                   }
                   for (const QJsonValue& v : rows) {
                       const QJsonObject obj = v.toObject();
                       if (obj.value(QStringLiteral("status")).toString() != QStringLiteral("pending_approval")) {
                           continue;
                       }
                       pending.append(core::Task::fromJson(obj));
                   }
                   guard->m_pendingTasks = pending;
                   guard->rebuildPendingTasksPanel();
               });
}

void SessionsView::rebuildPendingTasksPanel() {
    if (!m_pendingTasksPanel || !m_pendingTasksHost) {
        return;
    }
    QLayout* pendingHostLayout = m_pendingTasksHost->layout();
    while (QLayoutItem* item = pendingHostLayout->takeAt(0)) {
        if (QWidget* w = item->widget()) {
            w->deleteLater();
        }
        delete item;
    }
    if (m_pendingTasks.isEmpty()) {
        m_pendingTasksPanel->hide();
        return;
    }
    m_pendingTasksLabel->setText(tr("待审批任务（%1）— 需另一名操作员批准").arg(m_pendingTasks.size()));
    for (const core::Task& task : m_pendingTasks) {
        auto* row = new QWidget(m_pendingTasksHost);
        auto* rowLayout = new QHBoxLayout(row);
        rowLayout->setContentsMargins(0, 0, 0, 0);
        rowLayout->setSpacing(8);
        auto* desc = new QLabel(
            tr("#%1 · %2 · %3 · 创建人: %4")
                .arg(task.id,
                     task.type.isEmpty() ? QStringLiteral("-") : task.type,
                     task.command.isEmpty() ? QStringLiteral("-") : task.command,
                     task.createdBy.isEmpty() ? QStringLiteral("-") : task.createdBy),
            row);
        desc->setProperty("role", QStringLiteral("muted"));
        desc->setTextInteractionFlags(Qt::TextSelectableByMouse);
        desc->setToolTip(task.command);
        rowLayout->addWidget(desc, 1);
        auto* approveBtn = new QPushButton(tr("批准"), row);
        approveBtn->setObjectName(QStringLiteral("pendingApprove_%1").arg(task.id));
        auto* rejectBtn = new QPushButton(tr("拒绝"), row);
        rejectBtn->setObjectName(QStringLiteral("pendingReject_%1").arg(task.id));
        connect(approveBtn, &QPushButton::clicked, this, [this, task, approveBtn, rejectBtn]() {
            if (!m_api) {
                return;
            }
            clearErrorBanner();
            approveBtn->setEnabled(false);
            rejectBtn->setEnabled(false);
            const QString tid = task.id;
            const quint64 gen = m_refreshGen;
            QPointer<SessionsView> guard(this);
            QPointer<QPushButton> approveGuard(approveBtn);
            QPointer<QPushButton> rejectGuard(rejectBtn);
            m_api->postJson(QStringLiteral("/tasks/%1/approve").arg(QString::fromLatin1(QUrl::toPercentEncoding(tid))), QJsonObject{},
                            [guard, approveGuard, rejectGuard, tid, gen](const QByteArray&, int status, const QString& err) {
                                if (!guard || guard->m_refreshGen != gen) {
                                    return;
                                }
                                if (approveGuard) approveGuard->setEnabled(true);
                                if (rejectGuard) rejectGuard->setEnabled(true);
                                if (!err.isEmpty() || status < 200 || status >= 300) {
                                    const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                                    guard->showErrorBanner(tr("批准任务 #%1 失败: %2").arg(tid, reason));
                                }
                                guard->refreshAgentTasks();
                            });
        });
        rowLayout->addWidget(approveBtn);
        connect(rejectBtn, &QPushButton::clicked, this, [this, task, approveBtn, rejectBtn]() {
            if (!m_api) {
                return;
            }
            clearErrorBanner();
            approveBtn->setEnabled(false);
            rejectBtn->setEnabled(false);
            const QString tid = task.id;
            const quint64 gen = m_refreshGen;
            QPointer<SessionsView> guard(this);
            QPointer<QPushButton> approveGuard(approveBtn);
            QPointer<QPushButton> rejectGuard(rejectBtn);
            m_api->postJson(QStringLiteral("/tasks/%1/reject").arg(QString::fromLatin1(QUrl::toPercentEncoding(tid))), QJsonObject{},
                            [guard, approveGuard, rejectGuard, tid, gen](const QByteArray&, int status, const QString& err) {
                                if (!guard || guard->m_refreshGen != gen) {
                                    return;
                                }
                                if (approveGuard) approveGuard->setEnabled(true);
                                if (rejectGuard) rejectGuard->setEnabled(true);
                                if (!err.isEmpty() || status < 200 || status >= 300) {
                                    const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                                    guard->showErrorBanner(tr("拒绝任务 #%1 失败: %2").arg(tid, reason));
                                }
                                guard->refreshAgentTasks();
                            });
        });
        rowLayout->addWidget(rejectBtn);
        pendingHostLayout->addWidget(row);
    }
    m_pendingTasksPanel->show();
}

void SessionsView::onSelectionChanged(const QItemSelection& selected, const QItemSelection& deselected) {
    Q_UNUSED(selected);
    Q_UNUSED(deselected);
    const QModelIndex current = m_tableView->currentIndex();
    if (const core::Beacon* b = beaconForProxyIndex(current)) {
        emit beaconSelected(*b);
        return;
    }
    const QList<core::Beacon> sel = selectedBeacons();
    if (!sel.isEmpty()) {
        emit beaconSelected(sel.first());
    }
}

void SessionsView::onTableContextMenuRequested(const QPoint& pos) {
    const QModelIndex clicked = m_tableView->indexAt(pos);
    if (clicked.isValid() && m_tableView->selectionModel() &&
        !m_tableView->selectionModel()->isRowSelected(clicked.row(), QModelIndex())) {
        m_tableView->selectRow(clicked.row());
    }

    QList<core::Beacon> targets = selectedBeacons();
    if (targets.isEmpty() && clicked.isValid()) {
        if (const core::Beacon* b = beaconForProxyIndex(clicked)) {
            targets.append(*b);
        }
    }
    if (targets.isEmpty()) {
        return;
    }

    const core::Beacon primary = targets.first();

    QMenu menu(this);
    QAction* termAct = menu.addAction(
        theme::svgIcon(QStringLiteral("terminal"), theme::Tokens::accent, 15),
        tr("交互终端"));
    QAction* filesAct = menu.addAction(
        theme::svgIcon(QStringLiteral("folder"), theme::Tokens::textSecondary, 15),
        tr("文件浏览"));
    QAction* procAct = menu.addAction(
        theme::svgIcon(QStringLiteral("ops"), theme::Tokens::textSecondary, 15),
        tr("进程树"));
    QAction* screenAct = menu.addAction(
        theme::svgIcon(QStringLiteral("screen"), theme::Tokens::textSecondary, 15),
        tr("远程桌面 / 屏幕监控"));
    QAction* manageAct = menu.addAction(
        theme::svgIcon(QStringLiteral("settings"), theme::Tokens::textSecondary, 15),
        tr("配置管理（工作区）"));

    menu.addSeparator();
    QAction* aiAnalyzeAct = menu.addAction(
        theme::svgIcon(QStringLiteral("ai"), theme::Tokens::accent, 15),
        tr("AI 协作分析（打开 AI 控制台）"));
    QAction* aiSuggestAct = menu.addAction(
        theme::svgIcon(QStringLiteral("ai"), theme::Tokens::textSecondary, 15),
        tr("AI 推荐下一步"));

    menu.addSeparator();
    // P2 interaction / media / browser automation actions are directly
    // reachable here (no need to open the workspace and switch to its tab).
    m_interactionActions = addInteractionActions(menu);
    menu.addSeparator();
    QAction* sleepAct = menu.addAction(tr("修改 Sleep"));
    QAction* noteAct = menu.addAction(tr("编辑备注"));
    QAction* batchAct = menu.addAction(tr("批量任务"));

    menu.addSeparator();
    QAction* terminateAct = menu.addAction(tr("卸载 / 终止"));
    QAction* deleteAct = menu.addAction(tr("从控制台移除（删除记录）"));

    QPointer<SessionsView> self(this);
    QAction* chosen = menu.exec(m_tableView->viewport()->mapToGlobal(pos));
    if (!self || !chosen) {
        return;
    }

    if (chosen == termAct) {
        emit openWorkspaceRequested(QStringLiteral("terminal"), primary);
    } else if (chosen == filesAct) {
        emit openWorkspaceRequested(QStringLiteral("files"), primary);
    } else if (chosen == procAct) {
        emit openWorkspaceRequested(QStringLiteral("process"), primary);
    } else if (chosen == screenAct) {
        emit openWorkspaceRequested(QStringLiteral("screen"), primary);
    } else if (chosen == manageAct) {
        emit openWorkspaceRequested(QStringLiteral("manage"), primary);
    } else if (chosen == aiAnalyzeAct) {
        emit askAiForBeaconRequested(primary.id);
    } else if (chosen == aiSuggestAct) {
        emit suggestNextStepsRequested(primary.id);
    } else if (runInteractionMenuAction(chosen, m_interactionActions, this, m_api, primary,
                                        [self](const QString& msg) {
                                            if (!self) return;
                                            self->clearErrorBanner();
                                            self->showActionNotice(msg);
                                        },
                                        [self](const QString& msg) {
                                            if (self) self->showErrorBanner(msg);
                                        },
                                        [self, primary](const QString& kind) {
                                            if (self) emit self->openWorkspaceRequested(kind, primary);
                                        })) {
        return;
    } else if (chosen == sleepAct) {
        showSleepDialog(targets);
    } else if (chosen == noteAct) {
        showNoteDialog(targets);
    } else if (chosen == batchAct) {
        showBatchTaskDialog(targets);
    } else if (chosen == terminateAct) {
        showTerminateDialog(targets);
    } else if (chosen == deleteAct) {
        showDeleteAgentDialog(targets);
    }
}

void SessionsView::showActionNotice(const QString& message) {
    if (!m_actionNoticeBanner || !m_actionNoticeLabel) {
        return;
    }
    m_actionNoticeLabel->setText(message);
    m_actionNoticeBanner->show();
    if (m_actionNoticeTimer) {
        m_actionNoticeTimer->start(8000);
    }
}

void SessionsView::showActionError(const QString& message) {
    showErrorBanner(message);
}

void SessionsView::clearActionNotice() {
    if (m_actionNoticeBanner) {
        m_actionNoticeBanner->hide();
    }
    if (m_actionNoticeLabel) {
        m_actionNoticeLabel->clear();
    }
}

void SessionsView::showSleepDialog(const QList<core::Beacon>& targets) {
    if (!m_api || targets.isEmpty()) {
        return;
    }
    QDialog dlg(this);
    dlg.setWindowTitle(tr("修改 Sleep / Jitter (%1 台)").arg(targets.size()));
    auto* form = new QFormLayout(&dlg);

    auto* sleepSpin = new QSpinBox(&dlg);
    sleepSpin->setRange(1, 86400);
    sleepSpin->setValue(qMax(1, targets.first().sleepSec));
    sleepSpin->setSuffix(tr(" 秒"));

    auto* jitterSpin = new QSpinBox(&dlg);
    jitterSpin->setRange(0, 100);
    jitterSpin->setValue(qBound(0, targets.first().jitterPct, 100));
    jitterSpin->setSuffix(QStringLiteral(" %"));

    form->addRow(tr("Sleep 间隔"), sleepSpin);
    form->addRow(tr("Jitter 抖动"), jitterSpin);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    form->addRow(buttons);

    if (dlg.exec() != QDialog::Accepted) {
        return;
    }

    clearErrorBanner();
    const QJsonObject payload{
        {QStringLiteral("interval"), sleepSpin->value()},
        {QStringLiteral("jitter"), jitterSpin->value()},
    };
    QPointer<SessionsView> guard(this);
    for (const core::Beacon& b : targets) {
        const QString host = b.hostname.isEmpty() ? b.id : b.hostname;
        const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(b.id));
        m_api->postJson(
            QStringLiteral("/agents/%1/set_sleep").arg(encodedId),
            payload,
            [guard, host](const QByteArray&, int status, const QString& err) {
                if (!guard) {
                    return;
                }
                if (!err.isEmpty() || status < 200 || status >= 300) {
                    const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                    guard->showErrorBanner(tr("修改 %1 Sleep 失败: %2").arg(host, reason));
                }
            });
    }
}

void SessionsView::showNoteDialog(const QList<core::Beacon>& targets) {
    if (!m_api || targets.isEmpty()) {
        return;
    }
    bool ok = false;
    const QString text = QInputDialog::getText(
        this,
        tr("编辑备注 (%1 台)").arg(targets.size()),
        tr("备注内容:"),
        QLineEdit::Normal,
        targets.first().note,
        &ok);
    if (!ok) {
        return;
    }
    clearErrorBanner();
    const QJsonObject payload{{QStringLiteral("notes"), text}};
    QPointer<SessionsView> guard(this);
    for (const core::Beacon& b : targets) {
        const QString host = b.hostname.isEmpty() ? b.id : b.hostname;
        const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(b.id));
        m_api->postJson(
            QStringLiteral("/agents/%1/note").arg(encodedId),
            payload,
            [guard, host](const QByteArray&, int status, const QString& err) {
                if (!guard) {
                    return;
                }
                if (!err.isEmpty() || status < 200 || status >= 300) {
                    const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                    guard->showErrorBanner(tr("更新 %1 备注失败: %2").arg(host, reason));
                }
            });
    }
}

void SessionsView::showBatchTaskDialog(const QList<core::Beacon>& targets) {
    if (!m_api || targets.isEmpty()) {
        return;
    }
    QDialog dlg(this);
    dlg.setWindowTitle(tr("下发批量任务 (%1 台)").arg(targets.size()));
    dlg.setMinimumWidth(420);
    auto* form = new QFormLayout(&dlg);

    auto* typeCombo = new QComboBox(&dlg);
    typeCombo->addItems({
        QStringLiteral("shell"),
        QStringLiteral("execute"),
        QStringLiteral("ps"),
        QStringLiteral("hostinfo"),
        QStringLiteral("beacon_now"),
    });

    auto* cmdEdit = new QLineEdit(&dlg);
    cmdEdit->setPlaceholderText(tr("输入命令参数（如 whoami /all）"));

    form->addRow(tr("任务类型"), typeCombo);
    form->addRow(tr("命令 / 参数"), cmdEdit);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    form->addRow(buttons);

    if (dlg.exec() != QDialog::Accepted) {
        return;
    }

    clearErrorBanner();
    QJsonArray ids;
    for (const core::Beacon& b : targets) {
        ids.append(b.id);
    }
    const QJsonObject payload{
        {QStringLiteral("agent_ids"), ids},
        {QStringLiteral("task_type"), typeCombo->currentText()},
        {QStringLiteral("command"), cmdEdit->text()},
    };
    QPointer<SessionsView> guard(this);
    m_api->postJson(
        QStringLiteral("/agents/batch"),
        payload,
        [guard](const QByteArray&, int status, const QString& err) {
            if (!guard) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                guard->showErrorBanner(tr("下发批量任务失败: %1").arg(reason));
            }
        });
}

void SessionsView::showTerminateDialog(const QList<core::Beacon>& targets) {
    if (!m_api || targets.isEmpty()) {
        return;
    }
    QMessageBox box(this);
    box.setIcon(QMessageBox::Warning);
    box.setWindowTitle(tr("卸载 / 终止确认"));
    box.setText(tr("确定对选中的 %1 台会话执行卸载或终止操作？").arg(targets.size()));
    QPushButton* killBtn = box.addButton(tr("终止会话 (Kill)"), QMessageBox::DestructiveRole);
    QPushButton* uninstallBtn = box.addButton(tr("卸载植入 (Uninstall)"), QMessageBox::ActionRole);
    box.addButton(tr("取消"), QMessageBox::RejectRole);
    box.exec();

    QString actionEndpoint;
    QString actionLabel;
    if (box.clickedButton() == killBtn) {
        actionEndpoint = QStringLiteral("kill");
        actionLabel = tr("终止");
    } else if (box.clickedButton() == uninstallBtn) {
        actionEndpoint = QStringLiteral("uninstall");
        actionLabel = tr("卸载");
    } else {
        return;
    }

    clearErrorBanner();
    QPointer<SessionsView> guard(this);
    for (const core::Beacon& b : targets) {
        const QString host = b.hostname.isEmpty() ? b.id : b.hostname;
        const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(b.id));
        m_api->postJson(
            QStringLiteral("/agents/%1/%2").arg(encodedId, actionEndpoint),
            QJsonObject{},
            [guard, host, actionLabel](const QByteArray& body, int status, const QString& err) {
                if (!guard) {
                    return;
                }
                if (!err.isEmpty() || status < 200 || status >= 300) {
                    const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                    guard->showErrorBanner(tr("%1 %2 失败: %3").arg(actionLabel, host, reason));
                } else {
                    // A dangerous task in headless two-man mode is created as
                    // pending_approval: it has NOT been sent to the agent yet.
                    // Report that honestly instead of claiming success.
                    const QJsonObject data = QJsonDocument::fromJson(body)
                                                 .object()
                                                 .value(QStringLiteral("data"))
                                                 .toObject();
                    const QString taskStatus = data.value(QStringLiteral("status")).toString();
                    if (taskStatus == QLatin1String("pending_approval")) {
                        guard->showActionNotice(
                            tr("%1 %2 已提交审批（任务 #%3）：需另一名操作员在上方「待审批任务」中批准后才会下发到目标。")
                                .arg(actionLabel, host, data.value(QStringLiteral("task_id")).toVariant().toString()));
                    } else {
                        guard->clearActionNotice();
                        guard->showActionNotice(tr("%1 指令已下发给 %2（任务 #%3）。")
                                                    .arg(actionLabel, host,
                                                         data.value(QStringLiteral("task_id")).toVariant().toString()));
                    }
                }
                guard->refreshAgentTasks();
            });
    }
}

void SessionsView::showDeleteAgentDialog(const QList<core::Beacon>& targets) {
    if (!m_api || targets.isEmpty()) {
        return;
    }
    QMessageBox box(this);
    box.setIcon(QMessageBox::Warning);
    box.setWindowTitle(tr("从控制台移除会话记录"));
    box.setText(tr("将从控制台的会话列表、任务历史和连接信息中删除选中的 %1 条记录。").arg(targets.size()));
    box.setInformativeText(tr("这只删除控制台里的记录，不会停止或卸载仍在目标上运行的植入程序。\n"
                              "若要让植入退出，请先使用「卸载 / 终止」；否则在线植入重新上线时会再次出现在列表中。"));
    QPushButton* deleteBtn = box.addButton(tr("删除记录 (Delete)"), QMessageBox::DestructiveRole);
    box.addButton(tr("取消"), QMessageBox::RejectRole);
    box.exec();
    if (box.clickedButton() != deleteBtn) {
        return;
    }

    clearErrorBanner();
    QPointer<SessionsView> guard(this);
    for (const core::Beacon& b : targets) {
        const QString host = b.hostname.isEmpty() ? b.id : b.hostname;
        const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(b.id));
        m_api->deleteReq(QStringLiteral("/agents/%1").arg(encodedId),
                         [guard, host, id = b.id](const QByteArray&, int status, const QString& err) {
                             if (!guard) {
                                 return;
                             }
                             if (!err.isEmpty() || status < 200 || status >= 300) {
                                 const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                                 guard->showErrorBanner(tr("删除 %1 的会话记录失败: %2").arg(host, reason));
                                 return;
                             }
                             if (guard->m_state) {
                                 // Same frame the server fans out; removing it locally
                                 // also covers connections without a live WebSocket.
                                 guard->m_state->handleWsFrame(QStringLiteral("agent_removed"),
                                                               QJsonObject{{QStringLiteral("id"), id}});
                             }
                             guard->clearActionNotice();
                             guard->showActionNotice(tr("已从控制台移除 %1 的会话记录。").arg(host));
                         });
    }
}

const core::Beacon* SessionsView::beaconForProxyIndex(const QModelIndex& proxyIndex) const {
    if (!proxyIndex.isValid()) {
        return nullptr;
    }
    const QModelIndex srcIdx = m_proxyModel->mapToSource(proxyIndex);
    return srcIdx.isValid() ? m_model->beaconAt(srcIdx.row()) : nullptr;
}

void SessionsView::updateSummaryCount() {
    if (!m_countLabel) {
        return;
    }
    const int shown = m_proxyModel ? m_proxyModel->rowCount() : 0;
    const int total = m_model ? m_model->rowCount() : 0;
    if (shown == total) {
        m_countLabel->setText(tr("%1 台会话").arg(total));
    } else {
        m_countLabel->setText(tr("%1 / %2 台会话").arg(shown).arg(total));
    }
}

void SessionsView::showErrorBanner(const QString& message) {
    if (!m_errorBanner || !m_errorLabel) {
        return;
    }
    m_errorLabel->setText(message);
    m_errorBanner->show();
}

void SessionsView::clearErrorBanner() {
    if (m_errorBanner) {
        m_errorBanner->hide();
    }
    if (m_errorLabel) {
        m_errorLabel->clear();
    }
}

} // namespace zshell::ui
