#include "ui/main_window.h"

#include "core/app_state.h"
#include "core/version.h"
#include "net/server_launcher.h"
#include "net/transport_iface.h"
#include "ui/theme/style_property.h"
#include "ui/theme/svg_icon_provider.h"
#include "ui/theme/theme_tokens.h"
#include "ui/views/ai_console_view.h"
#include "ui/views/infra_payloads_view.h"
#include "ui/views/ops_loot_view.h"
#include "ui/views/screen_wall_view.h"
#include "ui/views/sessions_view.h"
#include "ui/views/settings_view.h"
#include "ui/views/topology_view.h"
#include "ui/workspaces/beacon_manage_workspace.h"
#include "ui/workspaces/file_browser_workspace.h"
#include "ui/workspaces/media_capture_workspace.h"
#include "ui/workspaces/process_tree_workspace.h"
#include "ui/workspaces/remote_desktop_workspace.h"
#include "ui/workspaces/terminal_workspace.h"
#include "ui/workspaces/workspace_window.h"

#include <QAction>
#include <QButtonGroup>
#include <QCloseEvent>
#include <QCoreApplication>
#include <QFrame>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QLabel>
#include <QMenu>
#include <QPushButton>
#include <QScreen>
#include <QScrollArea>
#include <QSettings>
#include <QStackedWidget>
#include <QStatusBar>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

#include <utility>

namespace zshell::ui {
namespace {

constexpr const char kSettingsOrg[] = "Zshell";
constexpr const char kSettingsApp[] = "ZshellQt";

enum class NavSection {
    Primary,
    Infrastructure,
    PostExploit,
    System,
};

struct DomainMeta {
    WorkDomain domain;
    const char* id;
    const char* iconName;
    const char* title;
    const char* description;
    NavSection section;
};

constexpr int kNavToolButtonHeight = 36;
constexpr int kDomainPageCount = 6;

const std::array<DomainMeta, kWorkDomainCount>& domainMetas() {
    static const std::array<DomainMeta, kWorkDomainCount> kMetas{{
        {WorkDomain::Sessions, "domain:sessions", "sessions", QT_TR_NOOP("会话"),
         QT_TR_NOOP("Beacon 列表、拓扑关系与任务控制台"), NavSection::Primary},
        {WorkDomain::Listeners, "domain:listeners", "listeners", QT_TR_NOOP("监听器"),
         QT_TR_NOOP("创建与启停监听器并监控运行状态"), NavSection::Infrastructure},
        {WorkDomain::Payloads, "domain:payloads", "payloads", QT_TR_NOOP("载荷生成"),
         QT_TR_NOOP("按监听器生成载荷、跟踪构建历史并下载产物"), NavSection::Infrastructure},
        {WorkDomain::Credentials, "domain:credentials", "credentials", QT_TR_NOOP("凭据库"),
         QT_TR_NOOP("收集、确认与检索目标主机凭据"), NavSection::PostExploit},
        {WorkDomain::Loot, "domain:loot", "loot", QT_TR_NOOP("战果与截屏"),
         QT_TR_NOOP("汇总屏幕截图、键盘记录与文件下载战果"), NavSection::PostExploit},
        {WorkDomain::Bof, "domain:bof", "bof", QT_TR_NOOP("BOF 模块"),
         QT_TR_NOOP("管理并在 Beacon 上执行 Beacon Object File 模块"), NavSection::PostExploit},
        {WorkDomain::Pivoting, "domain:pivoting", "pivoting", QT_TR_NOOP("代理与转发"),
         QT_TR_NOOP("管理 SOCKS5 代理会话与反向端口转发隧道"), NavSection::PostExploit},
        {WorkDomain::Opsec, "domain:opsec", "opsec", QT_TR_NOOP("OPSEC 检查"),
         QT_TR_NOOP("执行行动前 OPSEC 风险预检与查看规则库"), NavSection::PostExploit},
        {WorkDomain::ScreenWall, "domain:wall", "wall", QT_TR_NOOP("屏幕墙"),
         QT_TR_NOOP("多 Beacon 截屏缩略图平铺与实时刷新"), NavSection::PostExploit},
        {WorkDomain::AiConsole, "domain:ai", "ai", QT_TR_NOOP("AI 控制台"),
         QT_TR_NOOP("与 AI 助手协作分析战况、审批工具调用并查看实时回复"), NavSection::System},
        {WorkDomain::Settings, "domain:settings", "settings", QT_TR_NOOP("系统设置"),
         QT_TR_NOOP("Teamserver 配置、Agent 默认参数与 AI 接入设置"), NavSection::System},
    }};
    return kMetas;
}

const DomainMeta& metaForDomain(WorkDomain domain) {
    const auto idx = static_cast<size_t>(domain);
    const auto& metas = domainMetas();
    if (idx < metas.size()) {
        return metas[idx];
    }
    return metas[0];
}

// Several destinations can share one host page (for example the three
// infrastructure capabilities all live in InfraPayloadsView). The stack only
// holds unique host pages; switchDomain() points the shared host at the
// section that belongs to the selected destination.
int pageIndexFor(WorkDomain domain) {
    switch (domain) {
    case WorkDomain::Sessions:
        return 0;
    case WorkDomain::Listeners:
    case WorkDomain::Payloads:
        return 1;
    case WorkDomain::Credentials:
    case WorkDomain::Loot:
    case WorkDomain::Bof:
    case WorkDomain::Pivoting:
    case WorkDomain::Opsec:
        return 2;
    case WorkDomain::AiConsole:
        return 3;
    case WorkDomain::Settings:
        return 4;
    case WorkDomain::ScreenWall:
        return 5;
    }
    return 0;
}

QFrame* makeStatusSeparator(QWidget* parent) {
    auto* sep = new QFrame(parent);
    sep->setProperty("role", QStringLiteral("statusSeparator"));
    sep->setFixedSize(1, 14);
    return sep;
}

} // namespace

MainWindow::MainWindow(core::AppState* state,
                       net::TransportIface* api,
                       net::ServerLauncher* launcher,
                       QWidget* parent)
    : QMainWindow(parent),
      m_state(state),
      m_api(api),
      m_launcher(launcher) {
    setWindowTitle(QStringLiteral("Zshell Console %1").arg(zshell::appVersion()));
    setWindowIcon(theme::svgIcon(QStringLiteral("overview"), theme::Tokens::accent, 24));
    setMinimumSize(960, 620);

    setupUi();
    setupStatusBar();
    setupTrayIcon();

    if (m_state) {
        connect(m_state, &core::AppState::beaconsReset, this, &MainWindow::refreshStatusBar);
        connect(m_state, &core::AppState::beaconUpserted, this, &MainWindow::refreshStatusBar);
        connect(m_state, &core::AppState::beaconRemoved, this, &MainWindow::refreshStatusBar);
        connect(m_state, &core::AppState::listenersChanged, this, &MainWindow::refreshStatusBar);
        connect(m_state, &core::AppState::connectionMetaChanged, this, &MainWindow::refreshStatusBar);
        connect(m_state, &core::AppState::newBeaconArrived, this, &MainWindow::onNewBeaconArrived);

        auto syncTopology = [this]() {
            if (m_state && m_topologyView) {
                m_topologyView->syncGraph(m_state->listeners(), m_state->beacons());
            }
        };
        connect(m_state, &core::AppState::beaconsReset, this, syncTopology);
        connect(m_state, &core::AppState::beaconUpserted, this, syncTopology);
        connect(m_state, &core::AppState::beaconRemoved, this, syncTopology);
        connect(m_state, &core::AppState::listenersChanged, this, syncTopology);
        syncTopology();
    }

    restoreLayoutSettings();
    switchDomain(m_currentDomain);
    refreshStatusBar();
}

MainWindow::~MainWindow() {
    const auto windows = m_workspaceWindows;
    m_workspaceWindows.clear();
    m_activeWorkspaceKey.clear();
    for (const QPointer<WorkspaceWindow>& window : windows) {
        if (window) {
            window->disconnect(this);
            delete window.data();
        }
    }
}

void MainWindow::setupUi() {
    auto* centralHost = new QWidget(this);
    centralHost->setProperty("surface", QStringLiteral("canvas"));

    auto* rootLayout = new QHBoxLayout(centralHost);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(0);

    setupNavRail(centralHost);
    rootLayout->addWidget(m_navRail);

    m_domainStack = new QStackedWidget(centralHost);
    m_domainStack->setObjectName(QStringLiteral("domainStack"));
    for (int page = 0; page < kDomainPageCount; ++page) {
        auto* placeholder = new QWidget();
        placeholder->setProperty("surface", QStringLiteral("canvas"));
        m_domainStack->addWidget(placeholder);
    }

    m_sessionsView = new SessionsView(m_state, m_api, this);
    connect(m_sessionsView, &SessionsView::openWorkspaceRequested,
            this, &MainWindow::openBeaconWorkspace);
    connect(m_sessionsView, &SessionsView::askAiForBeaconRequested,
            this, [this](const QString& beaconId) {
                openAiConsoleForBeacon(beaconId, {}, false);
            });
    connect(m_sessionsView, &SessionsView::suggestNextStepsRequested,
            this, &MainWindow::openAiSuggestNextSteps);

    m_topologyView = new TopologyView(this);
    m_topologyView->setTransport(m_api);
    m_sessionsView->setTopologyWidget(m_topologyView);
    connect(m_topologyView, &TopologyView::openWorkspaceRequested,
            this, &MainWindow::openBeaconWorkspace);
    connect(m_topologyView, &TopologyView::interactionNotice,
            m_sessionsView, &SessionsView::showActionNotice);
    connect(m_topologyView, &TopologyView::interactionError,
            m_sessionsView, &SessionsView::showActionError);

    setDomainWidget(WorkDomain::Sessions, m_sessionsView);

    m_infraView = new InfraPayloadsView(m_state, m_api, this);
    setDomainWidget(WorkDomain::Listeners, m_infraView);

    m_opsView = new OpsLootView(m_state, m_api, this);
    setDomainWidget(WorkDomain::Credentials, m_opsView);

    m_aiConsoleView = new AiConsoleView(m_state, m_api, this);
    setDomainWidget(WorkDomain::AiConsole, m_aiConsoleView);

    m_settingsView = new SettingsView(m_state, m_api, this);
    setDomainWidget(WorkDomain::Settings, m_settingsView);

    m_screenWallView = new ScreenWallView(m_state, m_api, this);
    setDomainWidget(WorkDomain::ScreenWall, m_screenWallView);

    rootLayout->addWidget(m_domainStack, 1);

    setCentralWidget(centralHost);
}

void MainWindow::setupNavRail(QWidget* parent) {
    m_navRail = new QWidget(parent);
    m_navRail->setObjectName(QStringLiteral("navRail"));
    m_navRail->setProperty("surface", QStringLiteral("chrome"));

    auto* navLayout = new QVBoxLayout(m_navRail);
    navLayout->setContentsMargins(6, 10, 6, 10);
    navLayout->setSpacing(4);

    // Brand lockup: monogram tile + wordmark (wordmark collapses with the rail).
    auto* brand = new QFrame(m_navRail);
    brand->setObjectName(QStringLiteral("navBrand"));
    auto* brandLayout = new QHBoxLayout(brand);
    brandLayout->setContentsMargins(4, 2, 4, 8);
    brandLayout->setSpacing(8);

    auto* markHost = new QWidget(brand);
    markHost->setFixedWidth(36);
    auto* markLayout = new QHBoxLayout(markHost);
    markLayout->setContentsMargins(0, 0, 0, 0);
    markLayout->setAlignment(Qt::AlignCenter);
    auto* mark = new QLabel(QStringLiteral("S"), markHost);
    mark->setObjectName(QStringLiteral("navBrandMark"));
    mark->setAlignment(Qt::AlignCenter);
    mark->setFixedSize(28, 28);
    markLayout->addWidget(mark);
    brandLayout->addWidget(markHost);

    auto* brandText = new QWidget(brand);
    brandText->setObjectName(QStringLiteral("navBrandText"));
    auto* brandTextLayout = new QVBoxLayout(brandText);
    brandTextLayout->setContentsMargins(0, 0, 0, 0);
    brandTextLayout->setSpacing(0);
    auto* brandTitle = new QLabel(QStringLiteral("Zshell"), brandText);
    brandTitle->setObjectName(QStringLiteral("navBrandTitle"));
    brandTextLayout->addWidget(brandTitle);
    auto* brandCaption = new QLabel(tr("操作控制台"), brandText);
    brandCaption->setObjectName(QStringLiteral("navBrandCaption"));
    QFont captionFont = theme::Tokens::uiFont(7.5);
    captionFont.setWeight(QFont::DemiBold);
    captionFont.setLetterSpacing(QFont::AbsoluteSpacing, 1.1);
    brandCaption->setFont(captionFont);
    brandTextLayout->addWidget(brandCaption);
    brandLayout->addWidget(brandText, 1);
    navLayout->addWidget(brand);

    // Keep the brand and the pinned footer fixed; the middle section scrolls
    // so all destinations stay reachable in short windows.
    navLayout->addSpacing(4);
    auto* navScroll = new QScrollArea(m_navRail);
    navScroll->setObjectName(QStringLiteral("navScroll"));
    navScroll->setWidgetResizable(true);
    navScroll->setFrameShape(QFrame::NoFrame);
    navScroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    navScroll->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    navScroll->viewport()->setAutoFillBackground(false);
    navScroll->setMinimumHeight(0);

    auto* navItemsHost = new QWidget(navScroll);
    navItemsHost->setObjectName(QStringLiteral("navItemsHost"));
    navItemsHost->setAttribute(Qt::WA_StyledBackground, false);
    auto* itemsLayout = new QVBoxLayout(navItemsHost);
    itemsLayout->setContentsMargins(0, 0, 0, 0);
    itemsLayout->setSpacing(2);
    navScroll->setWidget(navItemsHost);
    navLayout->addWidget(navScroll, 1);

    m_navButtonGroup = new QButtonGroup(this);
    m_navButtonGroup->setExclusive(true);

    const auto& metas = domainMetas();
    NavSection currentSection = NavSection::Primary;
    bool sectionOpen = true;
    QLabel* sectionLabel = nullptr;
    for (size_t i = 0; i < metas.size(); ++i) {
        const DomainMeta& meta = metas[i];
        if (i == 0 || meta.section != currentSection) {
            currentSection = meta.section;
            sectionOpen = true;
            sectionLabel = new QLabel(navItemsHost);
            sectionLabel->setProperty("navSectionLabel", true);
            sectionLabel->setContentsMargins(8, 10, 0, 3);
            switch (meta.section) {
            case NavSection::Primary:
                sectionLabel->setText(tr("工作域"));
                break;
            case NavSection::Infrastructure:
                sectionLabel->setText(tr("基础设施"));
                break;
            case NavSection::PostExploit:
                sectionLabel->setText(tr("后渗透"));
                break;
            case NavSection::System:
                sectionLabel->setText(tr("系统"));
                break;
            }
            itemsLayout->addWidget(sectionLabel);
        }

        auto* btn = new QToolButton(navItemsHost);
        btn->setObjectName(QStringLiteral("navItem_%1").arg(QString::fromLatin1(meta.id)));
        btn->setProperty("navItem", true);
        btn->setProperty("navSection", static_cast<int>(meta.section));
        btn->setCheckable(true);
        btn->setText(tr(meta.title));
        btn->setToolTip(QStringLiteral("%1\n%2").arg(tr(meta.title), tr(meta.description)));
        btn->setIconSize(QSize(18, 18));
        btn->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        btn->setFixedHeight(kNavToolButtonHeight);
        m_navButtonGroup->addButton(btn, static_cast<int>(i));
        itemsLayout->addWidget(btn);
        m_navButtons[i] = btn;

        const WorkDomain domain = meta.domain;
        connect(btn, &QToolButton::clicked, this, [this, domain]() {
            switchDomain(domain);
        });
    }
    itemsLayout->addStretch(1);
    itemsLayout->addSpacing(4);

    auto* divider = new QFrame(m_navRail);
    divider->setObjectName(QStringLiteral("navDivider"));
    divider->setFixedHeight(1);
    navLayout->addWidget(divider);
    navLayout->addSpacing(2);

    m_navToggleButton = new QToolButton(m_navRail);
    m_navToggleButton->setProperty("navItem", true);
    m_navToggleButton->setIcon(theme::svgIcon(QStringLiteral("panel-expand"), theme::Tokens::textSecondary, 18));
    m_navToggleButton->setIconSize(QSize(18, 18));
    m_navToggleButton->setText(tr("展开导航"));
    m_navToggleButton->setToolTip(tr("展开 / 收起导航栏"));
    m_navToggleButton->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_navToggleButton->setFixedHeight(36);
    connect(m_navToggleButton, &QToolButton::clicked, this, &MainWindow::toggleNavExpanded);
    navLayout->addWidget(m_navToggleButton);

    updateNavRailAppearance();
}

void MainWindow::setupStatusBar() {
    QStatusBar* sb = statusBar();
    sb->setFixedHeight(kStatusBarHeight);
    sb->setSizeGripEnabled(false);

    auto* container = new QWidget(sb);
    auto* layout = new QHBoxLayout(container);
    layout->setContentsMargins(10, 0, 10, 0);
    layout->setSpacing(10);

    m_tlsIconLabel = new QLabel(container);
    m_tlsIconLabel->setFixedSize(14, 14);
    layout->addWidget(m_tlsIconLabel);

    m_serverUrlLabel = new QLabel(tr("未连接"), container);
    m_serverUrlLabel->setProperty("role", QStringLiteral("secondary"));
    m_serverUrlLabel->setFont(theme::Tokens::monoFont(8.5));
    layout->addWidget(m_serverUrlLabel);

    layout->addWidget(makeStatusSeparator(container));

    m_wsDotLabel = new QLabel(container);
    m_wsDotLabel->setObjectName(QStringLiteral("wsStatusDot"));
    m_wsDotLabel->setFixedSize(8, 8);
    m_wsDotLabel->setProperty("role", QStringLiteral("statusDot"));
    m_wsDotLabel->setProperty("tone", QStringLiteral("neutral"));
    layout->addWidget(m_wsDotLabel);

    m_wsStatusLabel = new QLabel(tr("WS 离线"), container);
    m_wsStatusLabel->setProperty("role", QStringLiteral("secondary"));
    layout->addWidget(m_wsStatusLabel);

    layout->addWidget(makeStatusSeparator(container));

    m_beaconCountLabel = new QLabel(tr("在线 Beacon: 0"), container);
    m_beaconCountLabel->setProperty("role", QStringLiteral("statusValue"));
    layout->addWidget(m_beaconCountLabel);

    layout->addWidget(makeStatusSeparator(container));

    m_listenerCountLabel = new QLabel(tr("监听: 0"), container);
    m_listenerCountLabel->setProperty("role", QStringLiteral("statusValue"));
    layout->addWidget(m_listenerCountLabel);

    layout->addStretch(1);

    m_switchServerBtn = new QPushButton(tr("切换服务器"), container);
    m_switchServerBtn->setObjectName(QStringLiteral("statusSwitchServerBtn"));
    m_switchServerBtn->setProperty("variant", QStringLiteral("status"));
    m_switchServerBtn->setFixedHeight(20);
    connect(m_switchServerBtn, &QPushButton::clicked, this, &MainWindow::switchServerRequested);
    layout->addWidget(m_switchServerBtn);

    sb->addWidget(container, 1);
}

void MainWindow::setupTrayIcon() {
    m_trayMenu = new QMenu(this);
    m_trayShowAction = m_trayMenu->addAction(tr("显示主窗口"));
    m_trayMenu->addSeparator();
    m_trayQuitAction = m_trayMenu->addAction(tr("退出"));

    connect(m_trayShowAction, &QAction::triggered, this, [this]() {
        showNormal();
        raise();
        activateWindow();
        showAllWorkspaceWindows();
    });
    connect(m_trayQuitAction, &QAction::triggered, this, &MainWindow::quitApplication);

    m_trayIcon = new QSystemTrayIcon(this);
    m_trayIcon->setIcon(theme::svgIcon(QStringLiteral("overview"), theme::Tokens::accent, 18));
    m_trayIcon->setToolTip(tr("Zshell Console"));
    m_trayIcon->setContextMenu(m_trayMenu);
    connect(m_trayIcon, &QSystemTrayIcon::activated, this, &MainWindow::onTrayActivated);

    if (QSystemTrayIcon::isSystemTrayAvailable()) {
        m_trayIcon->show();
    }
}

void MainWindow::setDomainWidget(WorkDomain domain, QWidget* widget) {
    if (static_cast<int>(domain) < 0 || static_cast<int>(domain) >= kWorkDomainCount) {
        return;
    }
    const int idx = pageIndexFor(domain);

    QWidget* replacement = widget ? widget : createDomainPlaceholder(domain);
    QWidget* oldWidget = m_domainStack->widget(idx);
    if (oldWidget == replacement) {
        return;
    }

    m_domainStack->removeWidget(oldWidget);
    if (oldWidget) {
        oldWidget->deleteLater();
    }
    m_domainStack->insertWidget(idx, replacement);
    m_domainStack->setCurrentIndex(pageIndexFor(m_currentDomain));
}

void MainWindow::switchDomain(WorkDomain domain) {
    const int idx = static_cast<int>(domain);
    if (idx < 0 || idx >= kWorkDomainCount) {
        return;
    }

    const bool changed = (m_currentDomain != domain);
    m_currentDomain = domain;
    m_domainStack->setCurrentIndex(pageIndexFor(domain));

    if (QToolButton* btn = m_navButtons[static_cast<size_t>(idx)]) {
        btn->setChecked(true);
    }
    updateNavRailAppearance();

    // Shared host pages expose one section per destination. Point the host at
    // the selected destination before any lazy refresh below runs.
    switch (domain) {
    case WorkDomain::Listeners:
        if (m_infraView) m_infraView->setActiveSection(InfraPayloadsView::Section::Listeners);
        break;
    case WorkDomain::Payloads:
        if (m_infraView) m_infraView->setActiveSection(InfraPayloadsView::Section::Payloads);
        break;
    case WorkDomain::Credentials:
        if (m_opsView) m_opsView->setActiveSection(OpsLootView::Section::Credentials);
        break;
    case WorkDomain::Loot:
        if (m_opsView) m_opsView->setActiveSection(OpsLootView::Section::Loot);
        break;
    case WorkDomain::Bof:
        if (m_opsView) m_opsView->setActiveSection(OpsLootView::Section::Bof);
        break;
    case WorkDomain::Pivoting:
        if (m_opsView) m_opsView->setActiveSection(OpsLootView::Section::Pivoting);
        break;
    case WorkDomain::Opsec:
        if (m_opsView) m_opsView->setActiveSection(OpsLootView::Section::Opsec);
        break;
    case WorkDomain::Sessions:
    case WorkDomain::AiConsole:
    case WorkDomain::Settings:
    case WorkDomain::ScreenWall:
        break;
    }

    if (!m_domainInitialized[static_cast<size_t>(idx)]) {
        m_domainInitialized[static_cast<size_t>(idx)] = true;
        switch (domain) {
        case WorkDomain::Sessions:
            break;
        case WorkDomain::Listeners:
            if (m_infraView) m_infraView->refreshListeners();
            break;
        case WorkDomain::Payloads:
            if (m_infraView) m_infraView->refreshBuilds();
            break;
        case WorkDomain::Credentials:
            if (m_opsView) m_opsView->refreshCredentials();
            break;
        case WorkDomain::Loot:
            if (m_opsView) m_opsView->refreshLoot();
            break;
        case WorkDomain::Bof:
            if (m_opsView) m_opsView->refreshBofs();
            break;
        case WorkDomain::Pivoting:
            if (m_opsView) m_opsView->refreshPivoting();
            break;
        case WorkDomain::Opsec:
            if (m_opsView) m_opsView->refreshOpsecRules();
            break;
        case WorkDomain::AiConsole:
            if (m_aiConsoleView) m_aiConsoleView->loadSessions();
            break;
        case WorkDomain::Settings:
            if (m_settingsView) m_settingsView->refreshSettings();
            break;
        case WorkDomain::ScreenWall:
            if (m_screenWallView) m_screenWallView->refreshAll();
            break;
        }
    }

    if (changed) {
        emit domainChanged(domain);
    }
}

void MainWindow::openWorkspaceWindow(const QString& key, const QString& title, QWidget* widget) {
    openWorkspaceWindow(key, title, widget, WorkspaceChrome{});
}

void MainWindow::openWorkspaceWindow(const QString& key, const QString& title, QWidget* widget,
                                     const WorkspaceChrome& chrome) {
    if (key.isEmpty()) {
        return;
    }

    if (const QPointer<WorkspaceWindow> existing = m_workspaceWindows.value(key)) {
        focusWorkspaceWindow(existing);
        return;
    }

    if (!widget) {
        return;
    }

    auto* window = new WorkspaceWindow(key, title, widget, chrome);
    connect(window, &WorkspaceWindow::closed, this, [this](const QString& closedKey) {
        m_workspaceWindows.remove(closedKey);
        if (m_activeWorkspaceKey == closedKey) {
            m_activeWorkspaceKey.clear();
        }
    });
    m_workspaceWindows.insert(key, window);
    m_activeWorkspaceKey = key;

    // Cascade new windows around the console centre, then clamp to the
    // available screen geometry so a window never opens off-monitor.
    QRect target(QPoint(0, 0), window->size());
    QRect anchor;
    if (isVisible()) {
        anchor = geometry();
    } else if (QScreen* primary = QGuiApplication::primaryScreen()) {
        anchor = primary->availableGeometry();
    }
    if (anchor.isValid()) {
        target.moveCenter(anchor.center());
    }
    const int step = m_workspaceCascade % 6;
    target.translate(step * 28 - 70, step * 24 - 48);
    ++m_workspaceCascade;

    QScreen* screen = QGuiApplication::screenAt(target.center());
    if (!screen) {
        screen = QGuiApplication::primaryScreen();
    }
    if (screen) {
        const QRect avail = screen->availableGeometry();
        if (target.right() > avail.right()) target.moveRight(avail.right());
        if (target.bottom() > avail.bottom()) target.moveBottom(avail.bottom());
        if (target.left() < avail.left()) target.moveLeft(avail.left());
        if (target.top() < avail.top()) target.moveTop(avail.top());
    }
    window->move(target.topLeft());

    window->show();
    focusWorkspaceWindow(window);
}

void MainWindow::focusWorkspaceWindow(WorkspaceWindow* window) {
    if (!window) {
        return;
    }
    if (window->isMinimized()) {
        window->showNormal();
    }
    window->show();
    window->raise();
    window->activateWindow();
    m_activeWorkspaceKey = window->key();
    if (QWidget* content = window->content()) {
        content->setFocus();
    } else {
        window->setFocus();
    }
}

bool MainWindow::hasWorkspaceWindow(const QString& key) const {
    if (key.isEmpty()) {
        return false;
    }
    return !m_workspaceWindows.value(key).isNull();
}

int MainWindow::workspaceWindowCount() const {
    int count = 0;
    for (const QPointer<WorkspaceWindow>& window : m_workspaceWindows) {
        if (window) {
            ++count;
        }
    }
    return count;
}

QString MainWindow::activeWorkspaceWindowKey() const {
    if (m_activeWorkspaceKey.isEmpty()) {
        return {};
    }
    return m_workspaceWindows.value(m_activeWorkspaceKey) ? m_activeWorkspaceKey : QString();
}

WorkspaceWindow* MainWindow::workspaceWindow(const QString& key) const {
    return m_workspaceWindows.value(key).data();
}

void MainWindow::closeAllWorkspaceWindows() {
    const auto windows = m_workspaceWindows;
    m_workspaceWindows.clear();
    m_activeWorkspaceKey.clear();
    for (const QPointer<WorkspaceWindow>& window : windows) {
        if (!window) {
            continue;
        }
        window->disconnect(this);
        window->close();
        window->deleteLater();
    }
}

void MainWindow::hideAllWorkspaceWindows() {
    for (const QPointer<WorkspaceWindow>& window : std::as_const(m_workspaceWindows)) {
        if (window && window->isVisible()) {
            window->hide();
        }
    }
}

void MainWindow::showAllWorkspaceWindows() {
    for (const QPointer<WorkspaceWindow>& window : std::as_const(m_workspaceWindows)) {
        if (window) {
            window->show();
        }
    }
}

SessionsView* MainWindow::sessionsView() const {
    return m_sessionsView;
}

TopologyView* MainWindow::topologyView() const {
    return m_topologyView;
}

ScreenWallView* MainWindow::screenWallView() const {
    return m_screenWallView;
}

AiConsoleView* MainWindow::aiConsoleView() const {
    return m_aiConsoleView;
}

void MainWindow::openAiConsoleForBeacon(const QString& beaconId,
                                        const QString& prefillPrompt,
                                        bool autoSend) {
    switchDomain(WorkDomain::AiConsole);
    if (m_aiConsoleView) {
        m_aiConsoleView->focusBeaconContext(beaconId, prefillPrompt, autoSend);
    }
    if (isVisible()) {
        raise();
        activateWindow();
    }
}

void MainWindow::openAiAnalyzeTask(const QString& taskId, const QString& beaconId) {
    switchDomain(WorkDomain::AiConsole);
    if (m_aiConsoleView) {
        m_aiConsoleView->analyzeTaskById(taskId, beaconId);
    }
    if (isVisible()) {
        raise();
        activateWindow();
    }
}

void MainWindow::openAiSuggestNextSteps(const QString& beaconId) {
    switchDomain(WorkDomain::AiConsole);
    if (m_aiConsoleView) {
        m_aiConsoleView->suggestNextStepsForBeacon(beaconId);
    }
    if (isVisible()) {
        raise();
        activateWindow();
    }
}

void MainWindow::setTrayEnabledForTesting(bool enabled) {
    m_trayEnabledOverride = enabled;
}

void MainWindow::resetForServerSwitch() {
    closeAllWorkspaceWindows();
    if (m_sessionsView) {
        m_sessionsView->resetForServerSwitch();
    }
    if (m_infraView) {
        m_infraView->resetForServerSwitch();
    }
    if (m_opsView) {
        m_opsView->resetForServerSwitch();
    }
    if (m_aiConsoleView) {
        m_aiConsoleView->resetForServerSwitch();
    }
    if (m_settingsView) {
        m_settingsView->resetForServerSwitch();
    }
    if (m_screenWallView) {
        m_screenWallView->resetForServerSwitch();
    }
    m_domainInitialized.fill(false);
    switchDomain(m_currentDomain);
    refreshStatusBar();
}

void MainWindow::quitApplication() {
    m_forceQuit = true;
    closeAllWorkspaceWindows();
    saveLayoutSettings();
    invokeShutdownOnce();
    close();
    QCoreApplication::quit();
}

void MainWindow::setShutdownCallback(std::function<void()> cb) {
    m_shutdownCallback = std::move(cb);
}

void MainWindow::toggleNavExpanded() {
    m_navExpanded = !m_navExpanded;
    updateNavRailAppearance();
}

void MainWindow::closeEvent(QCloseEvent* event) {
    if (!m_forceQuit && isTrayActive()) {
        hideAllWorkspaceWindows();
        hide();
        event->ignore();
        return;
    }

    closeAllWorkspaceWindows();
    saveLayoutSettings();
    invokeShutdownOnce();
    event->accept();
    QCoreApplication::quit();
}

void MainWindow::onTrayActivated(QSystemTrayIcon::ActivationReason reason) {
    if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick) {
        showNormal();
        raise();
        activateWindow();
        showAllWorkspaceWindows();
    }
}

void MainWindow::onNewBeaconArrived(const core::Beacon& beacon) {
    if (!m_trayIcon || !m_trayIcon->isVisible()) {
        return;
    }
    const QString host = beacon.hostname.isEmpty() ? beacon.id : beacon.hostname;
    const QString ip = beacon.internalIp.isEmpty() ? beacon.externalIp : beacon.internalIp;
    m_trayIcon->showMessage(
        tr("新 Beacon 上线"),
        tr("%1 (%2) · %3").arg(host, ip, beacon.username),
        QSystemTrayIcon::Information,
        4000);
}

void MainWindow::refreshStatusBar() {
    QString urlText;
    bool wsConnected = false;
    int latencyMs = -1;
    int onlineBeacons = 0;
    int activeListeners = 0;

    if (m_state) {
        urlText = m_state->serverUrl();
        wsConnected = m_state->wsConnected();
        latencyMs = m_state->wsLatencyMs();

        for (const core::Beacon& b : m_state->beacons()) {
            if (b.status.compare(QStringLiteral("online"), Qt::CaseInsensitive) == 0) {
                ++onlineBeacons;
            }
        }
        for (const core::Listener& l : m_state->listeners()) {
            if (l.status.compare(QStringLiteral("stopped"), Qt::CaseInsensitive) != 0 &&
                l.status.compare(QStringLiteral("offline"), Qt::CaseInsensitive) != 0) {
                ++activeListeners;
            }
        }
    }

    if (urlText.isEmpty() && m_api) {
        urlText = m_api->baseUrl().toString();
    }

    const QUrl parsed(urlText);
    const bool isTls = parsed.scheme().compare(QStringLiteral("https"), Qt::CaseInsensitive) == 0;
    if (!m_lastStatusIsTls.has_value() || *m_lastStatusIsTls != isTls) {
        m_lastStatusIsTls = isTls;
        m_tlsIconLabel->setPixmap(
            theme::svgIcon(QStringLiteral("lock"),
                           isTls ? theme::Tokens::pillOnlineFg : theme::Tokens::textMuted,
                           14)
                .pixmap(14, 14));
        m_tlsIconLabel->setToolTip(isTls ? tr("TLS 已加密") : tr("非 TLS 连接"));
    }

    const QString displayUrl = urlText.isEmpty() ? tr("未连接") : urlText;
    if (m_lastStatusUrl != displayUrl) {
        m_lastStatusUrl = displayUrl;
        m_serverUrlLabel->setText(displayUrl);
    }

    if (!m_lastStatusWsConnected.has_value() || *m_lastStatusWsConnected != wsConnected) {
        m_lastStatusWsConnected = wsConnected;
        theme::setStyleProperty(m_wsDotLabel, "tone",
                                wsConnected ? QStringLiteral("online") : QStringLiteral("offline"));
    }

    const QString wsText = wsConnected
        ? (latencyMs >= 0 ? tr("WS 在线 · %1 ms").arg(latencyMs) : tr("WS 在线"))
        : tr("WS 离线");
    if (m_lastStatusWsText != wsText) {
        m_lastStatusWsText = wsText;
        m_wsStatusLabel->setText(wsText);
    }

    if (m_lastStatusOnlineBeacons != onlineBeacons) {
        m_lastStatusOnlineBeacons = onlineBeacons;
        m_beaconCountLabel->setText(tr("在线 Beacon: %1").arg(onlineBeacons));
    }
    if (m_lastStatusActiveListeners != activeListeners) {
        m_lastStatusActiveListeners = activeListeners;
        m_listenerCountLabel->setText(tr("监听: %1").arg(activeListeners));
    }
}

void MainWindow::updateNavRailAppearance() {
    m_navRail->setFixedWidth(m_navExpanded ? kNavExpandedWidth : kNavCollapsedWidth);

    if (auto* brandText = m_navRail->findChild<QWidget*>(QStringLiteral("navBrandText"))) {
        brandText->setVisible(m_navExpanded);
    }
    for (QLabel* sectionLabel : m_navRail->findChildren<QLabel*>()) {
        if (sectionLabel->property("navSectionLabel").toBool()) {
            sectionLabel->setVisible(m_navExpanded);
        }
    }

    const Qt::ToolButtonStyle style =
        m_navExpanded ? Qt::ToolButtonTextBesideIcon : Qt::ToolButtonIconOnly;

    const auto& metas = domainMetas();
    for (size_t i = 0; i < metas.size(); ++i) {
        QToolButton* btn = m_navButtons[i];
        if (!btn) {
            continue;
        }
        const bool active = (m_currentDomain == metas[i].domain);
        const QColor iconColor = active ? theme::Tokens::accent : theme::Tokens::textSecondary;
        btn->setIcon(theme::svgIcon(QString::fromLatin1(metas[i].iconName), iconColor, 18));
        btn->setToolButtonStyle(style);
    }

    if (m_navToggleButton) {
        m_navToggleButton->setToolButtonStyle(style);
        m_navToggleButton->setText(m_navExpanded ? tr("收起导航") : tr("展开导航"));
        m_navToggleButton->setIcon(theme::svgIcon(
            m_navExpanded ? QStringLiteral("panel-collapse") : QStringLiteral("panel-expand"),
            theme::Tokens::textSecondary, 18));
    }
}

bool MainWindow::isTrayActive() const {
    if (m_trayEnabledOverride.has_value()) {
        return *m_trayEnabledOverride;
    }
    return m_trayIcon && QSystemTrayIcon::isSystemTrayAvailable() && m_trayIcon->isVisible();
}

void MainWindow::saveLayoutSettings() {
    QSettings settings(QSettings::defaultFormat(), QSettings::UserScope,
                       QString::fromLatin1(kSettingsOrg), QString::fromLatin1(kSettingsApp));
    settings.setValue(QStringLiteral("MainWindow/geometry"), saveGeometry());
    settings.setValue(QStringLiteral("MainWindow/navExpanded"), m_navExpanded);
    settings.setValue(QStringLiteral("MainWindow/currentDomainV4"), static_cast<int>(m_currentDomain));
}

void MainWindow::restoreLayoutSettings() {
    QSettings settings(QSettings::defaultFormat(), QSettings::UserScope,
                       QString::fromLatin1(kSettingsOrg), QString::fromLatin1(kSettingsApp));
    const QByteArray geom = settings.value(QStringLiteral("MainWindow/geometry")).toByteArray();
    if (!geom.isEmpty()) {
        restoreGeometry(geom);
    } else {
        resize(1360, 860);
    }

    m_navExpanded = settings.value(QStringLiteral("MainWindow/navExpanded"), false).toBool();
    int savedDomain = 0;
    bool haveDomain = false;
    if (settings.contains(QStringLiteral("MainWindow/currentDomainV4"))) {
        savedDomain = settings.value(QStringLiteral("MainWindow/currentDomainV4"), 0).toInt();
        haveDomain = true;
    } else if (settings.contains(QStringLiteral("MainWindow/currentDomainV3"))) {
        // V3 had 11 destinations (AiConsole=9, Settings=10); the screen wall
        // was inserted at 9, so shift the two trailing values.
        const int v3 = settings.value(QStringLiteral("MainWindow/currentDomainV3"), 0).toInt();
        if (v3 == 9) {
            savedDomain = static_cast<int>(WorkDomain::AiConsole);
        } else if (v3 == 10) {
            savedDomain = static_cast<int>(WorkDomain::Settings);
        } else {
            savedDomain = v3;
        }
        haveDomain = true;
    } else if (settings.contains(QStringLiteral("MainWindow/currentDomainV2"))) {
        // Migrate the earlier four-domain index (Sessions, Infra, Ops, AI &
        // Settings) to the left-rail destination that owns the same feature.
        const int previous = settings.value(QStringLiteral("MainWindow/currentDomainV2"), 0).toInt();
        switch (previous) {
        case 1: savedDomain = static_cast<int>(WorkDomain::Listeners); break;
        case 2: savedDomain = static_cast<int>(WorkDomain::Credentials); break;
        case 3: savedDomain = static_cast<int>(WorkDomain::AiConsole); break;
        default: savedDomain = static_cast<int>(WorkDomain::Sessions); break;
        }
        haveDomain = true;
    } else if (settings.contains(QStringLiteral("MainWindow/currentDomain"))) {
        // Pre-redesign six-domain index (Overview, Sessions, Infra, Ops,
        // Events, AI) without Overview and Events & Audit.
        const int legacy = settings.value(QStringLiteral("MainWindow/currentDomain"), 0).toInt();
        switch (legacy) {
        case 2: savedDomain = static_cast<int>(WorkDomain::Listeners); break; // Infra
        case 3: savedDomain = static_cast<int>(WorkDomain::Credentials); break; // Ops
        case 5: savedDomain = static_cast<int>(WorkDomain::AiConsole); break; // AI & Settings
        default: savedDomain = static_cast<int>(WorkDomain::Sessions); break;
        }
        haveDomain = true;
    }
    if (haveDomain && savedDomain >= 0 && savedDomain < static_cast<int>(domainMetas().size())) {
        m_currentDomain = static_cast<WorkDomain>(savedDomain);
    }
    updateNavRailAppearance();
}

void MainWindow::invokeShutdownOnce() {
    if (m_shutdownInvoked) {
        return;
    }
    m_shutdownInvoked = true;
    if (m_shutdownCallback) {
        m_shutdownCallback();
    }
    if (m_launcher) {
        m_launcher->stopGracefully();
    }
}

void MainWindow::openBeaconWorkspace(const QString& kind, const core::Beacon& beacon) {
    emit workspaceOpenRequested(kind, beacon);

    const QString key = QStringLiteral("%1:%2").arg(kind, beacon.id);
    const QString host = beacon.hostname.isEmpty() ? beacon.id : beacon.hostname;
    QString kindTitle = kind;
    QString iconName = QStringLiteral("terminal");
    QSize preferredSize(1120, 740);
    if (kind == QLatin1String("terminal")) {
        kindTitle = tr("交互终端");
        iconName = QStringLiteral("terminal");
        preferredSize = QSize(1120, 740);
    } else if (kind == QLatin1String("files")) {
        kindTitle = tr("文件浏览");
        iconName = QStringLiteral("folder");
        preferredSize = QSize(1200, 760);
    } else if (kind == QLatin1String("process")) {
        kindTitle = tr("进程树");
        iconName = QStringLiteral("ops");
        preferredSize = QSize(1120, 740);
    } else if (kind == QLatin1String("screen")) {
        kindTitle = tr("远程桌面");
        iconName = QStringLiteral("screen");
        preferredSize = QSize(1280, 820);
    } else if (kind == QLatin1String("camera")) {
        kindTitle = tr("摄像头");
        iconName = QStringLiteral("screen");
        preferredSize = QSize(980, 720);
    } else if (kind == QLatin1String("microphone")) {
        kindTitle = tr("麦克风");
        iconName = QStringLiteral("events");
        preferredSize = QSize(900, 600);
    } else if (kind == QLatin1String("manage")) {
        kindTitle = tr("配置管理");
        iconName = QStringLiteral("settings");
        preferredSize = QSize(1120, 780);
    }

    const QString title = QStringLiteral("%1 · %2").arg(host, kindTitle);

    WorkspaceChrome chrome;
    chrome.iconName = iconName;
    chrome.preferredSize = preferredSize;

    const QString user = beacon.username.isEmpty() ? QStringLiteral("unknown") : beacon.username;
    const QString ip = !beacon.internalIp.isEmpty()
        ? beacon.internalIp
        : (!beacon.externalIp.isEmpty() ? beacon.externalIp : QStringLiteral("-"));
    const QString osArch = (beacon.os.isEmpty() && beacon.arch.isEmpty())
        ? QStringLiteral("-")
        : QStringLiteral("%1 / %2").arg(beacon.os.isEmpty() ? QStringLiteral("?") : beacon.os,
                                        beacon.arch.isEmpty() ? QStringLiteral("?") : beacon.arch);
    QStringList subtitleParts{ QStringLiteral("%1 @ %2").arg(user, ip), osArch };
    if (!beacon.processName.isEmpty()) {
        subtitleParts.append(beacon.pid > 0
                                 ? QStringLiteral("%1 (%2)").arg(beacon.processName).arg(beacon.pid)
                                 : beacon.processName);
    } else if (beacon.pid > 0) {
        subtitleParts.append(QStringLiteral("PID %1").arg(beacon.pid));
    }
    chrome.subtitle = subtitleParts.join(QStringLiteral("  ·  "));

    const QString status = beacon.status.trimmed().toLower();
    if (status == QLatin1String("online")) {
        chrome.statusText = tr("在线");
        chrome.statusTone = QStringLiteral("online");
    } else if (status == QLatin1String("sleep")) {
        chrome.statusText = tr("休眠");
        chrome.statusTone = QStringLiteral("sleep");
    } else if (status == QLatin1String("offline")) {
        chrome.statusText = tr("离线");
        chrome.statusTone = QStringLiteral("offline");
    } else if (!beacon.status.isEmpty()) {
        chrome.statusText = beacon.status;
        chrome.statusTone = QStringLiteral("neutral");
    }

    if (hasWorkspaceWindow(key)) {
        openWorkspaceWindow(key, title, nullptr, chrome);
        return;
    }

    if (kind == QLatin1String("terminal")) {
        auto* terminal = new TerminalWorkspace(beacon, m_state, m_api, nullptr);
        connect(terminal, &TerminalWorkspace::askAiRequested,
                this, [this](const QString& beaconId, const QString& prefill) {
                    openAiConsoleForBeacon(beaconId, prefill, false);
                });
        openWorkspaceWindow(key, title, terminal, chrome);
        return;
    }

    if (kind == QLatin1String("files")) {
        auto* files = new FileBrowserWorkspace(beacon, m_state, m_api, nullptr);
        openWorkspaceWindow(key, title, files, chrome);
        return;
    }

    if (kind == QLatin1String("process")) {
        auto* proc = new ProcessTreeWorkspace(beacon, m_state, m_api, nullptr);
        openWorkspaceWindow(key, title, proc, chrome);
        return;
    }

    if (kind == QLatin1String("screen")) {
        auto* screen = new RemoteDesktopWorkspace(beacon, m_state, m_api, nullptr);
        openWorkspaceWindow(key, title, screen, chrome);
        return;
    }

    if (kind == QLatin1String("camera") || kind == QLatin1String("microphone")) {
        auto* media = new MediaCaptureWorkspace(beacon, m_state, m_api, nullptr);
        media->selectTab(kind);
        openWorkspaceWindow(key, title, media, chrome);
        return;
    }

    if (kind == QLatin1String("manage")) {
        auto* manage = new BeaconManageWorkspace(beacon, m_state, m_api, nullptr);
        openWorkspaceWindow(key, title, manage, chrome);
        return;
    }

    auto* placeholder = new QLabel(
        tr("%1 (%2) · %3 工作区将在后续任务中挂载。").arg(host, beacon.id, kindTitle));
    placeholder->setAlignment(Qt::AlignCenter);
    placeholder->setProperty("role", QStringLiteral("muted"));
    openWorkspaceWindow(key, title, placeholder, chrome);
}

QWidget* MainWindow::createDomainPlaceholder(WorkDomain domain) const {
    // Only reached if a host page is replaced without supplying a real widget:
    // show the destination identity so the console is never blank.
    const DomainMeta& meta = metaForDomain(domain);
    auto* page = new QWidget();
    page->setProperty("surface", QStringLiteral("canvas"));

    auto* layout = new QVBoxLayout(page);
    layout->setContentsMargins(32, 32, 32, 32);
    layout->setAlignment(Qt::AlignCenter);

    auto* label = new QLabel(tr(meta.title), page);
    label->setProperty("role", QStringLiteral("muted"));
    label->setAlignment(Qt::AlignCenter);
    layout->addWidget(label);
    return page;
}

} // namespace zshell::ui
