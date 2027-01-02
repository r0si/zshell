#pragma once

#include "core/models.h"

#include <QHash>
#include <QMainWindow>
#include <QPointer>
#include <QString>
#include <QSystemTrayIcon>
#include <array>
#include <functional>
#include <optional>

class QAction;
class QButtonGroup;
class QCloseEvent;
class QLabel;
class QMenu;
class QPushButton;
class QStackedWidget;
class QToolButton;
class QWidget;

namespace zshell::core {
class AppState;
}

namespace zshell::net {
class ServerLauncher;
class TransportIface;
}

namespace zshell::ui {

class AiConsoleView;
class InfraPayloadsView;
class OpsLootView;
class ScreenWallView;
class SessionsView;
class SettingsView;
class TopologyView;
class WorkspaceWindow;
struct WorkspaceChrome;

// Every independent feature is a first-class entry on the left navigation
// rail. Several destinations may share one host content page (for example the
// three infrastructure sections live in InfraPayloadsView), but each one is
// addressable independently and lazily loads only its own data.
enum class WorkDomain {
    Sessions = 0,
    Listeners = 1,
    Payloads = 2,
    Credentials = 3,
    Loot = 4,
    Bof = 5,
    Pivoting = 6,
    Opsec = 7,
    ScreenWall = 8,
    AiConsole = 9,
    Settings = 10,
};

inline constexpr int kWorkDomainCount = 11;

class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    static constexpr int kNavCollapsedWidth = 56;
    static constexpr int kNavExpandedWidth = 184;
    static constexpr int kStatusBarHeight = 28;

    explicit MainWindow(core::AppState* state,
                        net::TransportIface* api,
                        net::ServerLauncher* launcher = nullptr,
                        QWidget* parent = nullptr);
    ~MainWindow() override;

    void setDomainWidget(WorkDomain domain, QWidget* widget);
    void switchDomain(WorkDomain domain);
    WorkDomain currentDomain() const { return m_currentDomain; }

    // Opens (or focuses) an independent top-level workspace window. The
    // workspace is never docked into the main window.
    void openWorkspaceWindow(const QString& key, const QString& title, QWidget* widget);
    void openWorkspaceWindow(const QString& key, const QString& title, QWidget* widget,
                             const WorkspaceChrome& chrome);
    bool hasWorkspaceWindow(const QString& key) const;
    int workspaceWindowCount() const;
    QString activeWorkspaceWindowKey() const;
    WorkspaceWindow* workspaceWindow(const QString& key) const;
    void openBeaconWorkspace(const QString& kind, const core::Beacon& beacon);

    SessionsView* sessionsView() const;
    TopologyView* topologyView() const;
    ScreenWallView* screenWallView() const;
    AiConsoleView* aiConsoleView() const;

    void setTrayEnabledForTesting(bool enabled);
    void resetForServerSwitch();
    void quitApplication();
    void setShutdownCallback(std::function<void()> cb);

public slots:
    void toggleNavExpanded();
    void openAiConsoleForBeacon(const QString& beaconId,
                                const QString& prefillPrompt = {},
                                bool autoSend = false);
    void openAiAnalyzeTask(const QString& taskId, const QString& beaconId = {});
    void openAiSuggestNextSteps(const QString& beaconId);

signals:
    void domainChanged(zshell::ui::WorkDomain domain);
    void switchServerRequested();
    void beaconSelected(const QString& beaconId);
    void workspaceOpenRequested(const QString& kind, const zshell::core::Beacon& beacon);

protected:
    void closeEvent(QCloseEvent* event) override;

private slots:
    void onTrayActivated(QSystemTrayIcon::ActivationReason reason);
    void onNewBeaconArrived(const zshell::core::Beacon& beacon);
    void refreshStatusBar();

private:
    void setupUi();
    void setupNavRail(QWidget* parentLayoutHost);
    void setupStatusBar();
    void setupTrayIcon();
    void updateNavRailAppearance();
    bool isTrayActive() const;
    void saveLayoutSettings();
    void restoreLayoutSettings();
    void invokeShutdownOnce();
    void closeAllWorkspaceWindows();
    void hideAllWorkspaceWindows();
    void showAllWorkspaceWindows();
    void focusWorkspaceWindow(WorkspaceWindow* window);
    QWidget* createDomainPlaceholder(WorkDomain domain) const;

    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;
    net::ServerLauncher* m_launcher = nullptr;

    WorkDomain m_currentDomain = WorkDomain::Sessions;
    bool m_navExpanded = false;
    bool m_forceQuit = false;
    bool m_shutdownInvoked = false;
    std::optional<bool> m_trayEnabledOverride;
    std::function<void()> m_shutdownCallback;

    QWidget* m_navRail = nullptr;
    QButtonGroup* m_navButtonGroup = nullptr;
    std::array<QToolButton*, kWorkDomainCount> m_navButtons{};
    QToolButton* m_navToggleButton = nullptr;
    QStackedWidget* m_domainStack = nullptr;

    QHash<QString, QPointer<WorkspaceWindow>> m_workspaceWindows;
    QString m_activeWorkspaceKey;
    int m_workspaceCascade = 0;

    QPointer<SessionsView> m_sessionsView;
    QPointer<TopologyView> m_topologyView;
    QPointer<InfraPayloadsView> m_infraView;
    QPointer<OpsLootView> m_opsView;
    QPointer<AiConsoleView> m_aiConsoleView;
    QPointer<SettingsView> m_settingsView;
    QPointer<ScreenWallView> m_screenWallView;
    std::array<bool, kWorkDomainCount> m_domainInitialized{};

    QLabel* m_tlsIconLabel = nullptr;
    QLabel* m_serverUrlLabel = nullptr;
    QLabel* m_wsDotLabel = nullptr;
    QLabel* m_wsStatusLabel = nullptr;
    QLabel* m_beaconCountLabel = nullptr;
    QLabel* m_listenerCountLabel = nullptr;
    QPushButton* m_switchServerBtn = nullptr;

    std::optional<bool> m_lastStatusIsTls;
    QString m_lastStatusUrl;
    std::optional<bool> m_lastStatusWsConnected;
    QString m_lastStatusWsText;
    int m_lastStatusOnlineBeacons = -1;
    int m_lastStatusActiveListeners = -1;

    QSystemTrayIcon* m_trayIcon = nullptr;
    QMenu* m_trayMenu = nullptr;
    QAction* m_trayShowAction = nullptr;
    QAction* m_trayQuitAction = nullptr;
};

} // namespace zshell::ui
