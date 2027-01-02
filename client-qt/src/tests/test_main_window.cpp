#include <QtTest/QtTest>

#include <QApplication>
#include <QComboBox>
#include <QDockWidget>
#include <QLabel>
#include <QPlainTextEdit>
#include <QSettings>
#include <QStackedWidget>
#include <QStandardPaths>
#include <QStatusBar>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QToolButton>
#include <QUrl>
#include <QWidget>
#include <memory>

#include "core/app_state.h"
#include "core/models.h"
#include "net/transport_iface.h"
#include "ui/main_window.h"
#include "ui/theme/light_palette.h"
#include "ui/views/ai_console_view.h"
#include "ui/views/sessions_view.h"
#include "ui/workspaces/terminal_workspace.h"
#include "ui/workspaces/workspace_window.h"

namespace {

class DummyTransport : public zshell::net::TransportIface {
    Q_OBJECT
public:
    explicit DummyTransport(QObject* parent = nullptr) : TransportIface(parent) {}

    void setBaseUrl(const QUrl& url) override { m_baseUrl = url; }
    QUrl baseUrl() const override { return m_baseUrl; }

    void login(const QString&, const QString&, zshell::net::ApiCallback) override {}
    void get(const QString&, zshell::net::ApiCallback) override {}
    void postJson(const QString&, const QJsonValue&, zshell::net::ApiCallback) override {}
    void putJson(const QString&, const QJsonValue&, zshell::net::ApiCallback) override {}
    void deleteReq(const QString&, zshell::net::ApiCallback) override {}
    void postRaw(const QString&, const QByteArray&, const QString&, zshell::net::ApiCallback) override {}

private:
    QUrl m_baseUrl;
};

} // namespace

class MainWindowTest : public QObject {
    Q_OBJECT

private:
    std::unique_ptr<QTemporaryDir> m_settingsDir;

private slots:
    void initTestCase() {
        QStandardPaths::setTestModeEnabled(true);
        m_settingsDir = std::make_unique<QTemporaryDir>(
            QCoreApplication::applicationDirPath() + QStringLiteral("/settings-test-XXXXXX"));
        QVERIFY2(m_settingsDir->isValid(), qPrintable(m_settingsDir->errorString()));
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, m_settingsDir->path());
        if (auto* app = qobject_cast<QApplication*>(QCoreApplication::instance())) {
            zshell::theme::applyLightTheme(*app);
        }
    }

    void cleanupTestCase() {
        m_settingsDir.reset();
    }

    void closeEventHidesToTrayUntilForceQuit() {
        zshell::core::AppState state;
        DummyTransport transport;
        zshell::ui::MainWindow win(&state, &transport);

        int shutdownCalls = 0;
        win.setShutdownCallback([&]() { ++shutdownCalls; });
        win.setTrayEnabledForTesting(true);

        win.show();
        QVERIFY(QTest::qWaitForWindowExposed(&win));
        QVERIFY(win.isVisible());

        win.openWorkspaceWindow(QStringLiteral("terminal:b1"), QStringLiteral("WIN-DC01 终端"),
                                new QLabel(QStringLiteral("Terminal")));
        auto* workspace = win.workspaceWindow(QStringLiteral("terminal:b1"));
        QVERIFY(workspace != nullptr);
        QVERIFY(workspace->isVisible());

        // Closing the window while tray is active must hide to tray (and hide
        // its independent workspaces) and NOT shut down.
        win.close();
        QVERIFY(!win.isVisible());
        QVERIFY(!workspace->isVisible());
        QCOMPARE(shutdownCalls, 0);

        // Force-quitting via quitApplication() must close workspaces and run
        // the shutdown callback once.
        win.quitApplication();
        QCOMPARE(shutdownCalls, 1);
        QCOMPARE(win.workspaceWindowCount(), 0);
    }

    void openWorkspaceWindowDeduplicatesByKeyAndUsesIndependentWindows() {
        zshell::core::AppState state;
        DummyTransport transport;
        zshell::ui::MainWindow win(&state, &transport);

        // The old bottom dock / tab strip must be gone: workspaces are real
        // top-level windows now.
        QVERIFY(win.findChild<QDockWidget*>(QStringLiteral("workspaceDock")) == nullptr);
        QVERIFY(win.findChild<QTabWidget*>(QStringLiteral("workspaceTabs")) == nullptr);

        auto* tab1 = new QLabel(QStringLiteral("Terminal B1"));
        auto* tab2 = new QLabel(QStringLiteral("Terminal B1 Duplicate"));

        win.openWorkspaceWindow(QStringLiteral("terminal:b1"), QStringLiteral("WIN-DC01 终端"), tab1);
        QVERIFY(win.hasWorkspaceWindow(QStringLiteral("terminal:b1")));
        QCOMPARE(win.workspaceWindowCount(), 1);
        QCOMPARE(win.activeWorkspaceWindowKey(), QStringLiteral("terminal:b1"));

        auto* first = win.workspaceWindow(QStringLiteral("terminal:b1"));
        QVERIFY(first != nullptr);
        QVERIFY(first->isWindow());
        QVERIFY(first->isVisible());
        QCOMPARE(first->parentWidget(), nullptr);
        QCOMPARE(first->content(), tab1);
        QVERIFY(first->windowTitle().contains(QStringLiteral("WIN-DC01 终端")));
        QCOMPARE(first->findChild<QLabel*>(QStringLiteral("workspaceTitleLabel"))->text(),
                 QStringLiteral("WIN-DC01 终端"));

        // Re-opening the same key must focus the existing window and keep the
        // workspace count at one; the duplicate widget is not adopted.
        win.openWorkspaceWindow(QStringLiteral("terminal:b1"), QStringLiteral("WIN-DC01 终端"), tab2);
        QCOMPARE(win.workspaceWindowCount(), 1);
        QCOMPARE(win.activeWorkspaceWindowKey(), QStringLiteral("terminal:b1"));
        QCOMPARE(win.workspaceWindow(QStringLiteral("terminal:b1")), first);
        QCOMPARE(first->content(), tab1);
        delete tab2;

        // Opening another workspace creates a second independent window and
        // makes it the active one.
        auto* tabFiles = new QLabel(QStringLiteral("Files B1"));
        win.openWorkspaceWindow(QStringLiteral("files:b1"), QStringLiteral("WIN-DC01 文件"), tabFiles);
        QCOMPARE(win.workspaceWindowCount(), 2);
        QCOMPARE(win.activeWorkspaceWindowKey(), QStringLiteral("files:b1"));
        auto* filesWindow = win.workspaceWindow(QStringLiteral("files:b1"));
        QVERIFY(filesWindow != nullptr);
        QVERIFY(filesWindow->isWindow());
        QVERIFY(filesWindow->isVisible());
        QVERIFY(filesWindow != first);

        // Re-opening terminal:b1 focuses the existing terminal window.
        win.openWorkspaceWindow(QStringLiteral("terminal:b1"), QStringLiteral("WIN-DC01 终端"), tab2);
        QCOMPARE(win.workspaceWindowCount(), 2);
        QCOMPARE(win.activeWorkspaceWindowKey(), QStringLiteral("terminal:b1"));

        // Closing an independent window removes it from the registry and
        // allows the same key to be opened again later.
        filesWindow->close();
        QCOMPARE(win.workspaceWindowCount(), 1);
        QVERIFY(!win.hasWorkspaceWindow(QStringLiteral("files:b1")));
        QVERIFY(win.workspaceWindow(QStringLiteral("files:b1")) == nullptr);
        QCOMPARE(win.activeWorkspaceWindowKey(), QStringLiteral("terminal:b1"));

        first->close();
        QCOMPARE(win.workspaceWindowCount(), 0);
        QVERIFY(!win.hasWorkspaceWindow(QStringLiteral("terminal:b1")));
        QCOMPARE(win.activeWorkspaceWindowKey(), QString());

        auto* tabReopened = new QLabel(QStringLiteral("Terminal B1 Reopened"));
        win.openWorkspaceWindow(QStringLiteral("terminal:b1"), QStringLiteral("WIN-DC01 终端"), tabReopened);
        QCOMPARE(win.workspaceWindowCount(), 1);
        QCOMPARE(win.activeWorkspaceWindowKey(), QStringLiteral("terminal:b1"));
        QVERIFY(win.workspaceWindow(QStringLiteral("terminal:b1")) != nullptr);
    }

    void workspaceWindowRendersChromeFromSpec() {
        zshell::core::AppState state;
        DummyTransport transport;
        zshell::ui::MainWindow win(&state, &transport);

        zshell::ui::WorkspaceChrome chrome;
        chrome.subtitle = QStringLiteral("ops @ 10.0.0.5  ·  windows / amd64");
        chrome.iconName = QStringLiteral("terminal");
        chrome.statusText = QStringLiteral("在线");
        chrome.statusTone = QStringLiteral("online");
        chrome.preferredSize = QSize(900, 600);

        win.openWorkspaceWindow(QStringLiteral("terminal:b2"), QStringLiteral("WIN-DC02 终端"),
                                new QLabel(QStringLiteral("Terminal B2")), chrome);
        auto* window = win.workspaceWindow(QStringLiteral("terminal:b2"));
        QVERIFY(window != nullptr);
        QVERIFY(window->isWindow());
        QCOMPARE(window->size(), QSize(900, 600));

        auto* title = window->findChild<QLabel*>(QStringLiteral("workspaceTitleLabel"));
        auto* subtitle = window->findChild<QLabel*>(QStringLiteral("workspaceSubtitleLabel"));
        auto* pill = window->findChild<QLabel*>(QStringLiteral("workspaceStatusPill"));
        auto* iconTile = window->findChild<QLabel*>(QStringLiteral("workspaceIconTile"));
        QVERIFY(title && subtitle && pill && iconTile);
        QCOMPARE(title->text(), QStringLiteral("WIN-DC02 终端"));
        QCOMPARE(subtitle->text(), chrome.subtitle);
        QVERIFY(!subtitle->isHidden());
        QCOMPARE(pill->text(), QStringLiteral("在线"));
        QCOMPARE(pill->property("tone").toString(), QStringLiteral("online"));
        QVERIFY(!pill->isHidden());
        QVERIFY(!iconTile->pixmap().isNull());
        QVERIFY(window->findChild<QWidget*>(QStringLiteral("workspaceHeader")) != nullptr);
    }

    void navRailToggleAndDomainSwitching() {
        zshell::core::AppState state;
        DummyTransport transport;
        zshell::ui::MainWindow win(&state, &transport);

        auto* navRail = win.findChild<QWidget*>(QStringLiteral("navRail"));
        QVERIFY(navRail != nullptr);
        QCOMPARE(navRail->width(), 56);

        // Every independent feature is a first-class entry on the left rail.
        QList<QToolButton*> navItems;
        for (QToolButton* btn : navRail->findChildren<QToolButton*>()) {
            if (btn->property("navItem").toBool()) {
                navItems.append(btn);
            }
        }
        // 11 destinations + expand/collapse toggle.
        QCOMPARE(navItems.size(), zshell::ui::kWorkDomainCount + 1);
        const QStringList expectedIds{
            QStringLiteral("domain:sessions"),
            QStringLiteral("domain:listeners"),
            QStringLiteral("domain:payloads"),
            QStringLiteral("domain:credentials"),
            QStringLiteral("domain:loot"),
            QStringLiteral("domain:bof"),
            QStringLiteral("domain:pivoting"),
            QStringLiteral("domain:opsec"),
            QStringLiteral("domain:wall"),
            QStringLiteral("domain:ai"),
            QStringLiteral("domain:settings"),
        };
        for (const QString& id : expectedIds) {
            const QString objectName = QStringLiteral("navItem_%1").arg(id);
            QToolButton* btn = navRail->findChild<QToolButton*>(objectName);
            QVERIFY2(btn != nullptr, qPrintable(QStringLiteral("missing left-rail entry %1").arg(id)));
            // The window is not shown yet at this point in the test: assert the
            // button is not hidden within the rail rather than on-screen.
            QVERIFY(btn->isVisibleTo(navRail));
            QVERIFY(!btn->isHidden());
        }
        // Settings and AI Console are separate rail items with distinct glyphs.
        auto* aiBtn = navRail->findChild<QToolButton*>(QStringLiteral("navItem_domain:ai"));
        auto* settingsBtn = navRail->findChild<QToolButton*>(QStringLiteral("navItem_domain:settings"));
        QVERIFY(aiBtn && settingsBtn);
        QVERIFY(aiBtn != settingsBtn);
        QVERIFY(!aiBtn->icon().pixmap(18, 18).isNull());
        QVERIFY(!settingsBtn->icon().pixmap(18, 18).isNull());
        aiBtn->click();
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::AiConsole);
        QVERIFY(aiBtn->isChecked());
        settingsBtn->click();
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::Settings);
        QVERIFY(settingsBtn->isChecked());
        QVERIFY(!aiBtn->isChecked());

        win.toggleNavExpanded();
        QCOMPARE(navRail->width(), 184);
        win.toggleNavExpanded();
        QCOMPARE(navRail->width(), 56);
    }

    void domainSwitchingAndStatusBar() {
        zshell::core::AppState state;
        DummyTransport transport;
        zshell::ui::MainWindow win(&state, &transport);

        // Sessions is the landing domain now that Overview is removed.
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::Sessions);
        auto* stack = win.findChild<QStackedWidget*>(QStringLiteral("domainStack"));
        QVERIFY(stack != nullptr);
        // The stack holds unique host pages only (Sessions, infra host, ops
        // host, AI console, settings, screen wall); each of the 11 left-rail
        // destinations maps onto one of them.
        QCOMPARE(stack->count(), 6);
        QCOMPARE(static_cast<int>(win.currentDomain()), 0);
        QCOMPARE(stack->currentIndex(), 0);

        const QList<zshell::ui::WorkDomain> everyDestination{
            zshell::ui::WorkDomain::Listeners,
            zshell::ui::WorkDomain::Payloads,
            zshell::ui::WorkDomain::Credentials,
            zshell::ui::WorkDomain::Loot,
            zshell::ui::WorkDomain::Bof,
            zshell::ui::WorkDomain::Pivoting,
            zshell::ui::WorkDomain::Opsec,
            zshell::ui::WorkDomain::ScreenWall,
            zshell::ui::WorkDomain::AiConsole,
            zshell::ui::WorkDomain::Settings,
            zshell::ui::WorkDomain::Sessions,
        };
        for (zshell::ui::WorkDomain d : everyDestination) {
            win.switchDomain(d);
            QCOMPARE(win.currentDomain(), d);
            static_cast<void>(d);
        }
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::Sessions);
        QCOMPARE(stack->currentIndex(), 0);
        auto* sessionsBtn = win.findChild<QToolButton*>(QStringLiteral("navItem_domain:sessions"));
        QVERIFY(sessionsBtn && sessionsBtn->isChecked());

        auto* customSessions = new QLabel(QStringLiteral("Sessions View"));
        win.setDomainWidget(zshell::ui::WorkDomain::Sessions, customSessions);
        win.switchDomain(zshell::ui::WorkDomain::Sessions);
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::Sessions);

        QVERIFY(win.findChild<QDockWidget*>(QStringLiteral("inspectorDrawer")) == nullptr);
        QVERIFY(win.findChild<QDockWidget*>() == nullptr);

        zshell::core::Beacon onlineBeacon;
        onlineBeacon.id = QStringLiteral("b-online");
        onlineBeacon.hostname = QStringLiteral("SRV01");
        onlineBeacon.status = QStringLiteral("online");
        state.setBeacons({onlineBeacon});

        zshell::core::Listener activeListener;
        activeListener.id = QStringLiteral("l-1");
        activeListener.name = QStringLiteral("https-main");
        activeListener.status = QStringLiteral("running");
        state.setListeners({activeListener});

        state.setConnectionMeta(QStringLiteral("https://127.0.0.1:8443"), true, 18);

        QVERIFY(win.statusBar() != nullptr);
        QCOMPARE(win.statusBar()->height(), 28);
    }

    void resetForServerSwitchClosesWorkspaceWindowsAndResetsDomains() {
        zshell::core::AppState state;
        DummyTransport transport;
        zshell::ui::MainWindow win(&state, &transport);

        win.openWorkspaceWindow(QStringLiteral("terminal:b1"), QStringLiteral("B1 Terminal"),
                                new QLabel(QStringLiteral("Terminal")));
        QCOMPARE(win.workspaceWindowCount(), 1);
        auto* workspace = win.workspaceWindow(QStringLiteral("terminal:b1"));
        QVERIFY(workspace != nullptr);
        QVERIFY(workspace->isVisible());

        win.resetForServerSwitch();
        QCOMPARE(win.workspaceWindowCount(), 0);
        QVERIFY(!win.hasWorkspaceWindow(QStringLiteral("terminal:b1")));
        QVERIFY(win.workspaceWindow(QStringLiteral("terminal:b1")) == nullptr);
    }

    void openAiConsoleForBeaconRoutesFromTerminalAndSessions() {
        zshell::core::AppState state;
        zshell::core::Beacon b;
        b.id = QStringLiteral("b-1");
        b.hostname = QStringLiteral("HOST-1");
        b.status = QStringLiteral("online");
        state.setBeacons({b});

        DummyTransport transport;
        zshell::ui::MainWindow win(&state, &transport);

        QVERIFY(win.aiConsoleView() != nullptr);
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::Sessions);

        win.openAiConsoleForBeacon(QStringLiteral("b-1"), QStringLiteral("analyze host"), false);
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::AiConsole);
        auto* combo = win.aiConsoleView()->findChild<QComboBox*>(QStringLiteral("aiBeaconCombo"));
        auto* promptEdit = win.aiConsoleView()->findChild<QPlainTextEdit*>(QStringLiteral("aiPromptEdit"));
        QVERIFY(combo && promptEdit);
        QCOMPARE(combo->currentData().toString(), QStringLiteral("b-1"));
        QCOMPARE(promptEdit->toPlainText(), QStringLiteral("analyze host"));

        // Verify SessionsView signal routes directly to AiConsole.
        win.switchDomain(zshell::ui::WorkDomain::Sessions);
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::Sessions);
        emit win.sessionsView()->askAiForBeaconRequested(QStringLiteral("b-1"));
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::AiConsole);
    }
};

QTEST_MAIN(MainWindowTest)
#include "test_main_window.moc"
