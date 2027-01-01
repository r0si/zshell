#include <QtTest/QtTest>

#include <QApplication>
#include <QJsonArray>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSignalSpy>
#include <QTabWidget>
#include <QTcpServer>
#include <QTcpSocket>
#include <QUrl>

#include "core/app_state.h"
#include "core/models.h"
#include "net/api_client.h"
#include "net/server_launcher.h"
#include "ui/dialogs/connect_dialog.h"
#include "ui/theme/light_palette.h"

class AppStateTest : public QObject {
    Q_OBJECT

private slots:
    void wsBeaconCheckinUpsertsAndNotifiesNewBeacon() {
        zshell::core::AppState state;
        QSignalSpy newSpy(&state, &zshell::core::AppState::newBeaconArrived);
        QSignalSpy upsertSpy(&state, &zshell::core::AppState::beaconUpserted);
        QSignalSpy removeSpy(&state, &zshell::core::AppState::beaconRemoved);
        QSignalSpy taskSpy(&state, &zshell::core::AppState::taskUpdated);
        QSignalSpy listenerSpy(&state, &zshell::core::AppState::listenersChanged);
        QSignalSpy eventSpy(&state, &zshell::core::AppState::eventAppended);

        const QJsonObject firstCheckin{
            {QStringLiteral("id"), QStringLiteral("beacon-01")},
            {QStringLiteral("hostname"), QStringLiteral("DC01")},
            {QStringLiteral("ip"), QStringLiteral("10.10.0.10")},
            {QStringLiteral("username"), QStringLiteral("SYSTEM")},
            {QStringLiteral("os"), QStringLiteral("windows")},
            {QStringLiteral("status"), QStringLiteral("online")},
        };
        state.handleWsFrame(QStringLiteral("beacon_checkin"), firstCheckin);

        QCOMPARE(newSpy.count(), 1);
        QCOMPARE(upsertSpy.count(), 1);
        QCOMPARE(state.beacons().size(), 1);
        const auto fetched = state.beaconById(QStringLiteral("beacon-01"));
        QVERIFY(fetched.has_value());
        QCOMPARE(fetched->hostname, QStringLiteral("DC01"));

        // Second check-in for same ID must emit beaconUpserted ONLY, NOT newBeaconArrived.
        const QJsonObject secondCheckin{
            {QStringLiteral("agent_id"), QStringLiteral("beacon-01")},
            {QStringLiteral("last_seen"), QStringLiteral("2026-12-17T03:00:00Z")},
            {QStringLiteral("status"), QStringLiteral("online")},
        };
        state.handleWsFrame(QStringLiteral("agent_online"), secondCheckin);

        QCOMPARE(newSpy.count(), 1);
        QCOMPARE(upsertSpy.count(), 2);
        QCOMPARE(state.beacons().size(), 1);
        const auto updated = state.beaconById(QStringLiteral("beacon-01"));
        QVERIFY(updated.has_value());
        QCOMPARE(updated->hostname, QStringLiteral("DC01"));
        QCOMPARE(updated->lastSeen, QStringLiteral("2026-12-17T03:00:00Z"));

        // Foreground window titles arrive as active_window and must replace the
        // stored title (including when the agent reports an empty desktop).
        state.handleWsFrame(QStringLiteral("agent_data_update"), QJsonObject{
            {QStringLiteral("agent_id"), QStringLiteral("beacon-01")},
            {QStringLiteral("data"), QJsonObject{
                {QStringLiteral("active_window"), QStringLiteral("Zshell Console 2.7.1")},
            }},
        });
        QCOMPARE(state.beaconById(QStringLiteral("beacon-01"))->activeWindow,
                 QStringLiteral("Zshell Console 2.7.1"));
        state.handleWsFrame(QStringLiteral("agent_data_update"), QJsonObject{
            {QStringLiteral("agent_id"), QStringLiteral("beacon-01")},
            {QStringLiteral("data"), QJsonObject{
                {QStringLiteral("active_window"), QString()},
            }},
        });
        QVERIFY(state.beaconById(QStringLiteral("beacon-01"))->activeWindow.isEmpty());

        // Task, listener, event, and agent_removed handling.
        state.handleWsFrame(QStringLiteral("task_result"), QJsonObject{
            {QStringLiteral("task_id"), QStringLiteral("t-1")},
            {QStringLiteral("agent_id"), QStringLiteral("beacon-01")},
            {QStringLiteral("status"), QStringLiteral("completed")},
            {QStringLiteral("output"), QStringLiteral("nt authority\\system")},
        });
        QCOMPARE(taskSpy.count(), 1);

        state.handleWsFrame(QStringLiteral("listener_updated"), QJsonObject{
            {QStringLiteral("id"), QStringLiteral("1")},
            {QStringLiteral("name"), QStringLiteral("https-main")},
            {QStringLiteral("protocol"), QStringLiteral("https")},
            {QStringLiteral("host"), QStringLiteral("0.0.0.0")},
            {QStringLiteral("port"), 443},
            {QStringLiteral("status"), QStringLiteral("running")},
        });
        QCOMPARE(listenerSpy.count(), 1);
        QCOMPARE(state.listeners().size(), 1);

        // Live server frames use type="listener_update" with listener_id, listener_type, and action.
        state.handleWsFrame(QStringLiteral("listener_update"), QJsonObject{
            {QStringLiteral("action"), QStringLiteral("created")},
            {QStringLiteral("listener_id"), QStringLiteral("2")},
            {QStringLiteral("name"), QStringLiteral("http-aux")},
            {QStringLiteral("listener_type"), QStringLiteral("http")},
            {QStringLiteral("scheme"), QStringLiteral("http")},
            {QStringLiteral("host"), QStringLiteral("127.0.0.1")},
            {QStringLiteral("port"), 8080},
            {QStringLiteral("enabled"), true},
        });
        QCOMPARE(listenerSpy.count(), 2);
        QCOMPARE(state.listeners().size(), 2);
        QCOMPARE(state.listeners().last().id, QStringLiteral("2"));
        QCOMPARE(state.listeners().last().protocol, QStringLiteral("http"));
        QCOMPARE(state.listeners().last().status, QStringLiteral("running"));

        state.handleWsFrame(QStringLiteral("listener_update"), QJsonObject{
            {QStringLiteral("action"), QStringLiteral("deleted")},
            {QStringLiteral("listener_id"), QStringLiteral("2")},
        });
        QCOMPARE(listenerSpy.count(), 3);
        QCOMPARE(state.listeners().size(), 1);
        QCOMPARE(state.listeners().first().id, QStringLiteral("1"));

        for (int i = 0; i < 2005; ++i) {
            state.handleWsFrame(QStringLiteral("log"), QJsonObject{
                {QStringLiteral("id"), QString::number(i)},
                {QStringLiteral("level"), QStringLiteral("info")},
                {QStringLiteral("message"), QStringLiteral("msg-%1").arg(i)},
            });
        }
        QCOMPARE(eventSpy.count(), 2005);
        QCOMPARE(state.events().size(), 2000);
        QCOMPARE(state.events().first().id, QStringLiteral("5"));
        QCOMPARE(state.events().last().id, QStringLiteral("2004"));

        state.handleWsFrame(QStringLiteral("agent_removed"), QJsonObject{
            {QStringLiteral("agent_id"), QStringLiteral("beacon-01")},
        });
        QCOMPARE(removeSpy.count(), 1);
        QCOMPARE(removeSpy.at(0).at(0).toString(), QStringLiteral("beacon-01"));
        QVERIFY(!state.beaconById(QStringLiteral("beacon-01")).has_value());
        QCOMPARE(state.beacons().size(), 0);
    }

    void serverLauncherStopsChildWithoutOrphan() {
        zshell::net::ServerLauncher launcher;
#ifdef Q_OS_WIN
        launcher.startCustomProcess(
            QStringLiteral("powershell.exe"),
            {QStringLiteral("-NoProfile"), QStringLiteral("-NonInteractive"),
             QStringLiteral("-Command"), QStringLiteral("Start-Sleep -Seconds 30")});
#else
        launcher.startCustomProcess(QStringLiteral("sleep"), {QStringLiteral("30")});
#endif
        QVERIFY(launcher.isRunning());
        launcher.stopGracefully(1000);
        QVERIFY(!launcher.isRunning());
    }

    void defaultDataDirTargetsAppDataZshell() {
        const QString dir = zshell::net::ServerLauncher::defaultDataDir();
        QVERIFY(!dir.isEmpty());
        QVERIFY2(dir.endsWith(QStringLiteral("/Zshell")) ||
                     dir.endsWith(QStringLiteral("\\Zshell")),
                 qPrintable(dir));
    }

    void parseConsoleListenLineExtractsUrl() {
        const QUrl valid = zshell::net::ServerLauncher::parseConsoleListenLine(
            QStringLiteral("CONSOLE_LISTEN=http://127.0.0.1:54321\r\n"));
        QVERIFY(valid.isValid());
        QCOMPARE(valid, QUrl(QStringLiteral("http://127.0.0.1:54321")));

        const QUrl validHttps = zshell::net::ServerLauncher::parseConsoleListenLine(
            QStringLiteral("  CONSOLE_LISTEN=https://127.0.0.1:8443  "));
        QVERIFY(validHttps.isValid());
        QCOMPARE(validHttps, QUrl(QStringLiteral("https://127.0.0.1:8443")));

        const QUrl ignored = zshell::net::ServerLauncher::parseConsoleListenLine(
            QStringLiteral("time=2026-12-17 level=INFO msg=\"starting\""));
        QVERIFY(!ignored.isValid());

        const QUrl malformed = zshell::net::ServerLauncher::parseConsoleListenLine(
            QStringLiteral("CONSOLE_LISTEN="));
        QVERIFY(!malformed.isValid());
    }

    void appStateSettersAndMetaSignals() {
        zshell::core::AppState state;
        QSignalSpy resetSpy(&state, &zshell::core::AppState::beaconsReset);
        QSignalSpy listenersSpy(&state, &zshell::core::AppState::listenersChanged);
        QSignalSpy metaSpy(&state, &zshell::core::AppState::connectionMetaChanged);

        zshell::core::Beacon b;
        b.id = QStringLiteral("ag-1");
        b.hostname = QStringLiteral("WEB01");
        b.status = QStringLiteral("online");
        state.setBeacons({b});
        QCOMPARE(resetSpy.count(), 1);
        QCOMPARE(state.beacons().size(), 1);
        QVERIFY(state.beaconById(QStringLiteral("ag-1")).has_value());

        zshell::core::Listener l;
        l.id = QStringLiteral("l-1");
        l.name = QStringLiteral("http-local");
        state.setListeners({l});
        QCOMPARE(listenersSpy.count(), 1);
        QCOMPARE(state.listeners().size(), 1);

        state.setConnectionMeta(QStringLiteral("http://127.0.0.1:8000"), true, 12);
        QCOMPARE(metaSpy.count(), 1);
        QCOMPARE(state.serverUrl(), QStringLiteral("http://127.0.0.1:8000"));
        QVERIFY(state.wsConnected());
        QCOMPARE(state.wsLatencyMs(), 12);

        // No-op update must not emit duplicate connectionMetaChanged.
        state.setConnectionMeta(QStringLiteral("http://127.0.0.1:8000"), true, 12);
        QCOMPARE(metaSpy.count(), 1);
    }

    void serverLauncherEmitsFailedForMissingExecutable() {
        zshell::net::ServerLauncher launcher;
        QSignalSpy failedSpy(&launcher, &zshell::net::ServerLauncher::failed);
        launcher.startLocalServer(QStringLiteral("C:/nonexistent/path/zshell-server-missing.exe"));
        QCOMPARE(failedSpy.count(), 1);
        QVERIFY(!launcher.isRunning());
    }

    void connectDialogInitializesLightTabs() {
        auto* app = qobject_cast<QApplication*>(QCoreApplication::instance());
        QVERIFY(app != nullptr);
        zshell::theme::applyLightTheme(*app);

        zshell::net::ApiClient api;
        zshell::net::ServerLauncher launcher;
        zshell::ui::ConnectDialog dlg(&api, &launcher);

        auto* tabs = dlg.findChild<QTabWidget*>();
        QVERIFY(tabs != nullptr);
        QCOMPARE(tabs->count(), 2);
        QCOMPARE(tabs->tabText(0), QStringLiteral("本机一键启动"));
        QCOMPARE(tabs->tabText(1), QStringLiteral("连接远程 Teamserver"));

        const auto buttons = dlg.findChildren<QPushButton*>();
        QVERIFY(buttons.size() >= 2);
    }

    void resetForServerSwitchClearsStateAndConnectDialogRestoresOnReject() {
        zshell::core::AppState state;
        QSignalSpy beaconsSpy(&state, &zshell::core::AppState::beaconsReset);
        QSignalSpy listenersSpy(&state, &zshell::core::AppState::listenersChanged);
        QSignalSpy eventsSpy(&state, &zshell::core::AppState::eventsReset);
        QSignalSpy metaSpy(&state, &zshell::core::AppState::connectionMetaChanged);

        zshell::core::Beacon b;
        b.id = QStringLiteral("b-old");
        state.setBeacons({b});
        zshell::core::Listener l;
        l.id = QStringLiteral("l-old");
        state.setListeners({l});
        state.handleWsFrame(QStringLiteral("event"), QJsonObject{{QStringLiteral("message"), QStringLiteral("old")}});
        state.setConnectionMeta(QStringLiteral("https://old.example:8000"), true, 15);

        beaconsSpy.clear();
        listenersSpy.clear();
        eventsSpy.clear();
        metaSpy.clear();

        state.resetForServerSwitch();
        QVERIFY(state.beacons().isEmpty());
        QVERIFY(state.listeners().isEmpty());
        QVERIFY(state.events().isEmpty());
        QVERIFY(!state.wsConnected());
        QCOMPARE(state.wsLatencyMs(), -1);
        QCOMPARE(beaconsSpy.count(), 1);
        QCOMPARE(listenersSpy.count(), 1);
        QCOMPARE(eventsSpy.count(), 1);
        QCOMPARE(metaSpy.count(), 1);

        // ConnectDialog must restore ApiClient state if rejected after a failed switch attempt.
        zshell::net::ApiClient api;
        api.setBaseUrl(QUrl(QStringLiteral("https://original.local:8443")));
        api.trustHostFingerprint(QStringLiteral("original.local"), QStringLiteral("AA:BB:CC:DD"));

        zshell::net::ServerLauncher launcher;
        zshell::ui::ConnectDialog dlg(&api, &launcher);

        // Simulate failed attempt mutating ApiClient before user cancels.
        api.setBaseUrl(QUrl(QStringLiteral("http://127.0.0.1:1")));
        api.untrustHost(QStringLiteral("original.local"));
        dlg.reject();

        QCOMPARE(api.baseUrl(), QUrl(QStringLiteral("https://original.local:8443")));
        QCOMPARE(api.lookupExpectedFingerprint(QStringLiteral("original.local")),
                 QStringLiteral("AA:BB:CC:DD"));

        // Destroying ConnectDialog after reject() must not call restoreConnection()
        // a second time and overwrite a newer URL set on ApiClient.
        {
            zshell::ui::ConnectDialog dlg2(&api, &launcher);
            api.setBaseUrl(QUrl(QStringLiteral("http://127.0.0.1:2")));
            dlg2.reject();
            QCOMPARE(api.baseUrl(), QUrl(QStringLiteral("https://original.local:8443")));
            api.setBaseUrl(QUrl(QStringLiteral("https://switched-later.local:8443")));
        }
        QCOMPARE(api.baseUrl(), QUrl(QStringLiteral("https://switched-later.local:8443")));
    }

    void connectDialogIgnoresCrossHostTlsMismatchDuringRemoteLogin() {
        QTcpServer slowServer;
        QVERIFY(slowServer.listen(QHostAddress::LocalHost, 0));
        QList<QTcpSocket*> sockets;
        QObject::connect(&slowServer, &QTcpServer::newConnection, &slowServer, [&]() {
            while (QTcpSocket* s = slowServer.nextPendingConnection()) {
                sockets.append(s);
            }
        });

        zshell::net::ApiClient api;
        zshell::net::ServerLauncher launcher;
        zshell::ui::ConnectDialog dlg(&api, &launcher);

        auto* tabs = dlg.findChild<QTabWidget*>();
        QVERIFY(tabs != nullptr);
        tabs->setCurrentIndex(1);

        QLineEdit* urlEdit = nullptr;
        QLineEdit* userEdit = nullptr;
        QLineEdit* passEdit = nullptr;
        for (QLineEdit* le : dlg.findChildren<QLineEdit*>()) {
            if (le->placeholderText().contains(QStringLiteral("10.0.0.10"))) urlEdit = le;
            else if (le->placeholderText().contains(QStringLiteral("用户名"))) userEdit = le;
            else if (le->placeholderText().contains(QStringLiteral("操作员密码"))) passEdit = le;
        }
        QPushButton* connectBtn = nullptr;
        for (QPushButton* btn : dlg.findChildren<QPushButton*>()) {
            if (btn->text() == QStringLiteral("连接")) {
                connectBtn = btn;
                break;
            }
        }
        QVERIFY(urlEdit && userEdit && passEdit && connectBtn);

        urlEdit->setText(QStringLiteral("http://127.0.0.1:%1").arg(slowServer.serverPort()));
        userEdit->setText(QStringLiteral("op"));
        passEdit->setText(QStringLiteral("pw"));

        connectBtn->click();
        // Login is now in flight -> connect button is disabled (busy).
        QVERIFY(!connectBtn->isEnabled());
        QTRY_VERIFY_WITH_TIMEOUT(!sockets.isEmpty(), 3000);

        // A stale TLS mismatch from a DIFFERENT host must NOT abort the active login.
        api.reportTlsMismatch(QStringLiteral("other-server.example"),
                              QStringLiteral("AA:BB"), QStringLiteral("CC:DD"));
        QCoreApplication::processEvents();
        QVERIFY(!connectBtn->isEnabled());

        // Reject cleanly restores state and cancels the pending attempt.
        dlg.reject();
        for (QTcpSocket* s : sockets) {
            s->close();
        }
    }
};

QTEST_MAIN(AppStateTest)
#include "test_app_state.moc"
