#include <QtTest/QtTest>

#include <QApplication>
#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDockWidget>
#include <QElapsedTimer>
#include <QFrame>
#include <QHeaderView>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QSignalSpy>
#include <QSpinBox>
#include <QStandardPaths>
#include <QTableView>
#include <QTemporaryDir>
#include <QToolButton>
#include <QTimer>
#include <QUrl>
#include <memory>

#include "core/app_state.h"
#include "core/models.h"
#include "models/beacon_table_model.h"
#include "net/transport_iface.h"
#include "ui/beacon_interaction_actions.h"
#include "ui/main_window.h"
#include "ui/theme/light_palette.h"
#include "ui/theme/pill_delegate.h"
#include "ui/views/sessions_view.h"
#include "ui/workspaces/workspace_window.h"

namespace {

struct RecordedPost {
    QString path;
    QJsonValue body;
};

class RecordingTransport : public zshell::net::TransportIface {
    Q_OBJECT
public:
    explicit RecordingTransport(QObject* parent = nullptr) : TransportIface(parent) {}

    void setBaseUrl(const QUrl& url) override { m_baseUrl = url; }
    QUrl baseUrl() const override { return m_baseUrl; }

    void login(const QString&, const QString&, zshell::net::ApiCallback) override {}
    void get(const QString& path, zshell::net::ApiCallback cb) override {
        getPaths.append(path);
        if (cb) {
            const auto it = routeBodies.constFind(path);
            cb(it != routeBodies.constEnd() ? it.value() : nextGetBody, nextGetStatus, nextGetError);
        }
    }
    void postJson(const QString& path, const QJsonValue& body, zshell::net::ApiCallback cb) override {
        posts.append({path, body});
        if (deferPosts) {
            pendingPostCallbacks.append(std::move(cb));
            return;
        }
        if (cb) {
            const auto it = routePostBodies.constFind(path);
            cb(it != routePostBodies.constEnd() ? it.value() : nextPostBody, nextPostStatus, nextPostError);
        }
    }
    void flushDeferredPosts(int status = 200, const QString& err = {}) {
        auto cbs = std::move(pendingPostCallbacks);
        pendingPostCallbacks.clear();
        for (const auto& cb : cbs) {
            if (cb) {
                cb(QByteArrayLiteral("{}"), status, err);
            }
        }
    }
    void putJson(const QString&, const QJsonValue&, zshell::net::ApiCallback) override {}
    void deleteReq(const QString& path, zshell::net::ApiCallback cb) override {
        deletePaths.append(path);
        posts.append({QStringLiteral("DELETE ") + path, QJsonValue()});
        if (cb) {
            cb(nextDeleteBody, nextDeleteStatus, nextDeleteError);
        }
    }
    void postRaw(const QString&, const QByteArray&, const QString&, zshell::net::ApiCallback) override {}

    QStringList getPaths;
    QByteArray nextGetBody = QByteArrayLiteral("[]");
    int nextGetStatus = 200;
    QString nextGetError;
    bool deferPosts = false;
    int nextPostStatus = 200;
    QString nextPostError;
    QByteArray nextPostBody = QByteArrayLiteral("{}");
    QHash<QString, QByteArray> routePostBodies;
    QHash<QString, QByteArray> routeBodies;
    QStringList deletePaths;
    QByteArray nextDeleteBody = QByteArrayLiteral("{}");
    int nextDeleteStatus = 200;
    QString nextDeleteError;
    QList<zshell::net::ApiCallback> pendingPostCallbacks;
    QList<RecordedPost> posts;

private:
    QUrl m_baseUrl;
};

zshell::core::Beacon makeBeacon(const QString& id,
                                   const QString& hostname,
                                   const QString& internalIp,
                                   const QString& externalIp,
                                   const QString& username,
                                   const QString& integrity,
                                   const QString& status,
                                   const QString& note = {},
                                   const QStringList& tags = {}) {
    zshell::core::Beacon b;
    b.id = id;
    b.hostname = hostname;
    b.internalIp = internalIp;
    b.externalIp = externalIp;
    b.username = username;
    b.os = QStringLiteral("windows");
    b.arch = QStringLiteral("amd64");
    b.pid = 4242;
    b.processName = QStringLiteral("svchost.exe");
    b.integrity = integrity;
    b.status = status;
    b.activeWindow = QStringLiteral("Notepad - notes.txt");
    b.sleepSec = 10;
    b.jitterPct = 15;
    b.lastSeen = QStringLiteral("2026-12-17T03:00:00Z");
    b.note = note;
    b.tags = tags;
    return b;
}

// Fills and accepts the next modal QDialog opened by the action under test.
template <typename Fill>
QSharedPointer<QTimer> answerModalDialog(Fill fill, bool* answered) {
    auto poll = QSharedPointer<QTimer>::create();
    poll->setInterval(20);
    // Capture the raw pointer only: capturing the shared pointer would keep
    // the timer alive (and polling) after the caller's QSharedPointer is gone,
    // letting a stale filler answer the next dialog.
    QTimer* rawPoll = poll.data();
    QObject::connect(rawPoll, &QTimer::timeout, rawPoll, [rawPoll, fill, answered]() {
        QDialog* dlg = qobject_cast<QDialog*>(QApplication::activeModalWidget());
        if (!dlg) {
            for (QWidget* w : QApplication::topLevelWidgets()) {
                if (auto* d = qobject_cast<QDialog*>(w); d && d->isVisible()) {
                    dlg = d;
                    break;
                }
            }
        }
        if (!dlg) {
            return;
        }
        rawPoll->stop();
        fill(dlg);
        *answered = true;
        dlg->accept();
    });
    poll->start();
    return poll;
}

} // namespace

class BeaconTableTest : public QObject {
    Q_OBJECT

private:
    std::unique_ptr<QTemporaryDir> m_settingsDir;

private slots:
    void initTestCase() {
        QStandardPaths::setTestModeEnabled(true);
        m_settingsDir = std::make_unique<QTemporaryDir>(
            QCoreApplication::applicationDirPath() + QStringLiteral("/beacon-table-settings-XXXXXX"));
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

    void virtualModelHandles10000BeaconsFast() {
        zshell::models::BeaconTableModel model;
        zshell::models::BeaconFilterProxyModel proxy;
        proxy.setSourceModel(&model);

        QList<zshell::core::Beacon> beacons;
        beacons.reserve(10000);
        for (int i = 0; i < 10000; ++i) {
            const QString status = (i % 3 == 0) ? QStringLiteral("online")
                                 : (i % 3 == 1) ? QStringLiteral("sleep")
                                                : QStringLiteral("offline");
            const QString integrity = (i % 2 == 0) ? QStringLiteral("high")
                                                   : QStringLiteral("medium");
            beacons.append(makeBeacon(
                QStringLiteral("b-%1").arg(i),
                QStringLiteral("HOST-%1").arg(i),
                QStringLiteral("10.%1.%2.%3").arg((i / 65536) % 256).arg((i / 256) % 256).arg(i % 256),
                QStringLiteral("203.0.113.%1").arg(i % 250),
                QStringLiteral("user%1").arg(i),
                integrity,
                status,
                QStringLiteral("note-%1").arg(i)));
        }

        model.setBeacons(beacons);
        QCOMPARE(model.rowCount(), 10000);
        QCOMPARE(proxy.rowCount(), 10000);

        // Verify ColStatus DisplayRole + PillKind in Qt::UserRole + 1.
        const QModelIndex statusOnline = model.index(0, zshell::models::BeaconTableModel::ColStatus);
        QCOMPARE(statusOnline.data(Qt::DisplayRole).toString(), QStringLiteral("在线"));
        QCOMPARE(statusOnline.data(Qt::UserRole + 1).value<zshell::theme::PillKind>(),
                 zshell::theme::PillKind::Online);

        const QModelIndex statusSleep = model.index(1, zshell::models::BeaconTableModel::ColStatus);
        QCOMPARE(statusSleep.data(Qt::DisplayRole).toString(), QStringLiteral("休眠"));
        QCOMPARE(statusSleep.data(Qt::UserRole + 1).value<zshell::theme::PillKind>(),
                 zshell::theme::PillKind::Sleep);

        const QModelIndex statusOffline = model.index(2, zshell::models::BeaconTableModel::ColStatus);
        QCOMPARE(statusOffline.data(Qt::DisplayRole).toString(), QStringLiteral("离线"));
        QCOMPARE(statusOffline.data(Qt::UserRole + 1).value<zshell::theme::PillKind>(),
                 zshell::theme::PillKind::Offline);

        // Verify ColUser integrity badge in Qt::UserRole + 1.
        const QModelIndex userHigh = model.index(0, zshell::models::BeaconTableModel::ColUser);
        QCOMPARE(userHigh.data(Qt::DisplayRole).toString(), QStringLiteral("user0"));
        QCOMPARE(userHigh.data(Qt::UserRole + 1).value<zshell::theme::PillKind>(),
                 zshell::theme::PillKind::Elevated);

        const QModelIndex userMed = model.index(1, zshell::models::BeaconTableModel::ColUser);
        QCOMPARE(userMed.data(Qt::UserRole + 1).value<zshell::theme::PillKind>(),
                 zshell::theme::PillKind::Neutral);

        QElapsedTimer timer;
        timer.start();
        proxy.setSearchText(QStringLiteral("host-9876"));
        const int matchedHostRows = proxy.rowCount();
        const qint64 hostElapsedMs = timer.elapsed();

        QCOMPARE(matchedHostRows, 1);
        QVERIFY2(hostElapsedMs < 50, qPrintable(QStringLiteral("Hostname filter took %1 ms").arg(hostElapsedMs)));

        timer.restart();
        proxy.setSearchText(QStringLiteral("10.0.38."));
        const int matchedIpRows = proxy.rowCount();
        const qint64 ipElapsedMs = timer.elapsed();

        QVERIFY(matchedIpRows > 0);
        QVERIFY2(ipElapsedMs < 50, qPrintable(QStringLiteral("IP filter took %1 ms").arg(ipElapsedMs)));
    }

    void filterProxyMatchesStatusAndSearchText() {
        zshell::models::BeaconTableModel model;
        zshell::models::BeaconFilterProxyModel proxy;
        proxy.setSourceModel(&model);

        model.setBeacons({
            makeBeacon(QStringLiteral("1"), QStringLiteral("DC-01"), QStringLiteral("10.10.0.10"),
                       QStringLiteral("198.51.100.1"), QStringLiteral("CORP\\Administrator"),
                       QStringLiteral("system"), QStringLiteral("online"),
                       QStringLiteral("primary domain controller"),
                       {QStringLiteral("dc"), QStringLiteral("prod")}),
            makeBeacon(QStringLiteral("2"), QStringLiteral("WS-02"), QStringLiteral("10.10.0.22"),
                       QStringLiteral("198.51.100.2"), QStringLiteral("CORP\\jdoe"),
                       QStringLiteral("medium"), QStringLiteral("sleep"),
                       QStringLiteral("finance workstation"),
                       {QStringLiteral("workstation")}),
            makeBeacon(QStringLiteral("3"), QStringLiteral("SRV-03"), QStringLiteral("10.10.1.33"),
                       QStringLiteral("198.51.100.3"), QStringLiteral("root"),
                       QStringLiteral("root"), QStringLiteral("offline"),
                       QStringLiteral("legacy db"),
                       {QStringLiteral("dc"), QStringLiteral("archive")}),
        });

        QCOMPARE(proxy.rowCount(), 3);

        proxy.setStatusFilter(QStringLiteral("online"));
        QCOMPARE(proxy.rowCount(), 1);
        QCOMPARE(proxy.index(0, zshell::models::BeaconTableModel::ColHostname).data().toString(),
                 QStringLiteral("DC-01"));

        proxy.setStatusFilter(QStringLiteral("sleep"));
        QCOMPARE(proxy.rowCount(), 1);
        QCOMPARE(proxy.index(0, zshell::models::BeaconTableModel::ColHostname).data().toString(),
                 QStringLiteral("WS-02"));

        proxy.setStatusFilter(QString());
        proxy.setTagFilter(QStringLiteral("DC"));
        QCOMPARE(proxy.rowCount(), 2);

        proxy.setSearchText(QStringLiteral("198.51.100.3"));
        QCOMPARE(proxy.rowCount(), 1);
        QCOMPARE(proxy.index(0, zshell::models::BeaconTableModel::ColHostname).data().toString(),
                 QStringLiteral("SRV-03"));

        proxy.setTagFilter(QString());
        proxy.setSearchText(QStringLiteral("finance"));
        QCOMPARE(proxy.rowCount(), 1);
        QCOMPARE(proxy.index(0, zshell::models::BeaconTableModel::ColHostname).data().toString(),
                 QStringLiteral("WS-02"));
    }

    void coalescedUpsertUpdatesExistingRowWithoutDuplicates() {
        zshell::models::BeaconTableModel model;
        QSignalSpy dataChangedSpy(&model, &QAbstractItemModel::dataChanged);

        auto beacon = makeBeacon(QStringLiteral("b-dup"), QStringLiteral("WIN-10"),
                                 QStringLiteral("192.168.1.10"), QStringLiteral("1.2.3.4"),
                                 QStringLiteral("alice"), QStringLiteral("medium"),
                                 QStringLiteral("online"), QStringLiteral("initial"));
        model.upsertBeacon(beacon);
        QCOMPARE(model.rowCount(), 1);
        QCOMPARE(model.rowForId(QStringLiteral("b-dup")), 0);

        for (int i = 1; i <= 25; ++i) {
            beacon.note = QStringLiteral("rev-%1").arg(i);
            beacon.sleepSec = i * 5;
            beacon.status = (i % 2 == 0) ? QStringLiteral("sleep") : QStringLiteral("online");
            model.upsertBeacon(beacon);
        }

        QCOMPARE(model.rowCount(), 1);
        QCOMPARE(model.rowForId(QStringLiteral("b-dup")), 0);
        // Updates are coalesced via the 100ms dirty timer rather than emitting 25 signals immediately.
        QCOMPARE(dataChangedSpy.count(), 0);

        model.flushPendingUpdates();
        QCOMPARE(dataChangedSpy.count(), 1);

        const auto* stored = model.beaconAt(0);
        QVERIFY(stored != nullptr);
        QCOMPARE(stored->note, QStringLiteral("rev-25"));
        QCOMPARE(stored->sleepSec, 125);
        QCOMPARE(stored->status, QStringLiteral("online"));

        // Also verify timer-driven automatic flush works without manual flushPendingUpdates().
        beacon.note = QStringLiteral("auto-flushed");
        model.upsertBeacon(beacon);
        QTRY_VERIFY_WITH_TIMEOUT(dataChangedSpy.count() == 2, 500);
        QCOMPARE(model.beaconAt(0)->note, QStringLiteral("auto-flushed"));

        model.removeBeacon(QStringLiteral("b-dup"));
        QCOMPARE(model.rowCount(), 0);
        QCOMPARE(model.rowForId(QStringLiteral("b-dup")), -1);
    }

    void tableExposesActiveWindowColumnWithFallbackTooltipAndSearch() {
        zshell::models::BeaconTableModel model;
        zshell::models::BeaconFilterProxyModel proxy;
        proxy.setSourceModel(&model);

        auto withWindow = makeBeacon(QStringLiteral("aw-1"), QStringLiteral("WS-01"),
                                     QStringLiteral("10.0.0.1"), QString(), QStringLiteral("alice"),
                                     QStringLiteral("medium"), QStringLiteral("online"));
        withWindow.activeWindow = QStringLiteral("Quarterly Report - Word");
        auto withoutWindow = makeBeacon(QStringLiteral("aw-2"), QStringLiteral("WS-02"),
                                        QStringLiteral("10.0.0.2"), QString(), QStringLiteral("bob"),
                                        QStringLiteral("medium"), QStringLiteral("online"));
        withoutWindow.activeWindow.clear();
        model.setBeacons({withWindow, withoutWindow});

        const int col = zshell::models::BeaconTableModel::ColActiveWindow;
        QCOMPARE(model.headerData(col, Qt::Horizontal, Qt::DisplayRole).toString(), QStringLiteral("当前窗口"));
        QCOMPARE(model.index(0, col).data(Qt::DisplayRole).toString(), QStringLiteral("Quarterly Report - Word"));
        QCOMPARE(model.index(0, col).data(Qt::ToolTipRole).toString(), QStringLiteral("Quarterly Report - Word"));
        QCOMPARE(model.index(1, col).data(Qt::DisplayRole).toString(), QStringLiteral("-"));
        QVERIFY(!model.index(1, col).data(Qt::ToolTipRole).isValid());

        proxy.setSearchText(QStringLiteral("quarterly report"));
        QCOMPARE(proxy.rowCount(), 1);
        QCOMPARE(proxy.index(0, col).data(Qt::DisplayRole).toString(), QStringLiteral("Quarterly Report - Word"));

        withWindow.activeWindow = QStringLiteral("Outlook - Inbox");
        model.upsertBeacon(withWindow);
        model.flushPendingUpdates();
        QCOMPARE(model.beaconAt(0)->activeWindow, QStringLiteral("Outlook - Inbox"));
    }

    void sessionsViewRendersAndFiltersAndSwitchesTopology() {
        zshell::core::AppState state;
        RecordingTransport transport;
        state.setBeacons({
            makeBeacon(QStringLiteral("s1"), QStringLiteral("WEB-01"), QStringLiteral("10.1.1.10"),
                       QString(), QStringLiteral("www-data"), QStringLiteral("low"),
                       QStringLiteral("online")),
            makeBeacon(QStringLiteral("s2"), QStringLiteral("DC-02"), QStringLiteral("10.1.1.20"),
                       QString(), QStringLiteral("Administrator"), QStringLiteral("high"),
                       QStringLiteral("sleep")),
        });

        zshell::ui::SessionsView view(&state, &transport);
        QTableView* table = view.tableView();
        QVERIFY(table != nullptr);
        QCOMPARE(table->verticalHeader()->defaultSectionSize(), 34);
        QCOMPARE(view.proxyModel()->rowCount(), 2);

        auto* searchEdit = view.findChild<QLineEdit*>(QStringLiteral("sessionsSearchEdit"));
        QVERIFY(searchEdit != nullptr);
        searchEdit->setText(QStringLiteral("DC-02"));
        QCOMPARE(view.proxyModel()->rowCount(), 1);

        searchEdit->clear();
        QCOMPARE(view.proxyModel()->rowCount(), 2);

        auto* onlineChip = view.findChild<QToolButton*>(QStringLiteral("statusChipOnline"));
        QVERIFY(onlineChip != nullptr);
        onlineChip->click();
        QCOMPARE(view.proxyModel()->rowCount(), 1);

        auto* allChip = view.findChild<QToolButton*>(QStringLiteral("statusChipAll"));
        QVERIFY(allChip != nullptr);
        allChip->click();
        QCOMPARE(view.proxyModel()->rowCount(), 2);

        auto* topoPlaceholder = new QLabel(QStringLiteral("Topology Hook"));
        view.setTopologyWidget(topoPlaceholder);
        auto* topoToggle = view.findChild<QToolButton*>(QStringLiteral("viewToggleTopology"));
        QVERIFY(topoToggle != nullptr);
        topoToggle->click();
        QVERIFY(topoPlaceholder->isVisibleTo(&view));
    }

    void sessionsTableHasNoDetailInspectorAndOpensWorkspacesOnlyFromContextMenu() {
        zshell::core::AppState state;
        RecordingTransport transport;
        state.setBeacons({
            makeBeacon(QStringLiteral("b-mw"), QStringLiteral("MW-HOST"), QStringLiteral("10.2.3.4"),
                       QString(), QStringLiteral("CORP\\ops"), QStringLiteral("high"),
                       QStringLiteral("online")),
        });

        zshell::ui::MainWindow win(&state, &transport);
        QVERIFY(win.sessionsView() != nullptr);
        QVERIFY(win.findChild<QDockWidget*>(QStringLiteral("inspectorDrawer")) == nullptr);
        QVERIFY(win.findChild<QPushButton*>(QStringLiteral("openTerminalBtn")) == nullptr);

        win.show();
        QVERIFY(QTest::qWaitForWindowExposed(&win));
        win.switchDomain(zshell::ui::WorkDomain::Sessions);
        auto* table = win.sessionsView()->tableView();
        QVERIFY(table != nullptr);
        QCOMPARE(table->model()->rowCount(), 1);
        const QPoint rowCenter = table->visualRect(table->model()->index(0, 0)).center();

        // Single-click selection no longer opens a side inspector.
        QTest::mouseClick(table->viewport(), Qt::LeftButton, Qt::NoModifier, rowCenter);
        QCOMPARE(win.workspaceWindowCount(), 0);

        // Double-clicking a row no longer opens the terminal implicitly.
        QTest::mouseDClick(table->viewport(), Qt::LeftButton, Qt::NoModifier, rowCenter);
        QTest::qWait(150);
        QCOMPARE(win.workspaceWindowCount(), 0);

        // The right-click menu is the beacon action entry point.
        QSignalSpy openSpy(win.sessionsView(), &zshell::ui::SessionsView::openWorkspaceRequested);
        bool sawTerminalAction = false;
        QTimer::singleShot(250, [&]() {
            auto* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
            if (!menu) {
                for (QWidget* w : QApplication::topLevelWidgets()) {
                    if (auto* m = qobject_cast<QMenu*>(w); m && m->isVisible()) {
                        menu = m;
                        break;
                    }
                }
            }
            if (!menu) {
                return;
            }
            for (QAction* act : menu->actions()) {
                if (act->text() == QStringLiteral("交互终端")) {
                    sawTerminalAction = true;
                    menu->setActiveAction(act);
                    QTest::keyClick(menu, Qt::Key_Return);
                    break;
                }
            }
        });
        // QTest cannot synthesize the platform context-menu event, so deliver
        // the same customContextMenuRequested signal the viewport emits.
        QMetaObject::invokeMethod(table, "customContextMenuRequested", Qt::QueuedConnection,
                                  Q_ARG(QPoint, rowCenter));
        QTRY_VERIFY_WITH_TIMEOUT(sawTerminalAction, 1500);
        QTRY_COMPARE_WITH_TIMEOUT(openSpy.count(), 1, 1000);
        QCOMPARE(openSpy.at(0).at(0).toString(), QStringLiteral("terminal"));
        QCOMPARE(openSpy.at(0).at(1).value<zshell::core::Beacon>().id, QStringLiteral("b-mw"));
        QTRY_VERIFY_WITH_TIMEOUT(win.hasWorkspaceWindow(QStringLiteral("terminal:b-mw")), 1000);
        auto* terminalWindow = win.workspaceWindow(QStringLiteral("terminal:b-mw"));
        QVERIFY(terminalWindow != nullptr);
        QVERIFY(terminalWindow->isWindow());
        QVERIFY(terminalWindow->isVisible());
    }

    void sessionsViewSurfacesHttpAndNetworkErrors() {
        zshell::core::AppState state;
        RecordingTransport transport;
        zshell::ui::SessionsView view(&state, &transport);

        auto* refreshBtn = view.findChild<QPushButton*>(QStringLiteral("sessionsRefreshBtn"));
        auto* errorBanner = view.findChild<QFrame*>(QStringLiteral("sessionsErrorBanner"));
        auto* errorLabel = view.findChild<QLabel*>(QStringLiteral("sessionsErrorLabel"));
        QVERIFY(refreshBtn && errorBanner && errorLabel);
        QVERIFY(errorBanner->isHidden());

        transport.nextGetStatus = 502;
        transport.nextGetError = QStringLiteral("Bad Gateway");
        refreshBtn->click();

        QVERIFY(!errorBanner->isHidden());
        QVERIFY(errorLabel->text().contains(QStringLiteral("Bad Gateway")));

        transport.nextGetStatus = 200;
        transport.nextGetError.clear();
        refreshBtn->click();
        QVERIFY(errorBanner->isHidden());
    }

    void interactionActionsKeepContactsInSubmenu() {
        QMenu menu;
        const auto acts = zshell::ui::addInteractionActions(menu);
        QVERIFY(acts.chatOpen && acts.chatSend && acts.chatClose);
        QVERIFY(acts.recordStart && acts.recordStop);
        QVERIFY(acts.hiddenDesktopStart && acts.hiddenDesktopStop);
        QVERIFY(acts.browserStart && acts.browserCmd && acts.browserStop);
        QVERIFY(acts.browserHistory);
        QVERIFY(acts.cameraCapture);
        QVERIFY(acts.microphoneCapture);
        QVERIFY(acts.qqContacts && acts.wechatContacts);

        // The twelve direct interaction/media actions stay leaves (the two
        // capture entries open the camera/microphone workspace rather than
        // posting); the two
        // contact collectors are grouped under one submenu so the top-level
        // beacon context menu does not grow another pair of leaves.
        QStringList texts;
        bool sawSection = false;
        QMenu* contactsMenu = nullptr;
        for (QAction* act : menu.actions()) {
            if (act->isSeparator() && act->text() == QStringLiteral("互动与媒体")) {
                sawSection = true;
                continue;
            }
            if (act->isSeparator()) {
                continue;
            }
            if (act->menu()) {
                if (act->text() == QStringLiteral("联系人采集")) {
                    contactsMenu = act->menu();
                }
                continue;
            }
            texts.append(act->text());
        }
        QVERIFY(sawSection);
        QVERIFY(contactsMenu != nullptr);
        QCOMPARE(texts.size(), 13);
        for (const QString& expected : {
                 QStringLiteral("打开远程交谈窗口…"),
                 QStringLiteral("发送交谈消息…"),
                 QStringLiteral("关闭交谈窗口并取回记录…"),
                 QStringLiteral("开始屏幕录制…"),
                 QStringLiteral("停止屏幕录制"),
                 QStringLiteral("启动隐藏桌面…"),
                 QStringLiteral("停止隐藏桌面…"),
                 QStringLiteral("启动浏览器自动化…"),
                 QStringLiteral("执行 CDP 命令…"),
                 QStringLiteral("停止浏览器自动化并清理 Profile…"),
                 QStringLiteral("获取浏览器历史"),
                 QStringLiteral("摄像头拍照…"),
                 QStringLiteral("麦克风录音…"),
             }) {
            QVERIFY2(texts.contains(expected), qPrintable(expected));
        }
        QStringList contactTexts;
        for (QAction* act : contactsMenu->actions()) {
            if (!act->isSeparator()) {
                contactTexts.append(act->text());
            }
        }
        QCOMPARE(contactTexts.size(), 2);
        QVERIFY(contactTexts.contains(QStringLiteral("获取 QQ 联系人")));
        QVERIFY(contactTexts.contains(QStringLiteral("获取微信联系人")));
        QVERIFY(contactsMenu->actions().contains(acts.qqContacts));
        QVERIFY(contactsMenu->actions().contains(acts.wechatContacts));
    }

    void interactionActionsPostAllOpsDirectly() {
        zshell::core::AppState state;
        RecordingTransport api;
        const auto beacon = makeBeacon(QStringLiteral("b-int"), QStringLiteral("INT-HOST"), QStringLiteral("10.9.8.7"),
                                       QString(), QStringLiteral("CORP\\ops"), QStringLiteral("high"),
                                       QStringLiteral("online"));
        QMenu menu;
        const auto acts = zshell::ui::addInteractionActions(menu);
        QStringList notices;
        QStringList errors;
        auto onOk = [&notices](const QString& m) { notices.append(m); };
        auto onErr = [&errors](const QString& m) { errors.append(m); };
        auto run = [&](QAction* act, bool* answered, auto fill) {
            auto timer = answerModalDialog(fill, answered);
            return zshell::ui::runInteractionMenuAction(act, acts, nullptr, &api, beacon, onOk, onErr);
        };
        auto postFor = [&](const QString& suffix) -> QJsonObject {
            for (int i = api.posts.size() - 1; i >= 0; --i) {
                if (api.posts.at(i).path == QStringLiteral("/agents/b-int") + suffix) {
                    return api.posts.at(i).body.toObject();
                }
            }
            return {};
        };

        bool answered = false;
        QVERIFY(run(acts.chatOpen, &answered, [](QDialog* d) {
            auto* lock = d->findChild<QCheckBox*>(QStringLiteral("interactionChatLockCheck"));
            QVERIFY(lock);
            lock->setChecked(true);
        }));
        QVERIFY(answered);
        QCOMPARE(postFor(QStringLiteral("/remote_chat")).value(QStringLiteral("op")).toString(), QStringLiteral("open"));
        QCOMPARE(postFor(QStringLiteral("/remote_chat")).value(QStringLiteral("lock")).toBool(), true);

        answered = false;
        QVERIFY(run(acts.chatSend, &answered, [](QDialog* d) {
            d->findChild<QLineEdit*>(QStringLiteral("interactionChatSessionEdit"))->setText(QStringLiteral("chat-0123456789abcdef"));
            d->findChild<QLineEdit*>(QStringLiteral("interactionChatTextEdit"))->setText(QStringLiteral("hello there"));
        }));
        QVERIFY(answered);
        QCOMPARE(postFor(QStringLiteral("/remote_chat")).value(QStringLiteral("op")).toString(), QStringLiteral("send"));
        QCOMPARE(postFor(QStringLiteral("/remote_chat")).value(QStringLiteral("session_id")).toString(), QStringLiteral("chat-0123456789abcdef"));
        QCOMPARE(postFor(QStringLiteral("/remote_chat")).value(QStringLiteral("text")).toString(), QStringLiteral("hello there"));

        answered = false;
        QVERIFY(run(acts.chatClose, &answered, [](QDialog* d) {
            d->findChild<QLineEdit*>(QStringLiteral("interactionChatSessionEdit"))->setText(QStringLiteral("chat-0123456789abcdef"));
        }));
        QCOMPARE(postFor(QStringLiteral("/remote_chat")).value(QStringLiteral("op")).toString(), QStringLiteral("close"));
        QCOMPARE(postFor(QStringLiteral("/remote_chat")).value(QStringLiteral("session_id")).toString(), QStringLiteral("chat-0123456789abcdef"));

        answered = false;
        QVERIFY(run(acts.recordStart, &answered, [](QDialog* d) {
            d->findChild<QSpinBox*>(QStringLiteral("interactionRecordFpsSpin"))->setValue(10);
            d->findChild<QSpinBox*>(QStringLiteral("interactionRecordMaxSecondsSpin"))->setValue(120);
        }));
        QCOMPARE(postFor(QStringLiteral("/screen_record")).value(QStringLiteral("op")).toString(), QStringLiteral("start"));
        QCOMPARE(postFor(QStringLiteral("/screen_record")).value(QStringLiteral("fps")).toInt(), 10);
        QCOMPARE(postFor(QStringLiteral("/screen_record")).value(QStringLiteral("max_seconds")).toInt(), 120);
        QCOMPARE(postFor(QStringLiteral("/screen_record")).value(QStringLiteral("format")).toString(), QStringLiteral("mp4"));

        answered = false;
        QVERIFY(run(acts.recordStop, &answered, [](QDialog*) {}));
        QVERIFY(!answered);
        QCOMPARE(postFor(QStringLiteral("/screen_record")).value(QStringLiteral("op")).toString(), QStringLiteral("stop"));

        answered = false;
        QVERIFY(run(acts.hiddenDesktopStart, &answered, [](QDialog* d) {
            d->findChild<QLineEdit*>(QStringLiteral("interactionHiddenProgramEdit"))->setText(QStringLiteral("explorer.exe"));
            d->findChild<QLineEdit*>(QStringLiteral("interactionHiddenArgsEdit"))->setText(QStringLiteral("--test"));
        }));
        QVERIFY(answered);
        QCOMPARE(postFor(QStringLiteral("/hidden_desktop")).value(QStringLiteral("op")).toString(), QStringLiteral("start"));
        QCOMPARE(postFor(QStringLiteral("/hidden_desktop")).value(QStringLiteral("program")).toString(), QStringLiteral("explorer.exe"));
        QCOMPARE(postFor(QStringLiteral("/hidden_desktop")).value(QStringLiteral("args")).toString(), QStringLiteral("--test"));

        answered = false;
        QVERIFY(run(acts.hiddenDesktopStop, &answered, [](QDialog* d) {
            d->findChild<QLineEdit*>(QStringLiteral("interactionHiddenDesktopIdEdit"))->setText(QStringLiteral("hd-3"));
        }));
        QCOMPARE(postFor(QStringLiteral("/hidden_desktop")).value(QStringLiteral("op")).toString(), QStringLiteral("stop"));
        QCOMPARE(postFor(QStringLiteral("/hidden_desktop")).value(QStringLiteral("desktop_id")).toString(), QStringLiteral("hd-3"));

        answered = false;
        QVERIFY(run(acts.browserStart, &answered, [](QDialog* d) {
            d->findChild<QLineEdit*>(QStringLiteral("interactionBrowserExecutableEdit"))->setText(QStringLiteral("chrome.exe"));
            d->findChild<QCheckBox*>(QStringLiteral("interactionBrowserHeadlessCheck"))->setChecked(true);
            d->findChild<QLineEdit*>(QStringLiteral("interactionBrowserProxyEdit"))->setText(QStringLiteral("127.0.0.1:8080"));
        }));
        QCOMPARE(postFor(QStringLiteral("/browser_automation")).value(QStringLiteral("op")).toString(), QStringLiteral("start"));
        QCOMPARE(postFor(QStringLiteral("/browser_automation")).value(QStringLiteral("executable")).toString(), QStringLiteral("chrome.exe"));
        QCOMPARE(postFor(QStringLiteral("/browser_automation")).value(QStringLiteral("headless")).toBool(), true);
        QCOMPARE(postFor(QStringLiteral("/browser_automation")).value(QStringLiteral("proxy")).toString(), QStringLiteral("127.0.0.1:8080"));

        answered = false;
        QVERIFY(run(acts.browserCmd, &answered, [](QDialog* d) {
            d->findChild<QLineEdit*>(QStringLiteral("interactionBrowserSessionEdit"))->setText(QStringLiteral("br-0123456789abcdef"));
            auto* combo = d->findChild<QComboBox*>(QStringLiteral("interactionBrowserMethodCombo"));
            QVERIFY(combo);
            QCOMPARE(combo->currentText(), QStringLiteral("Page.navigate"));
            d->findChild<QPlainTextEdit*>(QStringLiteral("interactionBrowserParamsEdit"))->setPlainText(QStringLiteral("{\"url\":\"https://example.test/\"}"));
        }));
        QCOMPARE(postFor(QStringLiteral("/browser_automation")).value(QStringLiteral("op")).toString(), QStringLiteral("cmd"));
        QCOMPARE(postFor(QStringLiteral("/browser_automation")).value(QStringLiteral("session_id")).toString(), QStringLiteral("br-0123456789abcdef"));
        QCOMPARE(postFor(QStringLiteral("/browser_automation")).value(QStringLiteral("method")).toString(), QStringLiteral("Page.navigate"));
        QCOMPARE(postFor(QStringLiteral("/browser_automation")).value(QStringLiteral("params")).toObject().value(QStringLiteral("url")).toString(),
                 QStringLiteral("https://example.test/"));

        answered = false;
        QVERIFY(run(acts.browserStop, &answered, [](QDialog* d) {
            d->findChild<QLineEdit*>(QStringLiteral("interactionBrowserSessionEdit"))->setText(QStringLiteral("br-0123456789abcdef"));
        }));
        QCOMPARE(postFor(QStringLiteral("/browser_automation")).value(QStringLiteral("op")).toString(), QStringLiteral("stop"));
        QCOMPARE(postFor(QStringLiteral("/browser_automation")).value(QStringLiteral("session_id")).toString(), QStringLiteral("br-0123456789abcdef"));

        answered = false;
        QVERIFY(run(acts.browserHistory, &answered, [](QDialog*) {}));
        QVERIFY(!answered);
        QCOMPARE(postFor(QStringLiteral("/browser_history")).value(QStringLiteral("browser")).toString(),
                 QStringLiteral("all"));

        answered = false;
        QVERIFY(run(acts.qqContacts, &answered, [](QDialog*) {}));
        QVERIFY(!answered);
        QCOMPARE(postFor(QStringLiteral("/qq_contacts")).value(QStringLiteral("filter")).toString(),
                 QStringLiteral("contacts"));

        answered = false;
        QVERIFY(run(acts.wechatContacts, &answered, [](QDialog*) {}));
        QVERIFY(!answered);
        QCOMPARE(postFor(QStringLiteral("/wechat_history")).value(QStringLiteral("filter")).toString(),
                 QStringLiteral("contacts"));

        // Camera/microphone entries open the capture workspace locally and do
        // not post a task until the operator explicitly clicks capture/record.
        QStringList openedWorkspaces;
        auto runWithWorkspace = [&](QAction* act, bool* handleAnswered) {
            auto timer = answerModalDialog([](QDialog*) {}, handleAnswered);
            return zshell::ui::runInteractionMenuAction(
                act, acts, nullptr, &api, beacon, onOk, onErr,
                [&openedWorkspaces](const QString& kind) { openedWorkspaces.append(kind); });
        };
        answered = false;
        const int postsBeforeCaptureEntries = api.posts.size();
        QVERIFY(runWithWorkspace(acts.cameraCapture, &answered));
        QVERIFY(!answered);
        QVERIFY(runWithWorkspace(acts.microphoneCapture, &answered));
        QVERIFY(!answered);
        QCOMPARE(openedWorkspaces, QStringList({QStringLiteral("camera"), QStringLiteral("microphone")}));
        QCOMPARE(api.posts.size(), postsBeforeCaptureEntries);

        QCOMPARE(api.posts.size(), 13);
        QVERIFY(errors.isEmpty());
        QCOMPARE(notices.size(), 13);
        QVERIFY(api.posts.last().body.toObject().contains(QStringLiteral("filter")));
        Q_UNUSED(api.getPaths);

        // Client-side validation: invalid chat session id never reaches the API.
        answered = false;
        const int beforeInvalid = api.posts.size();
        QVERIFY(run(acts.chatSend, &answered, [](QDialog* d) {
            d->findChild<QLineEdit*>(QStringLiteral("interactionChatSessionEdit"))->setText(QStringLiteral("bad id|pipe"));
            d->findChild<QLineEdit*>(QStringLiteral("interactionChatTextEdit"))->setText(QStringLiteral("hello"));
        }));
        QCOMPARE(api.posts.size(), beforeInvalid);
        QCOMPARE(errors.size(), 1);
    }

    void sessionsToolbarQQContactsButtonDispatchesSelectedBeacon() {
        zshell::core::AppState state;
        RecordingTransport api;
        state.setBeacons({
            makeBeacon(QStringLiteral("b-qq"), QStringLiteral("QQ-HOST"), QStringLiteral("10.0.0.9"),
                       QString(), QStringLiteral("CORP\\ops"), QStringLiteral("high"),
                       QStringLiteral("online")),
        });
        zshell::ui::SessionsView view(&state, &api);
        auto* table = view.tableView();
        QVERIFY(table != nullptr);
        QCOMPARE(table->model()->rowCount(), 1);
        table->selectRow(0);

        auto* btn = view.findChild<QPushButton*>(QStringLiteral("sessionsQQContactsBtn"));
        QVERIFY(btn != nullptr);
        api.nextPostBody = QByteArrayLiteral(
            "{\"success\":true,\"data\":{\"task_id\":77,\"status\":\"queued\"}}");
        btn->click();

        QCOMPARE(api.posts.size(), 1);
        QCOMPARE(api.posts.last().path, QStringLiteral("/agents/b-qq/qq_contacts"));
        QCOMPARE(api.posts.last().body.toObject().value(QStringLiteral("filter")).toString(),
                 QStringLiteral("contacts"));
        auto* notice = view.findChild<QLabel*>(QStringLiteral("sessionsActionNoticeLabel"));
        QVERIFY(notice != nullptr);
        QVERIFY2(notice->text().contains(QStringLiteral("已下发")), qPrintable(notice->text()));
        QVERIFY2(notice->text().contains(QStringLiteral("#77")), qPrintable(notice->text()));
    }

    void sessionsQQContactsButtonRequiresSelection() {
        zshell::core::AppState state;
        RecordingTransport api;
        state.setBeacons({
            makeBeacon(QStringLiteral("b-qq2"), QStringLiteral("QQ-HOST-2"), QStringLiteral("10.0.0.10"),
                       QString(), QStringLiteral("CORP\\ops"), QStringLiteral("high"),
                       QStringLiteral("online")),
        });
        zshell::ui::SessionsView view(&state, &api);
        auto* btn = view.findChild<QPushButton*>(QStringLiteral("sessionsQQContactsBtn"));
        QVERIFY(btn != nullptr);
        btn->click();
        QVERIFY(api.posts.isEmpty());
        auto* errorLabel = view.findChild<QLabel*>(QStringLiteral("sessionsErrorLabel"));
        QVERIFY(errorLabel != nullptr);
        QVERIFY2(errorLabel->text().contains(QStringLiteral("请先选择")), qPrintable(errorLabel->text()));
    }

    void sessionsToolbarWechatContactsButtonDispatchesSelectedBeacon() {
        zshell::core::AppState state;
        RecordingTransport api;
        state.setBeacons({
            makeBeacon(QStringLiteral("b-wx"), QStringLiteral("WX-HOST"), QStringLiteral("10.0.0.11"),
                       QString(), QStringLiteral("CORP\\ops"), QStringLiteral("high"),
                       QStringLiteral("online")),
        });
        zshell::ui::SessionsView view(&state, &api);
        auto* table = view.tableView();
        QVERIFY(table != nullptr);
        QCOMPARE(table->model()->rowCount(), 1);
        table->selectRow(0);

        auto* btn = view.findChild<QPushButton*>(QStringLiteral("sessionsWechatContactsBtn"));
        QVERIFY(btn != nullptr);
        api.nextPostBody = QByteArrayLiteral(
            "{\"success\":true,\"data\":{\"task_id\":88,\"status\":\"queued\"}}");
        btn->click();

        QCOMPARE(api.posts.size(), 1);
        QCOMPARE(api.posts.last().path, QStringLiteral("/agents/b-wx/wechat_history"));
        QCOMPARE(api.posts.last().body.toObject().value(QStringLiteral("filter")).toString(),
                 QStringLiteral("contacts"));
        auto* notice = view.findChild<QLabel*>(QStringLiteral("sessionsActionNoticeLabel"));
        QVERIFY(notice != nullptr);
        QVERIFY2(notice->text().contains(QStringLiteral("已下发")), qPrintable(notice->text()));
        QVERIFY2(notice->text().contains(QStringLiteral("#88")), qPrintable(notice->text()));
    }

    void sessionsWechatContactsButtonRequiresSelection() {
        zshell::core::AppState state;
        RecordingTransport api;
        state.setBeacons({
            makeBeacon(QStringLiteral("b-wx2"), QStringLiteral("WX-HOST-2"), QStringLiteral("10.0.0.12"),
                       QString(), QStringLiteral("CORP\\ops"), QStringLiteral("high"),
                       QStringLiteral("online")),
        });
        zshell::ui::SessionsView view(&state, &api);
        auto* btn = view.findChild<QPushButton*>(QStringLiteral("sessionsWechatContactsBtn"));
        QVERIFY(btn != nullptr);
        btn->click();
        QVERIFY(api.posts.isEmpty());
        auto* errorLabel = view.findChild<QLabel*>(QStringLiteral("sessionsErrorLabel"));
        QVERIFY(errorLabel != nullptr);
        QVERIFY2(errorLabel->text().contains(QStringLiteral("请先选择")), qPrintable(errorLabel->text()));
    }

    void sessionsToolbarBrowserHistoryButtonDispatchesSelectedBeacon() {
        zshell::core::AppState state;
        RecordingTransport api;
        state.setBeacons({
            makeBeacon(QStringLiteral("b-hist"), QStringLiteral("HIST-HOST"), QStringLiteral("10.0.0.13"),
                       QString(), QStringLiteral("CORP\\ops"), QStringLiteral("high"),
                       QStringLiteral("online")),
        });
        zshell::ui::SessionsView view(&state, &api);
        auto* table = view.tableView();
        QVERIFY(table != nullptr);
        QCOMPARE(table->model()->rowCount(), 1);
        table->selectRow(0);

        auto* btn = view.findChild<QPushButton*>(QStringLiteral("sessionsBrowserHistoryBtn"));
        QVERIFY(btn != nullptr);
        api.nextPostBody = QByteArrayLiteral(
            "{\"success\":true,\"data\":{\"task_id\":91,\"status\":\"queued\"}}");
        btn->click();

        QCOMPARE(api.posts.size(), 1);
        QCOMPARE(api.posts.last().path, QStringLiteral("/agents/b-hist/browser_history"));
        QCOMPARE(api.posts.last().body.toObject().value(QStringLiteral("browser")).toString(),
                 QStringLiteral("all"));
        auto* notice = view.findChild<QLabel*>(QStringLiteral("sessionsActionNoticeLabel"));
        QVERIFY(notice != nullptr);
        QVERIFY2(notice->text().contains(QStringLiteral("已下发")), qPrintable(notice->text()));
        QVERIFY2(notice->text().contains(QStringLiteral("#91")), qPrintable(notice->text()));
    }

    void sessionsBrowserHistoryButtonRequiresSelection() {
        zshell::core::AppState state;
        RecordingTransport api;
        state.setBeacons({
            makeBeacon(QStringLiteral("b-hist2"), QStringLiteral("HIST-HOST-2"), QStringLiteral("10.0.0.14"),
                       QString(), QStringLiteral("CORP\\ops"), QStringLiteral("high"),
                       QStringLiteral("online")),
        });
        zshell::ui::SessionsView view(&state, &api);
        auto* btn = view.findChild<QPushButton*>(QStringLiteral("sessionsBrowserHistoryBtn"));
        QVERIFY(btn != nullptr);
        btn->click();
        QVERIFY(api.posts.isEmpty());
        auto* errorLabel = view.findChild<QLabel*>(QStringLiteral("sessionsErrorLabel"));
        QVERIFY(errorLabel != nullptr);
        QVERIFY2(errorLabel->text().contains(QStringLiteral("请先选择")), qPrintable(errorLabel->text()));
    }

    void sessionsRightClickMenuRunsInteractionActionWithoutWorkspace() {
        zshell::core::AppState state;
        RecordingTransport api;
        state.setBeacons({
            makeBeacon(QStringLiteral("b-ip"), QStringLiteral("MW-HOST"), QStringLiteral("10.2.3.4"),
                       QString(), QStringLiteral("CORP\\ops"), QStringLiteral("high"),
                       QStringLiteral("online")),
        });
        zshell::ui::MainWindow win(&state, &api);
        win.show();
        QVERIFY(QTest::qWaitForWindowExposed(&win));
        win.switchDomain(zshell::ui::WorkDomain::Sessions);
        auto* table = win.sessionsView()->tableView();
        QVERIFY(table != nullptr);
        QCOMPARE(table->model()->rowCount(), 1);
        const QPoint rowCenter = table->visualRect(table->model()->index(0, 0)).center();

        bool sawStopRecord = false;
        QTimer::singleShot(250, [&]() {
            QMenu* menu = nullptr;
            if (auto* m = qobject_cast<QMenu*>(QApplication::activePopupWidget())) {
                menu = m;
            } else {
                for (QWidget* w : QApplication::topLevelWidgets()) {
                    if (auto* m = qobject_cast<QMenu*>(w); m && m->isVisible()) {
                        menu = m;
                        break;
                    }
                }
            }
            if (!menu) {
                return;
            }
            for (QAction* act : menu->actions()) {
                if (act->text() == QStringLiteral("停止屏幕录制")) {
                    sawStopRecord = true;
                    QVERIFY2(act->menu() == nullptr, "interaction action must be a direct menu leaf");
                    menu->setActiveAction(act);
                    QTest::keyClick(menu, Qt::Key_Return);
                    break;
                }
            }
        });
        QMetaObject::invokeMethod(table, "customContextMenuRequested", Qt::QueuedConnection,
                                  Q_ARG(QPoint, rowCenter));
        QTRY_VERIFY_WITH_TIMEOUT(sawStopRecord, 2000);
        QTRY_VERIFY_WITH_TIMEOUT(!api.posts.isEmpty(), 1500);
        QCOMPARE(api.posts.last().path, QStringLiteral("/agents/b-ip/screen_record"));
        QCOMPARE(api.posts.last().body.toObject().value(QStringLiteral("op")).toString(), QStringLiteral("stop"));
        // No workspace window was opened; feedback is shown inline on the sessions page.
        QCOMPARE(win.workspaceWindowCount(), 0);
        auto* notice = win.sessionsView()->findChild<QLabel*>(QStringLiteral("sessionsActionNoticeLabel"));
        QVERIFY(notice != nullptr);
        QTRY_VERIFY_WITH_TIMEOUT(notice->text().contains(QStringLiteral("已下发")), 1000);
    }

    // Regression: with security.require_approval on, Kill/Uninstall create a
    // task in pending_approval. The session context menu used to report
    // nothing and leave the operator believing the agent had been terminated.
    // Now the response status is surfaced and the task is listed for approval.
    void pendingApprovalTerminateIsReportedAndAwaitingOperator() {
        zshell::core::AppState state;
        RecordingTransport api;
        state.setBeacons({makeBeacon(QStringLiteral("b-pend"), QStringLiteral("PEND-HOST"),
                                     QStringLiteral("10.5.5.5"), QString(), QStringLiteral("ops"),
                                     QStringLiteral("high"), QStringLiteral("online"))});
        api.nextPostBody = QByteArrayLiteral(
            "{\"success\":true,\"data\":{\"task_id\":45,\"status\":\"pending_approval\","
            "\"message\":\"Kill command is waiting for a second operator's approval.\"}}");
        zshell::ui::MainWindow win(&state, &api);
        win.show();
        QVERIFY(QTest::qWaitForWindowExposed(&win));
        win.switchDomain(zshell::ui::WorkDomain::Sessions);
        auto* view = win.sessionsView();
        auto* table = view->tableView();
        QVERIFY(table != nullptr && table->model()->rowCount() == 1);
        const QPoint rowCenter = table->visualRect(table->model()->index(0, 0)).center();

        bool sawTerminate = false;
        QTimer::singleShot(250, [&]() {
            QMenu* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
            if (!menu) {
                for (QWidget* w : QApplication::topLevelWidgets()) {
                    if (auto* m = qobject_cast<QMenu*>(w); m && m->isVisible()) {
                        menu = m;
                        break;
                    }
                }
            }
            if (!menu) {
                return;
            }
            for (QAction* act : menu->actions()) {
                if (act->text() == QStringLiteral("卸载 / 终止")) {
                    sawTerminate = true;
                    menu->setActiveAction(act);
                    QTest::keyClick(menu, Qt::Key_Return);
                    break;
                }
            }
        });
        QTimer::singleShot(500, []() {
            auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
            if (!box) {
                return;
            }
            for (QAbstractButton* b : box->buttons()) {
                if (b->text().contains(QStringLiteral("终止会话"))) {
                    b->click();
                    return;
                }
            }
        });
        QMetaObject::invokeMethod(table, "customContextMenuRequested", Qt::QueuedConnection,
                                  Q_ARG(QPoint, rowCenter));
        QTRY_VERIFY_WITH_TIMEOUT(sawTerminate, 2000);
        QTRY_VERIFY_WITH_TIMEOUT(api.posts.size() == 1, 2000);
        QCOMPARE(api.posts.first().path, QStringLiteral("/agents/b-pend/kill"));

        auto* notice = view->findChild<QLabel*>(QStringLiteral("sessionsActionNoticeLabel"));
        QVERIFY(notice != nullptr);
        QTRY_VERIFY_WITH_TIMEOUT(notice->text().contains(QStringLiteral("已提交审批")), 1500);
        QVERIFY2(notice->text().contains(QStringLiteral("#45")), qPrintable(notice->text()));

        // After the kill attempt the panel polls /tasks and lists the task.
        api.routeBodies.insert(
            QStringLiteral("/tasks?status=pending_approval&page_size=50"),
            QByteArrayLiteral("{\"tasks\":[{\"id\":45,\"type\":\"kill\",\"command\":\"exit\","
                              "\"status\":\"pending_approval\",\"created_by\":\"admin\","
                              "\"created_at\":\"2026-12-20T12:24:28+08:00\"}]}"));
        auto* refresh = view->findChild<QPushButton*>(QStringLiteral("sessionsRefreshBtn"));
        QVERIFY(refresh != nullptr);
        api.nextGetBody = QByteArrayLiteral("{\"agents\":[]}");
        refresh->click();
        QTRY_VERIFY_WITH_TIMEOUT(view->findChild<QPushButton*>(QStringLiteral("pendingApprove_45")) != nullptr, 1500);
        auto* panel = view->findChild<QFrame*>(QStringLiteral("sessionsPendingTasksPanel"));
        QVERIFY(panel != nullptr && panel->isVisibleTo(view));
    }

    void interactionActionDropsCallbackAfterParentDestroyed() {
        RecordingTransport api;
        api.deferPosts = true;
        const auto beacon = makeBeacon(QStringLiteral("b-drop"), QStringLiteral("DROP-HOST"), QStringLiteral("10.0.0.55"),
                                       QString(), QStringLiteral("CORP\\ops"), QStringLiteral("high"),
                                       QStringLiteral("online"));
        QMenu menu;
        const auto acts = zshell::ui::addInteractionActions(menu);

        int okCalls = 0;
        int errCalls = 0;
        auto parent = std::make_unique<QWidget>();
        QVERIFY(zshell::ui::runInteractionMenuAction(
            acts.recordStop,
            acts,
            parent.get(),
            &api,
            beacon,
            [&okCalls](const QString&) { ++okCalls; },
            [&errCalls](const QString&) { ++errCalls; }));
        QCOMPARE(api.posts.size(), 1);

        // Destroy the parent widget before the HTTP callback fires.
        parent.reset();
        api.flushDeferredPosts(200);
        QCOMPARE(okCalls, 0);
        QCOMPARE(errCalls, 0);
    }
};

QTEST_MAIN(BeaconTableTest)
#include "test_beacon_table.moc"
