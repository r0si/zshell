#include <QtTest/QtTest>

#include <QApplication>
#include <QBuffer>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QFile>
#include <QFrame>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QSettings>
#include <QSignalSpy>
#include <QSpinBox>
#include <QSplitter>
#include <QStandardPaths>
#include <QStackedWidget>
#include <QTabWidget>
#include <QTableWidget>
#include <QTableView>
#include <QTemporaryDir>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QUrlQuery>
#include <memory>

#include "core/app_state.h"
#include "core/models.h"
#include "models/event_list_model.h"
#include "models/task_table_model.h"
#include "net/transport_iface.h"
#include "ui/dialogs/listener_dialog.h"
#include "ui/dialogs/payload_dialog.h"
#include "ui/main_window.h"
#include "ui/theme/light_palette.h"
#include "ui/theme/pill_delegate.h"
#include "ui/views/ai_console_view.h"
#include "ui/views/infra_payloads_view.h"
#include "ui/views/ops_loot_view.h"
#include "ui/views/screen_wall_view.h"
#include "ui/views/sessions_view.h"
#include "ui/views/settings_view.h"
#include "ui/workspaces/beacon_manage_workspace.h"
#include "ui/workspaces/terminal_workspace.h"

namespace {

struct RecordedRequest {
    QString method;
    QString path;
    QByteArray rawBody;
    QJsonValue jsonBody;
};

class MockTransport : public zshell::net::TransportIface {
    Q_OBJECT
public:
    explicit MockTransport(QObject* parent = nullptr) : TransportIface(parent) {}

    void setBaseUrl(const QUrl& url) override { m_baseUrl = url; }
    QUrl baseUrl() const override { return m_baseUrl; }

    void login(const QString&, const QString&, zshell::net::ApiCallback) override {}

    void get(const QString& path, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("GET"), path, {}, {}});
        if (deferGets) {
            deferredGets.append({path, std::move(cb)});
            return;
        }
        if (cb) {
            if (routes.contains(path)) {
                const auto& r = routes[path];
                cb(r.body, r.status, r.error);
            } else {
                cb(defaultGetBody, defaultGetStatus, defaultGetError);
            }
        }
    }

    void flushDeferredGet(int index) {
        if (index < 0 || index >= deferredGets.size()) return;
        const auto item = deferredGets.at(index);
        if (!item.cb) return;
        if (routes.contains(item.path)) {
            const auto& r = routes[item.path];
            item.cb(r.body, r.status, r.error);
        } else {
            item.cb(defaultGetBody, defaultGetStatus, defaultGetError);
        }
    }

    void flushDeferredGetWith(int index, const QByteArray& body, int status = 200, const QString& err = {}) {
        if (index < 0 || index >= deferredGets.size()) return;
        const auto item = deferredGets.at(index);
        if (!item.cb) return;
        item.cb(body, status, err);
    }

    void postJson(const QString& path, const QJsonValue& body, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("POST_JSON"), path, {}, body});
        if (deferPosts) {
            deferredPosts.append({path, std::move(cb)});
            return;
        }
        if (cb) {
            if (routes.contains(path)) {
                const auto& r = routes[path];
                cb(r.body, r.status, r.error);
            } else {
                cb(QByteArrayLiteral("{\"success\":true}"), defaultPostStatus, defaultPostError);
            }
        }
    }

    void flushDeferredPost(int index) {
        if (index < 0 || index >= deferredPosts.size()) return;
        const auto item = deferredPosts.at(index);
        if (!item.cb) return;
        if (routes.contains(item.path)) {
            const auto& r = routes[item.path];
            item.cb(r.body, r.status, r.error);
        } else {
            item.cb(QByteArrayLiteral("{\"success\":true}"), defaultPostStatus, defaultPostError);
        }
    }

    void putJson(const QString& path, const QJsonValue& body, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("PUT_JSON"), path, {}, body});
        if (cb) {
            cb(QByteArrayLiteral("{\"success\":true}"), defaultPostStatus, defaultPostError);
        }
    }

    void deleteReq(const QString& path, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("DELETE"), path, {}, {}});
        if (cb) {
            cb(QByteArrayLiteral("{\"success\":true}"), defaultPostStatus, defaultPostError);
        }
    }

    void postRaw(const QString& path, const QByteArray& data, const QString&, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("POST_RAW"), path, data, {}});
        if (deferPosts) {
            deferredPosts.append({path, std::move(cb)});
            return;
        }
        if (cb) {
            if (routes.contains(path)) {
                const auto& r = routes[path];
                cb(r.body, r.status, r.error);
            } else {
                cb(QByteArrayLiteral("{\"success\":true}"), defaultPostStatus, defaultPostError);
            }
        }
    }

    struct RouteReply {
        QByteArray body;
        int status = 200;
        QString error;
    };

    struct DeferredGet {
        QString path;
        zshell::net::ApiCallback cb;
    };

    QHash<QString, RouteReply> routes;
    QByteArray defaultGetBody = QByteArrayLiteral("{}");
    int defaultGetStatus = 200;
    QString defaultGetError;
    int defaultPostStatus = 200;
    QString defaultPostError;
    bool deferGets = false;
    QList<DeferredGet> deferredGets;
    bool deferPosts = false;
    QList<DeferredGet> deferredPosts;
    QList<RecordedRequest> requests;

private:
    QUrl m_baseUrl{QStringLiteral("https://127.0.0.1:8000")};
};

} // namespace

class DomainViewsTest : public QObject {
    Q_OBJECT

private:
    std::unique_ptr<QTemporaryDir> m_settingsDir;

private slots:
    void initTestCase() {
        QStandardPaths::setTestModeEnabled(true);
        m_settingsDir = std::make_unique<QTemporaryDir>(
            QCoreApplication::applicationDirPath() + QStringLiteral("/domain-views-settings-XXXXXX"));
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

    void listenerDialogValidatesPortAndBindAddress() {
        QString err;
        QVERIFY(!zshell::ui::ListenerDialog::validateListenerInput(
            QStringLiteral("http-main"), QStringLiteral("0.0.0.0"), 0, &err));
        QVERIFY(!err.isEmpty());

        err.clear();
        QVERIFY(!zshell::ui::ListenerDialog::validateListenerInput(
            QStringLiteral("http-main"), QStringLiteral("0.0.0.0"), 70000, &err));
        QVERIFY(!err.isEmpty());

        err.clear();
        QVERIFY(!zshell::ui::ListenerDialog::validateListenerInput(
            QStringLiteral("http-main"), QString(), 8080, &err));
        QVERIFY(!err.isEmpty());

        err.clear();
        QVERIFY(!zshell::ui::ListenerDialog::validateListenerInput(
            QString(), QStringLiteral("0.0.0.0"), 8080, &err));
        QVERIFY(!err.isEmpty());

        err.clear();
        QVERIFY(zshell::ui::ListenerDialog::validateListenerInput(
            QStringLiteral("http-main"), QStringLiteral("0.0.0.0"), 8080, &err));
        QVERIFY(err.isEmpty());

        zshell::ui::ListenerDialog dlg;
        auto* nameEdit = dlg.findChild<QLineEdit*>(QStringLiteral("listenerNameEdit"));
        auto* protoCombo = dlg.findChild<QComboBox*>(QStringLiteral("listenerProtocolCombo"));
        auto* hostEdit = dlg.findChild<QLineEdit*>(QStringLiteral("listenerHostEdit"));
        auto* portSpin = dlg.findChild<QSpinBox*>(QStringLiteral("listenerPortSpin"));
        QVERIFY(nameEdit && protoCombo && hostEdit && portSpin);

        nameEdit->setText(QStringLiteral("http-main"));
        const int httpIdx = protoCombo->findText(QStringLiteral("http"));
        QVERIFY(httpIdx >= 0);
        QCOMPARE(protoCombo->findText(QStringLiteral("ws")), -1);
        QCOMPARE(protoCombo->findText(QStringLiteral("smb")), -1);
        protoCombo->setCurrentIndex(httpIdx);
        hostEdit->setText(QStringLiteral("0.0.0.0"));
        portSpin->setValue(8080);

        const QJsonObject payload = dlg.requestPayload();
        QCOMPARE(payload.value(QStringLiteral("name")).toString(), QStringLiteral("http-main"));
        QCOMPARE(payload.value(QStringLiteral("protocol")).toString(), QStringLiteral("http"));
        QCOMPARE(payload.value(QStringLiteral("host")).toString(), QStringLiteral("0.0.0.0"));
        QCOMPARE(payload.value(QStringLiteral("port")).toInt(), 8080);
    }

    void eventListModelCapsHistoryAndFiltersBySeverity() {
        zshell::models::EventListModel model;
        zshell::models::EventFilterProxyModel proxy;
        proxy.setSourceModel(&model);

        for (int i = 0; i < 2500; ++i) {
            zshell::core::EventItem item;
            item.id = QStringLiteral("evt-%1").arg(i);
            item.level = (i % 10 == 0) ? QStringLiteral("error")
                       : (i % 5 == 0) ? QStringLiteral("warn")
                                      : QStringLiteral("info");
            item.category = QStringLiteral("system");
            item.beaconId = QStringLiteral("b-%1").arg(i % 3);
            item.message = QStringLiteral("Event payload #%1").arg(i);
            item.timestamp = QStringLiteral("2026-12-17T04:00:00Z");
            model.appendEvent(item);
        }

        QCOMPARE(model.rowCount(), zshell::models::EventListModel::kMaxEvents);
        QVERIFY(model.rowCount() <= 2000);
        // Oldest 500 should have been dropped, so row 0 is evt-500
        QCOMPARE(model.eventAt(0)->id, QStringLiteral("evt-500"));

        proxy.setLevelFilter(QStringLiteral("error"));
        QCOMPARE(proxy.rowCount(), 200);
        for (int r = 0; r < proxy.rowCount(); ++r) {
            const QModelIndex idx = proxy.index(r, zshell::models::EventListModel::ColLevel);
            QCOMPARE(idx.data(zshell::models::EventListModel::PillKindRole).value<zshell::theme::PillKind>(),
                     zshell::theme::PillKind::Offline);
        }
    }

    void taskTableModelCapsAt5000AndUpserts() {
        zshell::models::TaskTableModel model;
        QList<zshell::core::Task> tasks;
        tasks.reserve(5100);
        for (int i = 0; i < 5100; ++i) {
            zshell::core::Task t;
            t.id = QStringLiteral("t-%1").arg(i);
            t.beaconId = QStringLiteral("b1");
            t.type = QStringLiteral("shell");
            t.command = QStringLiteral("whoami");
            t.status = (i % 2 == 0) ? QStringLiteral("completed") : QStringLiteral("pending");
            t.updatedAt = QStringLiteral("2026-12-17T04:00:00Z");
            tasks.append(t);
        }
        model.setTasks(tasks);
        QCOMPARE(model.rowCount(), zshell::models::TaskTableModel::kMaxTasks);

        zshell::core::Task updated;
        updated.id = QStringLiteral("t-5099");
        updated.beaconId = QStringLiteral("b1");
        updated.type = QStringLiteral("shell");
        updated.command = QStringLiteral("whoami");
        updated.status = QStringLiteral("failed");
        updated.output = QStringLiteral("access denied");
        model.upsertTask(updated);
        QCOMPARE(model.rowCount(), zshell::models::TaskTableModel::kMaxTasks);
        const int row = model.rowForId(QStringLiteral("t-5099"));
        QVERIFY(row >= 0);
        QCOMPARE(model.taskAt(row)->status, QStringLiteral("failed"));
        QCOMPARE(model.index(row, zshell::models::TaskTableModel::ColStatus)
                     .data(zshell::models::TaskTableModel::PillKindRole)
                     .value<zshell::theme::PillKind>(),
                 zshell::theme::PillKind::Offline);
    }

    void taskTableModelMapsServerApprovalAndLegacyStatuses() {
        zshell::models::TaskTableModel model;
        zshell::core::Task waiting;
        waiting.id = QStringLiteral("t-approval");
        waiting.beaconId = QStringLiteral("b1");
        waiting.type = QStringLiteral("shell");
        waiting.command = QStringLiteral("whoami");
        waiting.status = QStringLiteral("pending_approval");
        model.upsertTask(waiting);

        const QModelIndex approvalStatus = model.index(0, zshell::models::TaskTableModel::ColStatus);
        QCOMPARE(approvalStatus.data(Qt::DisplayRole).toString(), QStringLiteral("待审批"));
        QCOMPARE(approvalStatus.data(zshell::models::TaskTableModel::PillKindRole)
                     .value<zshell::theme::PillKind>(),
                 zshell::theme::PillKind::Sleep);

        // Other statuses the server actually emits (sent, rejected, timed_out,
        // expired, succeeded, canceled) must not fall through to a neutral grey
        // pill or raw English text.
        struct Case {
            QString status;
            zshell::theme::PillKind kind;
            QString label;
        };
        const QList<Case> cases{
            {QStringLiteral("sent"), zshell::theme::PillKind::Sleep, QStringLiteral("已发送")},
            {QStringLiteral("running"), zshell::theme::PillKind::Sleep, QStringLiteral("执行中")},
            {QStringLiteral("awaiting_approval"), zshell::theme::PillKind::Sleep, QStringLiteral("待审批")},
            {QStringLiteral("completed"), zshell::theme::PillKind::Online, QStringLiteral("已完成")},
            {QStringLiteral("succeeded"), zshell::theme::PillKind::Online, QStringLiteral("已完成")},
            {QStringLiteral("rejected"), zshell::theme::PillKind::Offline, QStringLiteral("已取消")},
            {QStringLiteral("canceled"), zshell::theme::PillKind::Offline, QStringLiteral("已取消")},
            {QStringLiteral("expired"), zshell::theme::PillKind::Offline, QStringLiteral("已过期")},
            {QStringLiteral("timed_out"), zshell::theme::PillKind::Offline, QStringLiteral("已超时")},
        };
        for (const Case& c : cases) {
            zshell::core::Task task = waiting;
            task.id = QStringLiteral("t-%1").arg(c.status);
            task.status = c.status;
            model.upsertTask(task);
            const int row = model.rowForId(task.id);
            QVERIFY(row >= 0);
            const QModelIndex idx = model.index(row, zshell::models::TaskTableModel::ColStatus);
            QCOMPARE(idx.data(Qt::DisplayRole).toString(), c.label);
            QCOMPARE(idx.data(zshell::models::TaskTableModel::PillKindRole)
                         .value<zshell::theme::PillKind>(),
                     c.kind);
        }
    }

    void detailRolesRepolishInsteadOfUsingInlineStyleSheets() {
        zshell::core::AppState state;
        MockTransport transport;

        // AI approval card: role/tone drives styling; no per-widget style sheet.
        {
            zshell::ui::AiConsoleView view(&state, &transport);
            const QByteArray payload = QJsonDocument(QJsonObject{
                {QStringLiteral("call_id"), QStringLiteral("intent-style-1")},
                {QStringLiteral("tool_name"), QStringLiteral("execute_command")},
                {QStringLiteral("risk"), QStringLiteral("destructive")},
                {QStringLiteral("arguments"), QJsonObject{{QStringLiteral("command"), QStringLiteral("whoami")}}},
            }).toJson(QJsonDocument::Compact);
            view.handleSseEvent({QStringLiteral("tool_approval_required"), QString::fromUtf8(payload), QStringLiteral("1")});

            auto* card = view.findChild<QFrame*>(QStringLiteral("aiToolApprovalCard"));
            auto* risk = view.findChild<QLabel*>(QStringLiteral("aiApprovalRiskLabel"));
            auto* args = view.findChild<QPlainTextEdit*>(QStringLiteral("aiApprovalArgsView"));
            QVERIFY(card && risk && args);
            QCOMPARE(card->property("role").toString(), QStringLiteral("approvalCard"));
            QCOMPARE(risk->property("role").toString(), QStringLiteral("riskPill"));
            QCOMPARE(risk->property("tone").toString(), QStringLiteral("high"));
            QVERIFY(card->styleSheet().isEmpty());
            QVERIFY(risk->styleSheet().isEmpty());
            QVERIFY(args->styleSheet().isEmpty());
        }

        // OPSEC preflight result switches semantic role.
        {
            transport.routes[QStringLiteral("/api/opsec/check")] = {
                QByteArrayLiteral("{\"success\":true,\"data\":{\"allowed\":false,\"messages\":\"blocked\"}}"), 200, {}};
            zshell::ui::OpsLootView ops(&state, &transport);
            ops.setActiveSection(zshell::ui::OpsLootView::Section::Opsec);
            auto* label = ops.findChild<QLabel*>(QStringLiteral("opsecResultLabel"));
            auto* checkBtn = ops.findChild<QPushButton*>();
            QVERIFY(label != nullptr && checkBtn != nullptr);
            QCOMPARE(label->property("role").toString(), QStringLiteral("secondary"));
            QMetaObject::invokeMethod(&ops, "onRunOpsecCheckClicked", Qt::DirectConnection);
            QCOMPARE(label->property("role").toString(), QStringLiteral("error"));
            QVERIFY(label->text().contains(QStringLiteral("预检拦截")));
            QVERIFY(label->styleSheet().isEmpty());

            transport.routes[QStringLiteral("/api/opsec/check")] = {
                QByteArrayLiteral("{\"success\":true,\"data\":{\"allowed\":true,\"messages\":\"\"}}"), 200, {}};
            QMetaObject::invokeMethod(&ops, "onRunOpsecCheckClicked", Qt::DirectConnection);
            QCOMPARE(label->property("role").toString(), QStringLiteral("success"));
            QVERIFY(label->text().contains(QStringLiteral("预检通过")));
            QVERIFY(label->styleSheet().isEmpty());
        }

        // Terminal output switches QSS tone rather than a per-widget style sheet.
        {
            zshell::core::Beacon beacon;
            beacon.id = QStringLiteral("b-style");
            zshell::ui::TerminalWorkspace term(beacon, &state, &transport);
            auto* output = term.findChild<QPlainTextEdit*>(QStringLiteral("terminalOutputView"));
            auto* badge = term.findChild<QLabel*>(QStringLiteral("terminalBeaconBadge"));
            QVERIFY(output && badge);
            QCOMPARE(output->property("tone").toString(), QStringLiteral("paper"));
            QVERIFY(output->styleSheet().isEmpty());
            QCOMPARE(badge->property("role").toString(), QStringLiteral("workspaceBadge"));
            QVERIFY(badge->styleSheet().isEmpty());
            term.setTerminalTheme(zshell::ui::TerminalTheme::DarkSlate);
            QCOMPARE(output->property("tone").toString(), QStringLiteral("slate"));
            term.setTerminalTheme(zshell::ui::TerminalTheme::PaperLight);
            QCOMPARE(output->property("tone").toString(), QStringLiteral("paper"));
        }

        // Listener dialog error label and the login tile use theme roles.
        {
            zshell::ui::ListenerDialog dlg;
            auto* error = dlg.findChild<QLabel*>(QStringLiteral("listenerErrorLabel"));
            QVERIFY(error != nullptr);
            QCOMPARE(error->property("role").toString(), QStringLiteral("alertBanner"));
            QVERIFY(error->styleSheet().isEmpty());
            // A rejected submit surfaces the error without restoring inline CSS.
            auto* nameEdit = dlg.findChild<QLineEdit*>(QStringLiteral("listenerNameEdit"));
            QVERIFY(nameEdit != nullptr);
            nameEdit->clear();
            dlg.show();
            QTest::keyClick(&dlg, Qt::Key_Return);
            QVERIFY(!error->isHidden());
            QVERIFY(error->styleSheet().isEmpty());
        }
    }

    void mainWindowMountsAllDomainViewsAndSurfacesErrors() {
        zshell::core::AppState state;
        MockTransport transport;
        zshell::ui::MainWindow win(&state, &transport);

        // Sessions is the landing domain; the removed Overview and Events &
        // Audit pages must not be mounted anywhere in the stack.
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::Sessions);
        QVERIFY(win.sessionsView() != nullptr);

        // Listeners is a standalone left-rail destination; it mounts the
        // shared infrastructure host on its Listeners section and lazily
        // loads only its own endpoint.
        win.switchDomain(zshell::ui::WorkDomain::Listeners);
        auto* infra = win.findChild<zshell::ui::InfraPayloadsView*>();
        QVERIFY(infra != nullptr);
        QVERIFY(infra->isVisibleTo(&win));
        QCOMPARE(infra->activeSection(), zshell::ui::InfraPayloadsView::Section::Listeners);
        auto* stack = win.findChild<QStackedWidget*>(QStringLiteral("domainStack"));
        QVERIFY(stack != nullptr);
        QCOMPARE(stack->currentWidget(), infra);

        // Credentials is a standalone left-rail destination on the shared
        // post-exploitation host.
        win.switchDomain(zshell::ui::WorkDomain::Credentials);
        auto* ops = win.findChild<zshell::ui::OpsLootView*>();
        QVERIFY(ops != nullptr);
        QVERIFY(ops->isVisibleTo(&win));
        QCOMPARE(ops->activeSection(), zshell::ui::OpsLootView::Section::Credentials);
        QCOMPARE(stack->currentWidget(), ops);

        // Verify OpsLootView surfaces errors cleanly
        transport.routes[QStringLiteral("/credentials?format=json")] = {
            QByteArrayLiteral("{\"error\":\"forbidden\"}"), 403, QStringLiteral("Forbidden")
        };
        ops->refreshCredentials();
        auto* opsErr = ops->findChild<QFrame*>(QStringLiteral("opsErrorBanner"));
        QVERIFY(opsErr != nullptr);
        QVERIFY(!opsErr->isHidden());

        // Verify lazy initial load fired once per domain switch
        auto countGets = [&](const QString& path) {
            int n = 0;
            for (const auto& req : transport.requests) {
                if (req.method == QLatin1String("GET") && req.path == path) ++n;
            }
            return n;
        };
        QCOMPARE(countGets(QStringLiteral("/api/listeners")), 1);
        win.switchDomain(zshell::ui::WorkDomain::Listeners);
        QCOMPARE(countGets(QStringLiteral("/api/listeners")), 1);
        // The infrastructure host page is reused rather than duplicated.
        QCOMPARE(stack->currentWidget(), infra);
        QCOMPARE(infra->activeSection(), zshell::ui::InfraPayloadsView::Section::Listeners);
    }

    void payloadDialogParsesTypesAndCodeAndGatesDownloadOnReady() {
        zshell::core::AppState state;
        zshell::core::Listener l;
        l.id = QStringLiteral("1");
        l.name = QStringLiteral("https-main");
        l.protocol = QStringLiteral("https");
        l.host = QStringLiteral("0.0.0.0");
        l.port = 443;
        l.status = QStringLiteral("running");
        state.setListeners({l});

        MockTransport transport;
        transport.routes[QStringLiteral("/generate/one-liner")] = {
            QByteArrayLiteral("{\"download_url\":\"https://127.0.0.1/payloads/1/svc.exe\","
                              "\"types\":[{\"name\":\"PowerShell Download + Exec\","
                              "\"command\":\"powershell -nop -c download-svc\"}]}"),
            200,
            {}
        };
        transport.routes[QStringLiteral("/generate/ps1")] = {
            QByteArrayLiteral("{\"code\":\"powershell -enc AAAA\"}"),
            200,
            {}
        };
        transport.routes[QStringLiteral("/generate/exe")] = {
            QByteArrayLiteral("{\"build_id\":\"b-123\",\"status\":\"building\"}"),
            200,
            {}
        };
        transport.routes[QStringLiteral("/generate/builds/b-123")] = {
            QByteArrayLiteral("{\"build_id\":\"b-123\",\"status\":\"completed\"}"),
            200,
            {}
        };

        zshell::ui::PayloadDialog dlg(&state, &transport);
        auto* downloadBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadDownloadBtn"));
        auto* formatCombo = dlg.findChild<QComboBox*>(QStringLiteral("payloadFormatCombo"));
        QVERIFY(downloadBtn && formatCombo);
        QVERIFY(!downloadBtn->isEnabled());

        dlg.generateOneLiner();
        QCOMPARE(dlg.cradleText(), QStringLiteral("powershell -nop -c download-svc"));

        formatCombo->setCurrentText(QStringLiteral("ps1"));
        dlg.generatePayload();
        QCOMPARE(dlg.cradleText(), QStringLiteral("powershell -enc AAAA"));
        QVERIFY(!downloadBtn->isEnabled());

        formatCombo->setCurrentText(QStringLiteral("exe"));
        dlg.generatePayload();
        // While building, download button must remain disabled
        QVERIFY(!downloadBtn->isEnabled());
        // Once build poll reports completed, download button becomes enabled
        QTRY_VERIFY_WITH_TIMEOUT(downloadBtn->isEnabled(), 2500);
    }

    void payloadDialogBuildVersionModulesAndRolloutsTab() {
        zshell::core::AppState state;
        zshell::core::Listener l;
        l.id = QStringLiteral("7");
        l.name = QStringLiteral("http-main");
        l.protocol = QStringLiteral("http");
        l.host = QStringLiteral("0.0.0.0");
        l.port = 80;
        state.setListeners({l});

        MockTransport transport;
        transport.routes[QStringLiteral("/api/generate/modules")] = {
            QByteArrayLiteral("{\"modules\":[{\"name\":\"sysadmin\",\"title\":\"System administration\",\"description\":\"svc\"},"
                              "{\"name\":\"stress\",\"title\":\"Stress\",\"description\":\"load\"}]}"),
            200,
            {}
        };
        transport.routes[QStringLiteral("/generate/exe")] = {
            QByteArrayLiteral("{\"build_id\":\"b-456\",\"status\":\"completed\"}"),
            200,
            {}
        };
        transport.routes[QStringLiteral("/api/rollouts")] = {
            QByteArrayLiteral("{\"rollouts\":[{\"id\":9,\"name\":\"canary\",\"status\":\"running\",\"current_wave\":1,"
                              "\"max_failure_percent\":10,\"auto_rollback\":true,\"created_at\":\"2026-12-18T10:00:00Z\"}]}"),
            200,
            {}
        };

        zshell::ui::PayloadDialog dlg(&state, &transport);
        // Module catalogue is fetched on construction and rendered as checkable items.
        QTRY_COMPARE(dlg.findChild<QListWidget*>(QStringLiteral("payloadModuleList"))->count(), 2);
        QCOMPARE(dlg.checkedModuleNames(), QStringList({QStringLiteral("sysadmin"), QStringLiteral("stress")}));
        QCOMPARE(dlg.selectedModules(), QStringLiteral("sysadmin,stress"));

        // Unticking every module becomes an explicit core-only build.
        auto* moduleList = dlg.findChild<QListWidget*>(QStringLiteral("payloadModuleList"));
        moduleList->item(0)->setCheckState(Qt::Unchecked);
        moduleList->item(1)->setCheckState(Qt::Unchecked);
        QCOMPARE(dlg.selectedModules(), QStringLiteral("core"));

        auto* versionEdit = dlg.findChild<QLineEdit*>(QStringLiteral("payloadBuildVersionEdit"));
        QVERIFY(versionEdit != nullptr);
        versionEdit->setText(QStringLiteral("2026.12.18-a"));
        QCOMPARE(dlg.buildVersion(), QStringLiteral("2026.12.18-a"));
        auto* watchDirEdit = dlg.findChild<QLineEdit*>(QStringLiteral("payloadModuleHostWatchDirEdit"));
        QVERIFY(watchDirEdit != nullptr);
        watchDirEdit->setText(QStringLiteral("OtherPlugins"));
        QCOMPARE(dlg.moduleHostWatchDir(), QStringLiteral("OtherPlugins"));

        // Re-tick one module and submit: the form must carry build_version + modules + watch dir.
        moduleList->item(0)->setCheckState(Qt::Checked);
        dlg.generatePayload();
        QString raw;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_RAW") && r.path == QStringLiteral("/generate/exe")) raw = QString::fromUtf8(r.rawBody);
        }
        QVERIFY2(!raw.isEmpty(), "no POST_RAW to /generate/exe recorded");
        QVERIFY2(raw.contains(QStringLiteral("build_version=2026.12.18-a")), qPrintable(raw));
        QVERIFY2(raw.contains(QStringLiteral("modules=sysadmin")), qPrintable(raw));
        QVERIFY2(raw.contains(QStringLiteral("module_host_watch_dir=OtherPlugins")), qPrintable(raw));

        // Rollouts tab: the table lives under the second tab and fills from /api/rollouts.
        auto* tabs = dlg.findChild<QTabWidget*>(QStringLiteral("payloadTabs"));
        QVERIFY(tabs != nullptr);
        QCOMPARE(tabs->count(), 4);
        QCOMPARE(tabs->tabText(1), QStringLiteral("Rollouts"));
        QCOMPARE(tabs->tabText(2), QStringLiteral("投递素材包"));
        QCOMPARE(tabs->tabText(3), QStringLiteral("白加黑"));
        dlg.refreshRollouts();
        auto* rolloutTable = dlg.findChild<QTableWidget*>(QStringLiteral("payloadRolloutsTable"));
        QVERIFY(rolloutTable != nullptr);
        QTRY_COMPARE(rolloutTable->rowCount(), 1);
        QCOMPARE(rolloutTable->item(0, 1)->text(), QStringLiteral("canary"));
        QCOMPARE(rolloutTable->item(0, 2)->text(), QStringLiteral("running"));
        QCOMPARE(rolloutTable->item(0, 5)->text(), QStringLiteral("是"));
        bool sawRolloutGet = false;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("GET") && r.path == QStringLiteral("/api/rollouts")) sawRolloutGet = true;
        }
        QVERIFY(sawRolloutGet);
    }

    void payloadDialogDeliveryKitAndQR() {
        zshell::core::AppState state;
        zshell::core::Listener l;
        l.id = QStringLiteral("7");
        l.name = QStringLiteral("http-main");
        l.protocol = QStringLiteral("http");
        l.host = QStringLiteral("0.0.0.0");
        l.port = 80;
        state.setListeners({l});

        MockTransport transport;
        transport.routes[QStringLiteral("/api/generate/modules")] = {
            QByteArrayLiteral("{\"modules\":[]}"), 200, {}
        };
        const QByteArray zipBytes = QByteArrayLiteral("PK\x03\x04-kit-bytes");
        QJsonObject kitResp;
        kitResp.insert(QStringLiteral("filename"), QStringLiteral("delivery-kit-invoice.zip"));
        kitResp.insert(QStringLiteral("data"), QString::fromLatin1(zipBytes.toBase64()));
        kitResp.insert(QStringLiteral("size"), zipBytes.size());
        kitResp.insert(QStringLiteral("theme"), QStringLiteral("invoice"));
        kitResp.insert(QStringLiteral("title"), QStringLiteral("Q3 发票确认"));
        kitResp.insert(QStringLiteral("landing_url"), QStringLiteral("https://example.com/landing"));
        kitResp.insert(QStringLiteral("members"), QJsonArray::fromStringList({QStringLiteral("payload/invoice-q3.pdf.exe")}));
        kitResp.insert(QStringLiteral("qr_svg"),
                       QStringLiteral("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"264\" height=\"264\" viewBox=\"0 0 264 264\"><rect width=\"264\" height=\"264\" fill=\"#ffffff\"/><path d=\"M8 8h8v8h-8z\" fill=\"#000000\"/></svg>"));
        QJsonObject envelope;
        envelope.insert(QStringLiteral("success"), true);
        envelope.insert(QStringLiteral("data"), kitResp);
        transport.routes[QStringLiteral("/api/payloads/delivery-kit")] = {
            QJsonDocument(envelope).toJson(QJsonDocument::Compact), 200, {}
        };
        const QByteArray chmBytes = QByteArrayLiteral("ITSF\x03\x00\x00\x00-chm-bytes");
        QJsonObject chmResp;
        chmResp.insert(QStringLiteral("filename"), QStringLiteral("help.chm"));
        chmResp.insert(QStringLiteral("data"), QString::fromLatin1(chmBytes.toBase64()));
        chmResp.insert(QStringLiteral("size"), chmBytes.size());
        chmResp.insert(QStringLiteral("mime"), QStringLiteral("application/vnd.ms-htmlhelp"));
        QJsonObject chmEnvelope;
        chmEnvelope.insert(QStringLiteral("success"), true);
        chmEnvelope.insert(QStringLiteral("data"), chmResp);
        transport.routes[QStringLiteral("/generate/delivery")] = {
            QJsonDocument(chmEnvelope).toJson(QJsonDocument::Compact), 200, {}
        };
        transport.defaultGetBody = QByteArrayLiteral(
            "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"264\" height=\"264\" viewBox=\"0 0 264 264\">"
            "<rect width=\"264\" height=\"264\" fill=\"#ffffff\"/><path d=\"M8 8h8v8h-8z\" fill=\"#000000\"/></svg>");

        zshell::ui::PayloadDialog dlg(&state, &transport);
        auto* tabs = dlg.findChild<QTabWidget*>(QStringLiteral("payloadTabs"));
        QVERIFY(tabs != nullptr);
        QCOMPARE(tabs->count(), 4);
        QCOMPARE(tabs->tabText(2), QStringLiteral("投递素材包"));

        auto* theme = dlg.findChild<QComboBox*>(QStringLiteral("payloadKitThemeCombo"));
        auto* title = dlg.findChild<QLineEdit*>(QStringLiteral("payloadKitTitleEdit"));
        auto* payloadName = dlg.findChild<QLineEdit*>(QStringLiteral("payloadKitPayloadNameEdit"));
        auto* landing = dlg.findChild<QLineEdit*>(QStringLiteral("payloadKitLandingEdit"));
        auto* shortcut = dlg.findChild<QLineEdit*>(QStringLiteral("payloadKitShortcutEdit"));
        auto* talk = dlg.findChild<QPlainTextEdit*>(QStringLiteral("payloadKitTalkEdit"));
        auto* genBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitGenerateBtn"));
        auto* saveBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitSaveBtn"));
        auto* qrBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitQrBtn"));
        auto* formatCombo = dlg.findChild<QComboBox*>(QStringLiteral("payloadKitFormatCombo"));
        auto* lnkCmd = dlg.findChild<QLineEdit*>(QStringLiteral("payloadKitLnkCommandEdit"));
        auto* exportBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitExportBtn"));
        auto* exportSaveBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitExportSaveBtn"));
        auto* qrPreview = dlg.findChild<QLabel*>(QStringLiteral("payloadKitQrPreview"));
        QVERIFY(theme && title && payloadName && landing && shortcut && talk);
        QVERIFY(genBtn && saveBtn && qrBtn && qrPreview && formatCombo && lnkCmd && exportBtn && exportSaveBtn);
        QVERIFY(!saveBtn->isEnabled());
        QVERIFY(!exportSaveBtn->isEnabled());
        QCOMPARE(theme->count(), 6);
        QCOMPARE(formatCombo->count(), 7);
        QCOMPARE(formatCombo->itemText(0), QStringLiteral("chm"));
        QCOMPARE(formatCombo->itemText(1), QStringLiteral("lnk"));
        QCOMPARE(formatCombo->itemText(2), QStringLiteral("iso"));
        QCOMPARE(formatCombo->itemText(3), QStringLiteral("iso_lnk"));
        QCOMPARE(formatCombo->itemText(4), QStringLiteral("zip"));
        QCOMPARE(formatCombo->itemText(5), QStringLiteral("docm"));
        QCOMPARE(formatCombo->itemText(6), QStringLiteral("xlsm"));
        QCOMPARE(dlg.deliveryFormat(), QStringLiteral("chm"));

        // Without payload bytes the dialog refuses locally and posts nothing.
        dlg.generateDeliveryKit();
        int kitPosts = 0;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/api/payloads/delivery-kit")) kitPosts++;
        }
        QCOMPARE(kitPosts, 0);

        // With payload bytes: the POST_JSON body carries the base64 payload,
        // chosen theme, names and landing URL.
        const QByteArray payloadBytes = QByteArrayLiteral("MZ-fake-payload");
        dlg.setDeliveryKitPayload(payloadBytes);
        theme->setCurrentText(QStringLiteral("invoice"));
        title->setText(QStringLiteral("Q3 发票确认"));
        payloadName->setText(QStringLiteral("invoice-q3.pdf.exe"));
        landing->setText(QStringLiteral("https://example.com/landing"));
        shortcut->setText(QStringLiteral("Portal.url"));
        talk->setPlainText(QStringLiteral("# my talk script"));
        genBtn->click();

        QJsonObject sent;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/api/payloads/delivery-kit")) {
                sent = r.jsonBody.toObject();
            }
        }
        QCOMPARE(sent.value(QStringLiteral("payload_b64")).toString(), QString::fromLatin1(payloadBytes.toBase64()));
        QCOMPARE(sent.value(QStringLiteral("theme")).toString(), QStringLiteral("invoice"));
        QCOMPARE(sent.value(QStringLiteral("payload_name")).toString(), QStringLiteral("invoice-q3.pdf.exe"));
        QCOMPARE(sent.value(QStringLiteral("landing_url")).toString(), QStringLiteral("https://example.com/landing"));
        QCOMPARE(sent.value(QStringLiteral("talk_script")).toString(), QStringLiteral("# my talk script"));

        // Response decoded: zip bytes kept, save button enabled, QR preview rendered.
        QCOMPARE(dlg.deliveryKitZip(), zipBytes);
        QTRY_VERIFY(saveBtn->isEnabled());
        QVERIFY(dlg.deliveryKitQrSvg().contains(QStringLiteral("<svg")));
        QTRY_VERIFY(!qrPreview->pixmap().isNull());

        // Standalone QR refresh hits GET /api/payloads/qr with url + format=svg.
        qrBtn->click();
        bool sawQrGet = false;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("GET") &&
                r.path.startsWith(QStringLiteral("/api/payloads/qr")) &&
                r.path.contains(QStringLiteral("format=svg")) &&
                r.path.contains(QStringLiteral("example.com"))) {
                sawQrGet = true;
            }
        }
        QVERIFY(sawQrGet);
        QVERIFY(dlg.deliveryKitQrSvg().contains(QStringLiteral("<svg")));

        // The wrapper export defaults to CHM and reuses the same selected payload:
        // POST /generate/delivery with format=chm + data_b64 + filename.
        exportBtn->click();
        QJsonObject chmSent;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/generate/delivery")) {
                chmSent = r.jsonBody.toObject();
            }
        }
        QCOMPARE(chmSent.value(QStringLiteral("format")).toString(), QStringLiteral("chm"));
        QCOMPARE(chmSent.value(QStringLiteral("data_b64")).toString(), QString::fromLatin1(payloadBytes.toBase64()));
        QCOMPARE(chmSent.value(QStringLiteral("filename")).toString(), QStringLiteral("invoice-q3.pdf.exe"));
        QCOMPARE(dlg.chmArchive(), chmBytes);
        QCOMPARE(dlg.deliveryOutput(), chmBytes);
        QCOMPARE(dlg.deliveryOutputName(), QStringLiteral("help.chm"));
        QCOMPARE(dlg.deliveryOutputMime(), QStringLiteral("application/vnd.ms-htmlhelp"));
        QTRY_VERIFY(exportSaveBtn->isEnabled());
    }

    // The delivery-kit and wrapper tabs reuse the most recent completed build
    // artifact (GET /generate/builds/<id>/download) instead of forcing a manual
    // file pick; a manual pick still wins, and a fresh build drops stale bytes.
    void payloadDialogReusesRecentBuildArtifact() {
        zshell::core::AppState state;
        zshell::core::Listener l;
        l.id = QStringLiteral("7");
        l.name = QStringLiteral("http-main");
        l.protocol = QStringLiteral("http");
        l.host = QStringLiteral("0.0.0.0");
        l.port = 80;
        state.setListeners({l});

        MockTransport transport;
        transport.routes[QStringLiteral("/api/generate/modules")] = {
            QByteArrayLiteral("{\"modules\":[]}"), 200, {}
        };
        const QByteArray artifact = QByteArrayLiteral("MZ-artifact-from-build-b501");
        const QByteArray kitZip = QByteArrayLiteral("PK\x03\x04-kit-from-artifact");
        const QByteArray isoBytes = QByteArrayLiteral("CD001-iso-from-artifact");
        auto installKitReply = [&transport](const QByteArray& zip) {
            QJsonObject kitResp;
            kitResp.insert(QStringLiteral("filename"), QStringLiteral("delivery-kit-invoice.zip"));
            kitResp.insert(QStringLiteral("data"), QString::fromLatin1(zip.toBase64()));
            kitResp.insert(QStringLiteral("size"), zip.size());
            kitResp.insert(QStringLiteral("theme"), QStringLiteral("invoice"));
            QJsonObject env;
            env.insert(QStringLiteral("success"), true);
            env.insert(QStringLiteral("data"), kitResp);
            transport.routes[QStringLiteral("/api/payloads/delivery-kit")] = {
                QJsonDocument(env).toJson(QJsonDocument::Compact), 200, {}
            };
        };
        auto installDeliveryReply = [&transport](const QByteArray& bytes, const QString& name, const QString& mime) {
            QJsonObject obj;
            obj.insert(QStringLiteral("filename"), name);
            obj.insert(QStringLiteral("mime"), mime);
            obj.insert(QStringLiteral("data"), QString::fromLatin1(bytes.toBase64()));
            obj.insert(QStringLiteral("size"), bytes.size());
            QJsonObject env;
            env.insert(QStringLiteral("success"), true);
            env.insert(QStringLiteral("data"), obj);
            transport.routes[QStringLiteral("/generate/delivery")] = {
                QJsonDocument(env).toJson(QJsonDocument::Compact), 200, {}
            };
        };
        installKitReply(kitZip);
        installDeliveryReply(isoBytes, QStringLiteral("drop.iso"), QStringLiteral("application/x-iso9660-image"));

        auto countRequests = [&transport](const QString& method, const QString& path) {
            int n = 0;
            for (const auto& r : transport.requests) {
                if (r.method == method && r.path == path) n++;
            }
            return n;
        };

        zshell::ui::PayloadDialog dlg(&state, &transport);
        auto* banner = dlg.findChild<QFrame*>(QStringLiteral("payloadErrorBanner"));
        auto* kitStatus = dlg.findChild<QLabel*>(QStringLiteral("payloadKitStatus"));
        auto* kitGenerateBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitGenerateBtn"));
        auto* kitSaveBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitSaveBtn"));
        auto* payloadName = dlg.findChild<QLineEdit*>(QStringLiteral("payloadKitPayloadNameEdit"));
        auto* useBuildBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitUseBuildBtn"));
        auto* exportBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitExportBtn"));
        auto* exportSaveBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitExportSaveBtn"));
        auto* formatCombo = dlg.findChild<QComboBox*>(QStringLiteral("payloadKitFormatCombo"));
        auto* downloadBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadDownloadBtn"));
        auto* filenameEdit = dlg.findChild<QLineEdit*>(QStringLiteral("payloadFilenameEdit"));
        QVERIFY(banner && kitStatus && kitGenerateBtn && kitSaveBtn && payloadName && useBuildBtn);
        QVERIFY(exportBtn && exportSaveBtn && formatCombo && downloadBtn && filenameEdit);
        QVERIFY(!dlg.lastBuildReady());
        QVERIFY(!kitSaveBtn->isEnabled());
        QVERIFY(!exportSaveBtn->isEnabled());

        // No completed build yet: kit generation, wrapper export and the explicit
        // reuse button all refuse locally without issuing any request.
        const int baseline = transport.requests.size();
        kitGenerateBtn->click();
        QCOMPARE(transport.requests.size(), baseline);
        QVERIFY(!banner->isHidden());
        QVERIFY(kitStatus->text().contains(QStringLiteral("载荷文件")));
        useBuildBtn->click();
        QCOMPARE(transport.requests.size(), baseline);
        QVERIFY(kitStatus->text().contains(QStringLiteral("尚无已完成的构建产物")));
        formatCombo->setCurrentText(QStringLiteral("zip"));
        exportBtn->click();
        QCOMPARE(transport.requests.size(), baseline);
        QVERIFY(!exportSaveBtn->isEnabled());

        // Start a build: while it is still building, nothing is fetched and
        // reuse is refused with an explicit "not finished" status.
        filenameEdit->setText(QStringLiteral("invoice-q3.pdf.exe"));
        transport.routes[QStringLiteral("/generate/exe")] = {
            QByteArrayLiteral("{\"build_id\":\"b-501\",\"status\":\"building\"}"), 200, {}
        };
        transport.routes[QStringLiteral("/generate/builds/b-501")] = {
            QByteArrayLiteral("{\"build_id\":\"b-501\",\"status\":\"building\"}"), 200, {}
        };
        dlg.generatePayload();
        QVERIFY(!dlg.lastBuildReady());
        QVERIFY(!downloadBtn->isEnabled());
        const int afterSubmit = transport.requests.size();
        kitGenerateBtn->click();
        QCOMPARE(transport.requests.size(), afterSubmit);
        QVERIFY(kitStatus->text().contains(QStringLiteral("尚未完成")));
        QVERIFY(kitGenerateBtn->isEnabled());
        QVERIFY(dlg.deliveryKitPayload().isEmpty());

        // Poll flips to completed: the artifact is now reusable.
        transport.routes[QStringLiteral("/generate/builds/b-501")] = {
            QByteArrayLiteral("{\"build_id\":\"b-501\",\"status\":\"completed\"}"), 200, {}
        };
        QTRY_VERIFY_WITH_TIMEOUT(dlg.lastBuildReady(), 3000);
        QVERIFY(downloadBtn->isEnabled());

        // Wrapper export without a manual payload pulls the artifact itself and
        // then posts it with the auto-filled build file name.
        const QString downloadPath = QStringLiteral("/generate/builds/b-501/download");
        transport.routes[downloadPath] = {artifact, 200, {}};
        formatCombo->setCurrentText(QStringLiteral("iso"));
        exportBtn->click();
        QCOMPARE(countRequests(QStringLiteral("GET"), downloadPath), 1);
        QCOMPARE(countRequests(QStringLiteral("POST_JSON"), QStringLiteral("/generate/delivery")), 1);
        QJsonObject isoSent;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/generate/delivery")) {
                isoSent = r.jsonBody.toObject();
            }
        }
        QCOMPARE(isoSent.value(QStringLiteral("format")).toString(), QStringLiteral("iso"));
        QCOMPARE(isoSent.value(QStringLiteral("filename")).toString(), QStringLiteral("invoice-q3.pdf.exe"));
        QCOMPARE(isoSent.value(QStringLiteral("data_b64")).toString(), QString::fromLatin1(artifact.toBase64()));
        QCOMPARE(dlg.deliveryOutput(), isoBytes);
        QCOMPARE(dlg.deliveryOutputName(), QStringLiteral("drop.iso"));
        QVERIFY(dlg.deliveryKitPayload() == artifact);
        QCOMPARE(payloadName->text(), QStringLiteral("invoice-q3.pdf.exe"));
        QTRY_VERIFY(exportSaveBtn->isEnabled());
        QVERIFY(banner->isHidden());
        // The export continuation overwrites the fetch status with its own progress line.
        QCOMPARE(kitStatus->text(), QStringLiteral("已生成 drop.iso（%1 字节），点击“保存封装”写盘").arg(isoBytes.size()));

        // Explicit reuse button re-fetches the artifact even when bytes are already queued.
        useBuildBtn->click();
        QCOMPARE(countRequests(QStringLiteral("GET"), downloadPath), 2);
        QVERIFY(dlg.deliveryKitPayload() == artifact);
        QVERIFY(kitStatus->text().contains(QStringLiteral("已复用构建产物 b-501")));

        // Reset to "no payload" and clear the auto-filled name: kit generation now
        // pulls the artifact on its own and fills the name again before posting.
        dlg.setDeliveryKitPayload(QByteArray());
        payloadName->clear();
        useBuildBtn->click();
        QCOMPARE(countRequests(QStringLiteral("GET"), downloadPath), 3);
        QCOMPARE(payloadName->text(), QStringLiteral("invoice-q3.pdf.exe"));
        dlg.setDeliveryKitPayload(QByteArray());
        payloadName->clear();
        kitGenerateBtn->click();
        QCOMPARE(countRequests(QStringLiteral("GET"), downloadPath), 4);
        QCOMPARE(countRequests(QStringLiteral("POST_JSON"), QStringLiteral("/api/payloads/delivery-kit")), 1);
        QJsonObject kitSent;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/api/payloads/delivery-kit")) {
                kitSent = r.jsonBody.toObject();
            }
        }
        QCOMPARE(kitSent.value(QStringLiteral("payload_b64")).toString(), QString::fromLatin1(artifact.toBase64()));
        QCOMPARE(kitSent.value(QStringLiteral("payload_name")).toString(), QStringLiteral("invoice-q3.pdf.exe"));
        QCOMPARE(dlg.deliveryKitZip(), kitZip);
        QTRY_VERIFY(kitSaveBtn->isEnabled());

        // A manual pick wins: no artifact GET is needed while bytes are queued.
        const QByteArray manual = QByteArrayLiteral("MZ-manual-pick");
        dlg.setDeliveryKitPayload(manual);
        transport.routes[QStringLiteral("/generate/delivery")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"filename\":\"Report.zip\",\"mime\":\"application/zip\",\"data\":\"UEsFBg==\"}}"),
            200, {}
        };
        formatCombo->setCurrentText(QStringLiteral("zip"));
        exportBtn->click();
        QCOMPARE(countRequests(QStringLiteral("GET"), downloadPath), 4);
        QJsonObject zipSent;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/generate/delivery")) {
                zipSent = r.jsonBody.toObject();
            }
        }
        QCOMPARE(zipSent.value(QStringLiteral("format")).toString(), QStringLiteral("zip"));
        QCOMPARE(zipSent.value(QStringLiteral("data_b64")).toString(), QString::fromLatin1(manual.toBase64()));
        QCOMPARE(dlg.deliveryOutputName(), QStringLiteral("Report.zip"));

        // The explicit reuse button always re-reads the artifact, replacing the manual bytes.
        useBuildBtn->click();
        QCOMPARE(countRequests(QStringLiteral("GET"), downloadPath), 5);
        QCOMPARE(dlg.deliveryKitPayload(), artifact);
        // A failing download surfaces an error, leaves bytes untouched and never posts.
        const QByteArray kept = dlg.deliveryKitPayload();
        transport.routes[downloadPath] = {
            QByteArrayLiteral("{\"success\":false,\"error\":\"build output file not found\"}"),
            404, QStringLiteral("Not Found")
        };
        useBuildBtn->click();
        QCOMPARE(countRequests(QStringLiteral("GET"), downloadPath), 6);
        QVERIFY(!banner->isHidden());
        QVERIFY(kitStatus->text().contains(QStringLiteral("复用构建产物失败")));
        QCOMPARE(dlg.deliveryKitPayload(), kept);
        QCOMPARE(countRequests(QStringLiteral("POST_JSON"), QStringLiteral("/api/payloads/delivery-kit")), 1);
        transport.routes[downloadPath] = {artifact, 200, {}};
        // A new build drops build-derived bytes and the auto-filled name.
        transport.routes[QStringLiteral("/generate/exe")] = {
            QByteArrayLiteral("{\"build_id\":\"b-502\",\"status\":\"building\"}"), 200, {}
        };
        transport.routes[QStringLiteral("/generate/builds/b-502")] = {
            QByteArrayLiteral("{\"status\":\"building\"}"), 200, {}
        };
        dlg.generatePayload();
        QVERIFY(!dlg.lastBuildReady());
        QVERIFY(dlg.deliveryKitPayload().isEmpty());
        QVERIFY(payloadName->text().isEmpty());

        // An artifact that arrives after a newer build was submitted is discarded.
        payloadName->clear();
        transport.deferGets = true;
        kitGenerateBtn->click(); // b-502 is building: should refuse, not fetch
        QCOMPARE(transport.deferredGets.size(), 0);
        kitStatus->clear();
        QVERIFY(!banner->isHidden());
        transport.routes[QStringLiteral("/generate/builds/b-502")] = {
            QByteArrayLiteral("{\"status\":\"completed\"}"), 200, {}
        };
        // generatePayload() restarted the poll timer; it fires again within 1.2 s
        // and flips the build to ready.
        transport.deferGets = false;
        QTRY_VERIFY_WITH_TIMEOUT(dlg.lastBuildReady(), 3000);
        transport.deferGets = true;
        kitGenerateBtn->click(); // queues GET /generate/builds/b-502/download
        QCOMPARE(transport.deferredGets.size(), 1);
        QCOMPARE(transport.deferredGets.at(0).path, QStringLiteral("/generate/builds/b-502/download"));
        QVERIFY(!kitGenerateBtn->isEnabled());
        transport.routes[QStringLiteral("/generate/exe")] = {
            QByteArrayLiteral("{\"build_id\":\"b-503\",\"status\":\"building\"}"), 200, {}
        };
        transport.routes[QStringLiteral("/generate/builds/b-503")] = {
            QByteArrayLiteral("{\"status\":\"building\"}"), 200, {}
        };
        dlg.generatePayload();
        QCOMPARE(dlg.deliveryKitPayload(), QByteArray());
        QVERIFY(!kitGenerateBtn->isEnabled()); // still draining the old download
        // The stale b-502 download now completes; its bytes must not be adopted.
        transport.routes[QStringLiteral("/generate/builds/b-502/download")] = {artifact, 200, {}};
        transport.deferGets = false;
        transport.flushDeferredGet(0);
        QCOMPARE(dlg.deliveryKitPayload(), QByteArray());
        QVERIFY(payloadName->text().isEmpty());
        QVERIFY(kitGenerateBtn->isEnabled());
        QCOMPARE(countRequests(QStringLiteral("POST_JSON"), QStringLiteral("/api/payloads/delivery-kit")), 1);
    }

    void payloadDialogDeliveryFormats() {
        zshell::core::AppState state;
        MockTransport transport;
        transport.routes[QStringLiteral("/api/generate/modules")] = {
            QByteArrayLiteral("{\"modules\":[]}"), 200, {}
        };
        auto installReply = [&transport](const QByteArray& bytes, const QString& name, const QString& mime) {
            QJsonObject obj;
            obj.insert(QStringLiteral("filename"), name);
            obj.insert(QStringLiteral("mime"), mime);
            obj.insert(QStringLiteral("data"), QString::fromLatin1(bytes.toBase64()));
            obj.insert(QStringLiteral("size"), bytes.size());
            QJsonObject env;
            env.insert(QStringLiteral("success"), true);
            env.insert(QStringLiteral("data"), obj);
            transport.routes[QStringLiteral("/generate/delivery")] = {
                QJsonDocument(env).toJson(QJsonDocument::Compact), 200, {}
            };
        };
        const QByteArray payloadBytes = QByteArrayLiteral("MZ-wrapped-payload");
        const QByteArray lnkBytes = QByteArrayLiteral("LNK-command-bytes");
        const QByteArray isoBytes = QByteArrayLiteral("CD001-iso-bytes");
        const QByteArray isoLnkBytes = QByteArrayLiteral("CD001-iso-lnk-bytes");
        installReply(lnkBytes, QStringLiteral("shortcut.lnk"), QStringLiteral("application/x-ms-shortcut"));

        zshell::ui::PayloadDialog dlg(&state, &transport);
        auto* formatCombo = dlg.findChild<QComboBox*>(QStringLiteral("payloadKitFormatCombo"));
        auto* lnkCmd = dlg.findChild<QLineEdit*>(QStringLiteral("payloadKitLnkCommandEdit"));
        auto* payloadName = dlg.findChild<QLineEdit*>(QStringLiteral("payloadKitPayloadNameEdit"));
        auto* exportBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitExportBtn"));
        auto* saveBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitExportSaveBtn"));
        auto* banner = dlg.findChild<QFrame*>(QStringLiteral("payloadErrorBanner"));
        QVERIFY(formatCombo && lnkCmd && payloadName && exportBtn && saveBtn && banner);
        QVERIFY(!saveBtn->isEnabled());

        auto deliveryPosts = [&transport]() {
            int n = 0;
            for (const auto& r : transport.requests) {
                if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/generate/delivery")) n++;
            }
            return n;
        };
        auto lastDeliveryBody = [&transport]() {
            QJsonObject sent;
            for (const auto& r : transport.requests) {
                if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/generate/delivery")) {
                    sent = r.jsonBody.toObject();
                }
            }
            return sent;
        };

        // lnk: needs a command, not payload bytes. Without one it refuses locally.
        dlg.setDeliveryFormat(QStringLiteral("lnk"));
        QCOMPARE(dlg.deliveryFormat(), QStringLiteral("lnk"));
        exportBtn->click();
        QCOMPARE(deliveryPosts(), 0);
        QTRY_VERIFY(!banner->isHidden());
        QVERIFY(!saveBtn->isEnabled());
        // Unknown format names leave the combo unchanged.
        dlg.setDeliveryFormat(QStringLiteral("msi"));
        QCOMPARE(dlg.deliveryFormat(), QStringLiteral("lnk"));

        lnkCmd->setText(QStringLiteral("cmd.exe /c calc.exe"));
        exportBtn->click();
        QCOMPARE(deliveryPosts(), 1);
        QJsonObject sentLnk = lastDeliveryBody();
        QCOMPARE(sentLnk.value(QStringLiteral("format")).toString(), QStringLiteral("lnk"));
        QCOMPARE(sentLnk.value(QStringLiteral("command")).toString(), QStringLiteral("cmd.exe /c calc.exe"));
        QVERIFY(!sentLnk.contains(QStringLiteral("data_b64")));
        QVERIFY(!sentLnk.contains(QStringLiteral("filename")));
        QCOMPARE(dlg.deliveryOutput(), lnkBytes);
        QCOMPARE(dlg.deliveryOutputName(), QStringLiteral("shortcut.lnk"));
        QCOMPARE(dlg.deliveryOutputMime(), QStringLiteral("application/x-ms-shortcut"));
        QVERIFY(dlg.chmArchive().isEmpty());
        QTRY_VERIFY(saveBtn->isEnabled());

        // iso: needs payload bytes; without them it refuses and posts nothing.
        dlg.setDeliveryFormat(QStringLiteral("ISO"));
        QCOMPARE(dlg.deliveryFormat(), QStringLiteral("iso"));
        exportBtn->click();
        QCOMPARE(deliveryPosts(), 1);
        QVERIFY(!banner->isHidden());

        installReply(isoBytes, QStringLiteral("drop.iso"), QStringLiteral("application/x-iso9660-image"));
        dlg.setDeliveryKitPayload(payloadBytes);
        payloadName->setText(QStringLiteral("readme.txt"));
        exportBtn->click();
        QCOMPARE(deliveryPosts(), 2);
        QJsonObject sentIso = lastDeliveryBody();
        QCOMPARE(sentIso.value(QStringLiteral("format")).toString(), QStringLiteral("iso"));
        QCOMPARE(sentIso.value(QStringLiteral("filename")).toString(), QStringLiteral("readme.txt"));
        QCOMPARE(sentIso.value(QStringLiteral("data_b64")).toString(), QString::fromLatin1(payloadBytes.toBase64()));
        QVERIFY(!sentIso.contains(QStringLiteral("command")));
        QCOMPARE(dlg.deliveryOutput(), isoBytes);
        QCOMPARE(dlg.deliveryOutputName(), QStringLiteral("drop.iso"));
        QVERIFY(dlg.chmArchive().isEmpty());

        // iso_lnk: visible shortcut launching the hidden exe named by filename.
        installReply(isoLnkBytes, QStringLiteral("Q3.iso"), QStringLiteral("application/x-iso9660-image"));
        dlg.setDeliveryFormat(QStringLiteral("iso_lnk"));
        QCOMPARE(dlg.deliveryFormat(), QStringLiteral("iso_lnk"));
        payloadName->setText(QStringLiteral("Report.pdf.exe"));
        exportBtn->click();
        QCOMPARE(deliveryPosts(), 3);
        QJsonObject sentIsoLnk = lastDeliveryBody();
        QCOMPARE(sentIsoLnk.value(QStringLiteral("format")).toString(), QStringLiteral("iso_lnk"));
        QCOMPARE(sentIsoLnk.value(QStringLiteral("filename")).toString(), QStringLiteral("Report.pdf.exe"));
        QCOMPARE(dlg.deliveryOutput(), isoLnkBytes);
        QCOMPARE(dlg.deliveryOutputName(), QStringLiteral("Q3.iso"));

        // zip: ZIP-icon shortcut + hidden exe archive.
        const QByteArray zipBytes = QByteArrayLiteral("PK\x03\x04-zip-wrapper-bytes");
        installReply(zipBytes, QStringLiteral("Report.zip"), QStringLiteral("application/zip"));
        dlg.setDeliveryFormat(QStringLiteral("zip"));
        QCOMPARE(dlg.deliveryFormat(), QStringLiteral("zip"));
        payloadName->setText(QStringLiteral("Report.pdf.exe"));
        exportBtn->click();
        QCOMPARE(deliveryPosts(), 4);
        QJsonObject sentZip = lastDeliveryBody();
        QCOMPARE(sentZip.value(QStringLiteral("format")).toString(), QStringLiteral("zip"));
        QCOMPARE(sentZip.value(QStringLiteral("filename")).toString(), QStringLiteral("Report.pdf.exe"));
        QCOMPARE(sentZip.value(QStringLiteral("data_b64")).toString(), QString::fromLatin1(payloadBytes.toBase64()));
        QVERIFY(!sentZip.contains(QStringLiteral("command")));
        QCOMPARE(dlg.deliveryOutput(), zipBytes);
        QCOMPARE(dlg.deliveryOutputName(), QStringLiteral("Report.zip"));
        QCOMPARE(dlg.deliveryOutputMime(), QStringLiteral("application/zip"));
        QVERIFY(dlg.chmArchive().isEmpty());

        // A server-side 400 surfaces the error banner and disables saving.
        transport.routes[QStringLiteral("/generate/delivery")] = {
            QByteArrayLiteral("{\"error\":\"name \\\"read me.txt\\\" must not contain a space, separator or semicolon\"}"),
            400, QStringLiteral("Bad Request")
        };
        exportBtn->click();
        QCOMPARE(deliveryPosts(), 5);
        QTRY_VERIFY(!banner->isHidden());
        QVERIFY(!saveBtn->isEnabled());

        // exportChm() stays a CHM-only shortcut regardless of the current combo selection.
        installReply(lnkBytes, QStringLiteral("help.chm"), QStringLiteral("application/vnd.ms-htmlhelp"));
        payloadName->clear();
        lnkCmd->clear();
        dlg.exportChm();
        QCOMPARE(deliveryPosts(), 6);
        QCOMPARE(lastDeliveryBody().value(QStringLiteral("format")).toString(), QStringLiteral("chm"));
        QCOMPARE(dlg.deliveryFormat(), QStringLiteral("chm"));
        QCOMPARE(dlg.chmArchive(), lnkBytes);
    }

    void payloadDialogDisguiseAndMacroFormats() {
        zshell::core::AppState state;
        zshell::core::Listener l;
        l.id = QStringLiteral("7");
        l.name = QStringLiteral("http-main");
        l.protocol = QStringLiteral("http");
        l.host = QStringLiteral("0.0.0.0");
        l.port = 80;
        state.setListeners({l});

        MockTransport transport;
        transport.routes[QStringLiteral("/api/generate/modules")] = {
            QByteArrayLiteral("{\"modules\":[]}"), 200, {}
        };
        transport.routes[QStringLiteral("/generate/exe")] = {
            QByteArrayLiteral("{\"build_id\":\"b-900\",\"status\":\"completed\"}"), 200, {}
        };
        const QByteArray docmBytes = QByteArrayLiteral("PK\x03\x04-docm-bytes");
        const QByteArray xlsmBytes = QByteArrayLiteral("PK\x03\x04-xlsm-bytes");
        auto installReply = [&transport](const QByteArray& bytes, const QString& name, const QString& mime) {
            QJsonObject obj;
            obj.insert(QStringLiteral("filename"), name);
            obj.insert(QStringLiteral("mime"), mime);
            obj.insert(QStringLiteral("data"), QString::fromLatin1(bytes.toBase64()));
            obj.insert(QStringLiteral("size"), bytes.size());
            QJsonObject env;
            env.insert(QStringLiteral("success"), true);
            env.insert(QStringLiteral("data"), obj);
            transport.routes[QStringLiteral("/generate/delivery")] = {
                QJsonDocument(env).toJson(QJsonDocument::Compact), 200, {}
            };
        };
        installReply(docmBytes, QStringLiteral("document.docm"),
                     QStringLiteral("application/vnd.ms-word.document.macroEnabled.12"));

        zshell::ui::PayloadDialog dlg(&state, &transport);
        auto* disguiseCombo = dlg.findChild<QComboBox*>(QStringLiteral("payloadDisguiseCombo"));
        auto* lnkCheck = dlg.findChild<QCheckBox*>(QStringLiteral("payloadLnkDisguiseCheck"));
        auto* formatCombo = dlg.findChild<QComboBox*>(QStringLiteral("payloadFormatCombo"));
        auto* osCombo = dlg.findChild<QComboBox*>(QStringLiteral("payloadOsCombo"));
        QVERIFY(disguiseCombo && lnkCheck && formatCombo && osCombo);
        QVERIFY(disguiseCombo->isEnabled());
        QVERIFY(lnkCheck->isEnabled());

        // Disguise only applies to Windows EXE builds.
        formatCombo->setCurrentText(QStringLiteral("dll"));
        QVERIFY(!disguiseCombo->isEnabled());
        QVERIFY(!lnkCheck->isEnabled());
        formatCombo->setCurrentText(QStringLiteral("exe"));
        QVERIFY(disguiseCombo->isEnabled());
        osCombo->setCurrentText(QStringLiteral("linux"));
        QVERIFY(!disguiseCombo->isEnabled());
        osCombo->setCurrentText(QStringLiteral("windows"));
        QVERIFY(disguiseCombo->isEnabled());

        dlg.setDisguise(QStringLiteral("zip"));
        QCOMPARE(dlg.disguiseAs(), QStringLiteral("zip"));
        dlg.setLnkDisguise(true);
        QVERIFY(dlg.lnkDisguise());
        dlg.generatePayload();
        QString raw;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_RAW") && r.path == QStringLiteral("/generate/exe")) {
                raw = QString::fromUtf8(r.rawBody);
            }
        }
        QVERIFY2(raw.contains(QStringLiteral("disguise_as=zip")), qPrintable(raw));
        QVERIFY2(raw.contains(QStringLiteral("lnk_disguise=true")), qPrintable(raw));

        auto* kitFormat = dlg.findChild<QComboBox*>(QStringLiteral("payloadKitFormatCombo"));
        auto* macroUrl = dlg.findChild<QLineEdit*>(QStringLiteral("payloadKitMacroUrlEdit"));
        auto* payloadName = dlg.findChild<QLineEdit*>(QStringLiteral("payloadKitPayloadNameEdit"));
        auto* titleEdit = dlg.findChild<QLineEdit*>(QStringLiteral("payloadKitTitleEdit"));
        auto* exportBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitExportBtn"));
        auto* saveBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitExportSaveBtn"));
        auto* banner = dlg.findChild<QFrame*>(QStringLiteral("payloadErrorBanner"));
        QVERIFY(kitFormat && macroUrl && payloadName && titleEdit && exportBtn && saveBtn && banner);
        auto deliveryPosts = [&transport]() {
            int n = 0;
            for (const auto& r : transport.requests) {
                if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/generate/delivery")) n++;
            }
            return n;
        };
        auto lastDeliveryBody = [&transport]() {
            QJsonObject sent;
            for (const auto& r : transport.requests) {
                if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/generate/delivery")) {
                    sent = r.jsonBody.toObject();
                }
            }
            return sent;
        };

        // Macro formats need a payload URL; without one they refuse locally.
        dlg.setDeliveryFormat(QStringLiteral("docm"));
        QCOMPARE(dlg.deliveryFormat(), QStringLiteral("docm"));
        exportBtn->click();
        QCOMPARE(deliveryPosts(), 0);
        QTRY_VERIFY(!banner->isHidden());

        dlg.setMacroUrl(QStringLiteral("https://example.com/payloads/update.exe"));
        payloadName->setText(QStringLiteral("update.exe"));
        titleEdit->setText(QStringLiteral("Q3 Invoice"));
        exportBtn->click();
        QCOMPARE(deliveryPosts(), 1);
        QJsonObject sentDocm = lastDeliveryBody();
        QCOMPARE(sentDocm.value(QStringLiteral("format")).toString(), QStringLiteral("docm"));
        QCOMPARE(sentDocm.value(QStringLiteral("url")).toString(), QStringLiteral("https://example.com/payloads/update.exe"));
        QCOMPARE(sentDocm.value(QStringLiteral("filename")).toString(), QStringLiteral("update.exe"));
        QCOMPARE(sentDocm.value(QStringLiteral("title")).toString(), QStringLiteral("Q3 Invoice"));
        QVERIFY(!sentDocm.contains(QStringLiteral("data_b64")));
        QCOMPARE(dlg.deliveryOutput(), docmBytes);
        QCOMPARE(dlg.deliveryOutputName(), QStringLiteral("document.docm"));
        QCOMPARE(dlg.deliveryOutputMime(), QStringLiteral("application/vnd.ms-word.document.macroEnabled.12"));
        QTRY_VERIFY(saveBtn->isEnabled());

        installReply(xlsmBytes, QStringLiteral("workbook.xlsm"),
                     QStringLiteral("application/vnd.ms-excel.sheet.macroEnabled.12"));
        dlg.setDeliveryFormat(QStringLiteral("xlsm"));
        QCOMPARE(dlg.deliveryFormat(), QStringLiteral("xlsm"));
        exportBtn->click();
        QCOMPARE(deliveryPosts(), 2);
        QJsonObject sentXlsm = lastDeliveryBody();
        QCOMPARE(sentXlsm.value(QStringLiteral("format")).toString(), QStringLiteral("xlsm"));
        QCOMPARE(sentXlsm.value(QStringLiteral("url")).toString(), QStringLiteral("https://example.com/payloads/update.exe"));
        QCOMPARE(dlg.deliveryOutput(), xlsmBytes);
        QCOMPARE(dlg.deliveryOutputName(), QStringLiteral("workbook.xlsm"));
        QCOMPARE(dlg.deliveryOutputMime(), QStringLiteral("application/vnd.ms-excel.sheet.macroEnabled.12"));
    }

    // A poll response for an older build must not mark a newer submission as
    // ready or enable its download button. Submits build A (in flight), then a
    // build B while A's poll is outstanding; A's late "completed" is ignored.
    void payloadDialogStaleBuildPollIgnored() {
        zshell::core::AppState state;
        zshell::core::Listener l;
        l.id = QStringLiteral("7");
        l.name = QStringLiteral("http-main");
        l.protocol = QStringLiteral("http");
        l.host = QStringLiteral("0.0.0.0");
        l.port = 80;
        state.setListeners({l});

        MockTransport transport;
        transport.routes[QStringLiteral("/api/generate/modules")] = {
            QByteArrayLiteral("{\"modules\":[]}"), 200, {}
        };
        transport.routes[QStringLiteral("/generate/exe")] = {
            QByteArrayLiteral("{\"build_id\":\"b-A\",\"status\":\"building\"}"), 200, {}
        };
        zshell::ui::PayloadDialog dlg(&state, &transport);
        auto* genBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadGenerateBtn"));
        auto* downloadBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadDownloadBtn"));
        QVERIFY(genBtn && downloadBtn);
        QVERIFY(!downloadBtn->isEnabled());

        // Build A: submitted, dialog starts polling b-A.
        genBtn->click();
        QCOMPARE(dlg.lastBuildId(), QStringLiteral("b-A"));
        QVERIFY(!dlg.lastBuildReady());

        // A's poll is in flight (deferred). It asks for /generate/builds/b-A.
        transport.deferGets = true;
        dlg.pollBuildStatus();
        QCOMPARE(transport.deferredGets.size(), 1);
        QCOMPARE(transport.deferredGets.at(0).path, QStringLiteral("/generate/builds/b-A"));

        // Build B is submitted while A's poll is still outstanding.
        transport.routes[QStringLiteral("/generate/exe")] = {
            QByteArrayLiteral("{\"build_id\":\"b-B\",\"status\":\"building\"}"), 200, {}
        };
        genBtn->click();
        QCOMPARE(dlg.lastBuildId(), QStringLiteral("b-B"));
        QVERIFY(!dlg.lastBuildReady());
        QVERIFY(!downloadBtn->isEnabled());

        // A's late poll response says completed. It must be ignored.
        transport.routes[QStringLiteral("/generate/builds/b-A")] = {
            QByteArrayLiteral("{\"build_id\":\"b-A\",\"status\":\"completed\"}"), 200, {}
        };
        transport.deferGets = false;
        transport.flushDeferredGet(0);

        // B is still building: its readiness and button must be untouched.
        QCOMPARE(dlg.lastBuildId(), QStringLiteral("b-B"));
        QVERIFY(!dlg.lastBuildReady());
        QVERIFY(!downloadBtn->isEnabled());
    }

    // Disguise and LNK bundling are Windows-EXE-only server features. Their
    // UI controls are disabled for other targets, and a previously selected
    // value must not leak into a DLL or Linux build request.
    void payloadDialogDisguiseGatedToWindowsExe() {
        zshell::core::AppState state;
        zshell::core::Listener l;
        l.id = QStringLiteral("7");
        l.name = QStringLiteral("http-main");
        l.protocol = QStringLiteral("http");
        l.host = QStringLiteral("0.0.0.0");
        l.port = 80;
        state.setListeners({l});

        MockTransport transport;
        transport.routes[QStringLiteral("/api/generate/modules")] = {
            QByteArrayLiteral("{\"modules\":[]}"), 200, {}
        };
        transport.routes[QStringLiteral("/generate/exe")] = {
            QByteArrayLiteral("{\"build_id\":\"b-1\",\"status\":\"building\"}"), 200, {}
        };
        transport.routes[QStringLiteral("/generate/dll")] = {
            QByteArrayLiteral("{\"build_id\":\"b-2\",\"status\":\"building\"}"), 200, {}
        };
        transport.routes[QStringLiteral("/generate/linux")] = {
            QByteArrayLiteral("{\"build_id\":\"b-3\",\"status\":\"building\"}"), 200, {}
        };
        zshell::ui::PayloadDialog dlg(&state, &transport);
        auto* genBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadGenerateBtn"));
        auto* formatCombo = dlg.findChild<QComboBox*>(QStringLiteral("payloadFormatCombo"));
        auto* osCombo = dlg.findChild<QComboBox*>(QStringLiteral("payloadOsCombo"));
        QVERIFY(genBtn && formatCombo && osCombo);

        // Select a disguise while valid...
        dlg.setDisguise(QStringLiteral("zip"));
        dlg.setLnkDisguise(true);
        genBtn->click();
        QByteArray exeRaw;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_RAW") && r.path == QStringLiteral("/generate/exe")) {
                exeRaw = r.rawBody;
            }
        }
        QVERIFY2(exeRaw.contains("disguise_as=zip"), exeRaw.constData());
        QVERIFY2(exeRaw.contains("lnk_disguise=true"), exeRaw.constData());

        // ...then switch to DLL: the stale selection must not be submitted.
        formatCombo->setCurrentText(QStringLiteral("dll"));
        genBtn->click();
        QByteArray dllRaw;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_RAW") && r.path == QStringLiteral("/generate/dll")) {
                dllRaw = r.rawBody;
            }
        }
        QVERIFY(!dllRaw.isEmpty());
        QVERIFY2(!dllRaw.contains("disguise_as"), dllRaw.constData());
        QVERIFY2(!dllRaw.contains("lnk_disguise"), dllRaw.constData());

        // And Linux: same gating.
        formatCombo->setCurrentText(QStringLiteral("exe"));
        osCombo->setCurrentText(QStringLiteral("linux"));
        genBtn->click();
        QByteArray linuxRaw;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_RAW") && r.path == QStringLiteral("/generate/linux")) {
                linuxRaw = r.rawBody;
            }
        }
        QVERIFY(!linuxRaw.isEmpty());
        QVERIFY2(!linuxRaw.contains("disguise_as"), linuxRaw.constData());
        QVERIFY2(!linuxRaw.contains("lnk_disguise"), linuxRaw.constData());
    }

    void payloadDialogSideloadTab() {
        zshell::core::AppState state;
        MockTransport transport;
        transport.routes[QStringLiteral("/api/generate/modules")] = {
            QByteArrayLiteral("{\"modules\":[]}"), 200, {}
        };
        const QByteArray zipBytes = QByteArrayLiteral("PK\x03\x04-sideload-bundle");
        QJsonObject info;
        info.insert(QStringLiteral("host_arch"), QStringLiteral("amd64"));
        info.insert(QStringLiteral("proxy_arch"), QStringLiteral("amd64"));
        info.insert(QStringLiteral("host_imports"), QJsonArray::fromStringList({QStringLiteral("version.dll"), QStringLiteral("user32.dll")}));
        info.insert(QStringLiteral("suggested_dll"), QStringLiteral("version.dll"));
        info.insert(QStringLiteral("dll_name"), QStringLiteral("version.dll"));
        info.insert(QStringLiteral("host_name"), QStringLiteral("host.exe"));
        info.insert(QStringLiteral("bundle_name"), QStringLiteral("host-sideload.zip"));
        info.insert(QStringLiteral("host_size"), 128);
        info.insert(QStringLiteral("proxy_size"), 64);
        QJsonObject okBody;
        okBody.insert(QStringLiteral("bundle_name"), QStringLiteral("host-sideload.zip"));
        okBody.insert(QStringLiteral("data"), QString::fromLatin1(zipBytes.toBase64()));
        okBody.insert(QStringLiteral("size"), zipBytes.size());
        okBody.insert(QStringLiteral("sideload"), info);
        QJsonObject okEnvelope;
        okEnvelope.insert(QStringLiteral("success"), true);
        okEnvelope.insert(QStringLiteral("data"), okBody);
        transport.routes[QStringLiteral("/api/payloads/sideload")] = {
            QJsonDocument(okEnvelope).toJson(QJsonDocument::Compact), 200, {}
        };

        zshell::ui::PayloadDialog dlg(&state, &transport);
        auto* tabs = dlg.findChild<QTabWidget*>(QStringLiteral("payloadTabs"));
        QVERIFY(tabs != nullptr);
        QCOMPARE(tabs->count(), 4);
        QCOMPARE(tabs->tabText(3), QStringLiteral("白加黑"));
        auto* page = dlg.findChild<QWidget*>(QStringLiteral("payloadSideloadPage"));
        QVERIFY(page != nullptr);
        auto* hostBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadSideloadHostBtn"));
        auto* proxyBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadSideloadProxyBtn"));
        auto* genBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadSideloadGenerateBtn"));
        auto* saveBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadSideloadSaveBtn"));
        auto* dllNameEdit = dlg.findChild<QLineEdit*>(QStringLiteral("payloadSideloadDllNameEdit"));
        auto* status = dlg.findChild<QLabel*>(QStringLiteral("payloadSideloadStatus"));
        QVERIFY(hostBtn && proxyBtn && genBtn && saveBtn && dllNameEdit && status);
        QVERIFY(!saveBtn->isEnabled());
        QVERIFY(dlg.sideloadBundle().isEmpty());

        // Without both halves the dialog refuses locally and posts nothing.
        genBtn->click();
        int posts = 0;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/api/payloads/sideload")) posts++;
        }
        QCOMPARE(posts, 0);

        // Inject the operator-supplied pair, pick an explicit DLL name, and submit.
        const QByteArray hostBytes = QByteArrayLiteral("MZ-signed-host");
        const QByteArray proxyBytes = QByteArrayLiteral("MZ-proxy-dll");
        dlg.setSideloadPair(hostBytes, proxyBytes);
        dllNameEdit->setText(QStringLiteral("version.dll"));
        genBtn->click();
        QJsonObject sent;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/api/payloads/sideload")) {
                sent = r.jsonBody.toObject();
            }
        }
        QCOMPARE(sent.value(QStringLiteral("host_b64")).toString(), QString::fromLatin1(hostBytes.toBase64()));
        QCOMPARE(sent.value(QStringLiteral("proxy_b64")).toString(), QString::fromLatin1(proxyBytes.toBase64()));
        QCOMPARE(sent.value(QStringLiteral("dll_name")).toString(), QStringLiteral("version.dll"));
        QCOMPARE(sent.value(QStringLiteral("host_name")).toString(), QStringLiteral("host.exe"));

        // Response decoded: bundle bytes kept, metadata surfaced, save enabled.
        QCOMPARE(dlg.sideloadBundle(), zipBytes);
        QCOMPARE(dlg.sideloadBundleName(), QStringLiteral("host-sideload.zip"));
        QCOMPARE(dlg.sideloadInfo().value(QStringLiteral("host_arch")).toString(), QStringLiteral("amd64"));
        QCOMPARE(dlg.sideloadInfo().value(QStringLiteral("dll_name")).toString(), QStringLiteral("version.dll"));
        QTRY_VERIFY(saveBtn->isEnabled());
        QVERIFY(status->text().contains(QStringLiteral("host-sideload.zip")));

        // A rejection from the server (e.g. 400 non-matching PE arch) surfaces
        // the error banner and leaves the save button disabled.
        transport.routes[QStringLiteral("/api/payloads/sideload")] = {
            QByteArrayLiteral("{\"error\":\"host is amd64 (0x8664) but proxy DLL is 386 (0x014c); architectures must match\"}"),
            400, QStringLiteral("Bad Request")
        };
        genBtn->click();
        auto* banner = dlg.findChild<QFrame*>(QStringLiteral("payloadErrorBanner"));
        QVERIFY(banner != nullptr);
        QTRY_VERIFY(!banner->isHidden());
        QVERIFY(!saveBtn->isEnabled());
    }

    void screenWallViewTilesBeaconsAndFetchesThumbnails() {
        // Build a real PNG so the wall decodes actual image bytes.
        QImage img(64, 48, QImage::Format_RGB32);
        img.fill(QColor(0x25, 0x63, 0xEB));
        QByteArray pngBytes;
        {
            QBuffer buf(&pngBytes);
            buf.open(QIODevice::WriteOnly);
            img.save(&buf, "PNG");
        }
        QVERIFY(!pngBytes.isEmpty());

        zshell::core::AppState state;
        MockTransport transport;
        QJsonObject okBody;
        okBody.insert(QStringLiteral("image"),
                      QStringLiteral("data:image/png;base64,") + QString::fromLatin1(pngBytes.toBase64()));
        okBody.insert(QStringLiteral("capture_id"), QStringLiteral("shot-1"));
        QJsonObject okEnvelope;
        okEnvelope.insert(QStringLiteral("success"), true);
        okEnvelope.insert(QStringLiteral("data"), okBody);
        transport.routes[QStringLiteral("/agents/b1/screenshot?format=json")] = {
            QJsonDocument(okEnvelope).toJson(QJsonDocument::Compact), 200, {}
        };
        transport.routes[QStringLiteral("/agents/b2/screenshot?format=json")] = {
            QByteArrayLiteral("{\"error\":\"no screenshot available\"}"), 404, QStringLiteral("Not Found")
        };

        zshell::ui::ScreenWallView wall(&state, &transport);
        QCOMPARE(wall.tileCount(), 0);
        QVERIFY(wall.statusText().contains(QStringLiteral("屏幕墙为空")));
        QVERIFY(wall.findChild<QLabel*>(QStringLiteral("screenWallEmptyHint"))->isVisibleTo(&wall));

        zshell::core::Beacon b1;
        b1.id = QStringLiteral("b1");
        b1.hostname = QStringLiteral("WIN-DC01");
        b1.os = QStringLiteral("windows");
        b1.status = QStringLiteral("online");
        zshell::core::Beacon b2;
        b2.id = QStringLiteral("b2");
        b2.hostname = QStringLiteral("LINUX-WEB");
        b2.os = QStringLiteral("linux");
        b2.status = QStringLiteral("online");
        state.setBeacons({b1, b2});

        // One tile per beacon in state order; the tiles are labelled with hostnames.
        QCOMPARE(wall.tileCount(), 2);
        QCOMPARE(wall.wallBeaconIds(), QStringList({QStringLiteral("b1"), QStringLiteral("b2")}));
        auto* cap1 = wall.findChild<QLabel*>(QStringLiteral("screenWallTileCaption_b1"));
        auto* cap2 = wall.findChild<QLabel*>(QStringLiteral("screenWallTileCaption_b2"));
        QVERIFY(cap1 && cap2);
        QCOMPARE(cap1->text(), QStringLiteral("WIN-DC01"));
        QCOMPARE(cap2->text(), QStringLiteral("LINUX-WEB"));

        // b1 has a screenshot: thumbnail decoded from the data URL and shown.
        QTRY_VERIFY(wall.hasThumbnail(QStringLiteral("b1")));
        QVERIFY(!wall.thumbnail(QStringLiteral("b1")).isNull());
        auto* img1 = wall.findChild<QLabel*>(QStringLiteral("screenWallTileImage_b1"));
        QVERIFY(img1 && !img1->pixmap().isNull());
        auto* state1 = wall.findChild<QLabel*>(QStringLiteral("screenWallTileState_b1"));
        QCOMPARE(state1->text(), QStringLiteral("已更新"));
        // b2 answered 404: a placeholder, not a thumbnail and not an error banner.
        QVERIFY(!wall.hasThumbnail(QStringLiteral("b2")));
        auto* img2 = wall.findChild<QLabel*>(QStringLiteral("screenWallTileImage_b2"));
        QTRY_COMPARE(img2->text(), QStringLiteral("暂无截屏"));
        auto* errBanner = wall.findChild<QFrame*>(QStringLiteral("screenWallErrorBanner"));
        QVERIFY(errBanner && errBanner->isHidden());
        QVERIFY(wall.statusText().contains(QStringLiteral("2 个 Beacon")));

        // A live WebSocket `screenshot` broadcast fills b2's tile without another GET.
        int getsBefore = 0;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("GET") && r.path.contains(QStringLiteral("/screenshot"))) getsBefore++;
        }
        QJsonObject wsFrame;
        wsFrame.insert(QStringLiteral("agent_id"), QStringLiteral("b2"));
        wsFrame.insert(QStringLiteral("image"), QStringLiteral("data:image/png;base64,") + QString::fromLatin1(pngBytes.toBase64()));
        state.handleWsFrame(QStringLiteral("screenshot"), wsFrame);
        QTRY_VERIFY(wall.hasThumbnail(QStringLiteral("b2")));
        QCOMPARE(state1->text(), QStringLiteral("已更新"));
        int getsAfter = 0;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("GET") && r.path.contains(QStringLiteral("/screenshot"))) getsAfter++;
        }
        QCOMPARE(getsAfter, getsBefore);

        // Per-tile refresh button re-fetches just that beacon.
        auto* refresh2 = wall.findChild<QToolButton*>(QStringLiteral("screenWallTileRefresh_b2"));
        QVERIFY(refresh2 != nullptr);
        refresh2->click();
        int b2Gets = 0;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("GET") && r.path == QStringLiteral("/agents/b2/screenshot?format=json")) b2Gets++;
        }
        QCOMPARE(b2Gets, 2);

        // Dropping a beacon from state removes its tile.
        state.setBeacons({b1});
        QTRY_COMPARE(wall.tileCount(), 1);
        QCOMPARE(wall.wallBeaconIds(), QStringList({QStringLiteral("b1")}));
        auto* removedCard = wall.findChild<QFrame*>(QStringLiteral("screenWallTile_b2"));
        QVERIFY(removedCard == nullptr || removedCard->isHidden());
        QVERIFY(!wall.hasThumbnail(QStringLiteral("b2")));

        // MainWindow mounts the wall as a first-class destination (12 domains).
        zshell::ui::MainWindow win(&state, &transport);
        win.switchDomain(zshell::ui::WorkDomain::ScreenWall);
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::ScreenWall);
        auto* mounted = win.screenWallView();
        QVERIFY(mounted != nullptr);
        QCOMPARE(mounted->tileCount(), 1);
        auto* stack = win.findChild<QStackedWidget*>(QStringLiteral("domainStack"));
        QVERIFY(stack != nullptr);
        QCOMPARE(stack->count(), 6);
        QCOMPARE(stack->currentWidget(), mounted);
    }

    // The wall's first load uses one aggregate read (GET /api/screens/latest)
    // instead of one GET per beacon, and falls back per-beacon only for what
    // the aggregate did not cover.
    void screenWallViewUsesAggregateFirstLoad() {
        QImage img(64, 48, QImage::Format_RGB32);
        img.fill(QColor(0x25, 0x63, 0xEB));
        QByteArray pngBytes;
        {
            QBuffer buf(&pngBytes);
            buf.open(QIODevice::WriteOnly);
            img.save(&buf, "PNG");
        }
        QVERIFY(!pngBytes.isEmpty());
        const QString dataUrl = QStringLiteral("data:image/png;base64,") + QString::fromLatin1(pngBytes.toBase64());

        zshell::core::Beacon b1;
        b1.id = QStringLiteral("b1");
        b1.hostname = QStringLiteral("WIN-DC01");
        b1.os = QStringLiteral("windows");
        b1.status = QStringLiteral("online");
        zshell::core::Beacon b2;
        b2.id = QStringLiteral("b2");
        b2.hostname = QStringLiteral("LINUX-WEB");
        b2.os = QStringLiteral("linux");
        b2.status = QStringLiteral("online");

        const QString aggregatePath = QStringLiteral("/api/screens/latest?limit=64");
        auto countGets = [](const MockTransport& t, const QString& needle) {
            int n = 0;
            for (const auto& r : t.requests) {
                if (r.method == QStringLiteral("GET") && r.path.contains(needle)) n++;
            }
            return n;
        };

        // 1. Aggregate success: one request covers both tiles; b2's explicit
        // has_image=false shows the placeholder without a per-beacon GET.
        {
            zshell::core::AppState state;
            MockTransport transport;
            QJsonObject s1;
            s1.insert(QStringLiteral("agent_id"), QStringLiteral("b1"));
            s1.insert(QStringLiteral("image"), dataUrl);
            s1.insert(QStringLiteral("has_image"), true);
            QJsonObject s2;
            s2.insert(QStringLiteral("agent_id"), QStringLiteral("b2"));
            s2.insert(QStringLiteral("has_image"), false);
            QJsonObject body;
            body.insert(QStringLiteral("screens"), QJsonArray({s1, s2}));
            body.insert(QStringLiteral("count"), 2);
            QJsonObject env;
            env.insert(QStringLiteral("success"), true);
            env.insert(QStringLiteral("data"), body);
            transport.routes[aggregatePath] = {
                QJsonDocument(env).toJson(QJsonDocument::Compact), 200, {}
            };
            QJsonObject perBeacon;
            perBeacon.insert(QStringLiteral("success"), true);
            perBeacon.insert(QStringLiteral("data"), QJsonObject{{QStringLiteral("image"), dataUrl}});
            transport.routes[QStringLiteral("/agents/b2/screenshot?format=json")] = {
                QJsonDocument(perBeacon).toJson(QJsonDocument::Compact), 200, {}
            };

            zshell::ui::ScreenWallView wall(&state, &transport);
            state.setBeacons({b1, b2});
            QCOMPARE(wall.tileCount(), 2);
            QTRY_VERIFY(wall.hasThumbnail(QStringLiteral("b1")));
            QVERIFY(!wall.thumbnail(QStringLiteral("b1")).isNull());
            QVERIFY(!wall.hasThumbnail(QStringLiteral("b2")));
            auto* img2 = wall.findChild<QLabel*>(QStringLiteral("screenWallTileImage_b2"));
            QVERIFY(img2 != nullptr);
            QTRY_COMPARE(img2->text(), QStringLiteral("暂无截屏"));
            QCOMPARE(countGets(transport, QStringLiteral("/api/screens/latest?limit=64")), 1);
            QCOMPARE(countGets(transport, QStringLiteral("/agents/b1/screenshot")), 0);
            QCOMPARE(countGets(transport, QStringLiteral("/agents/b2/screenshot")), 0);
            auto* banner = wall.findChild<QFrame*>(QStringLiteral("screenWallErrorBanner"));
            QVERIFY(banner && banner->isHidden());

            // Per-tile refresh still uses the existing single-beacon read.
            auto* refresh2 = wall.findChild<QToolButton*>(QStringLiteral("screenWallTileRefresh_b2"));
            QVERIFY(refresh2 != nullptr);
            refresh2->click();
            QCOMPARE(countGets(transport, QStringLiteral("/agents/b2/screenshot")), 1);
            QTRY_VERIFY(wall.hasThumbnail(QStringLiteral("b2")));

            // "刷新全部" re-reads the aggregate once more (not per-beacon).
            auto* refreshAll = wall.findChild<QPushButton*>(QStringLiteral("screenWallRefreshBtn"));
            QVERIFY(refreshAll != nullptr);
            refreshAll->click();
            QCOMPARE(countGets(transport, QStringLiteral("/api/screens/latest?limit=64")), 2);
            QCOMPARE(countGets(transport, QStringLiteral("/agents/b1/screenshot")), 0);

            // Heartbeat / metadata check-ins on known beacons update tile labels
            // in place without triggering another aggregate GET storm.
            state.handleWsFrame(QStringLiteral("beacon_checkin"), QJsonObject{
                {QStringLiteral("id"), QStringLiteral("b1")},
                {QStringLiteral("hostname"), QStringLiteral("WIN-DC01-RENAMED")},
                {QStringLiteral("status"), QStringLiteral("sleep")},
            });
            auto* cap1 = wall.findChild<QLabel*>(QStringLiteral("screenWallTileCaption_b1"));
            auto* meta1 = wall.findChild<QLabel*>(QStringLiteral("screenWallTileMeta_b1"));
            QVERIFY(cap1 && meta1);
            QCOMPARE(cap1->text(), QStringLiteral("WIN-DC01-RENAMED"));
            QCOMPARE(meta1->text(), QStringLiteral("windows · sleep"));
            QCOMPARE(countGets(transport, QStringLiteral("/api/screens/latest?limit=64")), 2);
        }

        // 2. Partial coverage: beacons missing from the aggregate response are
        // fetched with the per-beacon route so the wall never stays blank.
        {
            zshell::core::AppState state;
            MockTransport transport;
            QJsonObject s1;
            s1.insert(QStringLiteral("agent_id"), QStringLiteral("b1"));
            s1.insert(QStringLiteral("image"), dataUrl);
            s1.insert(QStringLiteral("has_image"), true);
            QJsonObject env;
            env.insert(QStringLiteral("success"), true);
            env.insert(QStringLiteral("data"), QJsonObject{{QStringLiteral("screens"), QJsonArray({s1})}});
            transport.routes[aggregatePath] = {QJsonDocument(env).toJson(QJsonDocument::Compact), 200, {}};
            QJsonObject perBeacon;
            perBeacon.insert(QStringLiteral("success"), true);
            perBeacon.insert(QStringLiteral("data"), QJsonObject{{QStringLiteral("image"), dataUrl}});
            transport.routes[QStringLiteral("/agents/b2/screenshot?format=json")] = {
                QJsonDocument(perBeacon).toJson(QJsonDocument::Compact), 200, {}
            };
            zshell::ui::ScreenWallView wall(&state, &transport);
            state.setBeacons({b1, b2});
            QTRY_VERIFY(wall.hasThumbnail(QStringLiteral("b1")));
            QTRY_VERIFY(wall.hasThumbnail(QStringLiteral("b2")));
            QCOMPARE(countGets(transport, QStringLiteral("/api/screens/latest?limit=64")), 1);
            QCOMPARE(countGets(transport, QStringLiteral("/agents/b1/screenshot")), 0);
            QCOMPARE(countGets(transport, QStringLiteral("/agents/b2/screenshot?format=json")), 1);
        }

        // 3. Aggregate unavailable (404/500 from an older server): transparent
        // per-beacon fallback, no error banner when the fallback succeeds.
        {
            zshell::core::AppState state;
            MockTransport transport;
            transport.routes[aggregatePath] = {
                QByteArrayLiteral("{\"success\":false,\"error\":\"not found\"}"), 404, QStringLiteral("Not Found")
            };
            QJsonObject perBeacon;
            perBeacon.insert(QStringLiteral("success"), true);
            perBeacon.insert(QStringLiteral("data"), QJsonObject{{QStringLiteral("image"), dataUrl}});
            const QByteArray perBody = QJsonDocument(perBeacon).toJson(QJsonDocument::Compact);
            transport.routes[QStringLiteral("/agents/b1/screenshot?format=json")] = {perBody, 200, {}};
            transport.routes[QStringLiteral("/agents/b2/screenshot?format=json")] = {perBody, 200, {}};
            zshell::ui::ScreenWallView wall(&state, &transport);
            state.setBeacons({b1, b2});
            QTRY_VERIFY(wall.hasThumbnail(QStringLiteral("b1")));
            QTRY_VERIFY(wall.hasThumbnail(QStringLiteral("b2")));
            QCOMPARE(countGets(transport, QStringLiteral("/api/screens/latest?limit=64")), 1);
            QCOMPARE(countGets(transport, QStringLiteral("/agents/b1/screenshot?format=json")), 1);
            QCOMPARE(countGets(transport, QStringLiteral("/agents/b2/screenshot?format=json")), 1);
            auto* banner = wall.findChild<QFrame*>(QStringLiteral("screenWallErrorBanner"));
            QVERIFY(banner && banner->isHidden());
        }
    }

    void infraQuickBuildSubmitsPollsAndSaves() {
        // No listener -> local refusal, nothing sent.
        {
            zshell::core::AppState emptyState;
            MockTransport transport;
            zshell::ui::InfraPayloadsView view(&emptyState, &transport);
            view.setActiveSection(zshell::ui::InfraPayloadsView::Section::Payloads);
            auto* buildBtn = view.findChild<QPushButton*>(QStringLiteral("infraQuickBuildBtn"));
            auto* banner = view.findChild<QFrame*>(QStringLiteral("infraErrorBanner"));
            QVERIFY(buildBtn && banner);
            buildBtn->click();
            QVERIFY(!banner->isHidden());
            for (const auto& r : transport.requests) {
                QVERIFY(!r.path.startsWith(QStringLiteral("/generate/")));
            }
        }

        zshell::core::AppState state;
        zshell::core::Listener l;
        l.id = QStringLiteral("7");
        l.name = QStringLiteral("http-main");
        l.protocol = QStringLiteral("http");
        l.host = QStringLiteral("0.0.0.0");
        l.port = 80;
        state.setListeners({l});

        MockTransport transport;
        transport.routes[QStringLiteral("/builds?format=json")] = {
            QByteArrayLiteral("{\"Logs\":[]}"), 200, {}
        };
        auto building = QByteArrayLiteral("{\"success\":true,\"data\":{\"build_id\":\"b-77\",\"status\":\"building\"}}");
        transport.routes[QStringLiteral("/generate/exe")] = {building, 200, {}};
        transport.routes[QStringLiteral("/generate/linux")] = {
            QByteArrayLiteral("{\"success\":true,\"build_id\":\"b-88\",\"status\":\"building\"}"), 200, {}
        };
        transport.routes[QStringLiteral("/generate/builds/b-77")] = {
            QByteArrayLiteral("{\"status\":\"completed\"}"), 200, {}
        };

        zshell::ui::InfraPayloadsView view(&state, &transport);
        view.setActiveSection(zshell::ui::InfraPayloadsView::Section::Payloads);
        auto* listenerCombo = view.findChild<QComboBox*>(QStringLiteral("infraQuickListenerCombo"));
        auto* formatCombo = view.findChild<QComboBox*>(QStringLiteral("infraQuickFormatCombo"));
        auto* disguiseCombo = view.findChild<QComboBox*>(QStringLiteral("infraQuickDisguiseCombo"));
        auto* archCombo = view.findChild<QComboBox*>(QStringLiteral("infraQuickArchCombo"));
        auto* filenameEdit = view.findChild<QLineEdit*>(QStringLiteral("infraQuickFilenameEdit"));
        auto* versionEdit = view.findChild<QLineEdit*>(QStringLiteral("infraQuickBuildVersionEdit"));
        auto* buildBtn = view.findChild<QPushButton*>(QStringLiteral("infraQuickBuildBtn"));
        auto* saveBtn = view.findChild<QPushButton*>(QStringLiteral("infraQuickSaveBtn"));
        auto* status = view.findChild<QLabel*>(QStringLiteral("infraQuickStatus"));
        auto* banner = view.findChild<QFrame*>(QStringLiteral("infraErrorBanner"));
        QVERIFY(listenerCombo && formatCombo && disguiseCombo && archCombo && filenameEdit && versionEdit && buildBtn && saveBtn && status && banner);
        QCOMPARE(listenerCombo->count(), 1);
        QCOMPARE(listenerCombo->currentData().toString(), QStringLiteral("7"));
        QCOMPARE(formatCombo->currentText(), QStringLiteral("exe"));
        QCOMPARE(archCombo->currentText(), QStringLiteral("amd64"));
        QVERIFY(!saveBtn->isEnabled());

        auto postsTo = [&transport](const QString& path) {
            QList<RecordedRequest> out;
            for (const auto& r : transport.requests) {
                if (r.method == QLatin1String("POST_RAW") && r.path == path) out.append(r);
            }
            return out;
        };

        // exe build: form fields travel URL-encoded, 202-style body yields build id.
        filenameEdit->setText(QStringLiteral("beacon.exe"));
        versionEdit->setText(QStringLiteral("2026.12.19-a"));
        disguiseCombo->setCurrentIndex(disguiseCombo->findData(QStringLiteral("zip")));
        buildBtn->click();
        const auto exePosts = postsTo(QStringLiteral("/generate/exe"));
        QCOMPARE(exePosts.size(), 1);
        const QString exeForm = QString::fromUtf8(exePosts.first().rawBody);
        QVERIFY(exeForm.contains(QStringLiteral("listener_id=7")));
        QVERIFY(exeForm.contains(QStringLiteral("architecture=amd64")));
        QVERIFY(exeForm.contains(QStringLiteral("payload_type=exe")));
        QVERIFY(exeForm.contains(QStringLiteral("filename=beacon.exe")));
        QVERIFY(exeForm.contains(QStringLiteral("build_version=2026.12.19-a")));
        QVERIFY(exeForm.contains(QStringLiteral("disguise_as=zip")));
        QCOMPARE(view.quickBuildId(), QStringLiteral("b-77"));
        QVERIFY(status->text().contains(QStringLiteral("b-77")));
        QVERIFY(!saveBtn->isEnabled());

        // Poll says completed -> save enabled.
        view.pollQuickBuild();
        QTRY_VERIFY(saveBtn->isEnabled());
        QVERIFY(status->text().contains(QStringLiteral("完成")));

        // Save to an explicit path: GET /generate/builds/<id>/download bytes land on disk.
        // QTemporaryDir defaults to the system temp root, which can be
        // unwritable in constrained CI sandboxes; keep it beside the binary
        // like the settings dir above.
        QTemporaryDir dir(QCoreApplication::applicationDirPath() +
                          QStringLiteral("/quick-build-out-XXXXXX"));
        QVERIFY2(dir.isValid(), qPrintable(dir.errorString()));
        const QString outPath = dir.filePath(QStringLiteral("beacon.exe"));
        const QByteArray artifact = QByteArrayLiteral("MZ-artifact-bytes");
        transport.routes[QStringLiteral("/generate/builds/b-77/download")] = {artifact, 200, {}};
        view.saveQuickBuildTo(outPath);
        QFile out(outPath);
        QVERIFY(out.open(QIODevice::ReadOnly));
        QCOMPARE(out.readAll(), artifact);
        out.close();

        // Failed status surfaces the error banner and leaves saving disabled.
        formatCombo->setCurrentText(QStringLiteral("exe"));
        buildBtn->click();
        QCOMPARE(postsTo(QStringLiteral("/generate/exe")).size(), 2);
        QVERIFY(!saveBtn->isEnabled());
        transport.routes[QStringLiteral("/generate/builds/b-77")] = {
            QByteArrayLiteral("{\"status\":\"failed\",\"error\":\"toolchain missing\"}"), 200, {}
        };
        view.pollQuickBuild();
        QTRY_VERIFY(!banner->isHidden());
        QVERIFY(!saveBtn->isEnabled());

        // Switching to linux posts to /generate/linux without payload_type.
        formatCombo->setCurrentText(QStringLiteral("linux"));
        archCombo->setCurrentText(QStringLiteral("arm64"));
        filenameEdit->clear();
        versionEdit->clear();
        buildBtn->click();
        const auto linuxPosts = postsTo(QStringLiteral("/generate/linux"));
        QCOMPARE(linuxPosts.size(), 1);
        const QString linuxForm = QString::fromUtf8(linuxPosts.first().rawBody);
        QVERIFY(linuxForm.contains(QStringLiteral("listener_id=7")));
        QVERIFY(linuxForm.contains(QStringLiteral("architecture=arm64")));
        QVERIFY(!linuxForm.contains(QStringLiteral("payload_type=")));
        QVERIFY(!linuxForm.contains(QStringLiteral("disguise_as=")));
        QCOMPARE(view.quickBuildId(), QStringLiteral("b-88"));
    }

    // A quick-build poll response for an older build id must not flip the
    // status/save button of a newer submission: the operator can start build B
    // while the poll request for build A is still in flight.
    void infraQuickBuildStalePollIgnored() {
        zshell::core::AppState state;
        zshell::core::Listener l;
        l.id = QStringLiteral("7");
        l.name = QStringLiteral("http-main");
        l.protocol = QStringLiteral("http");
        l.host = QStringLiteral("0.0.0.0");
        l.port = 80;
        state.setListeners({l});

        MockTransport transport;
        transport.routes[QStringLiteral("/builds?format=json")] = {
            QByteArrayLiteral("{\"Logs\":[]}"), 200, {}
        };
        transport.routes[QStringLiteral("/generate/exe")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"build_id\":\"b-A\",\"status\":\"building\"}}"), 200, {}
        };
        zshell::ui::InfraPayloadsView view(&state, &transport);
        view.setActiveSection(zshell::ui::InfraPayloadsView::Section::Payloads);
        auto* buildBtn = view.findChild<QPushButton*>(QStringLiteral("infraQuickBuildBtn"));
        auto* saveBtn = view.findChild<QPushButton*>(QStringLiteral("infraQuickSaveBtn"));
        auto* status = view.findChild<QLabel*>(QStringLiteral("infraQuickStatus"));
        QVERIFY(buildBtn && saveBtn && status);

        // Build A is submitted; the dialog tracks b-A and starts polling.
        buildBtn->click();
        QCOMPARE(view.quickBuildId(), QStringLiteral("b-A"));
        QVERIFY(!saveBtn->isEnabled());

        // A's poll request is in flight (deferred): it queries /generate/builds/b-A.
        transport.deferGets = true;
        view.pollQuickBuild();
        QCOMPARE(transport.deferredGets.size(), 1);
        QCOMPARE(transport.deferredGets.at(0).path, QStringLiteral("/generate/builds/b-A"));

        // Build B is submitted while A's poll is still pending.
        transport.routes[QStringLiteral("/generate/exe")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"build_id\":\"b-B\",\"status\":\"building\"}}"), 200, {}
        };
        buildBtn->click();
        QCOMPARE(view.quickBuildId(), QStringLiteral("b-B"));
        QVERIFY(!saveBtn->isEnabled());
        QVERIFY(!view.quickBuildStatusText().contains(QStringLiteral("b-A")));

        // A's late poll answer reports completed. It belongs to a superseded
        // build and must be ignored for the current submission (b-B).
        transport.routes[QStringLiteral("/generate/builds/b-A")] = {
            QByteArrayLiteral("{\"status\":\"completed\"}"), 200, {}
        };
        transport.deferGets = false;
        transport.flushDeferredGet(0);

        QCOMPARE(view.quickBuildId(), QStringLiteral("b-B"));
        QVERIFY(!saveBtn->isEnabled());
        QVERIFY2(!view.quickBuildStatusText().contains(QStringLiteral("b-A")),
                 qPrintable(view.quickBuildStatusText()));
    }

    void lootBulkDeleteUsesDownloadTransferPrefix() {
        zshell::core::AppState state;
        MockTransport transport;
        transport.routes[QStringLiteral("/loot?format=json")] = {
            QByteArrayLiteral("{\"CompletedTransfers\":[{\"id\":42,\"agent_id\":\"b1\","
                              "\"command\":\"/etc/passwd\",\"result\":\"(10 bytes)\","
                              "\"created_at\":\"2026-12-17T04:00:00Z\"}]}"),
            200,
            {}
        };

        zshell::ui::OpsLootView view(&state, &transport);
        view.refreshLoot();

        // Loot is its own left-rail destination; the former inner tab strip is
        // replaced by a stacked page switched through setActiveSection().
        QVERIFY(view.findChild<QTabWidget*>() == nullptr);
        view.setActiveSection(zshell::ui::OpsLootView::Section::Loot);
        QCOMPARE(view.activeSection(), zshell::ui::OpsLootView::Section::Loot);

        auto* lootPage = view.findChild<QWidget*>(QStringLiteral("opsLootPage"));
        QVERIFY(lootPage != nullptr);
        QVERIFY(lootPage->isVisibleTo(&view));
        auto* lootTable = lootPage->findChild<QTableView*>();
        QVERIFY(lootTable != nullptr);
        QCOMPARE(lootTable->model()->rowCount(), 1);
        lootTable->selectRow(0);

        QPushButton* bulkDelBtn = nullptr;
        for (auto* btn : lootPage->findChildren<QPushButton*>()) {
            if (btn->text().contains(QStringLiteral("批量删除"))) {
                bulkDelBtn = btn;
                break;
            }
        }
        QVERIFY(bulkDelBtn != nullptr);
        bulkDelBtn->click();

        bool sawDelete = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_JSON") && req.path == QLatin1String("/loot/bulk-delete")) {
                const QJsonArray ids = req.jsonBody.toObject().value(QStringLiteral("ids")).toArray();
                QCOMPARE(ids.size(), 1);
                QCOMPARE(ids.at(0).toString(), QStringLiteral("download:transfer:42"));
                sawDelete = true;
            }
        }
        QVERIFY(sawDelete);
    }

    // P5 §7.2 delivery instrumentation: the Loot page hosts the scan panel
    // for recent landing-page opens / payload downloads, plus clipboard
    // actions for the landing link and its QR SVG.
    void opsLootDeliveryEventsAndClipboard() {
        zshell::core::AppState state;
        MockTransport transport;
        // The loot page's own refresh is not the subject; give it a valid
        // (empty) payload so the first refreshLoot() does not raise a banner.
        transport.routes[QStringLiteral("/loot?format=json")] = {
            QByteArrayLiteral("{}"), 200, {}
        };
        transport.routes[QStringLiteral("/api/payloads/events?limit=100")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"events\":["
                              "{\"kind\":\"download\",\"via\":\"panel\",\"payload_id\":\"p2\",\"filename\":\"b.exe\",\"remote_ip\":\"203.0.113.6\",\"user_agent\":\"ua\",\"at\":\"2026-12-19T02:00:00Z\"},"
                              "{\"kind\":\"open\",\"via\":\"payload_host\",\"payload_id\":\"\",\"filename\":\"\",\"remote_ip\":\"203.0.113.5\",\"user_agent\":\"ua\",\"at\":\"2026-12-19T01:59:00Z\"}],"
                              "\"counts\":{\"open\":3,\"download\":1},\"payload_host_running\":true,\"retention_hours\":24,\"max_events\":512}}"),
            200, {}
        };
        const QUrl landing(QStringLiteral("https://example.com/landing?a=1&b=2"));
        // The expected GET key uses the same QUrlQuery::FullyEncoded encoding
        // the widget uses (URL plus format=svg).
        QUrlQuery q;
        q.addQueryItem(QStringLiteral("url"), landing.toString());
        q.addQueryItem(QStringLiteral("format"), QStringLiteral("svg"));
        const QString qrPath = QStringLiteral("/api/payloads/qr?") + q.toString(QUrl::FullyEncoded);
        const QByteArray qrSvg = QByteArrayLiteral("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"8\" height=\"8\"/>");
        transport.routes[qrPath] = {qrSvg, 200, {}};

        zshell::ui::OpsLootView view(&state, &transport);
        view.setActiveSection(zshell::ui::OpsLootView::Section::Loot);
        auto* page = view.findChild<QWidget*>(QStringLiteral("opsLootPage"));
        QVERIFY(page != nullptr);
        auto* card = page->findChild<QFrame*>(QStringLiteral("opsDeliveryCard"));
        QVERIFY(card != nullptr);
        auto* statusLabel = page->findChild<QLabel*>(QStringLiteral("opsDeliveryStatus"));
        QVERIFY(statusLabel != nullptr);
        auto* landingEdit = page->findChild<QLineEdit*>(QStringLiteral("opsDeliveryLandingEdit"));
        QVERIFY(landingEdit != nullptr);
        auto* deliveryTable = page->findChild<QTableView*>(QStringLiteral("opsDeliveryTable"));
        QVERIFY(deliveryTable != nullptr);
        QCOMPARE(view.deliveryEventCount(), 0);
        QCOMPARE(statusLabel->text(), QStringLiteral("尚未刷新投递事件"));

        // Refresh renders the events (newest first) and the counters.
        auto* refreshBtn = page->findChild<QPushButton*>(QStringLiteral("opsDeliveryRefreshBtn"));
        QVERIFY(refreshBtn != nullptr);
        refreshBtn->click();
        QCOMPARE(view.deliveryEventCount(), 2);
        QCOMPARE(deliveryTable->model()->rowCount(), 2);
        QCOMPARE(deliveryTable->model()->index(0, 0).data().toString(), QStringLiteral("载荷下载"));
        QCOMPARE(deliveryTable->model()->index(0, 1).data().toString(), QStringLiteral("面板路由"));
        QCOMPARE(deliveryTable->model()->index(0, 2).data().toString(), QStringLiteral("p2"));
        QCOMPARE(deliveryTable->model()->index(0, 3).data().toString(), QStringLiteral("b.exe"));
        QCOMPARE(deliveryTable->model()->index(1, 0).data().toString(), QStringLiteral("落地页打开"));
        QVERIFY(statusLabel->text().contains(QStringLiteral("3 打开 / 1 下载")));
        QVERIFY(statusLabel->text().contains(QStringLiteral("保留 24 小时")));
        QVERIFY(statusLabel->text().contains(QStringLiteral("运行中")));
        QVERIFY(statusLabel->text().contains(QStringLiteral("2 条")));

        // Invalid landing URLs are refused locally, before any clipboard
        // write, QR request or POST.
        auto* copyLinkBtn = page->findChild<QPushButton*>(QStringLiteral("opsDeliveryCopyLinkBtn"));
        auto* copyQrBtn = page->findChild<QPushButton*>(QStringLiteral("opsDeliveryCopyQrBtn"));
        QVERIFY(copyLinkBtn != nullptr && copyQrBtn != nullptr);
        const int before = transport.requests.size();
        for (const QString& bad : {QStringLiteral(""), QStringLiteral("example.com/x"),
                                   QStringLiteral("javascript:alert(1)"), QStringLiteral("https://"),
                                   QStringLiteral("https://example.com/a b"),
                                   QStringLiteral("https://example.com/") + QString(280, QLatin1Char('a'))}) {
            view.setDeliveryLandingUrl(bad);
            copyLinkBtn->click();
            copyQrBtn->click();
            QVERIFY(view.lastCopiedText().isEmpty());
            QVERIFY(statusLabel->text().contains(QStringLiteral("无效")));
            auto* banner = view.findChild<QFrame*>(QStringLiteral("opsErrorBanner"));
            // The view itself is never shown in this test, so visibility is
            // checked through the explicit hide/show state instead.
            QVERIFY(banner != nullptr && !banner->isHidden());
            auto* bannerLabel = view.findChild<QLabel*>(QStringLiteral("opsErrorLabel"));
            QVERIFY(bannerLabel != nullptr && bannerLabel->text().contains(QStringLiteral("落地页 URL 无效")));
        }
        QCOMPARE(transport.requests.size(), before);

        // A valid URL is copied verbatim, with no request.
        view.setDeliveryLandingUrl(landing.toString());
        copyLinkBtn->click();
        QCOMPARE(view.lastCopiedText(), landing.toString());
        QCOMPARE(transport.requests.size(), before);
        QVERIFY(view.findChild<QFrame*>(QStringLiteral("opsErrorBanner"))->isHidden());
        QVERIFY(statusLabel->text().contains(QStringLiteral("已复制落地页链接")));
        QVERIFY(statusLabel->text().contains(QStringLiteral("字节")));
        if (auto* clip = QGuiApplication::clipboard()) {
            QCOMPARE(clip->text(), landing.toString());
        }

        // Copy QR: GET /api/payloads/qr?url=...&format=svg, then the returned
        // SVG is kept and placed on the clipboard.
        copyQrBtn->click();
        bool sawQrGet = false;
        for (const auto& r : transport.requests.mid(before)) {
            if (r.method == QStringLiteral("GET") && r.path.startsWith(QStringLiteral("/api/payloads/qr?")) &&
                r.path.contains(QStringLiteral("format=svg")) && r.path.contains(QStringLiteral("example.com"))) {
                sawQrGet = true;
            }
        }
        QVERIFY(sawQrGet);
        QCOMPARE(view.lastDeliveryQrSvg(), QString::fromUtf8(qrSvg));
        QCOMPARE(view.lastCopiedText(), QString::fromUtf8(qrSvg));
        if (auto* clip = QGuiApplication::clipboard()) {
            QCOMPARE(clip->text(), QString::fromUtf8(qrSvg));
        }
        QVERIFY(statusLabel->text().contains(QStringLiteral("已复制二维码 SVG")));
        QCOMPARE(transport.requests.size(), before + 1);

        // Server-side refusal of the events scan surfaces as a banner and a
        // status line; the table keeps its previous rows.
        MockTransport failing;
        failing.routes[QStringLiteral("/api/payloads/events?limit=100")] = {
            QByteArrayLiteral("{\"success\":false,\"error\":\"forbidden\"}"), 403, {}
        };
        zshell::ui::OpsLootView denied(&state, &failing);
        denied.setActiveSection(zshell::ui::OpsLootView::Section::Loot);
        denied.refreshDeliveryEvents();
        auto* deniedStatus = denied.findChild<QLabel*>(QStringLiteral("opsDeliveryStatus"));
        QVERIFY(deniedStatus != nullptr);
        QVERIFY(deniedStatus->text().contains(QStringLiteral("加载投递事件失败")));
        QVERIFY(deniedStatus->text().contains(QStringLiteral("403")));
        QVERIFY(!denied.findChild<QFrame*>(QStringLiteral("opsErrorBanner"))->isHidden());
        QCOMPARE(denied.deliveryEventCount(), 0);
    }

    // Stored agent uploads on the Loot page: per-beacon list
    // (GET /agents/:id/uploads), save selected to an explicit path
    // (GET /agents/:id/uploads/:filename), delete (POST /loot/bulk-delete with
    // upload:<agent>:<filename> ids) and error surfacing.
    void opsLootUploadsListSaveDelete() {
        zshell::core::AppState state;
        zshell::core::Beacon b1;
        b1.id = QStringLiteral("b1");
        b1.hostname = QStringLiteral("WIN-DC01");
        zshell::core::Beacon b2;
        b2.id = QStringLiteral("b2");
        b2.hostname = QStringLiteral("LINUX-WEB");
        state.setBeacons({b1, b2});

        MockTransport transport;
        transport.routes[QStringLiteral("/loot?format=json")] = {
            QByteArrayLiteral("{}"), 200, {}
        };
        const QByteArray archive = QByteArrayLiteral("PK\x03\x04telegram-pack-archive-bytes");
        QCOMPARE(archive.size(), 31);
        transport.routes[QStringLiteral("/agents/b1/uploads")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"uploads\":["
                              "{\"filename\":\"telegram_pack_b1_1.zip\",\"size\":31,\"created_at\":\"2026-12-19T03:00:00Z\"},"
                              "{\"filename\":\"browser loot.dat\",\"size\":2048,\"created_at\":\"2026-12-19T02:00:00Z\"}],"
                              "\"total\":2}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/agents/b2/uploads")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"uploads\":[],\"total\":0}}"), 200, {}
        };
        transport.routes[QStringLiteral("/agents/b1/uploads/telegram_pack_b1_1.zip")] = {archive, 200, {}};
        transport.routes[QStringLiteral("/agents/b1/uploads/browser%20loot.dat")] = {
            QByteArrayLiteral("spaced-name"), 200, {}
        };

        zshell::ui::OpsLootView view(&state, &transport);
        view.setActiveSection(zshell::ui::OpsLootView::Section::Loot);
        auto* page = view.findChild<QWidget*>(QStringLiteral("opsLootPage"));
        QVERIFY(page != nullptr);
        auto* card = page->findChild<QFrame*>(QStringLiteral("opsUploadsCard"));
        QVERIFY(card != nullptr);
        auto* combo = card->findChild<QComboBox*>(QStringLiteral("opsUploadsAgentCombo"));
        QVERIFY(combo != nullptr);
        auto* table = card->findChild<QTableView*>(QStringLiteral("opsUploadsTable"));
        QVERIFY(table != nullptr);
        auto* status = card->findChild<QLabel*>(QStringLiteral("opsUploadsStatus"));
        QVERIFY(status != nullptr);
        auto* saveBtn = card->findChild<QPushButton*>(QStringLiteral("opsUploadsSaveBtn"));
        auto* deleteBtn = card->findChild<QPushButton*>(QStringLiteral("opsUploadsDeleteBtn"));
        auto* refreshBtn = card->findChild<QPushButton*>(QStringLiteral("opsUploadsRefreshBtn"));
        QVERIFY(saveBtn && deleteBtn && refreshBtn);
        QCOMPARE(view.uploadCount(), 0);
        QCOMPARE(status->text(), QStringLiteral("尚未加载已回传文件"));

        // refreshLoot() also syncs the beacon picker and loads the selected
        // beacon's uploads; b1 lists two files with sizes and timestamps.
        view.refreshLoot();
        QCOMPARE(combo->count(), 2);
        QCOMPARE(combo->itemData(0).toString(), QStringLiteral("b1"));
        QVERIFY(combo->itemText(0).contains(QStringLiteral("WIN-DC01")));
        QCOMPARE(view.uploadCount(), 2);
        QCOMPARE(table->model()->rowCount(), 2);
        QCOMPARE(table->model()->index(0, 0).data().toString(), QStringLiteral("telegram_pack_b1_1.zip"));
        QCOMPARE(table->model()->index(0, 1).data().toString(), QStringLiteral("31"));
        QCOMPARE(table->model()->index(0, 2).data().toString(), QStringLiteral("2026-12-19T03:00:00Z"));
        QCOMPARE(table->model()->index(1, 0).data().toString(), QStringLiteral("browser loot.dat"));
        QCOMPARE(table->model()->index(1, 1).data().toString(), QStringLiteral("2048"));
        QVERIFY(status->text().contains(QStringLiteral("2 个已回传文件")));
        QVERIFY(status->text().contains(QStringLiteral("2079 字节")));
        QVERIFY(view.findChild<QFrame*>(QStringLiteral("opsErrorBanner"))->isHidden());

        // Nothing selected: save/delete refuse locally without a request.
        const int beforeEmpty = transport.requests.size();
        saveBtn->click();
        deleteBtn->click();
        QVERIFY(view.findChild<QFrame*>(QStringLiteral("opsErrorBanner"))->isHidden() == false);
        QVERIFY(status->text().contains(QStringLiteral("暂无已回传文件")) == false);
        QCOMPARE(transport.requests.size(), beforeEmpty);
        auto* bannerLabel = view.findChild<QLabel*>(QStringLiteral("opsErrorLabel"));
        QVERIFY(bannerLabel != nullptr && bannerLabel->text().contains(QStringLiteral("请先选择")));

        // Saving the first selected row fetches the per-file bytes and writes
        // them verbatim to the explicit path.
        table->selectRow(0);
        QTemporaryDir outDir(m_settingsDir->path() + QStringLiteral("/uploads-out-XXXXXX"));
        QVERIFY(outDir.isValid());
        const QString saved = outDir.filePath(QStringLiteral("saved-pack.zip"));
        view.saveSelectedUploadTo(saved);
        QCOMPARE(view.lastSavedUploadPath(), saved);
        QFile out(saved);
        QVERIFY(out.open(QIODevice::ReadOnly));
        QCOMPARE(out.readAll(), archive);
        out.close();
        QVERIFY(status->text().contains(QStringLiteral("已保存 telegram_pack_b1_1.zip")));
        QVERIFY(status->text().contains(QStringLiteral("31 字节")));
        QVERIFY(view.findChild<QFrame*>(QStringLiteral("opsErrorBanner"))->isHidden());

        // A filename with a space is percent-encoded in the serve path.
        table->selectRow(1);
        const QString savedSpace = outDir.filePath(QStringLiteral("spaced.dat"));
        view.saveSelectedUploadTo(savedSpace);
        QCOMPARE(view.lastSavedUploadPath(), savedSpace);
        QFile out2(savedSpace);
        QVERIFY(out2.open(QIODevice::ReadOnly));
        QCOMPARE(out2.readAll(), QByteArrayLiteral("spaced-name"));
        out2.close();

        // Deleting posts the composite upload:<agent>:<filename> id(s), then
        // reloads the list for the current beacon.
        const int beforeDelete = transport.requests.size();
        table->selectRow(0);
        deleteBtn->click();
        bool sawDelete = false;
        for (const auto& req : transport.requests.mid(beforeDelete)) {
            if (req.method == QLatin1String("POST_JSON") && req.path == QLatin1String("/loot/bulk-delete")) {
                const QJsonArray ids = req.jsonBody.toObject().value(QStringLiteral("ids")).toArray();
                QCOMPARE(ids.size(), 1);
                QCOMPARE(ids.at(0).toString(), QStringLiteral("upload:b1:telegram_pack_b1_1.zip"));
                sawDelete = true;
            }
        }
        QVERIFY(sawDelete);
        int reloads = 0;
        for (const auto& req : transport.requests.mid(beforeDelete)) {
            if (req.method == QLatin1String("GET") && req.path == QStringLiteral("/agents/b1/uploads")) reloads++;
        }
        QCOMPARE(reloads, 1);

        // Switching the beacon picker loads that beacon's list (empty here).
        combo->setCurrentIndex(1);
        QCOMPARE(view.uploadCount(), 0);
        QCOMPARE(table->model()->rowCount(), 0);
        QVERIFY(status->text().contains(QStringLiteral("b2")));
        QVERIFY(status->text().contains(QStringLiteral("暂无已回传文件")));
        bool sawB2Get = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("GET") && req.path == QStringLiteral("/agents/b2/uploads")) sawB2Get = true;
        }
        QVERIFY(sawB2Get);
        // The refresh button re-queries the current beacon without changing it.
        const int beforeRefresh = transport.requests.size();
        refreshBtn->click();
        QCOMPARE(transport.requests.size(), beforeRefresh + 1);
        QCOMPARE(transport.requests.last().path, QStringLiteral("/agents/b2/uploads"));
        QCOMPARE(combo->currentIndex(), 1);

        // No beacons at all: no request, explanatory status.
        zshell::core::AppState emptyState;
        MockTransport emptyTransport;
        emptyTransport.routes[QStringLiteral("/loot?format=json")] = {QByteArrayLiteral("{}"), 200, {}};
        zshell::ui::OpsLootView noBeacons(&emptyState, &emptyTransport);
        noBeacons.refreshLoot();
        QCOMPARE(noBeacons.uploadCount(), 0);
        QVERIFY(noBeacons.uploadsStatusText().contains(QStringLiteral("暂无可用 Beacon")));
        for (const auto& req : emptyTransport.requests) {
            QVERIFY(!req.path.contains(QStringLiteral("/uploads")));
        }
    }

    void opsLootUploadsErrorsSurface() {
        zshell::core::AppState state;
        zshell::core::Beacon b;
        b.id = QStringLiteral("b9");
        b.hostname = QStringLiteral("DENIED-HOST");
        state.setBeacons({b});
        MockTransport transport;
        transport.routes[QStringLiteral("/loot?format=json")] = {QByteArrayLiteral("{}"), 200, {}};
        transport.routes[QStringLiteral("/agents/b9/uploads")] = {
            QByteArrayLiteral("{\"success\":false,\"error\":\"forbidden\"}"), 403, {}
        };
        zshell::ui::OpsLootView view(&state, &transport);
        view.setActiveSection(zshell::ui::OpsLootView::Section::Loot);
        view.refreshLoot();
        QCOMPARE(view.uploadCount(), 0);
        QVERIFY(view.uploadsStatusText().contains(QStringLiteral("加载已回传文件失败")));
        QVERIFY(view.uploadsStatusText().contains(QStringLiteral("403")));
        auto* banner = view.findChild<QFrame*>(QStringLiteral("opsErrorBanner"));
        QVERIFY(banner != nullptr && !banner->isHidden());

        // A malformed list payload is refused without crashing; a failed
        // per-file download on save surfaces the error and writes nothing.
        MockTransport malformed;
        malformed.routes[QStringLiteral("/loot?format=json")] = {QByteArrayLiteral("{}"), 200, {}};
        malformed.routes[QStringLiteral("/agents/b9/uploads")] = {QByteArrayLiteral("not-json"), 200, {}};
        zshell::ui::OpsLootView bad(&state, &malformed);
        bad.setActiveSection(zshell::ui::OpsLootView::Section::Loot);
        bad.refreshLoot();
        QCOMPARE(bad.uploadCount(), 0);
        QVERIFY(bad.uploadsStatusText().contains(QStringLiteral("解析已回传文件响应失败")));

        MockTransport failing;
        failing.routes[QStringLiteral("/loot?format=json")] = {QByteArrayLiteral("{}"), 200, {}};
        failing.routes[QStringLiteral("/agents/b9/uploads")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"uploads\":["
                              "{\"filename\":\"gone.zip\",\"size\":10,\"created_at\":\"2026-12-19T03:00:00Z\"}],\"total\":1}}"),
            200, {}
        };
        failing.routes[QStringLiteral("/agents/b9/uploads/gone.zip")] = {
            QByteArrayLiteral("{\"success\":false,\"error\":\"not found\"}"), 404, {}
        };
        zshell::ui::OpsLootView gone(&state, &failing);
        gone.setActiveSection(zshell::ui::OpsLootView::Section::Loot);
        gone.refreshLoot();
        QCOMPARE(gone.uploadCount(), 1);
        auto* table = gone.findChild<QTableView*>(QStringLiteral("opsUploadsTable"));
        QVERIFY(table != nullptr);
        table->selectRow(0);
        QTemporaryDir outDir(m_settingsDir->path() + QStringLiteral("/uploads-gone-XXXXXX"));
        QVERIFY(outDir.isValid());
        const QString target = outDir.filePath(QStringLiteral("never-written.zip"));
        gone.saveSelectedUploadTo(target);
        QVERIFY(gone.lastSavedUploadPath().isEmpty());
        QVERIFY(!QFile::exists(target));
        QVERIFY(gone.uploadsStatusText().contains(QStringLiteral("保存已回传文件失败")));
        QVERIFY(gone.uploadsStatusText().contains(QStringLiteral("404")));
    }

    // Rollouts tab lifecycle: per-status button gating, pause/resume/cancel/
    // rollback POSTs with post-action refresh, GET detail with assignments and
    // server 409 refusals surfaced verbatim.
    void payloadDialogRolloutActionsAndDetail() {
        zshell::core::AppState state;
        MockTransport transport;
        transport.deferGets = false;
        const QByteArray runningList = QByteArrayLiteral(
            "{\"rollouts\":[{\"id\":9,\"name\":\"canary\",\"status\":\"running\",\"current_wave\":1,"
            "\"max_failure_percent\":10,\"auto_rollback\":true,\"created_at\":\"2026-12-18T10:00:00Z\"},"
            "{\"id\":10,\"name\":\"paused-one\",\"status\":\"paused\",\"current_wave\":2,"
            "\"max_failure_percent\":25,\"auto_rollback\":false,\"created_at\":\"2026-12-18T09:00:00Z\"},"
            "{\"id\":11,\"name\":\"done-one\",\"status\":\"completed\",\"current_wave\":3,"
            "\"max_failure_percent\":10,\"auto_rollback\":false,\"created_at\":\"2026-12-18T08:00:00Z\"}]}");
        transport.routes[QStringLiteral("/api/rollouts")] = {runningList, 200, {}};

        zshell::ui::PayloadDialog dlg(&state, &transport);
        auto* table = dlg.findChild<QTableWidget*>(QStringLiteral("payloadRolloutsTable"));
        auto* assignTable = dlg.findChild<QTableWidget*>(QStringLiteral("payloadRolloutAssignmentsTable"));
        auto* pauseBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadRolloutPauseBtn"));
        auto* resumeBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadRolloutResumeBtn"));
        auto* cancelBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadRolloutCancelBtn"));
        auto* rollbackBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadRolloutRollbackBtn"));
        auto* detailBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadRolloutDetailBtn"));
        QVERIFY(table && assignTable && pauseBtn && resumeBtn && cancelBtn && rollbackBtn && detailBtn);
        QCOMPARE(dlg.rolloutAssignmentCount(), 0);
        // Nothing selected yet: every lifecycle button is disabled.
        QVERIFY(!pauseBtn->isEnabled());
        QVERIFY(!resumeBtn->isEnabled());
        QVERIFY(!cancelBtn->isEnabled());
        QVERIFY(!rollbackBtn->isEnabled());
        QVERIFY(!detailBtn->isEnabled());
        QVERIFY(dlg.selectedRolloutId().isEmpty());

        dlg.refreshRollouts();
        QCOMPARE(table->rowCount(), 3);
        QVERIFY(dlg.rolloutStatusText().contains(QStringLiteral("共 3 个 Rollout")));

        // Selecting a running rollout enables pause/cancel/rollback/detail but not resume.
        dlg.selectRolloutById(QStringLiteral("9"));
        QCOMPARE(dlg.selectedRolloutId(), QStringLiteral("9"));
        QVERIFY(pauseBtn->isEnabled());
        QVERIFY(!resumeBtn->isEnabled());
        QVERIFY(cancelBtn->isEnabled());
        QVERIFY(rollbackBtn->isEnabled());
        QVERIFY(detailBtn->isEnabled());

        // Pause posts to /api/rollouts/9/pause with an empty JSON object, then
        // re-reads the list; the server's new status drives the button gating.
        transport.routes[QStringLiteral("/api/rollouts/9/pause")] = {
            QByteArrayLiteral("{\"rollout\":{\"id\":9,\"status\":\"paused\"}}"), 200, {}
        };
        transport.routes[QStringLiteral("/api/rollouts")] = {
            QByteArrayLiteral("{\"rollouts\":[{\"id\":9,\"name\":\"canary\",\"status\":\"paused\",\"current_wave\":1,"
                              "\"max_failure_percent\":10,\"auto_rollback\":true,\"created_at\":\"2026-12-18T10:00:00Z\"},"
                              "{\"id\":10,\"name\":\"paused-one\",\"status\":\"paused\",\"current_wave\":2,"
                              "\"max_failure_percent\":25,\"auto_rollback\":false,\"created_at\":\"2026-12-18T09:00:00Z\"},"
                              "{\"id\":11,\"name\":\"done-one\",\"status\":\"completed\",\"current_wave\":3,"
                              "\"max_failure_percent\":10,\"auto_rollback\":false,\"created_at\":\"2026-12-18T08:00:00Z\"}]}"),
            200, {}
        };
        pauseBtn->click();
        bool sawPausePost = false;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/api/rollouts/9/pause")) {
                QVERIFY(r.jsonBody.isObject());
                QCOMPARE(r.jsonBody.toObject().size(), 0);
                sawPausePost = true;
            }
        }
        QVERIFY(sawPausePost);
        QCOMPARE(dlg.selectedRolloutId(), QStringLiteral("9"));
        QCOMPARE(table->rowCount(), 3);
        // Post-action refresh kept id 9 selected, now in paused state.
        QVERIFY(resumeBtn->isEnabled());
        QVERIFY(!pauseBtn->isEnabled());
        QVERIFY(cancelBtn->isEnabled());
        QVERIFY(rollbackBtn->isEnabled());
        QVERIFY(dlg.rolloutStatusText().contains(QStringLiteral("已暂停 Rollout 9")));
        QVERIFY(dlg.rolloutStatusText().contains(QStringLiteral("paused")));

        // Resume posts to /api/rollouts/9/resume; row returns to running.
        transport.routes[QStringLiteral("/api/rollouts/9/resume")] = {
            QByteArrayLiteral("{\"rollout\":{\"id\":9,\"status\":\"running\"}}"), 200, {}
        };
        transport.routes[QStringLiteral("/api/rollouts")] = {runningList, 200, {}};
        resumeBtn->click();
        bool sawResumePost = false;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/api/rollouts/9/resume")) sawResumePost = true;
        }
        QVERIFY(sawResumePost);
        QVERIFY(pauseBtn->isEnabled());
        QVERIFY(!resumeBtn->isEnabled());

        // Rollback on a running rollout posts /rollback; server 409 surfaces the
        // error text and re-enables the buttons for a retry.
        transport.routes[QStringLiteral("/api/rollouts/9/rollback")] = {
            QByteArrayLiteral("{\"success\":false,\"error\":\"no rollback release is configured for this rollout\"}"), 409, {}
        };
        rollbackBtn->click();
        bool sawRollbackPost = false;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/api/rollouts/9/rollback")) sawRollbackPost = true;
        }
        QVERIFY(sawRollbackPost);
        QVERIFY(dlg.rolloutStatusText().contains(QStringLiteral("回滚 Rollout 失败")));
        QVERIFY(dlg.rolloutStatusText().contains(QStringLiteral("no rollback release is configured")));
        auto* banner = dlg.findChild<QFrame*>(QStringLiteral("payloadErrorBanner"));
        QVERIFY(banner != nullptr && !banner->isHidden());
        QVERIFY(rollbackBtn->isEnabled());
        QVERIFY(pauseBtn->isEnabled());

        // Cancel posts /cancel and the refreshed row is cancelled: all lifecycle
        // buttons except detail go dark, rollback stays legal (not rolled_back).
        transport.routes[QStringLiteral("/api/rollouts/9/cancel")] = {
            QByteArrayLiteral("{\"rollout\":{\"id\":9,\"status\":\"cancelled\"}}"), 200, {}
        };
        transport.routes[QStringLiteral("/api/rollouts")] = {
            QByteArrayLiteral("{\"rollouts\":[{\"id\":9,\"name\":\"canary\",\"status\":\"cancelled\",\"current_wave\":1,"
                              "\"max_failure_percent\":10,\"auto_rollback\":true,\"created_at\":\"2026-12-18T10:00:00Z\"}]}"),
            200, {}
        };
        cancelBtn->click();
        QVERIFY(dlg.rolloutStatusText().contains(QStringLiteral("已取消 Rollout 9")));
        QVERIFY(!pauseBtn->isEnabled());
        QVERIFY(!resumeBtn->isEnabled());
        QVERIFY(!cancelBtn->isEnabled());
        QVERIFY(rollbackBtn->isEnabled());
        QVERIFY(detailBtn->isEnabled());
        QVERIFY(banner->isHidden());

        // Detail: GET /api/rollouts/9 lists per-wave assignments and a summary.
        transport.routes[QStringLiteral("/api/rollouts/9")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"rollout\":{\"id\":9,\"status\":\"cancelled\"},\"assignments\":["
                              "{\"wave\":1,\"agent_id\":\"b1\",\"status\":\"succeeded\",\"from_version\":\"2.7.1\",\"target_version\":\"2.7.2-r3\",\"detail\":\"reconnected\"},"
                              "{\"wave\":2,\"agent_id\":\"b2\",\"status\":\"failed\",\"from_version\":\"2.7.1\",\"target_version\":\"2.7.2-r3\",\"detail\":\"never confirmed\"},"
                              "{\"wave\":0,\"agent_id\":\"b3\",\"status\":\"skipped\",\"from_version\":\"2.7.2-r3\",\"target_version\":\"2.7.2-r3\",\"detail\":\"already on target version\"}]}}"),
            200, {}
        };
        detailBtn->click();
        QCOMPARE(dlg.rolloutAssignmentCount(), 3);
        QCOMPARE(assignTable->item(0, 0)->text(), QStringLiteral("1"));
        QCOMPARE(assignTable->item(0, 1)->text(), QStringLiteral("b1"));
        QCOMPARE(assignTable->item(0, 2)->text(), QStringLiteral("succeeded"));
        QCOMPARE(assignTable->item(0, 3)->text(), QStringLiteral("2.7.1"));
        QCOMPARE(assignTable->item(0, 4)->text(), QStringLiteral("2.7.2-r3"));
        QCOMPARE(assignTable->item(0, 5)->text(), QStringLiteral("reconnected"));
        QCOMPARE(assignTable->item(1, 2)->text(), QStringLiteral("failed"));
        QCOMPARE(assignTable->item(2, 0)->text(), QStringLiteral("—"));
        QCOMPARE(assignTable->item(2, 2)->text(), QStringLiteral("skipped"));
        auto* detailLabel = dlg.findChild<QLabel*>(QStringLiteral("payloadRolloutAssignmentsLabel"));
        QVERIFY(detailLabel != nullptr);
        QVERIFY(detailLabel->text().contains(QStringLiteral("3 条分配")));
        QVERIFY(detailLabel->text().contains(QStringLiteral("成功 1")));
        QVERIFY(detailLabel->text().contains(QStringLiteral("失败或回滚 1")));
        QVERIFY(detailLabel->text().contains(QStringLiteral("跳过 1")));
        bool sawDetailGet = false;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("GET") && r.path == QStringLiteral("/api/rollouts/9")) sawDetailGet = true;
        }
        QVERIFY(sawDetailGet);

        // A rolled_back row cannot be rolled back again; cancelling it is not legal either.
        MockTransport rbTransport;
        rbTransport.routes[QStringLiteral("/api/rollouts")] = {
            QByteArrayLiteral("{\"rollouts\":[{\"id\":12,\"name\":\"rolled\",\"status\":\"rolled_back\",\"current_wave\":2,"
                              "\"max_failure_percent\":10,\"auto_rollback\":true,\"created_at\":\"2026-12-18T07:00:00Z\"}]}"),
            200, {}
        };
        zshell::ui::PayloadDialog rbDlg(&state, &rbTransport);
        auto* rbTable = rbDlg.findChild<QTableWidget*>(QStringLiteral("payloadRolloutsTable"));
        QVERIFY(rbTable != nullptr);
        rbDlg.refreshRollouts();
        QCOMPARE(rbTable->rowCount(), 1);
        rbDlg.selectRolloutById(QStringLiteral("12"));
        QVERIFY(!rbDlg.findChild<QPushButton*>(QStringLiteral("payloadRolloutRollbackBtn"))->isEnabled());
        QVERIFY(!rbDlg.findChild<QPushButton*>(QStringLiteral("payloadRolloutPauseBtn"))->isEnabled());
        QVERIFY(!rbDlg.findChild<QPushButton*>(QStringLiteral("payloadRolloutResumeBtn"))->isEnabled());
        QVERIFY(!rbDlg.findChild<QPushButton*>(QStringLiteral("payloadRolloutCancelBtn"))->isEnabled());
        QVERIFY(rbDlg.findChild<QPushButton*>(QStringLiteral("payloadRolloutDetailBtn"))->isEnabled());

        // Failed detail load surfaces an error and clears the assignment summary.
        rbTransport.routes[QStringLiteral("/api/rollouts/12")] = {
            QByteArrayLiteral("{\"success\":false,\"error\":\"not found\"}"), 404, {}
        };
        rbDlg.loadRolloutDetail();
        QVERIFY(rbDlg.rolloutStatusText().contains(QStringLiteral("共 1 个 Rollout")));
        auto* rbDetail = rbDlg.findChild<QLabel*>(QStringLiteral("payloadRolloutAssignmentsLabel"));
        QVERIFY(rbDetail != nullptr && rbDetail->text().contains(QStringLiteral("加载 Rollout 分配失败")));
        QVERIFY(rbDetail->text().contains(QStringLiteral("404")));
        QVERIFY(!rbDlg.findChild<QFrame*>(QStringLiteral("payloadErrorBanner"))->isHidden());
    }

    void screenWallIgnoresStaleResponsesAndHandlesMalformedJson() {
        QImage img(32, 24, QImage::Format_RGB32);
        img.fill(QColor(0x10, 0xB9, 0x81));
        QByteArray pngBytes;
        {
            QBuffer buf(&pngBytes);
            buf.open(QIODevice::WriteOnly);
            img.save(&buf, "PNG");
        }
        QJsonObject okBody;
        okBody.insert(QStringLiteral("image"),
                      QStringLiteral("data:image/png;base64,") + QString::fromLatin1(pngBytes.toBase64()));

        zshell::core::AppState state;
        MockTransport transport;
        // Force per-beacon fallback by returning 404 on the aggregate route.
        transport.routes[QStringLiteral("/api/screens/latest?limit=64")] = {
            QByteArrayLiteral("{\"error\":\"not found\"}"), 404, QStringLiteral("Not Found")
        };
        transport.routes[QStringLiteral("/agents/bad-json/screenshot?format=json")] = {
            QByteArrayLiteral("<html>not json</html>"), 200, {}
        };
        transport.routes[QStringLiteral("/agents/stale-b/screenshot?format=json")] = {
            QJsonDocument(okBody).toJson(QJsonDocument::Compact), 200, {}
        };

        zshell::ui::ScreenWallView wall(&state, &transport);
        zshell::core::Beacon badJson;
        badJson.id = QStringLiteral("bad-json");
        badJson.hostname = QStringLiteral("BAD-JSON");
        badJson.os = QStringLiteral("windows");
        badJson.status = QStringLiteral("online");
        state.setBeacons({badJson});

        // Malformed JSON must clear the loading placeholder instead of staying stuck.
        auto* badState = wall.findChild<QLabel*>(QStringLiteral("screenWallTileState_bad-json"));
        QVERIFY(badState != nullptr);
        QCOMPARE(badState->text(), QStringLiteral("解析截屏响应失败"));

        // Now defer GETs so a screenshot response arrives after beacons reset/removal.
        zshell::core::Beacon staleB;
        staleB.id = QStringLiteral("stale-b");
        staleB.hostname = QStringLiteral("STALE-B");
        staleB.os = QStringLiteral("linux");
        staleB.status = QStringLiteral("online");
        transport.deferGets = true;
        state.setBeacons({staleB});
        QCOMPARE(transport.deferredGets.size(), 1); // aggregate request in flight

        // Reset to an empty server before the earlier aggregate completes.
        state.setBeacons({});
        QCOMPARE(wall.tileCount(), 0);
        transport.deferGets = false;
        transport.flushDeferredGet(0);

        // Stale response must be ignored: no leaked thumbnails and no fallback GETs.
        QVERIFY(!wall.hasThumbnail(QStringLiteral("stale-b")));
        QVERIFY(wall.statusText().contains(QStringLiteral("屏幕墙为空")));
    }

    void opsLootIgnoresStaleUploadsAndEncodesBofIds() {
        zshell::core::AppState state;
        zshell::core::Beacon a1;
        a1.id = QStringLiteral("agent-a");
        a1.hostname = QStringLiteral("HOST-A");
        a1.status = QStringLiteral("online");
        zshell::core::Beacon a2;
        a2.id = QStringLiteral("agent-b");
        a2.hostname = QStringLiteral("HOST-B");
        a2.status = QStringLiteral("online");
        state.setBeacons({a1, a2});

        MockTransport transport;
        transport.routes[QStringLiteral("/loot?format=json")] = {
            QByteArrayLiteral("{}"), 200, {}
        };
        transport.routes[QStringLiteral("/agents/agent-a/uploads")] = {
            QByteArrayLiteral("{\"uploads\":[{\"filename\":\"stale-from-a.zip\",\"size\":100}]}"), 200, {}
        };
        transport.routes[QStringLiteral("/agents/agent-b/uploads")] = {
            QByteArrayLiteral("{\"uploads\":[{\"filename\":\"fresh-from-b.zip\",\"size\":200}]}"), 200, {}
        };
        transport.routes[QStringLiteral("/api/bof/list")] = {
            QByteArrayLiteral("{\"bofs\":[{\"id\":\"bof/1 2\",\"name\":\"whoami\",\"arch\":\"x64\",\"description\":\"id\"}]}"), 200, {}
        };
        transport.routes[QStringLiteral("/api/bof/results")] = {
            QByteArrayLiteral("{\"results\":[]}"), 200, {}
        };
        transport.routes[QStringLiteral("/api/bof/bof%2F1%202")] = {
            QByteArrayLiteral("{\"success\":true}"), 200, {}
        };

        zshell::ui::OpsLootView view(&state, &transport);
        view.refreshLoot();
        auto* combo = view.findChild<QComboBox*>(QStringLiteral("opsUploadsAgentCombo"));
        QVERIFY(combo != nullptr);
        QCOMPARE(combo->count(), 2);

        // Defer GET /agents/agent-a/uploads, then switch to agent-b and resolve B first, then A.
        transport.deferGets = true;
        combo->setCurrentIndex(1);
        combo->setCurrentIndex(0);
        const int idxA = transport.deferredGets.size() - 1;
        QCOMPARE(transport.deferredGets.at(idxA).path, QStringLiteral("/agents/agent-a/uploads"));

        combo->setCurrentIndex(1);
        const int idxB = transport.deferredGets.size() - 1;
        QCOMPARE(transport.deferredGets.at(idxB).path, QStringLiteral("/agents/agent-b/uploads"));

        // Deliver B first, then late A: B's listing must remain active.
        transport.flushDeferredGet(idxB);
        QCOMPARE(view.uploadCount(), 1);
        QVERIFY(view.uploadsStatusText().contains(QStringLiteral("agent-b")));

        transport.flushDeferredGet(idxA);
        QCOMPARE(view.uploadCount(), 1);
        QVERIFY(view.uploadsStatusText().contains(QStringLiteral("agent-b")));

        // BOF delete must percent-encode special characters in bofId.
        transport.deferGets = false;
        view.refreshBofs();
        auto* bofTable = view.findChild<QTableView*>(QStringLiteral("opsBofTable"));
        auto* bofDeleteBtn = view.findChild<QPushButton*>(QStringLiteral("opsBofDeleteBtn"));
        QVERIFY(bofTable && bofDeleteBtn);
        QCOMPARE(bofTable->model()->rowCount(), 1);
        bofTable->selectRow(0);
        bofDeleteBtn->click();

        bool sawEncodedDelete = false;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("DELETE") && r.path == QStringLiteral("/api/bof/bof%2F1%202")) {
                sawEncodedDelete = true;
            }
        }
        QVERIFY(sawEncodedDelete);
    }

    void settingsViewIgnoresStaleResponsesAndResetsOnServerSwitch() {
        zshell::core::AppState state;
        MockTransport transport;
        transport.routes[QStringLiteral("/settings")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"current_username\":\"alice\",\"server_address\":\"10.0.0.1:8000\",\"tls_enabled\":true,\"log_level\":\"debug\",\"default_ua\":\"OldUA\"}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/ai")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"ai_config\":{\"enabled\":true,\"provider\":\"openai\",\"model\":\"old-model\",\"endpoint\":\"https://old.local\",\"system_prompt\":\"old-secret-prompt\",\"engagement_notes\":\"old-notes\",\"has_api_key\":true}}}"),
            200, {}
        };

        transport.routes[QStringLiteral("/api/ai/profiles")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":[{\"id\":1,\"name\":\"Old Prof\",\"provider\":\"openai\",\"model\":\"gpt-4o\",\"enabled\":true}]}"),
            200, {}
        };

        zshell::ui::SettingsView view(&state, &transport);
        auto* logLevel = view.findChild<QComboBox*>(QStringLiteral("settingsLogLevelCombo"));
        auto* aiProvider = view.findChild<QComboBox*>(QStringLiteral("settingsAiProviderCombo"));
        auto* profilesTable = view.findChild<QTableWidget*>(QStringLiteral("settingsAiProfilesTable"));
        QVERIFY(logLevel && aiProvider && profilesTable);

        // Start a refresh with deferred responses (simulating slow Server A).
        transport.deferGets = true;
        view.refreshSettings();
        QCOMPARE(transport.deferredGets.size(), 3);

        // Switch server before Server A responds.
        view.resetForServerSwitch();

        // Now deliver Server A's stale /settings, /ai, and /api/ai/profiles responses.
        transport.deferGets = false;
        transport.flushDeferredGet(0);
        transport.flushDeferredGet(1);
        transport.flushDeferredGet(2);

        // Stale Server A values must NOT overwrite the reset form or profiles table.
        QCOMPARE(logLevel->currentText(), QStringLiteral("info"));
        QCOMPARE(aiProvider->currentText(), QStringLiteral("deepseek"));
        QCOMPARE(profilesTable->rowCount(), 0);

        // Saving AI config after reset must NOT leak Server A's system_prompt.
        transport.routes[QStringLiteral("/ai/config")] = {
            QByteArrayLiteral("{\"success\":true}"), 200, {}
        };
        view.saveAiConfig();
        bool sawCleanSave = false;
        for (const auto& r : transport.requests) {
            if (r.method == QStringLiteral("POST_JSON") && r.path == QStringLiteral("/ai/config")) {
                const QJsonObject obj = r.jsonBody.toObject();
                QCOMPARE(obj.value(QStringLiteral("system_prompt")).toString(), QString());
                QCOMPARE(obj.value(QStringLiteral("engagement_notes")).toString(), QString());
                sawCleanSave = true;
            }
        }
        QVERIFY(sawCleanSave);
    }

    void serverSwitchResetsSessionsInfraOpsAiAndScreenWall() {
        zshell::core::AppState state;
        MockTransport transport;

        // 1. SessionsView: pending approval tasks + stale refreshBeacons response dropped on reset.
        transport.routes[QStringLiteral("/api/agents")] = {
            QByteArrayLiteral(R"({"agents":[{"id":"old-agent","hostname":"OLD-HOST","status":"online"}]})"),
            200, {}
        };
        transport.routes[QStringLiteral("/tasks?status=pending_approval&page_size=50")] = {
            QByteArrayLiteral(R"({"tasks":[{"id":77,"type":"kill","command":"exit","status":"pending_approval","created_by":"alice"}]})"),
            200, {}
        };
        zshell::ui::SessionsView sessionsView(&state, &transport);
        QTRY_VERIFY_WITH_TIMEOUT(
            sessionsView.findChild<QPushButton*>(QStringLiteral("pendingApprove_77")) != nullptr, 1500);
        auto* pendingPanel = sessionsView.findChild<QFrame*>(QStringLiteral("sessionsPendingTasksPanel"));
        QVERIFY(pendingPanel && !pendingPanel->isHidden());

        transport.deferGets = true;
        sessionsView.refreshBeacons();
        QCOMPARE(transport.deferredGets.size(), 1);
        sessionsView.resetForServerSwitch();
        QVERIFY(pendingPanel->isHidden());
        QVERIFY(sessionsView.findChild<QPushButton*>(QStringLiteral("sessionsRefreshBtn"))->isEnabled());

        // Deliver Server A's stale /api/agents after switch -> must NOT overwrite AppState.
        transport.deferGets = false;
        transport.flushDeferredGet(0);
        transport.deferredGets.clear();
        QCOMPARE(state.beacons().size(), 0);

        // 2. InfraPayloadsView: clears stale builds and drops in-flight refreshBuilds.
        transport.routes[QStringLiteral("/builds?format=json")] = {
            QByteArrayLiteral("{\"Logs\":[{\"id\":9,\"platform\":\"windows\",\"format\":\"exe\",\"filename\":\"old.exe\",\"status\":\"completed\",\"created_at\":\"2026-01-01\"}]}"),
            200, {}
        };
        zshell::ui::InfraPayloadsView infraView(&state, &transport);
        infraView.refreshBuilds();
        auto* payloadsPage = infraView.findChild<QWidget*>(QStringLiteral("infraPayloadsPage"));
        QVERIFY(payloadsPage != nullptr);
        auto* buildsTable = payloadsPage->findChild<QTableView*>();
        QVERIFY(buildsTable != nullptr);
        QCOMPARE(buildsTable->model()->rowCount(), 1);

        transport.deferGets = true;
        infraView.refreshBuilds();
        QCOMPARE(transport.deferredGets.size(), 1);
        infraView.resetForServerSwitch();
        QCOMPARE(buildsTable->model()->rowCount(), 0);
        transport.deferGets = false;
        transport.flushDeferredGet(0);
        transport.deferredGets.clear();
        QCOMPARE(buildsTable->model()->rowCount(), 0);

        // 3. OpsLootView: clears stale credentials and drops in-flight refreshCredentials.
        transport.routes[QStringLiteral("/credentials?format=json")] = {
            QByteArrayLiteral("{\"VaultEntries\":[{\"id\":1,\"domain\":\"CORP\",\"username\":\"admin\",\"type\":\"cleartext\",\"password\":\"pw\",\"source\":\"dump\",\"confirmed\":true}]}"),
            200, {}
        };
        zshell::ui::OpsLootView opsView(&state, &transport);
        opsView.refreshCredentials();
        auto* credsPage = opsView.findChild<QWidget*>(QStringLiteral("opsCredentialsPage"));
        QVERIFY(credsPage != nullptr);
        auto* credsTable = credsPage->findChild<QTableView*>();
        QVERIFY(credsTable != nullptr);
        QCOMPARE(credsTable->model()->rowCount(), 1);

        transport.deferGets = true;
        opsView.refreshCredentials();
        QCOMPARE(transport.deferredGets.size(), 1);
        opsView.resetForServerSwitch();
        QCOMPARE(credsTable->model()->rowCount(), 0);
        transport.deferGets = false;
        transport.flushDeferredGet(0);
        transport.deferredGets.clear();
        QCOMPARE(credsTable->model()->rowCount(), 0);

        // 4. AiConsoleView: clears stale session list and drops in-flight loadSessions.
        transport.routes[QStringLiteral("/ai/sessions")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"sessions\":[{\"id\":\"sess-old\",\"title\":\"Server A Chat\"}]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/intents?status=pending")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":[]}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/profiles")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":[{\"id\":1,\"name\":\"Old Profile\",\"model\":\"m1\",\"enabled\":true}]}"),
            200, {}
        };
        zshell::ui::AiConsoleView aiView(&state, &transport);
        aiView.loadSessions();
        auto* aiList = aiView.findChild<QListWidget*>(QStringLiteral("aiSessionList"));
        auto* aiProfileCombo = aiView.findChild<QComboBox*>(QStringLiteral("aiProfileCombo"));
        QVERIFY(aiList != nullptr);
        QVERIFY(aiProfileCombo != nullptr);
        QCOMPARE(aiList->count(), 1);
        QCOMPARE(aiProfileCombo->count(), 2);

        transport.deferGets = true;
        aiView.loadSessions();
        QCOMPARE(transport.deferredGets.size(), 3);
        aiView.resetForServerSwitch();
        QCOMPARE(aiList->count(), 0);
        QCOMPARE(aiProfileCombo->count(), 1);
        transport.deferGets = false;
        transport.flushDeferredGet(0);
        transport.flushDeferredGet(1);
        transport.flushDeferredGet(2);
        transport.deferredGets.clear();
        QCOMPARE(aiList->count(), 0);
        QCOMPARE(aiProfileCombo->count(), 1);

        // 5. ScreenWallView: clears cached thumbnail map on resetForServerSwitch.
        zshell::core::Beacon b;
        b.id = QStringLiteral("b-same-id");
        b.hostname = QStringLiteral("HOST-A");
        b.status = QStringLiteral("online");
        state.setBeacons({b});

        QImage img(16, 16, QImage::Format_RGB32);
        img.fill(Qt::red);
        QByteArray png;
        QBuffer buf(&png);
        buf.open(QIODevice::WriteOnly);
        img.save(&buf, "PNG");

        zshell::ui::ScreenWallView wallView(&state, &transport);
        emit state.screenFrameReceived(b.id, png, QString());
        QVERIFY(wallView.hasThumbnail(b.id));

        wallView.resetForServerSwitch();
        QVERIFY(!wallView.hasThumbnail(b.id));
    }

    void payloadDialogRolloutDetailAndExportGuards() {
        zshell::core::AppState state;
        MockTransport transport;
        transport.routes[QStringLiteral("/api/generate/modules")] = {
            QByteArrayLiteral("{\"modules\":[]}"), 200, {}
        };
        transport.routes[QStringLiteral("/api/rollouts")] = {
            QByteArrayLiteral("{\"rollouts\":[{\"id\":\"ro-1\",\"name\":\"Wave1\",\"status\":\"running\",\"current_wave\":1,\"max_failure_percent\":20,\"auto_rollback\":true,\"created_at\":\"2026-01-01\"},{\"id\":\"ro-2\",\"name\":\"Wave2\",\"status\":\"running\",\"current_wave\":1,\"max_failure_percent\":20,\"auto_rollback\":true,\"created_at\":\"2026-01-02\"}]}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/rollouts/ro-1")] = {
            QByteArrayLiteral("{\"assignments\":[{\"wave\":1,\"agent_id\":\"a-old\",\"status\":\"failed\",\"from_version\":\"1\",\"target_version\":\"2\",\"detail\":\"old\"}]}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/rollouts/ro-2")] = {
            QByteArrayLiteral("{\"assignments\":[{\"wave\":1,\"agent_id\":\"a-new-1\",\"status\":\"succeeded\",\"from_version\":\"1\",\"target_version\":\"2\",\"detail\":\"ok\"},{\"wave\":2,\"agent_id\":\"a-new-2\",\"status\":\"pending\",\"from_version\":\"1\",\"target_version\":\"2\",\"detail\":\"wait\"}]}"),
            200, {}
        };

        zshell::ui::PayloadDialog dlg(&state, &transport);
        dlg.refreshRollouts();

        // Out-of-order rollout detail: request ro-1, then switch to ro-2 and finish ro-2 first.
        transport.deferGets = true;
        dlg.selectRolloutById(QStringLiteral("ro-1"));
        dlg.loadRolloutDetail();
        dlg.selectRolloutById(QStringLiteral("ro-2"));
        dlg.loadRolloutDetail();
        QCOMPARE(transport.deferredGets.size(), 2);

        transport.deferGets = false;
        transport.flushDeferredGet(1); // ro-2 arrives first (2 rows)
        QCOMPARE(dlg.rolloutAssignmentCount(), 2);
        transport.flushDeferredGet(0); // stale ro-1 arrives late (1 row) -> must be dropped
        QCOMPARE(dlg.rolloutAssignmentCount(), 2);
        transport.deferredGets.clear();

        // Export button must disable while POST /generate/delivery is in flight and re-enable on completion.
        auto* exportBtn = dlg.findChild<QPushButton*>(QStringLiteral("payloadKitExportBtn"));
        QVERIFY(exportBtn != nullptr);
        QVERIFY(exportBtn->isEnabled());

        const QByteArray lnkOut = QByteArrayLiteral("LNK-BYTES");
        QJsonObject deliveryResp;
        deliveryResp.insert(QStringLiteral("data"), QString::fromLatin1(lnkOut.toBase64()));
        deliveryResp.insert(QStringLiteral("filename"), QStringLiteral("shortcut.lnk"));
        deliveryResp.insert(QStringLiteral("mime"), QStringLiteral("application/octet-stream"));
        transport.routes[QStringLiteral("/generate/delivery")] = {
            QJsonDocument(deliveryResp).toJson(QJsonDocument::Compact), 200, {}
        };
        dlg.setDeliveryFormat(QStringLiteral("lnk"));
        auto* lnkEdit = dlg.findChild<QLineEdit*>(QStringLiteral("payloadKitLnkCommandEdit"));
        QVERIFY(lnkEdit != nullptr);
        lnkEdit->setText(QStringLiteral("cmd.exe /c whoami"));

        transport.deferPosts = true;
        dlg.exportDelivery();
        QVERIFY(!exportBtn->isEnabled());
        QCOMPARE(transport.deferredPosts.size(), 1);
        transport.deferPosts = false;
        transport.flushDeferredPost(0);
        transport.deferredPosts.clear();
        QVERIFY(exportBtn->isEnabled());
        QCOMPARE(dlg.deliveryOutput(), lnkOut);
    }

    void settingsViewResetClearsAllFieldsAndDropsStaleSaveCallbacks() {
        zshell::core::AppState state;
        MockTransport transport;
        transport.routes[QStringLiteral("/settings")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"current_username\":\"alice\",\"server_address\":\"10.0.0.1:8000\",\"tls_enabled\":true,\"log_level\":\"debug\",\"tcp_enabled\":true,\"tcp_addr\":\"0.0.0.0:9999\",\"offline_threshold\":180,\"session_max_age\":72,\"cleanup_retention\":90,\"default_interval\":45,\"default_jitter\":40,\"default_skip_tls\":true,\"default_ua\":\"CustomUA\"}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/ai")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"ai_config\":{\"enabled\":true,\"provider\":\"anthropic\",\"model\":\"claude\",\"endpoint\":\"https://example.invalid\",\"allow_execute\":true,\"has_api_key\":true}}}"),
            200, {}
        };

        zshell::ui::SettingsView view(&state, &transport);
        view.refreshSettings();

        auto* logCombo = view.findChild<QComboBox*>(QStringLiteral("settingsLogLevelCombo"));
        auto* aiProviderCombo = view.findChild<QComboBox*>(QStringLiteral("settingsAiProviderCombo"));
        auto* saveServerBtn = view.findChild<QPushButton*>(QStringLiteral("settingsSaveServerBtn"));
        auto* statusLabel = view.findChild<QLabel*>(QStringLiteral("settingsStatusLabel"));
        QVERIFY(logCombo && aiProviderCombo && saveServerBtn && statusLabel);
        QCOMPARE(logCombo->currentText(), QStringLiteral("debug"));
        QCOMPARE(aiProviderCombo->currentText(), QStringLiteral("anthropic"));

        // Start a server save on Server A, then switch servers while in flight.
        transport.deferPosts = true;
        view.saveServerConfig();
        QVERIFY(!saveServerBtn->isEnabled());
        QCOMPARE(transport.deferredPosts.size(), 1);

        view.resetForServerSwitch();
        QVERIFY(saveServerBtn->isEnabled());
        QCOMPARE(logCombo->currentText(), QStringLiteral("info"));
        QCOMPARE(aiProviderCombo->currentIndex(), 0);
        // Verify spinboxes and checkboxes reset to defaults (no Server A leakage).
        const auto spins = view.findChildren<QSpinBox*>();
        QCOMPARE(spins.size(), 7);
        QCOMPARE(spins.at(0)->value(), 60);
        QCOMPARE(spins.at(1)->value(), 24);
        QCOMPARE(spins.at(2)->value(), 30);
        QCOMPARE(spins.at(3)->value(), 5);
        QCOMPARE(spins.at(4)->value(), 10);
        QCOMPARE(spins.at(5)->value(), 300);
        QCOMPARE(spins.at(6)->value(), 100);
        const auto checks = view.findChildren<QCheckBox*>();
        for (QCheckBox* cb : checks) {
            QVERIFY(!cb->isChecked());
        }

        // Start a new save on Server B while Server A's save is still pending.
        view.saveServerConfig();
        QVERIFY(!saveServerBtn->isEnabled());
        QCOMPARE(transport.deferredPosts.size(), 2);

        // Server A's late callback must NOT unlock Server B's in-flight save button.
        transport.deferPosts = false;
        transport.flushDeferredPost(0);
        QVERIFY(!saveServerBtn->isEnabled());
        QVERIFY(statusLabel->isHidden());

        // Server B's callback completes normally and unlocks the button.
        transport.flushDeferredPost(1);
        transport.deferredPosts.clear();
        QVERIFY(saveServerBtn->isEnabled());
        QVERIFY(!statusLabel->isHidden());
    }

    void beaconManageWorkspaceGuardsOutOfOrderRefreshAndTaskStates() {
        zshell::core::AppState state;
        MockTransport transport;
        zshell::core::Beacon beacon;
        beacon.id = QStringLiteral("b-manage-1");
        beacon.hostname = QStringLiteral("MGR-01");
        beacon.os = QStringLiteral("windows");
        beacon.arch = QStringLiteral("amd64");
        beacon.status = QStringLiteral("online");

        transport.deferGets = true;
        zshell::ui::BeaconManageWorkspace ws(beacon, &state, &transport);
        // Constructor issued initial /config and /token/list (indices 0, 1).
        QCOMPARE(transport.deferredGets.size(), 2);

        // Issue newer /config and /token/list (indices 2, 3).
        ws.loadAgentConfig();
        ws.refreshTokens();
        QCOMPARE(transport.deferredGets.size(), 4);

        auto* sleepSpin = ws.findChild<QSpinBox*>(QStringLiteral("manageSleepSpin"));
        auto* tokenTable = ws.findChild<QTableView*>(QStringLiteral("manageTokenTable"));
        QVERIFY(sleepSpin && tokenTable && tokenTable->model());

        // Newer responses arrive first, older responses arrive late -> older must be dropped.
        transport.flushDeferredGetWith(
            2, QByteArrayLiteral("{\"success\":true,\"data\":{\"effective\":{\"sleep\":15,\"jitter\":20}}}"));
        QCOMPARE(sleepSpin->value(), 15);
        transport.flushDeferredGetWith(
            0, QByteArrayLiteral("{\"success\":true,\"data\":{\"effective\":{\"sleep\":99,\"jitter\":5}}}"));
        QCOMPARE(sleepSpin->value(), 15);

        transport.flushDeferredGetWith(
            3, QByteArrayLiteral("{\"success\":true,\"data\":[{\"id\":1,\"pid\":100,\"process_name\":\"a.exe\",\"username\":\"u1\",\"active\":true},{\"id\":2,\"pid\":200,\"process_name\":\"b.exe\",\"username\":\"u2\",\"active\":false}]}"));
        QCOMPARE(tokenTable->model()->rowCount(), 2);
        transport.flushDeferredGetWith(
            1, QByteArrayLiteral("{\"success\":true,\"data\":[{\"id\":99,\"pid\":9,\"process_name\":\"old.exe\",\"username\":\"old\",\"active\":false}]}"));
        QCOMPARE(tokenTable->model()->rowCount(), 2);

        transport.deferredGets.clear();
        transport.deferGets = false;
        const int reqsBefore = transport.requests.size();

        // Non-terminal token_steal task update must NOT trigger redundant GET /token/list.
        zshell::core::Task runningTask;
        runningTask.id = QStringLiteral("t-tok-1");
        runningTask.beaconId = beacon.id;
        runningTask.type = QStringLiteral("token_steal");
        runningTask.status = QStringLiteral("running");
        emit state.taskUpdated(runningTask);
        QCOMPARE(transport.requests.size(), reqsBefore);

        // Terminal completed token_steal task update DOES refresh tokens.
        runningTask.status = QStringLiteral("completed");
        emit state.taskUpdated(runningTask);
        QCOMPARE(transport.requests.size(), reqsBefore + 1);
        QVERIFY(transport.requests.last().path.endsWith(QStringLiteral("/token/list")));
    }

    void screenWallResetsInFlightTileLoadingOnBeaconsResetAndServerSwitch() {
        QImage img(32, 24, QImage::Format_RGB32);
        img.fill(QColor(0x25, 0x63, 0xEB));
        QByteArray pngBytes;
        {
            QBuffer buf(&pngBytes);
            buf.open(QIODevice::WriteOnly);
            img.save(&buf, "PNG");
        }
        QJsonObject okBody;
        okBody.insert(QStringLiteral("image"),
                      QStringLiteral("data:image/png;base64,") + QString::fromLatin1(pngBytes.toBase64()));
        const QByteArray okPayload = QJsonDocument(okBody).toJson(QJsonDocument::Compact);

        zshell::core::AppState state;
        MockTransport transport;
        // Force per-beacon fallback by returning 404 on the aggregate route.
        transport.routes[QStringLiteral("/api/screens/latest?limit=64")] = {
            QByteArrayLiteral("{\"error\":\"not found\"}"), 404, QStringLiteral("Not Found")
        };
        transport.routes[QStringLiteral("/agents/b1/screenshot?format=json")] = {
            okPayload, 200, {}
        };

        zshell::ui::ScreenWallView wall(&state, &transport);
        zshell::core::Beacon b1;
        b1.id = QStringLiteral("b1");
        b1.hostname = QStringLiteral("HOST-1");
        b1.os = QStringLiteral("windows");
        b1.status = QStringLiteral("online");

        // Keep GETs deferred so the per-tile GET stays in flight (tile.loading == true).
        transport.deferGets = true;
        state.setBeacons({b1});
        QCOMPARE(transport.deferredGets.size(), 1); // aggregate #0
        transport.flushDeferredGet(0);              // 404 -> falls back to per-tile GET #1
        QCOMPARE(transport.deferredGets.size(), 2);
        auto* tileState = wall.findChild<QLabel*>(QStringLiteral("screenWallTileState_b1"));
        auto* tileImg = wall.findChild<QLabel*>(QStringLiteral("screenWallTileImage_b1"));
        QVERIFY(tileState && tileImg);
        QCOMPARE(tileState->text(), QStringLiteral("正在请求截屏"));

        // Re-resetting beacons while GET #1 is in flight bumps m_wallGen;
        // tile.loading MUST be cleared so refreshMissing() starts a new fetch (#2).
        state.setBeacons({b1});
        QCOMPARE(transport.deferredGets.size(), 3);

        // Stale GET #1 completing late must be ignored (no thumbnail applied yet).
        transport.flushDeferredGet(1);
        QVERIFY(!wall.hasThumbnail(QStringLiteral("b1")));

        // Complete the new aggregate (#2 -> 404) and fresh per-tile GET (#3 -> PNG).
        transport.flushDeferredGet(2);
        QCOMPARE(transport.deferredGets.size(), 4);
        transport.flushDeferredGet(3);
        QVERIFY(wall.hasThumbnail(QStringLiteral("b1")));
        QVERIFY(!tileImg->pixmap().isNull());

        // Switching servers when the same beacon ID is still present must clear
        // both cached thumbnails AND the rendered QLabel pixmap.
        wall.resetForServerSwitch();
        QVERIFY(!wall.hasThumbnail(QStringLiteral("b1")));
        QVERIFY(tileImg->pixmap().isNull());
        QCOMPARE(tileState->text(), QStringLiteral("尚未拉取"));
    }

    void infraPayloadsViewGuardsServerSwitchDuringPayloadDialogAndQuickBuild() {
        zshell::core::AppState state;
        zshell::core::Listener l1;
        l1.id = QStringLiteral("1");
        l1.name = QStringLiteral("http-1");
        l1.protocol = QStringLiteral("http");
        l1.port = 8080;
        state.setListeners({l1});

        MockTransport transport;
        transport.routes[QStringLiteral("/api/listeners")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"listeners\":[{\"id\":99,\"name\":\"server-a-only\",\"protocol\":\"https\",\"port\":443}]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/generate/exe")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"build_id\":\"bld-1\",\"status\":\"completed\"}}"),
            200, {}
        };

        zshell::ui::InfraPayloadsView view(&state, &transport);
        view.setActiveSection(zshell::ui::InfraPayloadsView::Section::Payloads);

        // 1. Trigger payload dialog open while /api/listeners is deferred, then switch servers.
        auto* openBtn = view.findChild<QPushButton*>(QStringLiteral("payloadOpenDialogBtn"));
        QVERIFY(openBtn != nullptr);
        transport.deferGets = true;
        openBtn->click();
        QCOMPARE(transport.deferredGets.size(), 1);

        // Switch server before Server A's listener response returns.
        state.resetForServerSwitch();
        view.resetForServerSwitch();
        QVERIFY(state.listeners().isEmpty());

        // Flushing Server A's stale /api/listeners must NOT repopulate state or pop PayloadDialog.
        transport.flushDeferredGet(0);
        QVERIFY(state.listeners().isEmpty());

        // Re-clicking after resetForServerSwitch() must NOT be wedged by stale m_openingPayloadDialog.
        openBtn->click();
        QCOMPARE(transport.deferredGets.size(), 2);
        view.resetForServerSwitch();
        transport.deferGets = false;
        transport.deferredGets.clear();

        // 2. Programmatic duplicate quickBuild() calls while POST /generate/exe is in flight must send only 1 POST.
        state.setListeners({l1});
        auto countRawPosts = [&transport]() {
            int n = 0;
            for (const auto& r : transport.requests) {
                if (r.method == QLatin1String("POST_RAW") && r.path == QLatin1String("/generate/exe")) ++n;
            }
            return n;
        };
        transport.deferPosts = true;
        view.quickBuild();
        view.quickBuild();
        QCOMPARE(countRawPosts(), 1);
        QCOMPARE(transport.deferredPosts.size(), 1);

        // Flush POST response -> completes and unlocks quickBuild.
        transport.deferPosts = false;
        transport.flushDeferredPost(0);
        QCOMPARE(view.quickBuildId(), QStringLiteral("bld-1"));
    }

    void opsLootDropsStaleQrAndOpsecCallbacksAfterServerSwitch() {
        zshell::core::AppState state;
        MockTransport transport;
        transport.routes[QStringLiteral("/api/opsec/check")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"allowed\":false,\"messages\":\"server-a-warning\"}}"),
            200, {}
        };

        zshell::ui::OpsLootView view(&state, &transport);
        view.setActiveSection(zshell::ui::OpsLootView::Section::Loot);
        view.setDeliveryLandingUrl(QStringLiteral("https://server-a.example/drop"));

        // 1. Start QR fetch while GETs are deferred, then switch servers before response arrives.
        transport.deferGets = true;
        view.copyLandingQR();
        QCOMPARE(transport.deferredGets.size(), 1);
        view.resetForServerSwitch();

        // Delivering Server A's stale SVG must NOT populate lastDeliveryQrSvg or status.
        transport.flushDeferredGetWith(0, QByteArrayLiteral("<svg>server-a-qr</svg>"), 200, {});
        QVERIFY(view.lastDeliveryQrSvg().isEmpty());
        QVERIFY(view.deliveryStatusText().isEmpty());
        transport.deferGets = false;
        transport.deferredGets.clear();

        // 2. Start OPSEC check while POSTs are deferred, switch servers, then flush stale Server A reply.
        view.setActiveSection(zshell::ui::OpsLootView::Section::Opsec);
        auto* opsecBtn = static_cast<QPushButton*>(nullptr);
        for (QPushButton* b : view.findChildren<QPushButton*>()) {
            if (b->text().contains(QStringLiteral("执行 OPSEC 预检"))) {
                opsecBtn = b;
                break;
            }
        }
        QVERIFY(opsecBtn != nullptr);
        auto* resLbl = view.findChild<QLabel*>(QStringLiteral("opsecResultLabel"));
        QVERIFY(resLbl != nullptr);

        transport.deferPosts = true;
        opsecBtn->click();
        QCOMPARE(transport.deferredPosts.size(), 1);
        view.resetForServerSwitch();
        QVERIFY(resLbl->text().isEmpty());

        transport.deferPosts = false;
        transport.flushDeferredPost(0);
        // Stale Server A OPSEC verdict must NOT overwrite Server B's clean label.
        QVERIFY(resLbl->text().isEmpty());
    }

    void layoutPolishResponsiveColumnsSplittersAndScrollableDialogs() {
        zshell::core::AppState state;
        MockTransport transport;
        transport.routes[QStringLiteral("/api/generate/modules")] = {
            QByteArrayLiteral("{\"modules\":[]}"), 200, {}
        };
        transport.routes[QStringLiteral("/api/screens/latest?limit=64")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"screens\":[],\"count\":0}}"), 200, {}
        };

        QList<zshell::core::Beacon> beacons;
        for (int i = 1; i <= 4; ++i) {
            zshell::core::Beacon b;
            b.id = QStringLiteral("b%1").arg(i);
            b.hostname = QStringLiteral("HOST-%1").arg(i);
            b.os = QStringLiteral("windows");
            b.status = QStringLiteral("online");
            beacons.append(b);
        }
        state.setBeacons(beacons);

        // 1. ScreenWallView adapts column count to viewport width.
        zshell::ui::ScreenWallView wall(&state, &transport);
        wall.resize(580, 520);
        wall.show();
        QVERIFY(QTest::qWaitForWindowExposed(&wall));
        QCoreApplication::processEvents();
        QCOMPARE(wall.columnCount(), 2);

        wall.resize(1380, 720);
        QCoreApplication::processEvents();
        QTRY_VERIFY(wall.columnCount() >= 4);

        // 2. OpsLootView uses vertical splitter + segmented drawer (without nested QTabWidget).
        zshell::ui::OpsLootView ops(&state, &transport);
        QVERIFY(ops.findChild<QTabWidget*>() == nullptr);
        auto* lootSplitter = ops.findChild<QSplitter*>(QStringLiteral("opsLootSplitter"));
        auto* lootSubStack = ops.findChild<QStackedWidget*>(QStringLiteral("opsLootSubStack"));
        auto* uploadsTabBtn = ops.findChild<QToolButton*>(QStringLiteral("opsLootUploadsTabBtn"));
        auto* deliveryTabBtn = ops.findChild<QToolButton*>(QStringLiteral("opsLootDeliveryTabBtn"));
        QVERIFY(lootSplitter && lootSubStack && uploadsTabBtn && deliveryTabBtn);
        QCOMPARE(lootSplitter->orientation(), Qt::Vertical);
        QCOMPARE(lootSubStack->count(), 2);
        QCOMPARE(lootSubStack->currentIndex(), 0);
        deliveryTabBtn->click();
        QCOMPARE(lootSubStack->currentIndex(), 1);
        uploadsTabBtn->click();
        QCOMPARE(lootSubStack->currentIndex(), 0);

        // 3. AiConsoleView mounts resizable horizontal splitter.
        zshell::ui::AiConsoleView ai(&state, &transport);
        auto* aiSplitter = ai.findChild<QSplitter*>(QStringLiteral("aiBodySplitter"));
        QVERIFY(aiSplitter != nullptr);
        QCOMPARE(aiSplitter->orientation(), Qt::Horizontal);

        // 4. SessionsView & TerminalWorkspace two-row toolbars fit minimum window widths.
        zshell::ui::SessionsView sessions(&state, &transport);
        QVERIFY(sessions.findChild<QFrame*>(QStringLiteral("sessionsToolbarCard")) != nullptr);
        QVERIFY2(sessions.minimumSizeHint().width() <= 900,
                 qPrintable(QStringLiteral("SessionsView min width too large: %1").arg(sessions.minimumSizeHint().width())));

        zshell::ui::TerminalWorkspace term(beacons.first(), &state, &transport);
        QVERIFY(term.findChild<QFrame*>(QStringLiteral("terminalToolbarCard")) != nullptr);
        QVERIFY2(term.minimumSizeHint().width() <= 760,
                 qPrintable(QStringLiteral("TerminalWorkspace min width too large: %1").arg(term.minimumSizeHint().width())));

        // 5. PayloadDialog wraps tall tabs in scroll areas and stays compact vertically.
        zshell::ui::PayloadDialog dlg(&state, &transport);
        QVERIFY(dlg.findChild<QScrollArea*>(QStringLiteral("payloadGenerationScroll")) != nullptr);
        QVERIFY(dlg.findChild<QScrollArea*>(QStringLiteral("payloadDeliveryKitScroll")) != nullptr);
        QVERIFY(dlg.findChild<QScrollArea*>(QStringLiteral("payloadSideloadScroll")) != nullptr);
        QVERIFY(dlg.findChild<QSplitter*>(QStringLiteral("payloadRolloutSplitter")) != nullptr);
        QVERIFY2(dlg.minimumSizeHint().height() <= 600,
                 qPrintable(QStringLiteral("PayloadDialog min height too large: %1").arg(dlg.minimumSizeHint().height())));
        QVERIFY2(dlg.minimumSizeHint().width() <= 760,
                 qPrintable(QStringLiteral("PayloadDialog min width too large: %1").arg(dlg.minimumSizeHint().width())));
    }

    void settingsViewManagesAutopilotAndMultiProfiles() {
        zshell::core::AppState state;
        MockTransport transport;
        transport.routes[QStringLiteral("/settings")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"server_address\":\"127.0.0.1:8000\",\"log_level\":\"info\"}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/ai")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"ai_config\":{"
                              "\"enabled\":true,\"has_api_key\":true,\"provider\":\"deepseek\","
                              "\"model\":\"deepseek-chat\",\"endpoint\":\"https://api.deepseek.com\","
                              "\"allow_execute\":false,\"system_prompt\":\"Initial prompt\","
                              "\"engagement_notes\":\"Initial notes\","
                              "\"auto_summarize_on_connect\":true,\"auto_triage_alerts\":true,"
                              "\"auto_run_cooldown_seconds\":180,\"auto_run_daily_limit\":40}}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/profiles")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":["
                              "{\"id\":3,\"name\":\"DeepSeek R1\",\"provider\":\"deepseek\",\"model\":\"deepseek-reasoner\","
                              "\"endpoint\":\"https://api.deepseek.com/v1\",\"supports_reasoning\":true,\"supports_tools\":true,"
                              "\"enabled\":true,\"is_default\":false,\"last_health_status\":\"healthy\",\"last_health_latency\":95}]}"),
            200, {}
        };
        transport.routes[QStringLiteral("/ai/config")] = {
            QByteArrayLiteral("{\"success\":true}"), 200, {}
        };
        transport.routes[QStringLiteral("/api/ai/profiles/3/test")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"status\":\"healthy\",\"latency_ms\":88,\"error\":\"\"}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/profiles/3")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":3,\"name\":\"DeepSeek R1\",\"provider\":\"deepseek\",\"model\":\"deepseek-reasoner\",\"is_default\":true,\"enabled\":true}}"),
            200, {}
        };

        zshell::ui::SettingsView view(&state, &transport);
        view.refreshSettings();

        auto* promptEdit = view.findChild<QPlainTextEdit*>(QStringLiteral("settingsAiSystemPromptEdit"));
        auto* notesEdit = view.findChild<QPlainTextEdit*>(QStringLiteral("settingsAiNotesEdit"));
        auto* autoSummarize = view.findChild<QCheckBox*>(QStringLiteral("settingsAiAutoSummarizeCheck"));
        auto* autoTriage = view.findChild<QCheckBox*>(QStringLiteral("settingsAiAutoTriageCheck"));
        auto* cooldownSpin = view.findChild<QSpinBox*>(QStringLiteral("settingsAiAutoCooldownSpin"));
        auto* dailyLimitSpin = view.findChild<QSpinBox*>(QStringLiteral("settingsAiAutoDailyLimitSpin"));
        auto* profilesTable = view.findChild<QTableWidget*>(QStringLiteral("settingsAiProfilesTable"));
        auto* testBtn = view.findChild<QPushButton*>(QStringLiteral("settingsAiProfileTestBtn"));
        auto* defaultBtn = view.findChild<QPushButton*>(QStringLiteral("settingsAiProfileDefaultBtn"));
        auto* deleteBtn = view.findChild<QPushButton*>(QStringLiteral("settingsAiProfileDeleteBtn"));
        QVERIFY(promptEdit && notesEdit && autoSummarize && autoTriage && cooldownSpin && dailyLimitSpin);
        QVERIFY(profilesTable && testBtn && defaultBtn && deleteBtn);

        // Zero inline stylesheets across all SettingsView widgets.
        for (QWidget* w : view.findChildren<QWidget*>()) {
            QVERIFY2(w->styleSheet().isEmpty(), qPrintable(QStringLiteral("Inline stylesheet on: ") + w->objectName()));
        }

        // Verify hydration from GET /ai and GET /api/ai/profiles.
        QCOMPARE(promptEdit->toPlainText(), QStringLiteral("Initial prompt"));
        QCOMPARE(notesEdit->toPlainText(), QStringLiteral("Initial notes"));
        QVERIFY(autoSummarize->isChecked());
        QVERIFY(autoTriage->isChecked());
        QCOMPARE(cooldownSpin->value(), 180);
        QCOMPARE(dailyLimitSpin->value(), 40);
        QCOMPARE(profilesTable->rowCount(), 1);
        QCOMPARE(profilesTable->item(0, 0)->text(), QStringLiteral("DeepSeek R1"));

        // Edit prompt/notes/autopilot and save via POST /ai/config.
        promptEdit->setPlainText(QStringLiteral("Updated prompt"));
        notesEdit->setPlainText(QStringLiteral("Updated notes"));
        autoTriage->setChecked(false);
        cooldownSpin->setValue(600);
        dailyLimitSpin->setValue(50);
        transport.requests.clear();
        view.saveAiConfig();
        bool sawAiSave = false;
        for (const auto& r : transport.requests) {
            if (r.method == QLatin1String("POST_JSON") && r.path == QLatin1String("/ai/config")) {
                const QJsonObject body = r.jsonBody.toObject();
                QCOMPARE(body.value(QStringLiteral("system_prompt")).toString(), QStringLiteral("Updated prompt"));
                QCOMPARE(body.value(QStringLiteral("engagement_notes")).toString(), QStringLiteral("Updated notes"));
                QCOMPARE(body.value(QStringLiteral("auto_summarize_on_connect")).toBool(), true);
                QCOMPARE(body.value(QStringLiteral("auto_triage_alerts")).toBool(), false);
                QCOMPARE(body.value(QStringLiteral("auto_run_cooldown_seconds")).toInt(), 600);
                QCOMPARE(body.value(QStringLiteral("auto_run_daily_limit")).toInt(), 50);
                sawAiSave = true;
            }
        }
        QVERIFY(sawAiSave);

        // Select profile row 0 and trigger test, set-default, delete.
        profilesTable->selectRow(0);
        transport.requests.clear();
        testBtn->click();
        bool sawTest = false;
        for (const auto& r : transport.requests) {
            if (r.method == QLatin1String("POST_JSON") && r.path == QLatin1String("/api/ai/profiles/3/test")) {
                sawTest = true;
            }
        }
        QVERIFY(sawTest);
        QVERIFY(profilesTable->item(0, 4)->text().contains(QStringLiteral("88")));

        transport.requests.clear();
        defaultBtn->click();
        bool sawDefaultPut = false;
        for (const auto& r : transport.requests) {
            if (r.method == QLatin1String("PUT_JSON") && r.path == QLatin1String("/api/ai/profiles/3")) {
                QCOMPARE(r.jsonBody.toObject().value(QStringLiteral("is_default")).toBool(), true);
                sawDefaultPut = true;
            }
        }
        QVERIFY(sawDefaultPut);

        transport.requests.clear();
        deleteBtn->click();
        bool sawDelete = false;
        for (const auto& r : transport.requests) {
            if (r.method == QLatin1String("DELETE") && r.path == QLatin1String("/api/ai/profiles/3")) {
                sawDelete = true;
            }
        }
        QVERIFY(sawDelete);
    }

};

QTEST_MAIN(DomainViewsTest)
#include "test_domain_views.moc"
