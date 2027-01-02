#include <QtTest/QtTest>

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QFrame>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSet>
#include <QSettings>
#include <QSignalSpy>
#include <QSpinBox>
#include <QStandardPaths>
#include <QStackedWidget>
#include <QTabWidget>
#include <QTemporaryDir>
#include <QTcpServer>
#include <QTcpSocket>
#include <QUrl>
#include <functional>
#include <memory>

#include "core/app_state.h"
#include "core/models.h"
#include "net/api_client.h"
#include "net/server_launcher.h"
#include "net/sse_parser.h"
#include "net/transport_iface.h"
#include "ui/main_window.h"
#include "ui/theme/light_palette.h"
#include "ui/views/ai_console_view.h"
#include "ui/views/settings_view.h"

namespace {

struct RecordedRequest {
    QString method;
    QString path;
    QJsonValue jsonBody;
};

class MockAiTransport : public zshell::net::TransportIface {
    Q_OBJECT
public:
    explicit MockAiTransport(QObject* parent = nullptr) : TransportIface(parent) {}

    void setBaseUrl(const QUrl& url) override { m_baseUrl = url; }
    QUrl baseUrl() const override { return m_baseUrl; }

    void login(const QString&, const QString&, zshell::net::ApiCallback) override {}

    void get(const QString& path, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("GET"), path, {}});
        if (cb) {
            if (deferGetPaths.contains(path)) {
                deferredGets.append({path, std::move(cb)});
                return;
            }
            if (routes.contains(path)) {
                const auto& r = routes[path];
                cb(r.body, r.status, r.error);
            } else {
                cb(QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {});
            }
        }
    }

    void postJson(const QString& path, const QJsonValue& body, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("POST_JSON"), path, body});
        if (cb) {
            if (deferPostPaths.contains(path)) {
                const auto resp = routes.value(path, RouteResponse{QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {}});
                deferredPosts.append([cb = std::move(cb), resp]() mutable {
                    cb(resp.body, resp.status, resp.error);
                });
                return;
            }
            if (routes.contains(path)) {
                const auto& r = routes[path];
                cb(r.body, r.status, r.error);
            } else {
                cb(QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {});
            }
        }
    }

    void putJson(const QString& path, const QJsonValue& body, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("PUT_JSON"), path, body});
        if (cb) {
            if (routes.contains(path)) {
                const auto& r = routes[path];
                cb(r.body, r.status, r.error);
            } else {
                cb(QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {});
            }
        }
    }

    void deleteReq(const QString& path, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("DELETE"), path, {}});
        if (cb) {
            if (deferDeletePaths.contains(path)) {
                deferredDeletes.append([cb = std::move(cb)]() mutable {
                    cb(QByteArrayLiteral("{\"success\":true}"), 200, {});
                });
                return;
            }
            if (routes.contains(path)) {
                const auto& r = routes[path];
                cb(r.body, r.status, r.error);
            } else {
                cb(QByteArrayLiteral("{\"success\":true}"), 200, {});
            }
        }
    }

    void postRaw(const QString& path, const QByteArray& data, const QString& contentType, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("POST_RAW"), path, QJsonObject{
            {QStringLiteral("content_type"), contentType},
            {QStringLiteral("body"), QString::fromUtf8(data)},
        }});
        if (cb) {
            if (routes.contains(path)) {
                const auto& r = routes[path];
                cb(r.body, r.status, r.error);
            } else {
                cb(QByteArrayLiteral("{\"success\":true,\"data\":[]}"), 201, {});
            }
        }
    }

    QNetworkReply* getStream(const QString& path) override {
        requests.append({QStringLiteral("GET_STREAM"), path, {}});
        return nullptr;
    }

    struct RouteResponse {
        QByteArray body;
        int status = 200;
        QString error;
    };

    struct DeferredGet {
        QString path;
        zshell::net::ApiCallback cb;
    };

    QHash<QString, RouteResponse> routes;
    QSet<QString> deferGetPaths;
    QList<DeferredGet> deferredGets;
    QSet<QString> deferPostPaths;
    QList<std::function<void()>> deferredPosts;
    QSet<QString> deferDeletePaths;
    QList<std::function<void()>> deferredDeletes;
    QList<RecordedRequest> requests;

private:
    QUrl m_baseUrl{QStringLiteral("https://127.0.0.1:8443")};
};

} // namespace

class AiConsoleTest : public QObject {
    Q_OBJECT

private:
    std::unique_ptr<QTemporaryDir> m_settingsDir;

private slots:
    void initTestCase() {
        QStandardPaths::setTestModeEnabled(true);
        m_settingsDir = std::make_unique<QTemporaryDir>(
            QCoreApplication::applicationDirPath() + QStringLiteral("/ai-settings-test-XXXXXX"));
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

    void sseParserHandlesChunkBoundariesAndMultibyteUtf8() {
        zshell::net::SseParser parser;

        // "你好，世界" in UTF-8:
        // 你 = E4 BD A0, 好 = E5 A5 BD, ， = EF BC 8C, 世 = E4 B8 96, 界 = E7 95 8C
        const QByteArray fullStream =
            ": heartbeat comment\r\n"
            "id: 1\r\n"
            "event: text\r\n"
            "data: \xE4\xBD\xA0\xE5\xA5\xBD\r\n"
            "data: \xEF\xBC\x8C\xE4\xB8\x96\xE7\x95\x8C\r\n"
            "\r\n"
            "id: 2\n"
            "event: done\n"
            "data: ok";

        // Split deliberately inside multi-byte UTF-8 sequences and mid-\r\n / mid-data:
        // Find offset inside '你' (E4 BD A0) and inside '世' (E4 B8 96)
        const int posNi = fullStream.indexOf("\xE4\xBD\xA0");
        const int posShi = fullStream.indexOf("\xE4\xB8\x96");
        QVERIFY(posNi > 0);
        QVERIFY(posShi > posNi);

        QList<zshell::net::SseEvent> collected;
        collected.append(parser.feed(fullStream.left(posNi + 1)));                     // ends mid-'你' (1/3)
        collected.append(parser.feed(fullStream.mid(posNi + 1, 1)));                   // mid-'你' (2/3)
        collected.append(parser.feed(fullStream.mid(posNi + 2, (posShi + 2) - (posNi + 2)))); // finishes '你' and splits mid-'世' (2/3)
        collected.append(parser.feed(fullStream.mid(posShi + 2)));                     // remainder (no trailing \n\n on event 2)

        QCOMPARE(collected.size(), 1);
        QCOMPARE(collected.at(0).id, QStringLiteral("1"));
        QCOMPARE(collected.at(0).event, QStringLiteral("text"));
        QCOMPARE(collected.at(0).data, QString::fromUtf8("你好\n，世界"));

        const auto trailing = parser.finish();
        QCOMPARE(trailing.size(), 1);
        QCOMPARE(trailing.at(0).id, QStringLiteral("2"));
        QCOMPARE(trailing.at(0).event, QStringLiteral("done"));
        QCOMPARE(trailing.at(0).data, QStringLiteral("ok"));

        // Ensure reset() clears all state cleanly.
        parser.reset();
        QVERIFY(parser.finish().isEmpty());
    }

    void aiConsoleRendersToolApprovalCardAndEmitsDecision() {
        zshell::core::AppState state;
        MockAiTransport transport;
        zshell::ui::AiConsoleView view(&state, &transport);

        QVERIFY(!view.isToolApprovalVisible());

        QSignalSpy decisionSpy(&view, &zshell::ui::AiConsoleView::toolApprovalDecided);

        const QByteArray payload = QJsonDocument(QJsonObject{
            {QStringLiteral("call_id"), QStringLiteral("intent-001")},
            {QStringLiteral("tool_name"), QStringLiteral("execute_command")},
            {QStringLiteral("risk"), QStringLiteral("write")},
            {QStringLiteral("arguments"), QJsonObject{
                {QStringLiteral("agent_id"), QStringLiteral("b1")},
                {QStringLiteral("command"), QStringLiteral("whoami /priv")},
            }},
        }).toJson(QJsonDocument::Compact);

        view.handleSseEvent({QStringLiteral("tool_approval_required"), QString::fromUtf8(payload), QStringLiteral("10")});
        QVERIFY(view.isToolApprovalVisible());

        auto* argsView = view.findChild<QPlainTextEdit*>(QStringLiteral("aiApprovalArgsView"));
        QVERIFY(argsView != nullptr);
        QVERIFY(argsView->toPlainText().contains(QStringLiteral("whoami /priv")));

        view.approvePendingTool(true);

        QCOMPARE(decisionSpy.count(), 1);
        QCOMPARE(decisionSpy.at(0).at(0).toString(), QStringLiteral("intent-001"));
        QCOMPARE(decisionSpy.at(0).at(1).toBool(), true);
        QVERIFY(!view.isToolApprovalVisible());

        bool sawApprovePost = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_JSON") &&
                req.path == QLatin1String("/api/ai/intents/intent-001/approve")) {
                sawApprovePost = true;
            }
        }
        QVERIFY(sawApprovePost);
    }

    void aiConsoleStreamsAssistantDeltas() {
        zshell::core::AppState state;
        MockAiTransport transport;
        zshell::ui::AiConsoleView view(&state, &transport);

        view.handleSseEvent({QStringLiteral("text"), QStringLiteral("正在分析 "), QStringLiteral("1")});
        view.handleSseEvent({QStringLiteral("text"), QStringLiteral("Beacon 状态。"), QStringLiteral("2")});
        view.handleSseEvent({QStringLiteral("done"), QStringLiteral("ok"), QStringLiteral("3")});

        const QString rendered = view.renderedConversationText();
        QVERIFY(rendered.contains(QStringLiteral("正在分析 Beacon 状态。")));
    }

    void settingsViewLoadsAndSavesConfigAndIsolatesQSettings() {
        zshell::core::AppState state;
        state.setConnectionMeta(QStringLiteral("https://10.0.0.5:8443"), true, 12);

        MockAiTransport transport;
        transport.routes[QStringLiteral("/settings")] = {
            QByteArrayLiteral("{\"server_address\":\"0.0.0.0:8000\",\"server_port\":8000,"
                              "\"log_level\":\"info\",\"tls_enabled\":true,\"tcp_enabled\":false,"
                              "\"tcp_addr\":\"0.0.0.0:4444\",\"offline_threshold\":60,"
                              "\"session_max_age\":24,\"cleanup_retention\":30,"
                              "\"default_interval\":5,\"default_jitter\":10,\"default_skip_tls\":false,"
                              "\"default_ua\":\"Mozilla/5.0\"}"),
            200,
            {}
        };
        transport.routes[QStringLiteral("/ai")] = {
            QByteArrayLiteral("{\"ai_config\":{\"enabled\":true,\"has_api_key\":true,"
                              "\"provider\":\"deepseek\",\"model\":\"deepseek-chat\","
                              "\"endpoint\":\"https://api.deepseek.com\",\"allow_execute\":false}}"),
            200,
            {}
        };

        zshell::ui::SettingsView settingsView(&state, &transport);
        settingsView.refreshSettings();

        auto* dataDirEdit = settingsView.findChild<QLineEdit*>(QStringLiteral("settingsLocalDataDirEdit"));
        QVERIFY(dataDirEdit != nullptr);
        QCOMPARE(dataDirEdit->text(), zshell::net::ServerLauncher::defaultDataDir());

        auto* logLevelCombo = settingsView.findChild<QComboBox*>(QStringLiteral("settingsLogLevelCombo"));
        QVERIFY(logLevelCombo != nullptr);
        QCOMPARE(logLevelCombo->currentText(), QStringLiteral("info"));
        logLevelCombo->setCurrentText(QStringLiteral("debug"));

        auto* saveServerBtn = settingsView.findChild<QPushButton*>(QStringLiteral("settingsSaveServerBtn"));
        QVERIFY(saveServerBtn != nullptr);
        saveServerBtn->click();

        bool sawSaveServer = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_JSON") && req.path == QLatin1String("/settings/server")) {
                QCOMPARE(req.jsonBody.toObject().value(QStringLiteral("log_level")).toString(), QStringLiteral("debug"));
                sawSaveServer = true;
            }
        }
        QVERIFY(sawSaveServer);
    }

    void aiConsoleAndSettingsAreSeparateLeftRailDestinationsWithLazyLoad() {
        zshell::core::AppState state;
        MockAiTransport transport;
        zshell::ui::MainWindow win(&state, &transport);

        // Lazy load: before visiting either destination, neither /ai/sessions
        // nor /settings is requested.
        for (const auto& req : transport.requests) {
            QVERIFY(req.path != QLatin1String("/ai/sessions"));
            QVERIFY(req.path != QLatin1String("/settings"));
        }

        // AI Console is its own left-rail destination and only loads /ai/sessions.
        win.switchDomain(zshell::ui::WorkDomain::AiConsole);
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::AiConsole);
        auto* aiConsole = win.findChild<zshell::ui::AiConsoleView*>();
        QVERIFY(aiConsole != nullptr);
        QVERIFY(win.findChild<zshell::ui::AiConsoleView*>()->isVisibleTo(&win));
        auto* stack = win.findChild<QStackedWidget*>(QStringLiteral("domainStack"));
        QVERIFY(stack != nullptr);
        QCOMPARE(stack->currentWidget(), aiConsole);
        // No combined "AI & Settings" tab container remains.
        QVERIFY(win.findChild<QTabWidget*>(QStringLiteral("aiSettingsTabs")) == nullptr);
        bool sawSessions = false;
        bool sawSettings = false;
        for (const auto& req : transport.requests) {
            if (req.path == QLatin1String("/ai/sessions")) sawSessions = true;
            if (req.path == QLatin1String("/settings")) sawSettings = true;
        }
        QVERIFY(sawSessions);
        QVERIFY(!sawSettings);

        // System Settings is a sibling destination, not a tab inside AI Console.
        transport.requests.clear();
        win.switchDomain(zshell::ui::WorkDomain::Settings);
        QCOMPARE(win.currentDomain(), zshell::ui::WorkDomain::Settings);
        auto* settings = win.findChild<zshell::ui::SettingsView*>();
        QVERIFY(settings != nullptr);
        QCOMPARE(stack->currentWidget(), settings);
        QVERIFY(settings->isVisibleTo(&win));
        QVERIFY(!aiConsole->isVisibleTo(&win));
        sawSettings = false;
        for (const auto& req : transport.requests) {
            if (req.path == QLatin1String("/settings")) sawSettings = true;
        }
        QVERIFY(sawSettings);
        QVERIFY(stack->currentWidget() != aiConsole);

        // Returning to AI Console does not re-issue /ai/sessions again (lazy once).
        transport.requests.clear();
        win.switchDomain(zshell::ui::WorkDomain::AiConsole);
        QCOMPARE(stack->currentWidget(), aiConsole);
        for (const auto& req : transport.requests) {
            QVERIFY(req.path != QLatin1String("/ai/sessions"));
        }
    }

    void aiConsoleRejectsPendingApprovalFromToolEventAndStreamsLiveReplyWithStop() {
        zshell::core::AppState state;
        MockAiTransport transport;
        zshell::ui::AiConsoleView view(&state, &transport);

        QSignalSpy decisionSpy(&view, &zshell::ui::AiConsoleView::toolApprovalDecided);

        // Simulate Go ai_stream.go "tool" event carrying pending_approval result
        const QByteArray toolEv = QJsonDocument(QJsonObject{
            {QStringLiteral("id"), QStringLiteral("call-99")},
            {QStringLiteral("name"), QStringLiteral("execute_command")},
            {QStringLiteral("result"), QJsonObject{
                {QStringLiteral("status"), QStringLiteral("pending_approval")},
                {QStringLiteral("intent_id"), QStringLiteral("intent-reject-99")},
                {QStringLiteral("tool"), QStringLiteral("execute_command")},
                {QStringLiteral("risk"), QStringLiteral("destructive")},
                {QStringLiteral("required_permission"), QStringLiteral("tasks:write")},
                {QStringLiteral("arguments_summary"), QStringLiteral("{\"command\":\"mimikatz\"}")},
            }},
        }).toJson(QJsonDocument::Compact);

        view.handleSseEvent({QStringLiteral("tool"), QString::fromUtf8(toolEv), QStringLiteral("11")});
        QVERIFY(view.isToolApprovalVisible());

        view.approvePendingTool(false);
        QCOMPARE(decisionSpy.count(), 1);
        QCOMPARE(decisionSpy.at(0).at(0).toString(), QStringLiteral("intent-reject-99"));
        QCOMPARE(decisionSpy.at(0).at(1).toBool(), false);
        QVERIFY(!view.isToolApprovalVisible());

        bool sawRejectPost = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_JSON") &&
                req.path == QLatin1String("/api/ai/intents/intent-reject-99/reject")) {
                sawRejectPost = true;
            }
        }
        QVERIFY(sawRejectPost);

        // Live SSE stream via ApiClient + local QTcpServer, then Stop generation
        QTcpServer sseServer;
        QVERIFY(sseServer.listen(QHostAddress::LocalHost, 0));

        QList<QByteArray> seenPaths;
        QPointer<QTcpSocket> openStreamSock;
        connect(&sseServer, &QTcpServer::newConnection, &sseServer, [&]() {
            while (QTcpSocket* sock = sseServer.nextPendingConnection()) {
                auto buf = std::make_shared<QByteArray>();
                connect(sock, &QTcpSocket::readyRead, sock, [sock, buf, &seenPaths, &openStreamSock]() {
                    buf->append(sock->readAll());
                    const int hdrEnd = buf->indexOf("\r\n\r\n");
                    if (hdrEnd < 0) return;
                    const QByteArray head = buf->left(hdrEnd);
                    const QList<QByteArray> firstLine = head.split('\n').first().trimmed().split(' ');
                    if (firstLine.size() < 2) return;
                    const QByteArray method = firstLine.at(0);
                    const QByteArray path = firstLine.at(1);
                    seenPaths.append(method + " " + path);

                    if (method == "POST" && path == "/ai/sessions") {
                        const QByteArray body = R"({"success":true,"data":{"id":7,"title":"Live Test"}})";
                        sock->write("HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: "
                                    + QByteArray::number(body.size()) + "\r\nConnection: close\r\n\r\n" + body);
                        sock->flush();
                        sock->disconnectFromHost();
                    } else if (method == "POST" && path == "/api/ai/runs") {
                        const QByteArray body = R"({"success":true,"data":{"id":"run-live-1","status":"queued"}})";
                        sock->write("HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\nContent-Length: "
                                    + QByteArray::number(body.size()) + "\r\nConnection: close\r\n\r\n" + body);
                        sock->flush();
                        sock->disconnectFromHost();
                    } else if (method == "GET" && path == "/api/ai/runs/run-live-1/events") {
                        openStreamSock = sock;
                        sock->write("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\n\r\n");
                        sock->write("id: 1\nevent: text\ndata: 实时流式片段\n\n");
                        sock->flush();
                    } else if (method == "POST" && path == "/api/ai/runs/run-live-1/cancel") {
                        const QByteArray body = R"({"success":true})";
                        sock->write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                                    + QByteArray::number(body.size()) + "\r\nConnection: close\r\n\r\n" + body);
                        sock->flush();
                        sock->disconnectFromHost();
                    }
                });
            }
        });

        zshell::net::ApiClient liveClient;
        liveClient.setBaseUrl(QUrl(QStringLiteral("http://127.0.0.1:%1").arg(sseServer.serverPort())));
        zshell::ui::AiConsoleView liveView(&state, &liveClient);

        auto* promptEdit = liveView.findChild<QPlainTextEdit*>(QStringLiteral("aiPromptEdit"));
        auto* sendBtn = liveView.findChild<QPushButton*>(QStringLiteral("aiSendBtn"));
        auto* stopBtn = liveView.findChild<QPushButton*>(QStringLiteral("aiStopBtn"));
        QVERIFY(promptEdit && sendBtn && stopBtn);

        promptEdit->setPlainText(QStringLiteral("检查在线主机"));
        sendBtn->click();

        QTRY_VERIFY_WITH_TIMEOUT(liveView.renderedConversationText().contains(QStringLiteral("实时流式片段")), 3000);
        QVERIFY(stopBtn->isEnabled());

        stopBtn->click();
        QVERIFY(!stopBtn->isEnabled());
        QVERIFY(sendBtn->isEnabled());
        QTRY_VERIFY_WITH_TIMEOUT(seenPaths.contains(QByteArray("POST /api/ai/runs/run-live-1/cancel")), 3000);

        if (openStreamSock) {
            openStreamSock->close();
        }
    }

    void settingsViewPreservesSystemPromptAndEngagementNotesOnSaveAiConfig() {
        zshell::core::AppState state;
        MockAiTransport transport;
        transport.routes[QStringLiteral("/settings")] = {
            QByteArrayLiteral("{\"server_address\":\"0.0.0.0:8000\",\"log_level\":\"info\"}"),
            200,
            {}
        };
        transport.routes[QStringLiteral("/ai")] = {
            QByteArrayLiteral("{\"ai_config\":{\"enabled\":true,\"has_api_key\":true,"
                              "\"provider\":\"deepseek\",\"model\":\"deepseek-chat\","
                              "\"endpoint\":\"https://api.deepseek.com\",\"allow_execute\":false,"
                              "\"system_prompt\":\"Custom operator system prompt\","
                              "\"engagement_notes\":\"Scope: 10.10.0.0/16 only\"}}"),
            200,
            {}
        };

        zshell::ui::SettingsView settingsView(&state, &transport);
        settingsView.refreshSettings();

        auto* saveAiBtn = settingsView.findChild<QPushButton*>(QStringLiteral("settingsSaveAiBtn"));
        QVERIFY(saveAiBtn != nullptr);
        saveAiBtn->click();

        bool sawSaveAi = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_JSON") && req.path == QLatin1String("/ai/config")) {
                const QJsonObject body = req.jsonBody.toObject();
                QCOMPARE(body.value(QStringLiteral("system_prompt")).toString(),
                         QStringLiteral("Custom operator system prompt"));
                QCOMPARE(body.value(QStringLiteral("engagement_notes")).toString(),
                         QStringLiteral("Scope: 10.10.0.0/16 only"));
                sawSaveAi = true;
            }
        }
        QVERIFY(sawSaveAi);
    }

    void aiConsoleIgnoresEmptyErrorDuringApprovalClearsOnSessionSwitchAndRollsBackFailedSend() {
        zshell::core::AppState state;
        MockAiTransport transport;
        transport.routes[QStringLiteral("/ai/sessions")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":42,\"title\":\"Session 42\"}}"),
            201,
            {}
        };
        transport.routes[QStringLiteral("/ai/sessions/99/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[]}}"),
            200,
            {}
        };

        zshell::ui::AiConsoleView view(&state, &transport);
        auto* errorBanner = view.findChild<QFrame*>(QStringLiteral("aiErrorBanner"));
        QVERIFY(errorBanner != nullptr);
        QVERIFY(errorBanner->isHidden());

        // 1. Empty "error" SSE event emitted by Go waiting_approval must not show red error banner.
        view.handleSseEvent({QStringLiteral("tool_approval_required"),
                             QStringLiteral("{\"call_id\":\"intent-wait-1\",\"tool_name\":\"execute_command\",\"arguments\":{\"command\":\"whoami\"}}"),
                             QStringLiteral("1")});
        QVERIFY(view.isToolApprovalVisible());
        view.handleSseEvent({QStringLiteral("error"), QString(), QStringLiteral("2")});
        QVERIFY(errorBanner->isHidden());

        // 2. Switching sessions clears the pending approval card and refreshes pending intents.
        transport.requests.clear();
        view.selectSession(QStringLiteral("99"));
        QVERIFY(!view.isToolApprovalVisible());

        bool sawIntentsRefresh = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("GET") &&
                req.path == QLatin1String("/api/ai/intents?status=pending")) {
                sawIntentsRefresh = true;
            }
        }
        QVERIFY(sawIntentsRefresh);

        // Creating a new session also clears any pending approval card.
        view.handleSseEvent({QStringLiteral("tool_approval_required"),
                             QStringLiteral("{\"call_id\":\"intent-wait-2\",\"tool_name\":\"execute_command\",\"arguments\":{\"command\":\"id\"}}"),
                             QStringLiteral("3")});
        QVERIFY(view.isToolApprovalVisible());
        view.createSession(QStringLiteral("Fresh Session"));
        QVERIFY(!view.isToolApprovalVisible());

        // 3. Failed POST /api/ai/runs rolls back the optimistic user message and restores prompt text.
        transport.routes[QStringLiteral("/api/ai/runs")] = {
            QByteArrayLiteral("{\"error\":\"AI is not configured\"}"),
            400,
            {}
        };
        auto* promptEdit = view.findChild<QPlainTextEdit*>(QStringLiteral("aiPromptEdit"));
        auto* sendBtn = view.findChild<QPushButton*>(QStringLiteral("aiSendBtn"));
        QVERIFY(promptEdit && sendBtn);
        promptEdit->setPlainText(QStringLiteral("列出所有在线会话"));
        sendBtn->click();

        QVERIFY(!errorBanner->isHidden());
        QCOMPARE(promptEdit->toPlainText(), QStringLiteral("列出所有在线会话"));
        QVERIFY(!view.renderedConversationText().contains(QStringLiteral("列出所有在线会话")));
    }

    // Regression: switching sessions or stopping while POST /ai/sessions or
    // POST /api/ai/runs is in flight must not let the stale callback hijack
    // the active session or start an unrelated run. Also verifies intent callId
    // percent-encoding on approval paths.
    void aiConsoleIgnoresStaleSessionCreateAndEncodesIntentIds() {
        zshell::core::AppState state;
        MockAiTransport transport;
        transport.routes[QStringLiteral("/ai/sessions")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":77,\"title\":\"Stale Session\"}}"),
            201,
            {}
        };
        transport.routes[QStringLiteral("/ai/sessions/88/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[{\"id\":\"m1\",\"role\":\"assistant\",\"content\":\"Session 88 content\"}]}}"),
            200,
            {}
        };
        transport.deferPostPaths.insert(QStringLiteral("/ai/sessions"));

        zshell::ui::AiConsoleView view(&state, &transport);
        auto* promptEdit = view.findChild<QPlainTextEdit*>(QStringLiteral("aiPromptEdit"));
        auto* sendBtn = view.findChild<QPushButton*>(QStringLiteral("aiSendBtn"));
        QVERIFY(promptEdit && sendBtn);

        // Send prompt with no active session -> defers POST /ai/sessions.
        promptEdit->setPlainText(QStringLiteral("old session prompt"));
        sendBtn->click();
        QCOMPARE(transport.deferredPosts.size(), 1);

        // Before POST /ai/sessions responds, operator switches to session 88.
        view.selectSession(QStringLiteral("88"));
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("Session 88 content")));

        // Now the stale POST /ai/sessions returns. It must be ignored and must
        // NOT issue /api/ai/runs or clobber session 88.
        transport.requests.clear();
        transport.deferredPosts.takeFirst()();
        for (const auto& req : transport.requests) {
            QVERIFY(req.path != QLatin1String("/api/ai/runs"));
        }
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("Session 88 content")));

        // Verify callId with special URL characters is percent-encoded.
        transport.requests.clear();
        view.handleSseEvent({QStringLiteral("tool_approval_required"),
                             QStringLiteral("{\"call_id\":\"id/with space\",\"tool_name\":\"run_cmd\",\"arguments\":{}}"),
                             QStringLiteral("5")});
        QVERIFY(view.isToolApprovalVisible());
        view.approvePendingTool(true);
        bool sawEncodedApprove = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_JSON") &&
                req.path == QLatin1String("/api/ai/intents/id%2Fwith%20space/approve")) {
                sawEncodedApprove = true;
            }
        }
        QVERIFY(sawEncodedApprove);
    }

    void aiConsoleGuardsDeleteSessionApprovalSwitchAndOutOfOrderList() {
        zshell::core::AppState state;
        MockAiTransport transport;
        transport.routes[QStringLiteral("/ai/sessions")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"sessions\":[{\"id\":\"1\",\"title\":\"Session One\"}]}}"),
            200,
            {}
        };
        transport.routes[QStringLiteral("/ai/sessions/1/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[]}}"),
            200,
            {}
        };
        transport.routes[QStringLiteral("/ai/sessions/2/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[]}}"),
            200,
            {}
        };

        zshell::ui::AiConsoleView view(&state, &transport);
        auto* list = view.findChild<QListWidget*>(QStringLiteral("aiSessionList"));
        QVERIFY(list != nullptr);

        // 1. Cross-server deleteSession isolation: deleting session "1" on Server A
        //    must not delete Server B's session "1" when the stale callback arrives.
        view.loadSessions();
        QCOMPARE(list->count(), 1);
        transport.deferDeletePaths.insert(QStringLiteral("/ai/sessions/1"));
        view.deleteSession(QStringLiteral("1"));
        QCOMPARE(transport.deferredDeletes.size(), 1);

        view.resetForServerSwitch();
        view.loadSessions();
        QCOMPARE(list->count(), 1);

        transport.deferredDeletes.takeFirst()();
        QCOMPARE(list->count(), 1);

        // 2. Out-of-order loadSessions responses on the same server drop older list.
        transport.deferGetPaths.insert(QStringLiteral("/ai/sessions"));
        view.loadSessions();
        view.loadSessions();
        QCOMPARE(transport.deferredGets.size(), 2);

        // Newer response (2 sessions) arrives first, older response (1 session) arrives late.
        transport.deferredGets.at(1).cb(
            QByteArrayLiteral("{\"success\":true,\"data\":{\"sessions\":[{\"id\":\"1\",\"title\":\"One\"},{\"id\":\"2\",\"title\":\"Two\"}]}}"),
            200, {});
        QCOMPARE(list->count(), 2);
        transport.deferredGets.at(0).cb(
            QByteArrayLiteral("{\"success\":true,\"data\":{\"sessions\":[{\"id\":\"1\",\"title\":\"Stale\"}]}}"),
            200, {});
        QCOMPARE(list->count(), 2);
        transport.deferredGets.clear();
        transport.deferGetPaths.remove(QStringLiteral("/ai/sessions"));

        // 3. Stale approval callback from session 1 must not hide session 2's approval card.
        view.selectSession(QStringLiteral("1"));
        transport.deferPostPaths.insert(QStringLiteral("/api/ai/intents/intent-a/approve"));
        view.handleSseEvent({QStringLiteral("tool_approval_required"),
                             QStringLiteral("{\"call_id\":\"intent-a\",\"tool_name\":\"run_a\",\"arguments\":{}}"),
                             QStringLiteral("1")});
        QVERIFY(view.isToolApprovalVisible());
        view.approvePendingTool(true);
        QCOMPARE(transport.deferredPosts.size(), 1);

        view.selectSession(QStringLiteral("2"));
        view.handleSseEvent({QStringLiteral("tool_approval_required"),
                             QStringLiteral("{\"call_id\":\"intent-b\",\"tool_name\":\"run_b\",\"arguments\":{}}"),
                             QStringLiteral("2")});
        QVERIFY(view.isToolApprovalVisible());

        // Stale approval response for intent-a finishes after switching to session 2.
        transport.deferredPosts.takeFirst()();
        QVERIFY(view.isToolApprovalVisible());
        auto* toolLabel = view.findChild<QLabel*>(QStringLiteral("aiApprovalToolLabel"));
        QVERIFY(toolLabel != nullptr);
        QCOMPARE(toolLabel->text(), QStringLiteral("run_b"));
    }

    void aiModelsParseExtendedSessionAndMessageFields() {
        const auto s = zshell::core::AiSession::fromJson(QJsonObject{
            {QStringLiteral("id"), 12},
            {QStringLiteral("title"), QStringLiteral("Recon")},
            {QStringLiteral("profile_id"), 5},
            {QStringLiteral("context_agent_id"), QStringLiteral("beacon-win-1")},
            {QStringLiteral("write_policy"), QStringLiteral("low_risk_auto")},
            {QStringLiteral("updated_at"), QStringLiteral("2027-01-02T00:00:00Z")},
        });
        QCOMPARE(s.id, QStringLiteral("12"));
        QCOMPARE(s.profileId, QStringLiteral("5"));
        QCOMPARE(s.contextAgentId, QStringLiteral("beacon-win-1"));
        QCOMPARE(s.writePolicy, QStringLiteral("low_risk_auto"));

        const auto fallback = zshell::core::AiSession::fromJson(QJsonObject{
            {QStringLiteral("id"), 13},
            {QStringLiteral("title"), QStringLiteral("Default")},
        });
        QCOMPARE(fallback.writePolicy, QStringLiteral("approval"));
        QVERIFY(fallback.profileId.isEmpty());

        const auto m = zshell::core::AiMessage::fromJson(QJsonObject{
            {QStringLiteral("id"), 99},
            {QStringLiteral("role"), QStringLiteral("tool")},
            {QStringLiteral("tool_name"), QStringLiteral("queue_collection")},
            {QStringLiteral("content"), QStringLiteral("{\"status\":\"executed\"}")},
            {QStringLiteral("reasoning"), QStringLiteral("checked host first")},
        });
        QCOMPARE(m.id, QStringLiteral("99"));
        QCOMPARE(m.toolName, QStringLiteral("queue_collection"));
        QCOMPARE(m.reasoning, QStringLiteral("checked host first"));
    }

    void profileAndModeTogglesFlowIntoRunPayload() {
        zshell::core::AppState state;
        MockAiTransport transport;
        transport.routes[QStringLiteral("/ai/sessions")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"sessions\":[{\"id\":10,\"title\":\"Ops\",\"write_policy\":\"approval\"}]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/profiles")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":[{\"id\":7,\"name\":\"DeepSeek R1\",\"provider\":\"deepseek\",\"model\":\"deepseek-reasoner\",\"enabled\":true,\"is_default\":true}]}"),
            200, {}
        };
        transport.routes[QStringLiteral("/ai/sessions/10/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/runs")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":\"run-mode-1\",\"status\":\"queued\"}}"),
            202, {}
        };

        zshell::ui::AiConsoleView view(&state, &transport);
        view.loadSessions();
        view.selectSession(QStringLiteral("10"));

        auto* profileCombo = view.findChild<QComboBox*>(QStringLiteral("aiProfileCombo"));
        auto* lowRiskCheck = view.findChild<QCheckBox*>(QStringLiteral("aiLowRiskAutoCheck"));
        auto* disableToolsCheck = view.findChild<QCheckBox*>(QStringLiteral("aiDisableToolsCheck"));
        auto* promptEdit = view.findChild<QPlainTextEdit*>(QStringLiteral("aiPromptEdit"));
        auto* sendBtn = view.findChild<QPushButton*>(QStringLiteral("aiSendBtn"));
        QVERIFY(profileCombo && lowRiskCheck && disableToolsCheck && promptEdit && sendBtn);

        const int idx = profileCombo->findData(QStringLiteral("7"));
        QVERIFY2(idx >= 0, "Expected profile 7 to be loaded into aiProfileCombo");
        profileCombo->setCurrentIndex(idx);

        transport.requests.clear();
        lowRiskCheck->setChecked(true);
        bool sawWritePolicyPut = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("PUT_JSON") && req.path == QLatin1String("/ai/sessions/10")) {
                if (req.jsonBody.toObject().value(QStringLiteral("write_policy")).toString() == QLatin1String("low_risk_auto")) {
                    sawWritePolicyPut = true;
                }
            }
        }
        QVERIFY2(sawWritePolicyPut, "Expected PUT /ai/sessions/10 with write_policy=low_risk_auto");

        disableToolsCheck->setChecked(true);
        transport.requests.clear();
        promptEdit->setPlainText(QStringLiteral("summarize findings"));
        sendBtn->click();

        bool sawRun = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_JSON") && req.path == QLatin1String("/api/ai/runs")) {
                const QJsonObject body = req.jsonBody.toObject();
                QCOMPARE(body.value(QStringLiteral("profile_id")).toInt(), 7);
                const QJsonObject ctx = body.value(QStringLiteral("context")).toObject();
                QCOMPARE(ctx.value(QStringLiteral("allow_low_risk_writes")).toBool(), true);
                QCOMPARE(ctx.value(QStringLiteral("disable_tools")).toBool(), true);
                sawRun = true;
            }
        }
        QVERIFY(sawRun);
    }

    void reasoningTokensAndLiveToolTimelinePersistAcrossDone() {
        zshell::core::AppState state;
        MockAiTransport transport;
        zshell::ui::AiConsoleView view(&state, &transport);

        auto* showReasoning = view.findChild<QCheckBox*>(QStringLiteral("aiShowReasoningCheck"));
        auto* tokenLabel = view.findChild<QLabel*>(QStringLiteral("aiTokenUsageLabel"));
        QVERIFY(showReasoning && tokenLabel);
        showReasoning->setChecked(true);

        view.handleSseEvent({QStringLiteral("progress"), QStringLiteral("{\"stage\":\"analyzing\"}"), QStringLiteral("1")});
        view.handleSseEvent({QStringLiteral("tool_start"), QStringLiteral("{\"id\":\"tc-1\",\"name\":\"get_situation\"}"), QStringLiteral("2")});
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("get_situation")));

        view.handleSseEvent({QStringLiteral("tool"), QStringLiteral("not-valid-json-payload"), QStringLiteral("3")});
        view.handleSseEvent({QStringLiteral("tool"), QStringLiteral("{\"id\":\"tc-1\",\"name\":\"get_situation\",\"result\":\"{\\\"agents_online\\\":2}\"}"), QStringLiteral("4")});
        view.handleSseEvent({QStringLiteral("reasoning"), QStringLiteral("First inspect active beacons before proposing recon."), QStringLiteral("5")});
        view.handleSseEvent({QStringLiteral("usage"), QStringLiteral("{\"prompt_tokens\":120,\"completion_tokens\":45}"), QStringLiteral("6")});
        view.handleSseEvent({QStringLiteral("text"), QStringLiteral("当前有 2 台在线主机。"), QStringLiteral("7")});
        view.handleSseEvent({QStringLiteral("done"), QStringLiteral("ok"), QStringLiteral("8")});

        QVERIFY(tokenLabel->text().contains(QStringLiteral("120")));
        QVERIFY(tokenLabel->text().contains(QStringLiteral("45")));
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("First inspect active beacons")));
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("当前有 2 台在线主机。")));

        showReasoning->setChecked(false);
        QVERIFY(!view.renderedConversationText().contains(QStringLiteral("First inspect active beacons")));
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("当前有 2 台在线主机。")));
    }

    void approvalDisplaysResultTracksAsyncTaskAndOffersContinue() {
        zshell::core::AppState state;
        MockAiTransport transport;
        transport.routes[QStringLiteral("/api/ai/intents/intent-track-1/approve")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":\"intent-track-1\",\"status\":\"executed\",\"tool_name\":\"queue_collection\",\"session_id\":10,\"task_id\":42,\"result\":\"{\\\"task_id\\\":42,\\\"status\\\":\\\"pending\\\"}\"}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/ai/sessions/10/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/runs")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":\"run-followup-1\",\"status\":\"queued\"}}"),
            202, {}
        };

        zshell::ui::AiConsoleView view(&state, &transport);
        view.selectSession(QStringLiteral("10"));
        view.handleSseEvent({QStringLiteral("tool_approval_required"),
                             QStringLiteral("{\"call_id\":\"intent-track-1\",\"tool_name\":\"queue_collection\",\"arguments\":{\"action\":\"hostinfo\"}}"),
                             QStringLiteral("1")});
        QVERIFY(view.isToolApprovalVisible());

        view.approvePendingTool(true);
        QVERIFY(!view.isToolApprovalVisible());
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("queue_collection")));

        auto* continueBanner = view.findChild<QFrame*>(QStringLiteral("aiContinueBanner"));
        auto* continueAskBtn = view.findChild<QPushButton*>(QStringLiteral("aiContinueAskBtn"));
        QVERIFY(continueBanner && continueAskBtn);
        QVERIFY(!continueBanner->isHidden());
        QCOMPARE(continueBanner->property("tone").toString(), QStringLiteral("waiting"));

        state.handleWsFrame(QStringLiteral("task_update"), QJsonObject{
            {QStringLiteral("task_id"), 42},
            {QStringLiteral("agent_id"), QStringLiteral("b-1")},
            {QStringLiteral("task_type"), QStringLiteral("hostinfo")},
            {QStringLiteral("status"), QStringLiteral("completed")},
            {QStringLiteral("output"), QStringLiteral("OS=Windows 11")},
        });

        QCOMPARE(continueBanner->property("tone").toString(), QStringLiteral("completed"));

        transport.requests.clear();
        continueAskBtn->click();
        QVERIFY(continueBanner->isHidden());
        bool sawFollowUpRun = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_JSON") && req.path == QLatin1String("/api/ai/runs")) {
                sawFollowUpRun = true;
            }
        }
        QVERIFY(sawFollowUpRun);
    }

    void selectSessionReconnectsActiveRunAndDropsStaleCallbacks() {
        zshell::core::AppState state;
        MockAiTransport transport;
        transport.routes[QStringLiteral("/ai/sessions/10/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/ai/sessions/11/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/runs?session_id=10&status=active")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":[{\"id\":\"run-active-10\",\"status\":\"running\"}]}"),
            200, {}
        };

        zshell::ui::AiConsoleView view(&state, &transport);

        // 1. Active run triggers SSE stream reconnect.
        transport.requests.clear();
        view.selectSession(QStringLiteral("10"));
        bool sawStream = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("GET_STREAM") &&
                req.path == QLatin1String("/api/ai/runs/run-active-10/events")) {
                sawStream = true;
            }
        }
        QVERIFY(sawStream);

        // 2. Switching to session 11 while session 10's active-run probe is in flight drops stale reconnect.
        transport.deferGetPaths.insert(QStringLiteral("/api/ai/runs?session_id=10&status=active"));
        view.selectSession(QStringLiteral("10"));
        QCOMPARE(transport.deferredGets.size(), 1);

        view.selectSession(QStringLiteral("11"));
        transport.requests.clear();
        transport.deferredGets.takeFirst().cb(
            QByteArrayLiteral("{\"success\":true,\"data\":[{\"id\":\"run-stale-10\",\"status\":\"running\"}]}"),
            200, {});
        for (const auto& req : transport.requests) {
            QVERIFY(req.method != QLatin1String("GET_STREAM"));
        }
    }

    void sessionSearchRenameAndBranchFlow() {
        zshell::core::AppState state;
        MockAiTransport transport;
        transport.routes[QStringLiteral("/ai/sessions")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"sessions\":["
                              "{\"id\":10,\"title\":\"DC01 Recon\"},"
                              "{\"id\":11,\"title\":\"Web Triage\"}]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/ai/sessions/10/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":["
                              "{\"id\":54,\"role\":\"user\",\"content\":\"check dc\"},"
                              "{\"id\":55,\"role\":\"assistant\",\"content\":\"DC01 online\"}]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/ai/sessions/10")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":10,\"title\":\"DC01 PrivEsc\"}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/ai/sessions/10/branch")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":20,\"title\":\"DC01 PrivEsc (branch)\"}}"),
            201, {}
        };
        transport.routes[QStringLiteral("/ai/sessions/20/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[{\"id\":60,\"role\":\"assistant\",\"content\":\"Branched content\"}]}}"),
            200, {}
        };

        zshell::ui::AiConsoleView view(&state, &transport);
        view.loadSessions();

        auto* filterEdit = view.findChild<QLineEdit*>(QStringLiteral("aiSessionFilterEdit"));
        auto* list = view.findChild<QListWidget*>(QStringLiteral("aiSessionList"));
        auto* branchBtn = view.findChild<QPushButton*>(QStringLiteral("aiBranchSessionBtn"));
        QVERIFY(filterEdit && list && branchBtn);
        QCOMPARE(list->count(), 2);

        filterEdit->setText(QStringLiteral("dc01"));
        int visibleCount = 0;
        for (int i = 0; i < list->count(); ++i) {
            if (!list->item(i)->isHidden()) ++visibleCount;
        }
        QCOMPARE(visibleCount, 1);
        filterEdit->clear();

        view.selectSession(QStringLiteral("10"));
        QVERIFY(branchBtn->isEnabled());

        transport.requests.clear();
        view.renameSession(QStringLiteral("10"), QStringLiteral("DC01 PrivEsc"));
        bool sawRenamePut = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("PUT_JSON") && req.path == QLatin1String("/ai/sessions/10")) {
                QCOMPARE(req.jsonBody.toObject().value(QStringLiteral("title")).toString(), QStringLiteral("DC01 PrivEsc"));
                sawRenamePut = true;
            }
        }
        QVERIFY(sawRenamePut);
        QCOMPARE(list->item(0)->text(), QStringLiteral("DC01 PrivEsc"));

        transport.requests.clear();
        view.branchActiveSession();
        bool sawBranchPost = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_JSON") && req.path == QLatin1String("/ai/sessions/10/branch")) {
                QCOMPARE(req.jsonBody.toObject().value(QStringLiteral("message_id")).toInt(), 55);
                sawBranchPost = true;
            }
        }
        QVERIFY(sawBranchPost);
        QCOMPARE(list->count(), 3);
        QCOMPARE(list->item(0)->data(Qt::UserRole).toString(), QStringLiteral("20"));
    }

    void attachmentsAndKnowledgeDrawerLazyLoadsAndInjectsIntoRuns() {
        zshell::core::AppState state;
        MockAiTransport transport;
        transport.routes[QStringLiteral("/ai/sessions/10/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/sessions/10/attachments")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":[{\"id\":\"att-1\",\"filename\":\"scan.log\",\"size\":128}]}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/knowledge/collections")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":[{\"id\":3,\"name\":\"Internal SOP\",\"shared\":false}]}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/knowledge/collections/3/attachments/att-1")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":9,\"name\":\"scan.log\"}}"),
            201, {}
        };
        transport.routes[QStringLiteral("/api/ai/runs")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":\"run-rag-1\",\"status\":\"queued\"}}"),
            202, {}
        };

        zshell::ui::AiConsoleView view(&state, &transport);
        view.loadSessions();
        view.selectSession(QStringLiteral("10"));

        // Closed drawer must make zero attachments or knowledge calls.
        for (const auto& req : transport.requests) {
            QVERIFY(!req.path.contains(QStringLiteral("/attachments")));
            QVERIFY(!req.path.contains(QStringLiteral("/knowledge")));
        }

        auto* drawerToggle = view.findChild<QPushButton*>(QStringLiteral("aiDrawerToggleBtn"));
        auto* drawer = view.findChild<QFrame*>(QStringLiteral("aiContextDrawer"));
        auto* attList = view.findChild<QListWidget*>(QStringLiteral("aiAttachmentsList"));
        auto* colList = view.findChild<QListWidget*>(QStringLiteral("aiCollectionsList"));
        auto* errorBanner = view.findChild<QFrame*>(QStringLiteral("aiErrorBanner"));
        QVERIFY(drawerToggle && drawer && attList && colList && errorBanner);
        QVERIFY(drawer->isHidden());

        drawerToggle->click();
        QVERIFY(!drawer->isHidden());
        QCOMPARE(attList->count(), 1);
        QCOMPARE(colList->count(), 1);

        // Upload a local file via multipart postRaw; newly uploaded attachment must be auto-checked!
        QTemporaryDir tmpDir(
            QCoreApplication::applicationDirPath() + QStringLiteral("/ai-att-test-XXXXXX"));
        QVERIFY2(tmpDir.isValid(), qPrintable(tmpDir.errorString()));
        const QString samplePath = tmpDir.filePath(QStringLiteral("notes.txt"));
        {
            QFile f(samplePath);
            QVERIFY(f.open(QIODevice::WriteOnly));
            f.write("target host findings");
        }
        transport.routes[QStringLiteral("/api/ai/sessions/10/attachments")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":[{\"id\":\"att-2\",\"filename\":\"notes.txt\",\"size\":20}]}"),
            201, {}
        };
        transport.requests.clear();
        view.uploadAttachmentFile(samplePath);
        bool sawRawUpload = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_RAW") && req.path == QLatin1String("/api/ai/sessions/10/attachments")) {
                const QJsonObject rawObj = req.jsonBody.toObject();
                QVERIFY(rawObj.value(QStringLiteral("content_type")).toString().startsWith(QStringLiteral("multipart/form-data; boundary=")));
                QVERIFY(rawObj.value(QStringLiteral("body")).toString().contains(QStringLiteral("target host findings")));
                sawRawUpload = true;
            }
        }
        QVERIFY(sawRawUpload);
        QCOMPARE(attList->count(), 2);
        QCOMPARE(attList->item(1)->checkState(), Qt::Checked);

        // Failed upload surfaces error banner without mutating existing list state.
        transport.routes[QStringLiteral("/api/ai/sessions/10/attachments")] = {
            QByteArrayLiteral("{\"error\":\"unsupported file type\"}"),
            400, {}
        };
        view.uploadAttachmentFile(samplePath);
        QVERIFY(!errorBanner->isHidden());
        QCOMPARE(attList->count(), 2);

        // Promote attachment to collection.
        transport.requests.clear();
        view.promoteAttachmentToCollection(QStringLiteral("att-1"), QStringLiteral("3"));
        bool sawPromote = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_JSON") &&
                req.path == QLatin1String("/api/ai/knowledge/collections/3/attachments/att-1")) {
                sawPromote = true;
            }
        }
        QVERIFY(sawPromote);

        // Check att-1 + collection 3 and verify both flow into POST /api/ai/runs.
        attList->item(0)->setCheckState(Qt::Checked);
        attList->item(1)->setCheckState(Qt::Unchecked);
        colList->item(0)->setCheckState(Qt::Checked);
        auto* promptEdit = view.findChild<QPlainTextEdit*>(QStringLiteral("aiPromptEdit"));
        auto* sendBtn = view.findChild<QPushButton*>(QStringLiteral("aiSendBtn"));
        QVERIFY(promptEdit && sendBtn);
        transport.requests.clear();
        promptEdit->setPlainText(QStringLiteral("query SOP"));
        sendBtn->click();

        bool sawRagRun = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_JSON") && req.path == QLatin1String("/api/ai/runs")) {
                const QJsonObject body = req.jsonBody.toObject();
                const QJsonArray aIds = body.value(QStringLiteral("attachment_ids")).toArray();
                const QJsonArray cIds = body.value(QStringLiteral("knowledge_collection_ids")).toArray();
                QCOMPARE(aIds.size(), 1);
                QCOMPARE(aIds.at(0).toString(), QStringLiteral("att-1"));
                QCOMPARE(cIds.size(), 1);
                QCOMPARE(cIds.at(0).toInt(), 3);
                sawRagRun = true;
            }
        }
        QVERIFY(sawRagRun);
    }

    void tacticalQuickActionsAndPublicEntryPoints() {
        zshell::core::AppState state;
        zshell::core::Beacon b;
        b.id = QStringLiteral("b-dc01");
        b.hostname = QStringLiteral("DC01");
        b.status = QStringLiteral("online");
        state.setBeacons({b});

        MockAiTransport transport;
        transport.routes[QStringLiteral("/api/ai/suggest-next-steps")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"agent_id\":\"b-dc01\",\"hostname\":\"DC01\",\"suggestions\":["
                              "{\"action\":\"Check local privileges\",\"reason\":\"Non-elevated shell\",\"risk\":\"low\",\"command_hint\":\"whoami /priv\"}]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/analyze-result")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"analysis\":{\"summary\":\"Defender active on DC01\","
                              "\"highlights\":[{\"kind\":\"av\",\"severity\":\"high\",\"text\":\"MsMpEng.exe detected\"}],"
                              "\"next_steps\":[\"Avoid noisy shell commands\"]}}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/nl-query")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"tasks\":[{\"id\":91,\"agent_id\":\"b-dc01\",\"type\":\"shell\",\"command\":\"net user\",\"status\":\"failed\",\"result\":\"access denied\"}]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/generate-playbook")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"name\":\"enum_shares\",\"description\":\"List SMB shares\","
                              "\"steps\":[{\"command\":\"net view\",\"shell\":\"cmd.exe\",\"rationale\":\"Find shares\"}]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/save-playbook")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":12,\"name\":\"enum_shares\",\"steps\":1}}"),
            200, {}
        };

        zshell::ui::AiConsoleView view(&state, &transport);

        // Zero inline stylesheets & comfortable minimum width.
        for (QWidget* w : view.findChildren<QWidget*>()) {
            QVERIFY2(w->styleSheet().isEmpty(), qPrintable(QStringLiteral("Inline stylesheet on: ") + w->objectName()));
        }
        QVERIFY2(view.minimumSizeHint().width() <= 900,
                 qPrintable(QStringLiteral("AiConsoleView min width too large: %1").arg(view.minimumSizeHint().width())));

        view.focusBeaconContext(QStringLiteral("b-dc01"), QStringLiteral("check privileges"), false);
        auto* beaconCombo = view.findChild<QComboBox*>(QStringLiteral("aiBeaconCombo"));
        auto* promptEdit = view.findChild<QPlainTextEdit*>(QStringLiteral("aiPromptEdit"));
        QVERIFY(beaconCombo && promptEdit);
        QCOMPARE(beaconCombo->currentData().toString(), QStringLiteral("b-dc01"));
        QCOMPARE(promptEdit->toPlainText(), QStringLiteral("check privileges"));

        view.suggestNextStepsForBeacon(QStringLiteral("b-dc01"));
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("Check local privileges")));
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("whoami /priv")));

        view.analyzeTaskById(QStringLiteral("88"), QStringLiteral("b-dc01"));
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("Defender active on DC01")));
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("MsMpEng.exe detected")));

        view.runNlQuery(QStringLiteral("recent failed tasks"));
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("net user")));

        view.generatePlaybook(QStringLiteral("enum shares"));
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("enum_shares")));
        auto* savePlaybookBtn = view.findChild<QPushButton*>(QStringLiteral("aiSavePlaybookBtn"));
        QVERIFY(savePlaybookBtn && !savePlaybookBtn->isHidden());
        transport.requests.clear();
        savePlaybookBtn->click();
        bool sawSavePlaybook = false;
        for (const auto& req : transport.requests) {
            if (req.method == QLatin1String("POST_JSON") && req.path == QLatin1String("/api/ai/save-playbook")) {
                sawSavePlaybook = true;
            }
        }
        QVERIFY(sawSavePlaybook);
    }

    void staleBranchAndSavePlaybookCallbacksDoNotHijackActiveSession() {
        zshell::core::AppState state;
        MockAiTransport transport;
        transport.routes[QStringLiteral("/ai/sessions/10/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[{\"id\":55,\"role\":\"assistant\",\"content\":\"Session 10 msg\"}]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/ai/sessions/11/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[{\"id\":66,\"role\":\"assistant\",\"content\":\"Session 11 stay here\"}]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/ai/sessions/10/branch")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":20,\"title\":\"Late Branch\"}}"),
            201, {}
        };
        transport.routes[QStringLiteral("/ai/sessions/20/messages")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"messages\":[{\"id\":70,\"role\":\"assistant\",\"content\":\"Hijacked by branch\"}]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/generate-playbook")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"name\":\"late_pb\",\"description\":\"d\",\"steps\":[{\"command\":\"whoami\",\"shell\":\"cmd.exe\"}]}}"),
            200, {}
        };
        transport.routes[QStringLiteral("/api/ai/save-playbook")] = {
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":9,\"name\":\"late_pb\",\"steps\":1}}"),
            200, {}
        };

        zshell::ui::AiConsoleView view(&state, &transport);
        view.selectSession(QStringLiteral("10"));
        view.generatePlaybook(QStringLiteral("demo"));

        transport.deferPostPaths.insert(QStringLiteral("/ai/sessions/10/branch"));
        transport.deferPostPaths.insert(QStringLiteral("/api/ai/save-playbook"));
        view.branchActiveSession();
        view.saveLastPlaybook();
        QCOMPARE(transport.deferredPosts.size(), 2);

        // User switches to session 11 while branch & save-playbook are in flight.
        view.selectSession(QStringLiteral("11"));
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("Session 11 stay here")));

        // Deliver late callbacks: neither may hijack session 11's conversation view.
        transport.deferredPosts.takeFirst()();
        transport.deferredPosts.takeFirst()();
        QVERIFY(view.renderedConversationText().contains(QStringLiteral("Session 11 stay here")));
        QVERIFY(!view.renderedConversationText().contains(QStringLiteral("Hijacked by branch")));
        QVERIFY(!view.renderedConversationText().contains(QStringLiteral("late_pb")));
    }
};

QTEST_MAIN(AiConsoleTest)
#include "test_ai_console.moc"
