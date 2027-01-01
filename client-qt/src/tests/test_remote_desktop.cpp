#include <QtTest/QtTest>

#include <QApplication>
#include <QBuffer>
#include <QCheckBox>
#include <QComboBox>
#include <QDateEdit>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QMouseEvent>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QSignalSpy>
#include <QSpinBox>
#include <QSplitter>
#include <QStandardPaths>
#include <QTabWidget>
#include <QTableView>
#include <QTemporaryDir>
#include <QThread>
#include <QToolButton>
#include <QUrl>
#include <memory>

#include "core/app_state.h"
#include "core/models.h"
#include "net/live_desktop_client.h"
#include "net/transport_iface.h"
#include "ui/main_window.h"
#include "ui/theme/light_palette.h"
#include "ui/workspaces/beacon_manage_workspace.h"
#include "ui/workspaces/remote_desktop_workspace.h"
#include "ui/workspaces/workspace_window.h"
#include "ui/workspaces/screen_canvas_widget.h"

namespace {

struct RecordedReq {
    QString method;
    QString path;
    QJsonValue jsonBody;
    QByteArray rawBody;
    QString contentType;
};

class MockRemoteDesktopTransport : public zshell::net::TransportIface {
    Q_OBJECT
public:
    explicit MockRemoteDesktopTransport(QObject* parent = nullptr) : TransportIface(parent) {}

    void setBaseUrl(const QUrl& url) override { m_baseUrl = url; }
    QUrl baseUrl() const override { return m_baseUrl; }
    void login(const QString&, const QString&, zshell::net::ApiCallback) override {}

    void get(const QString& path, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("GET"), path, {}, {}, {}});
        if (deferredGetPaths.removeOne(path)) {
            deferredGets[path].append(cb);
            return;
        }
        if (path.contains(QLatin1String("/screenshot")) && !screenshotResponse.isEmpty()) {
            if (cb) cb(screenshotResponse, 200, {});
            return;
        }
        if (path.endsWith(QLatin1String("/config")) && !configResponse.isEmpty()) {
            if (cb) cb(configResponse, 200, {});
            return;
        }
        if (path.endsWith(QLatin1String("/token/list")) && !tokensResponse.isEmpty()) {
            if (cb) cb(tokensResponse, 200, {});
            return;
        }
        if (path.contains(QLatin1String("/timeline")) && !timelineResponse.isEmpty()) {
            if (cb) cb(timelineResponse, 200, {});
            return;
        }
        if (queuedGets.contains(path)) {
            const auto reply = queuedGets[path].takeFirst();
            if (cb) cb(reply.body, reply.status, reply.error);
            return;
        }
        if (cb) cb(QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {});
    }

    void postJson(const QString& path, const QJsonValue& body, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("POST"), path, body, {}, QStringLiteral("application/json")});
        if (deferredPaths.removeOne(path)) {
            deferredPosts[path].append(cb);
            return;
        }
        if (queuedPosts.contains(path)) {
            const auto reply = queuedPosts[path].takeFirst();
            if (cb) cb(reply.body, reply.status, reply.error);
            return;
        }
        const int status = nextPostStatus;
        const QString error = nextPostError;
        nextPostStatus = 200;
        nextPostError.clear();
        if (cb) {
            if (status >= 400) {
                cb(QByteArrayLiteral("{\"error\":\"rejected\"}"), status, error);
            } else {
                cb(QByteArrayLiteral("{\"success\":true,\"data\":{\"active\":true,\"task_id\":99}}"), status, {});
            }
        }
    }

    void putJson(const QString& path, const QJsonValue& body, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("PUT"), path, body, {}, QStringLiteral("application/json")});
        if (cb) cb(QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {});
    }

    void deleteReq(const QString& path, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("DELETE"), path, {}, {}, {}});
        if (cb) cb(QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {});
    }

    void postRaw(const QString& path,
                 const QByteArray& data,
                 const QString& contentType,
                 zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("POST"), path, {}, data, contentType});
        if (cb) cb(QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":101}}"), 200, {});
    }

    QList<RecordedReq> requests;
    QByteArray screenshotResponse;
    QByteArray configResponse;
    QByteArray tokensResponse;
    QByteArray timelineResponse;
    int nextPostStatus = 200;
    QString nextPostError;
    struct Reply {
        QByteArray body;
        int status = 200;
        QString error;
    };
    QHash<QString, QList<Reply>> queuedPosts;
    QHash<QString, QList<Reply>> queuedGets;
    // Deferred callbacks: hold the callback for a matching POST until the test
    // releases it, so an in-flight request can be raced against stop()/start().
    QHash<QString, QList<zshell::net::ApiCallback>> deferredPosts;
    QStringList deferredPaths;
    QHash<QString, QList<zshell::net::ApiCallback>> deferredGets;
    QStringList deferredGetPaths;

    void deferNextPost(const QString& path) { deferredPaths.append(path); }

    bool releaseDeferredPost(const QString& path) {
        if (!deferredPosts.contains(path) || deferredPosts[path].isEmpty()) {
            return false;
        }
        const auto cb = deferredPosts[path].takeFirst();
        if (cb) {
            cb(QByteArrayLiteral("{\"success\":true,\"data\":{\"session_id\":\"late-sess\",\"agent_id\":\"b1\"}}"), 200, {});
        }
        return true;
    }

private:
    QUrl m_baseUrl{QStringLiteral("http://127.0.0.1:8000")};
};

QByteArray makeSolidJpeg(const QColor& color, const QSize& size = QSize(32, 32)) {
    QImage img(size, QImage::Format_RGB32);
    img.fill(color);
    QByteArray bytes;
    QBuffer buf(&bytes);
    buf.open(QIODevice::WriteOnly);
    img.save(&buf, "JPEG", 95);
    return bytes;
}

zshell::core::Beacon makeTestBeacon() {
    zshell::core::Beacon b;
    b.id = QStringLiteral("b1");
    b.hostname = QStringLiteral("WIN-WS01");
    b.username = QStringLiteral("CORP\\alice");
    b.internalIp = QStringLiteral("10.10.1.25");
    b.os = QStringLiteral("windows");
    b.arch = QStringLiteral("amd64");
    b.status = QStringLiteral("online");
    b.sleepSec = 5;
    b.jitterPct = 10;
    return b;
}

} // namespace

class RemoteDesktopTest : public QObject {
    Q_OBJECT

private:
    std::unique_ptr<QTemporaryDir> m_settingsDir;

private slots:
    void initTestCase() {
        QStandardPaths::setTestModeEnabled(true);
        m_settingsDir = std::make_unique<QTemporaryDir>(
            QCoreApplication::applicationDirPath() + QStringLiteral("/rd-test-XXXXXX"));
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

    void coordinateMappingHandlesLetterboxing() {
        using zshell::ui::mapWidgetPointToRemote;

        // Invalid / empty sizes return nullopt.
        QVERIFY(!mapWidgetPointToRemote(QPointF(10, 10), QSize(0, 800), QSize(1920, 1080)).has_value());
        QVERIFY(!mapWidgetPointToRemote(QPointF(10, 10), QSize(1000, 800), QSize(0, 1080)).has_value());

        // 1920x1080 inside 1000x800: content rect is 1000 x 562.5 centered vertically at y = 118.75..681.25.
        const auto center = mapWidgetPointToRemote(QPointF(500.0, 400.0), QSize(1000, 800), QSize(1920, 1080));
        QVERIFY(center.has_value());
        QCOMPARE(*center, QPoint(960, 540));

        // Top and bottom letterbox margins must return std::nullopt.
        QVERIFY(!mapWidgetPointToRemote(QPointF(500.0, 10.0), QSize(1000, 800), QSize(1920, 1080)).has_value());
        QVERIFY(!mapWidgetPointToRemote(QPointF(500.0, 790.0), QSize(1000, 800), QSize(1920, 1080)).has_value());

        // Exact corners of content rect map to (0, 0) and (1919, 1079).
        const auto topLeft = mapWidgetPointToRemote(QPointF(0.0, 118.75), QSize(1000, 800), QSize(1920, 1080));
        QVERIFY(topLeft.has_value());
        QCOMPARE(*topLeft, QPoint(0, 0));

        const auto bottomRight = mapWidgetPointToRemote(QPointF(1000.0, 681.25), QSize(1000, 800), QSize(1920, 1080));
        QVERIFY(bottomRight.has_value());
        QCOMPARE(*bottomRight, QPoint(1919, 1079));

        // Pillarboxing check: 500x500 remote inside 1000x500 widget -> x = 250..750.
        QVERIFY(!mapWidgetPointToRemote(QPointF(100.0, 250.0), QSize(1000, 500), QSize(500, 500)).has_value());
        QVERIFY(!mapWidgetPointToRemote(QPointF(900.0, 250.0), QSize(1000, 500), QSize(500, 500)).has_value());
        const auto pillarCenter = mapWidgetPointToRemote(QPointF(500.0, 250.0), QSize(1000, 500), QSize(500, 500));
        QVERIFY(pillarCenter.has_value());
        QCOMPARE(*pillarCenter, QPoint(250, 250));
    }

    void latestFrameWinsDropsStaleFrames() {
        QThread workerThread;
        auto* worker = new zshell::ui::JpegDecodeWorker();
        worker->moveToThread(&workerThread);
        workerThread.start();

        QSignalSpy decodedSpy(worker, &zshell::ui::JpegDecodeWorker::frameDecoded);
        worker->setPaused(true);

        const QList<QColor> colors{
            QColor(240, 20, 20),
            QColor(220, 120, 20),
            QColor(220, 220, 20),
            QColor(120, 220, 20),
            QColor(20, 240, 20),
            QColor(20, 220, 120),
            QColor(20, 220, 220),
            QColor(20, 120, 220),
            QColor(180, 20, 220),
            QColor(10, 40, 245), // 10th frame: strongly blue
        };

        for (const QColor& c : colors) {
            worker->submitFrame(makeSolidJpeg(c));
        }

        QVERIFY(worker->droppedCount() > 0);
        QCOMPARE(worker->droppedCount(), 9);

        worker->setPaused(false);
        QTRY_COMPARE_WITH_TIMEOUT(decodedSpy.count(), 1, 3000);
        QCOMPARE(worker->decodedCount(), 1);

        const QImage img = decodedSpy.at(0).at(0).value<QImage>();
        QVERIFY(!img.isNull());
        const QColor px = img.pixelColor(img.width() / 2, img.height() / 2);
        QVERIFY2(px.blue() > 200 && px.red() < 50 && px.green() < 80,
                 qPrintable(QStringLiteral("Expected 10th blue frame, got rgb(%1,%2,%3)")
                                .arg(px.red())
                                .arg(px.green())
                                .arg(px.blue())));

        workerThread.requestInterruption();
        workerThread.quit();
        workerThread.wait();
        delete worker;
    }

    void screenCanvasRendersAndGatedInteractiveInput() {
        zshell::ui::ScreenCanvasWidget canvas;
        canvas.resize(640, 480);
        canvas.show();
        QVERIFY(QTest::qWaitForWindowExposed(&canvas));

        QSignalSpy mouseSpy(&canvas, &zshell::ui::ScreenCanvasWidget::remoteMouseEvent);
        QSignalSpy keySpy(&canvas, &zshell::ui::ScreenCanvasWidget::remoteKeyEvent);

        canvas.submitJpegFrame(makeSolidJpeg(QColor(20, 180, 60), QSize(1920, 1080)));
        QTRY_VERIFY_WITH_TIMEOUT(!canvas.currentFrame().isNull(), 3000);
        QCOMPARE(canvas.remoteSize(), QSize(1920, 1080));

        const QPoint centerPt(canvas.width() / 2, canvas.height() / 2);
        const QPoint letterboxTopPt(canvas.width() / 2, 5);

        // Interactive disabled: mouse/key events must NOT emit.
        QTest::mouseClick(&canvas, Qt::LeftButton, Qt::NoModifier, centerPt);
        QTest::keyClick(&canvas, Qt::Key_A);
        QCOMPARE(mouseSpy.count(), 0);
        QCOMPARE(keySpy.count(), 0);

        // Enable interactive mode: letterbox margin click must NOT emit, center click MUST emit (960, 540).
        canvas.setInteractiveInputEnabled(true);
        QTest::mouseClick(&canvas, Qt::LeftButton, Qt::NoModifier, letterboxTopPt);
        QCOMPARE(mouseSpy.count(), 0);

        QTest::mouseClick(&canvas, Qt::LeftButton, Qt::NoModifier, centerPt);
        QVERIFY(mouseSpy.count() >= 1);
        QCOMPARE(mouseSpy.at(0).at(1).toInt(), 960);
        QCOMPARE(mouseSpy.at(0).at(2).toInt(), 540);

        QTest::keyClick(&canvas, Qt::Key_Return);
        QVERIFY(keySpy.count() >= 1);
    }

    void remoteDesktopWorkspaceStartPollWsInputAndSave() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;
        const QByteArray jpegBytes = makeSolidJpeg(QColor(30, 160, 220), QSize(640, 360));
        const QJsonObject ssResp{
            {QStringLiteral("success"), true},
            {QStringLiteral("data"), QJsonObject{
                {QStringLiteral("image"), QStringLiteral("data:image/jpeg;base64,") + QString::fromLatin1(jpegBytes.toBase64())},
                {QStringLiteral("width"), 640},
                {QStringLiteral("height"), 360},
                {QStringLiteral("capture_id"), QStringLiteral("cap-1")},
            }},
        };
        api.screenshotResponse = QJsonDocument(ssResp).toJson(QJsonDocument::Compact);

        zshell::ui::RemoteDesktopWorkspace ws(makeTestBeacon(), &state, &api);
        ws.resize(900, 620);
        ws.show();
        QVERIFY(QTest::qWaitForWindowExposed(&ws));

        auto* startBtn = ws.findChild<QPushButton*>(QStringLiteral("screenStartBtn"));
        auto* stopBtn = ws.findChild<QPushButton*>(QStringLiteral("screenStopBtn"));
        auto* onceBtn = ws.findChild<QPushButton*>(QStringLiteral("screenSnapshotBtn"));
        auto* inputToggle = ws.findChild<QToolButton*>(QStringLiteral("screenInputToggleBtn"));
        auto* canvas = ws.findChild<zshell::ui::ScreenCanvasWidget*>(QStringLiteral("screenCanvas"));
        QVERIFY(startBtn && stopBtn && onceBtn && inputToggle && canvas);

        // Start monitoring -> POST /agents/b1/screen/start + polls GET /agents/b1/screenshot?format=json
        startBtn->click();
        bool sawStart = false;
        bool sawPoll = false;
        for (const auto& req : api.requests) {
            if (req.method == QLatin1String("POST") && req.path == QLatin1String("/agents/b1/screen/start")) {
                sawStart = true;
                QVERIFY(req.jsonBody.toObject().value(QStringLiteral("interval")).isString());
                QVERIFY(req.jsonBody.toObject().value(QStringLiteral("quality")).isString());
            }
            if (req.method == QLatin1String("GET") && req.path.startsWith(QLatin1String("/agents/b1/screenshot"))) {
                sawPoll = true;
            }
        }
        QVERIFY(sawStart);
        QVERIFY(sawPoll);
        QTRY_COMPARE_WITH_TIMEOUT(canvas->remoteSize(), QSize(640, 360), 3000);

        // WS screen_frame pushes a new frame directly.
        const QByteArray wsFrameBytes = makeSolidJpeg(QColor(230, 50, 50), QSize(800, 600));
        state.handleWsFrame(QStringLiteral("screen_frame"), QJsonObject{
            {QStringLiteral("agent_id"), QStringLiteral("b1")},
            {QStringLiteral("data"), QString::fromLatin1(wsFrameBytes.toBase64())},
        });
        QTRY_COMPARE_WITH_TIMEOUT(canvas->remoteSize(), QSize(800, 600), 3000);

        // Save screenshot to temp file.
        const QString outPath = m_settingsDir->path() + QStringLiteral("/saved-cap.png");
        QString saveErr;
        QVERIFY2(ws.saveScreenshotToFile(outPath, &saveErr), qPrintable(saveErr));
        QVERIFY(QFile::exists(outPath));
        QImage reloaded(outPath);
        QCOMPARE(reloaded.size(), QSize(800, 600));

        // Toggle interactive input ON and click canvas center -> POST /api/agents/b1/input.
        inputToggle->click();
        QVERIFY(canvas->interactiveInputEnabled());
        const QPoint center = canvas->rect().center();
        QTest::mouseClick(canvas, Qt::LeftButton, Qt::NoModifier, center);
        bool sawInput = false;
        for (const auto& req : api.requests) {
            if (req.method == QLatin1String("POST") && req.path == QLatin1String("/api/agents/b1/input")) {
                sawInput = true;
            }
        }
        QVERIFY(sawInput);

        // Stop monitoring -> POST /agents/b1/screen/stop
        stopBtn->click();
        bool sawStop = false;
        for (const auto& req : api.requests) {
            if (req.method == QLatin1String("POST") && req.path == QLatin1String("/agents/b1/screen/stop")) {
                sawStop = true;
            }
        }
        QVERIFY(sawStop);
    }

    void remoteDesktopWorkspaceSendsRemoteMessage() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;
        zshell::ui::RemoteDesktopWorkspace ws(makeTestBeacon(), &state, &api);
        ws.resize(900, 620);
        ws.show();
        QVERIFY(QTest::qWaitForWindowExposed(&ws));

        auto* textEdit = ws.findChild<QPlainTextEdit*>(QStringLiteral("screenMessageTextEdit"));
        auto* titleEdit = ws.findChild<QLineEdit*>(QStringLiteral("screenMessageTitleEdit"));
        auto* sendBtn = ws.findChild<QPushButton*>(QStringLiteral("screenMessageSendBtn"));
        auto* status = ws.findChild<QLabel*>(QStringLiteral("screenMessageStatus"));
        auto* banner = ws.findChild<QFrame*>(QStringLiteral("screenErrorBanner"));
        QVERIFY(textEdit && titleEdit && sendBtn && status && banner);

        auto countMessagePosts = [&api]() {
            int n = 0;
            for (const auto& req : api.requests) {
                if (req.method == QLatin1String("POST") && req.path == QLatin1String("/agents/b1/remote_message")) n++;
            }
            return n;
        };
        auto lastMessageBody = [&api]() {
            QJsonObject body;
            for (const auto& req : api.requests) {
                if (req.method == QLatin1String("POST") && req.path == QLatin1String("/agents/b1/remote_message")) {
                    body = req.jsonBody.toObject();
                }
            }
            return body;
        };

        // Empty text is refused locally: no POST, banner visible, status explains why.
        sendBtn->click();
        QCOMPARE(countMessagePosts(), 0);
        QVERIFY(!banner->isHidden());
        QVERIFY(status->text().contains(QStringLiteral("为空")));

        // A message with an optional title posts JSON text + title; the text box
        // clears after success and the status reflects submission.
        const QString notice = QStringLiteral("请立即重启电脑完成安全更新 | 不要关闭窗口");
        titleEdit->setText(QStringLiteral("IT 通知"));
        textEdit->setPlainText(notice);
        sendBtn->click();
        QCOMPARE(countMessagePosts(), 1);
        const QJsonObject sent = lastMessageBody();
        QCOMPARE(sent.value(QStringLiteral("text")).toString(), notice);
        QCOMPARE(sent.value(QStringLiteral("title")).toString(), QStringLiteral("IT 通知"));
        QTRY_VERIFY(status->text().contains(QStringLiteral("已提交")));
        QVERIFY(textEdit->toPlainText().isEmpty());
        QVERIFY(banner->isHidden());

        // Without a title, only text travels (the server defaults the title).
        titleEdit->clear();
        textEdit->setPlainText(QStringLiteral("第二条通知"));
        sendBtn->click();
        QCOMPARE(countMessagePosts(), 2);
        const QJsonObject sentNoTitle = lastMessageBody();
        QCOMPARE(sentNoTitle.value(QStringLiteral("text")).toString(), QStringLiteral("第二条通知"));
        QVERIFY(!sentNoTitle.contains(QStringLiteral("title")));

        // Over-long text (>1024 UTF-8 bytes) is refused before any request.
        textEdit->setPlainText(QString(1100, QChar('A')));
        sendBtn->click();
        QCOMPARE(countMessagePosts(), 2);
        QVERIFY(!banner->isHidden());
        QVERIFY(status->text().contains(QStringLiteral("超限")));

        // Title >128 bytes is refused as well.
        textEdit->setPlainText(QStringLiteral("正文"));
        titleEdit->setText(QString(140, QChar('T')));
        sendBtn->click();
        QCOMPARE(countMessagePosts(), 2);
        QVERIFY(status->text().contains(QStringLiteral("标题超限")));

        // Server-side rejection (e.g. 403 agents:write missing) surfaces the
        // banner and leaves the draft in place instead of clearing it.
        titleEdit->clear();
        textEdit->setPlainText(QStringLiteral("需要重发的通知"));
        api.nextPostStatus = 403;
        api.nextPostError = QStringLiteral("Forbidden");
        sendBtn->click();
        QCOMPARE(countMessagePosts(), 3);
        QTRY_VERIFY(!banner->isHidden());
        QVERIFY(status->text().contains(QStringLiteral("发送失败")));
        QCOMPARE(textEdit->toPlainText(), QStringLiteral("需要重发的通知"));
        QVERIFY(sendBtn->isEnabled());
    }

    void remoteDesktopWorkspaceRemoteChatSession() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;
        const QString chatPath = QStringLiteral("/agents/b1/remote_chat");
        auto taskReply = [](const QString& taskId) {
            QJsonObject body{{QStringLiteral("success"), true},
                             {QStringLiteral("data"), QJsonObject{{QStringLiteral("task_id"), taskId}}}};
            return MockRemoteDesktopTransport::Reply{QJsonDocument(body).toJson(QJsonDocument::Compact), 200, {}};
        };
        auto statusReply = [](const QString& status, const QString& result, const QString& err = {}) {
            QJsonObject data{{QStringLiteral("id"), 11},
                             {QStringLiteral("status"), status},
                             {QStringLiteral("result"), result}};
            if (!err.isEmpty()) data.insert(QStringLiteral("error"), err);
            QJsonObject body{{QStringLiteral("success"), true}, {QStringLiteral("data"), data}};
            return MockRemoteDesktopTransport::Reply{QJsonDocument(body).toJson(QJsonDocument::Compact), 200, {}};
        };

        zshell::ui::RemoteDesktopWorkspace ws(makeTestBeacon(), &state, &api);
        ws.resize(1200, 760);
        ws.show();
        QVERIFY(QTest::qWaitForWindowExposed(&ws));

        auto* openBtn = ws.findChild<QPushButton*>(QStringLiteral("screenChatOpenBtn"));
        auto* sendBtn = ws.findChild<QPushButton*>(QStringLiteral("screenChatSendBtn"));
        auto* closeBtn = ws.findChild<QPushButton*>(QStringLiteral("screenChatCloseBtn"));
        auto* lockCheck = ws.findChild<QCheckBox*>(QStringLiteral("screenChatLockCheck"));
        auto* sessionEdit = ws.findChild<QLineEdit*>(QStringLiteral("screenChatSessionEdit"));
        auto* inputEdit = ws.findChild<QLineEdit*>(QStringLiteral("screenChatInputEdit"));
        auto* transcript = ws.findChild<QPlainTextEdit*>(QStringLiteral("screenChatTranscript"));
        auto* status = ws.findChild<QLabel*>(QStringLiteral("screenChatStatus"));
        auto* banner = ws.findChild<QFrame*>(QStringLiteral("screenErrorBanner"));
        QVERIFY(openBtn && sendBtn && closeBtn && lockCheck && sessionEdit && inputEdit && transcript && status && banner);
        QVERIFY(openBtn->isEnabled());
        QVERIFY(!sendBtn->isEnabled());
        QVERIFY(!closeBtn->isEnabled());
        QVERIFY(transcript->isReadOnly());
        QVERIFY(!ws.isChatActive());
        QVERIFY(ws.chatSessionId().isEmpty());
        QCOMPARE(ws.chatStatusText(), QStringLiteral("未打开"));

        auto chatPosts = [&api, &chatPath]() {
            QList<QJsonObject> out;
            for (const auto& req : api.requests) {
                if (req.method == QLatin1String("POST") && req.path == chatPath) {
                    out.append(req.jsonBody.toObject());
                }
            }
            return out;
        };
        auto taskGets = [&api](const QString& path) {
            int n = 0;
            for (const auto& req : api.requests) {
                if (req.method == QLatin1String("GET") && req.path == path) n++;
            }
            return n;
        };

        // Send/close while no session is open are local no-ops.
        sendBtn->click();
        closeBtn->click();
        QCOMPARE(chatPosts().size(), 0);

        // Open with lock mode: POST body {op:"open", lock:true}; task 21 is polled
        // while "running", then completed with the agent's "id=chat-…" output.
        lockCheck->setChecked(true);
        const QString chatId = QStringLiteral("chat-0123456789abcdef");
        const QString openOutput = QStringLiteral("chat opened: id=%1\nwindow=520x360 topmost window\ntitle=\"Zshell Operator Chat\"").arg(chatId);
        api.queuedPosts[chatPath] = {taskReply(QStringLiteral("21"))};
        api.queuedGets[QStringLiteral("/agents/b1/tasks/21")] = {
            statusReply(QStringLiteral("running"), QString()),
            statusReply(QStringLiteral("completed"), openOutput),
        };
        openBtn->click();
        QCOMPARE(chatPosts().size(), 1);
        QCOMPARE(chatPosts().last().value(QStringLiteral("op")).toString(), QStringLiteral("open"));
        QVERIFY(chatPosts().last().value(QStringLiteral("lock")).toBool());
        QVERIFY(!openBtn->isEnabled());
        QVERIFY(status->text().contains(QStringLiteral("21")));
        QTRY_VERIFY(ws.isChatActive());
        QCOMPARE(ws.chatSessionId(), chatId);
        QCOMPARE(sessionEdit->text(), chatId);
        QVERIFY(ws.chatStatusText().contains(QStringLiteral("已打开")));
        QVERIFY(sendBtn->isEnabled());
        QVERIFY(closeBtn->isEnabled());
        QVERIFY(transcript->toPlainText().contains(QStringLiteral("chat opened")));
        QVERIFY(taskGets(QStringLiteral("/agents/b1/tasks/21")) >= 2);

        // Empty text is refused locally before any POST.
        inputEdit->setText(QStringLiteral("   "));
        sendBtn->click();
        QCOMPARE(chatPosts().size(), 1);
        QVERIFY(!banner->isHidden());
        QVERIFY(status->text().contains(QStringLiteral("为空")));

        // Over-long text (>1024 bytes) is refused locally too.
        inputEdit->setText(QString(1100, QChar('x')));
        sendBtn->click();
        QCOMPARE(chatPosts().size(), 1);
        QVERIFY(status->text().contains(QStringLiteral("超限")));

        // Send with a pipe in the text: POST {op:"send", session_id, text};
        // task 22 completes with replies that get appended to the transcript.
        const QString line = QStringLiteral("hello | there");
        const QString sendOutput = QStringLiteral("delivered to chat session %1; replies (1):\n  user: hi back").arg(chatId);
        api.queuedPosts[chatPath] = {taskReply(QStringLiteral("22"))};
        api.queuedGets[QStringLiteral("/agents/b1/tasks/22")] = {
            statusReply(QStringLiteral("completed"), sendOutput),
        };
        inputEdit->setText(line);
        sendBtn->click();
        QCOMPARE(chatPosts().size(), 2);
        const QJsonObject sendPayload = chatPosts().last();
        QCOMPARE(sendPayload.value(QStringLiteral("op")).toString(), QStringLiteral("send"));
        QCOMPARE(sendPayload.value(QStringLiteral("session_id")).toString(), chatId);
        QCOMPARE(sendPayload.value(QStringLiteral("text")).toString(), line);
        QVERIFY(ws.isChatActive());
        // Task 22 completes asynchronously on the 700 ms poll timer: the input
        // clears, the reply lands in the transcript, and controls re-enable.
        QTRY_VERIFY(inputEdit->text().isEmpty());
        QTRY_VERIFY(transcript->toPlainText().contains(QStringLiteral("user: hi back")));
        QVERIFY(transcript->toPlainText().contains(QStringLiteral("[我方] ") + line));
        QTRY_VERIFY(status->text().contains(QStringLiteral("已送达")));
        QTRY_VERIFY(sendBtn->isEnabled());

        // Failed task (agent says the window was closed): the session stays
        // flagged so the operator can close it explicitly; banner shows reason.
        api.queuedPosts[chatPath] = {taskReply(QStringLiteral("23"))};
        api.queuedGets[QStringLiteral("/agents/b1/tasks/23")] = {
            statusReply(QStringLiteral("failed"), QString(), QStringLiteral("remote_chat_send: chat session is closed")),
        };
        inputEdit->setText(QStringLiteral("again"));
        sendBtn->click();
        QTRY_VERIFY_WITH_TIMEOUT(status->text().contains(QStringLiteral("失败")), 5000);
        QVERIFY(!banner->isHidden());
        QVERIFY(transcript->toPlainText().contains(QStringLiteral("chat session is closed")));
        QVERIFY(ws.isChatActive());

        // Close posts {op:"close", session_id} and clears the active session.
        api.queuedPosts[chatPath] = {taskReply(QStringLiteral("24"))};
        api.queuedGets[QStringLiteral("/agents/b1/tasks/24")] = {
            statusReply(QStringLiteral("completed"),
                        QStringLiteral("chat closed: id=%1\nclosed_by=operator_closed\ntranscript (2 lines):\n  operator: hello | there\n  user: hi back").arg(chatId)),
        };
        closeBtn->click();
        QCOMPARE(chatPosts().size(), 4);
        const QJsonObject closePayload = chatPosts().last();
        QCOMPARE(closePayload.value(QStringLiteral("op")).toString(), QStringLiteral("close"));
        QCOMPARE(closePayload.value(QStringLiteral("session_id")).toString(), chatId);
        QTRY_VERIFY(!ws.isChatActive());
        QVERIFY(status->text().contains(QStringLiteral("已关闭")));
        QVERIFY(openBtn->isEnabled());
        QVERIFY(!sendBtn->isEnabled());
        QVERIFY(!closeBtn->isEnabled());
        QVERIFY(transcript->toPlainText().contains(QStringLiteral("closed_by=operator_closed")));

        // Open failure from the server (e.g. 403 missing agents:write) surfaces
        // the banner and leaves the controls idle for retry.
        api.queuedPosts[chatPath] = {MockRemoteDesktopTransport::Reply{
            QByteArrayLiteral("{\"error\":\"Forbidden\"}"), 403, QStringLiteral("Forbidden")}};
        openBtn->click();
        QTRY_VERIFY(!banner->isHidden());
        QVERIFY(status->text().contains(QStringLiteral("打开交谈窗口失败")));
        QVERIFY(!ws.isChatActive());
        QVERIFY(openBtn->isEnabled());
        QVERIFY(!sendBtn->isEnabled());
        QVERIFY(!ws.isMonitoring());
    }

    void remoteDesktopWorkspaceHiddenDesktopSession() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;
        zshell::ui::RemoteDesktopWorkspace ws(makeTestBeacon(), &state, &api);
        ws.resize(1200, 660);
        ws.show();
        QVERIFY(QTest::qWaitForWindowExposed(&ws));

        auto* startBtn = ws.findChild<QPushButton*>(QStringLiteral("screenHiddenStartBtn"));
        auto* stopBtn = ws.findChild<QPushButton*>(QStringLiteral("screenHiddenStopBtn"));
        auto* programEdit = ws.findChild<QLineEdit*>(QStringLiteral("screenHiddenProgramEdit"));
        auto* argsEdit = ws.findChild<QLineEdit*>(QStringLiteral("screenHiddenArgsEdit"));
        auto* idEdit = ws.findChild<QLineEdit*>(QStringLiteral("screenHiddenDesktopIdEdit"));
        auto* status = ws.findChild<QLabel*>(QStringLiteral("screenHiddenStatus"));
        auto* banner = ws.findChild<QFrame*>(QStringLiteral("screenErrorBanner"));
        QVERIFY(startBtn && stopBtn && programEdit && argsEdit && idEdit && status && banner);
        QVERIFY(startBtn->isEnabled());
        QVERIFY(!stopBtn->isEnabled());
        QVERIFY(!ws.isHiddenDesktopActive());
        QCOMPARE(ws.hiddenDesktopStatusText(), QStringLiteral("未启动"));

        auto hiddenPosts = [&api]() {
            QList<QJsonObject> out;
            for (const auto& req : api.requests) {
                if (req.method == QLatin1String("POST") && req.path == QLatin1String("/agents/b1/hidden_desktop")) {
                    out.append(req.jsonBody.toObject());
                }
            }
            return out;
        };

        // Stop while idle is a local no-op.
        stopBtn->click();
        QCOMPARE(hiddenPosts().size(), 0);

        // Invalid program names (shell metacharacters) are refused locally.
        programEdit->setText(QStringLiteral("explorer.exe | calc.exe"));
        startBtn->click();
        QCOMPARE(hiddenPosts().size(), 0);
        QVERIFY(!banner->isHidden());
        QVERIFY(status->text().contains(QStringLiteral("程序无效")));
        QVERIFY(!ws.isHiddenDesktopActive());

        // Args with a newline are refused locally as well.
        programEdit->setText(QStringLiteral("explorer.exe"));
        argsEdit->setText(QStringLiteral("line1\nline2"));
        startBtn->click();
        QCOMPARE(hiddenPosts().size(), 0);
        QVERIFY(status->text().contains(QStringLiteral("参数无效")));

        // Valid start: explicit program + args travel in the JSON body.
        argsEdit->setText(QStringLiteral("/root,C:\\Work"));
        startBtn->click();
        QCOMPARE(hiddenPosts().size(), 1);
        const QJsonObject startPayload = hiddenPosts().last();
        QCOMPARE(startPayload.value(QStringLiteral("op")).toString(), QStringLiteral("start"));
        QCOMPARE(startPayload.value(QStringLiteral("program")).toString(), QStringLiteral("explorer.exe"));
        QCOMPARE(startPayload.value(QStringLiteral("args")).toString(), QStringLiteral("/root,C:\\Work"));
        QVERIFY(ws.isHiddenDesktopActive());
        QVERIFY(!startBtn->isEnabled());
        QVERIFY(stopBtn->isEnabled());
        QVERIFY(ws.hiddenDesktopStatusText().contains(QStringLiteral("已启动")));
        QVERIFY(banner->isHidden());
        QVERIFY(!ws.isMonitoring());

        // A second start while active is ignored locally.
        startBtn->click();
        QCOMPARE(hiddenPosts().size(), 1);

        // Stop without an id asks the agent to tear down the active desktop.
        stopBtn->click();
        QCOMPARE(hiddenPosts().size(), 2);
        const QJsonObject stopPayload = hiddenPosts().last();
        QCOMPARE(stopPayload.value(QStringLiteral("op")).toString(), QStringLiteral("stop"));
        QVERIFY(!stopPayload.contains(QStringLiteral("desktop_id")));
        QVERIFY(!ws.isHiddenDesktopActive());
        QVERIFY(startBtn->isEnabled());
        QVERIFY(!stopBtn->isEnabled());
        QVERIFY(status->text().contains(QStringLiteral("已停止")));

        // Empty program falls back to explorer.exe in the payload.
        programEdit->clear();
        argsEdit->clear();
        startBtn->click();
        QCOMPARE(hiddenPosts().size(), 3);
        const QJsonObject defaultStart = hiddenPosts().last();
        QCOMPARE(defaultStart.value(QStringLiteral("program")).toString(), QStringLiteral("explorer.exe"));
        QCOMPARE(defaultStart.value(QStringLiteral("args")).toString(), QString());
        QVERIFY(ws.isHiddenDesktopActive());

        // A stop id must look like hd-N; a bad id is refused without a POST.
        idEdit->setText(QStringLiteral("hd-x"));
        stopBtn->click();
        QCOMPARE(hiddenPosts().size(), 3);
        QVERIFY(!banner->isHidden());
        QVERIFY(status->text().contains(QStringLiteral("无效")));
        QVERIFY(ws.isHiddenDesktopActive());
        QVERIFY(stopBtn->isEnabled());

        // A valid hd-N travels as desktop_id.
        idEdit->setText(QStringLiteral("hd-12"));
        stopBtn->click();
        QCOMPARE(hiddenPosts().size(), 4);
        const QJsonObject idStop = hiddenPosts().last();
        QCOMPARE(idStop.value(QStringLiteral("op")).toString(), QStringLiteral("stop"));
        QCOMPARE(idStop.value(QStringLiteral("desktop_id")).toString(), QStringLiteral("hd-12"));
        QVERIFY(!ws.isHiddenDesktopActive());
        QVERIFY(startBtn->isEnabled());
        QVERIFY(!stopBtn->isEnabled());
        idEdit->clear();

        // A synchronous 409/400 on start keeps the idle state and shows the banner.
        api.nextPostStatus = 409;
        api.nextPostError = QStringLiteral("Conflict");
        startBtn->click();
        QCOMPARE(hiddenPosts().size(), 5);
        QTRY_VERIFY(!banner->isHidden());
        QVERIFY(!ws.isHiddenDesktopActive());
        QVERIFY(startBtn->isEnabled());
        QVERIFY(!stopBtn->isEnabled());
        QVERIFY(status->text().contains(QStringLiteral("启动隐藏桌面失败")));

        // A rejected stop keeps the session active so it can be retried.
        startBtn->click();
        QVERIFY(ws.isHiddenDesktopActive());
        api.nextPostStatus = 500;
        api.nextPostError = QStringLiteral("server error");
        stopBtn->click();
        QCOMPARE(hiddenPosts().size(), 7);
        QTRY_VERIFY(!banner->isHidden());
        QVERIFY(ws.isHiddenDesktopActive());
        QVERIFY(stopBtn->isEnabled());
        QVERIFY(!startBtn->isEnabled());
        QVERIFY(status->text().contains(QStringLiteral("停止隐藏桌面失败")));
        // Retrying succeeds and returns to idle.
        stopBtn->click();
        QCOMPARE(hiddenPosts().size(), 8);
        QVERIFY(!ws.isHiddenDesktopActive());
        QVERIFY(startBtn->isEnabled());
        QVERIFY(!stopBtn->isEnabled());

        // Hidden desktop controls never start or stop the snapshot monitor.
        QVERIFY(!ws.isMonitoring());
        for (const auto& req : api.requests) {
            QVERIFY(req.path != QLatin1String("/agents/b1/screen/start"));
        }
    }

    void remoteDesktopWorkspaceRecordsScreen() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;
        zshell::ui::RemoteDesktopWorkspace ws(makeTestBeacon(), &state, &api);
        ws.resize(1100, 640);
        ws.show();
        QVERIFY(QTest::qWaitForWindowExposed(&ws));

        auto* startBtn = ws.findChild<QPushButton*>(QStringLiteral("screenRecordStartBtn"));
        auto* stopBtn = ws.findChild<QPushButton*>(QStringLiteral("screenRecordStopBtn"));
        auto* status = ws.findChild<QLabel*>(QStringLiteral("screenRecordStatus"));
        auto* banner = ws.findChild<QFrame*>(QStringLiteral("screenErrorBanner"));
        QVERIFY(startBtn && stopBtn && status && banner);
        QVERIFY(startBtn->isEnabled());
        QVERIFY(!stopBtn->isEnabled());
        QVERIFY(!ws.isRecording());
        QCOMPARE(ws.recordStatusText(), QStringLiteral("未录制"));
        QVERIFY(status->text().contains(QStringLiteral("未录制")));

        auto recordPosts = [&api]() {
            QList<QJsonObject> out;
            for (const auto& req : api.requests) {
                if (req.method == QLatin1String("POST") && req.path == QLatin1String("/agents/b1/screen_record")) {
                    out.append(req.jsonBody.toObject());
                }
            }
            return out;
        };

        // Stop is a no-op while idle: nothing is posted.
        stopBtn->click();
        QCOMPARE(recordPosts().size(), 0);

        // Start posts the server-accepted defaults; success flips the buttons
        // and the recording flag, and does not start snapshot monitoring.
        startBtn->click();
        QCOMPARE(recordPosts().size(), 1);
        const QJsonObject startPayload = recordPosts().last();
        QCOMPARE(startPayload.value(QStringLiteral("op")).toString(), QStringLiteral("start"));
        QCOMPARE(startPayload.value(QStringLiteral("display")).toInt(), 0);
        QCOMPARE(startPayload.value(QStringLiteral("fps")).toInt(), 15);
        QCOMPARE(startPayload.value(QStringLiteral("max_seconds")).toInt(), 600);
        QCOMPARE(startPayload.value(QStringLiteral("format")).toString(), QStringLiteral("mp4"));
        QVERIFY(ws.isRecording());
        QVERIFY(!startBtn->isEnabled());
        QVERIFY(stopBtn->isEnabled());
        QVERIFY(ws.recordStatusText().contains(QStringLiteral("录制中")));
        QVERIFY(!ws.isMonitoring());
        QVERIFY(banner->isHidden());

        // A second start while recording is ignored locally.
        startBtn->click();
        QCOMPARE(recordPosts().size(), 1);

        // Stop posts op=stop only and returns to the idle button state.
        stopBtn->click();
        QCOMPARE(recordPosts().size(), 2);
        const QJsonObject stopPayload = recordPosts().last();
        QCOMPARE(stopPayload.value(QStringLiteral("op")).toString(), QStringLiteral("stop"));
        QVERIFY(!stopPayload.contains(QStringLiteral("fps")));
        QVERIFY(!stopPayload.contains(QStringLiteral("max_seconds")));
        QVERIFY(!ws.isRecording());
        QVERIFY(startBtn->isEnabled());
        QVERIFY(!stopBtn->isEnabled());
        QVERIFY(ws.recordStatusText().contains(QStringLiteral("已停止")));

        // A server rejection on start (e.g. agent lacks ffmpeg -> failed task is
        // async, but a synchronous 400/403 is possible) keeps the idle state
        // and surfaces the banner; recording stays false.
        api.nextPostStatus = 400;
        api.nextPostError = QStringLiteral("Bad Request");
        startBtn->click();
        QCOMPARE(recordPosts().size(), 3);
        QTRY_VERIFY(!banner->isHidden());
        QVERIFY(!ws.isRecording());
        QVERIFY(startBtn->isEnabled());
        QVERIFY(!stopBtn->isEnabled());
        QVERIFY(status->text().contains(QStringLiteral("开始录屏失败")));

        // A rejected stop leaves the recording flag and the stop button live so
        // the operator can retry without losing the agent-side recording.
        startBtn->click();
        QVERIFY(ws.isRecording());
        api.nextPostStatus = 500;
        api.nextPostError = QStringLiteral("server error");
        stopBtn->click();
        QCOMPARE(recordPosts().size(), 5);
        QTRY_VERIFY(!banner->isHidden());
        QVERIFY(ws.isRecording());
        QVERIFY(stopBtn->isEnabled());
        QVERIFY(!startBtn->isEnabled());
        QVERIFY(status->text().contains(QStringLiteral("停止录屏失败")));
        // Retry succeeds and returns to idle.
        stopBtn->click();
        QCOMPARE(recordPosts().size(), 6);
        QVERIFY(!ws.isRecording());
        QVERIFY(startBtn->isEnabled());
        QVERIFY(!stopBtn->isEnabled());
    }

    void liveTileSignalsParseAndMapCoordinates() {
        using zshell::net::parseTileSignal;
        using zshell::net::mapTileCanvasPointToCapture;

        // A full frame with two blocks is valid; malformed blocks are dropped.
        const QJsonObject good{
            {QStringLiteral("type"), QStringLiteral("tiles")},
            {QStringLiteral("width"), 128},
            {QStringLiteral("height"), 64},
            {QStringLiteral("tile"), 64},
            {QStringLiteral("full"), true},
            {QStringLiteral("tiles"), QJsonArray{
                QJsonObject{{QStringLiteral("x"), 0}, {QStringLiteral("y"), 0},
                            {QStringLiteral("w"), 64}, {QStringLiteral("h"), 64},
                            {QStringLiteral("data"), QStringLiteral("AAAA")}},
                QJsonObject{{QStringLiteral("x"), 64}, {QStringLiteral("y"), 0},
                            {QStringLiteral("w"), 64}, {QStringLiteral("h"), 64},
                            {QStringLiteral("data"), QStringLiteral("BBBB")}},
            }},
        };
        const auto frame = parseTileSignal(good);
        QVERIFY(frame.has_value());
        QCOMPARE(frame->width, 128);
        QCOMPARE(frame->height, 64);
        QVERIFY(frame->full);
        QCOMPARE(frame->tiles.size(), 2);

        // Not a tiles frame -> rejected.
        QVERIFY(!parseTileSignal(QJsonObject{{QStringLiteral("type"), QStringLiteral("state")}}).has_value());
        // Block outside the announced capture bounds -> dropped entirely.
        QJsonObject outside = good;
        outside.insert(QStringLiteral("tiles"), QJsonArray{QJsonObject{
            {QStringLiteral("x"), 100}, {QStringLiteral("y"), 0}, {QStringLiteral("w"), 64},
            {QStringLiteral("h"), 64}, {QStringLiteral("data"), QStringLiteral("AAAA")}}});
        QVERIFY(!parseTileSignal(outside).has_value());
        // Captures larger than the supported ceiling are not screen frames.
        QJsonObject huge = good;
        huge.insert(QStringLiteral("width"), 99999);
        QVERIFY(!parseTileSignal(huge).has_value());

        // Click mapping on a letterboxed canvas: 128x64 inside 400x300 gives a
        // 400x200 content rect at y=50..250. Edges outside are refused.
        QVERIFY(!mapTileCanvasPointToCapture(QPointF(10, 10), QSize(400, 300), QSize(128, 64)).has_value());
        QVERIFY(!mapTileCanvasPointToCapture(QPointF(10, 290), QSize(400, 300), QSize(128, 64)).has_value());
        const auto mid = mapTileCanvasPointToCapture(QPointF(200, 150), QSize(400, 300), QSize(128, 64));
        QVERIFY(mid.has_value());
        QCOMPARE(mid->x(), 64);
        QCOMPARE(mid->y(), 32);
        const auto right = mapTileCanvasPointToCapture(QPointF(399, 249), QSize(400, 300), QSize(128, 64));
        QVERIFY(right.has_value());
        QCOMPARE(right->x(), 127);
        QCOMPARE(right->y(), 63);
    }

    void remoteDesktopWorkspaceLiveTileDesktopEndToEnd() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;
        const QString startPath = QStringLiteral("/agents/b1/webrtc/start");
        const QString stopPath = QStringLiteral("/agents/b1/webrtc/stop");
        api.queuedPosts[startPath].append(MockRemoteDesktopTransport::Reply{
            QByteArrayLiteral("{\"success\":true,\"data\":{\"session_id\":\"sess-1\",\"agent_id\":\"b1\"}}"), 200, {}});

        zshell::ui::RemoteDesktopWorkspace ws(makeTestBeacon(), &state, &api);
        ws.resize(1000, 700);
        ws.show();
        QVERIFY(QTest::qWaitForWindowExposed(&ws));

        auto* liveBtn = ws.findChild<QToolButton*>(QStringLiteral("screenLiveBtn"));
        auto* inputToggle = ws.findChild<QToolButton*>(QStringLiteral("screenInputToggleBtn"));
        auto* canvas = ws.findChild<zshell::ui::ScreenCanvasWidget*>(QStringLiteral("screenCanvas"));
        QVERIFY(liveBtn && inputToggle && canvas && ws.liveClient());
        QVERIFY(!ws.isLiveModeActive());

        // Start: POST webrtc/start with region=true (tile mode), screen source.
        liveBtn->click();
        QJsonObject startBody;
        bool sawStart = false;
        for (const auto& req : api.requests) {
            if (req.method == QLatin1String("POST") && req.path == startPath) {
                sawStart = true;
                startBody = req.jsonBody.toObject();
            }
        }
        QVERIFY(sawStart);
        QCOMPARE(startBody.value(QStringLiteral("region")).toBool(), true);
        QCOMPARE(startBody.value(QStringLiteral("source")).toString(), QStringLiteral("screen"));
        QCOMPARE(startBody.value(QStringLiteral("width")).toInt(), 1280);
        // A mock transport has no real socket: the client reports a simulated
        // connected state so the rest of the flow is deterministic.
        QCOMPARE(ws.liveClient()->sessionId(), QStringLiteral("sess-1"));
        QVERIFY(ws.liveClient()->isSocketOpen());
        QVERIFY(ws.isLiveModeActive());
        QVERIFY(liveBtn->isChecked());
        QVERIFY(ws.liveStatusText().contains(QStringLiteral("已连接")));
        // A live session owns the capture: the snapshot poll was not started.
        QVERIFY(!ws.isMonitoring());

        // Full tile frame: two halves, red left / green right.
        const QByteArray red = makeSolidJpeg(QColor(230, 20, 20), QSize(64, 64));
        const QByteArray green = makeSolidJpeg(QColor(20, 220, 30), QSize(64, 64));
        const QJsonObject fullFrame{
            {QStringLiteral("type"), QStringLiteral("tiles")},
            {QStringLiteral("width"), 128},
            {QStringLiteral("height"), 64},
            {QStringLiteral("tile"), 64},
            {QStringLiteral("full"), true},
            {QStringLiteral("tiles"), QJsonArray{
                QJsonObject{{QStringLiteral("x"), 0}, {QStringLiteral("y"), 0},
                            {QStringLiteral("w"), 64}, {QStringLiteral("h"), 64},
                            {QStringLiteral("data"), QString::fromLatin1(red.toBase64())}},
                QJsonObject{{QStringLiteral("x"), 64}, {QStringLiteral("y"), 0},
                            {QStringLiteral("w"), 64}, {QStringLiteral("h"), 64},
                            {QStringLiteral("data"), QString::fromLatin1(green.toBase64())}},
            }},
        };
        ws.liveClient()->handleSignalFrame(fullFrame);
        QCOMPARE(canvas->remoteSize(), QSize(128, 64));
        QCOMPARE(canvas->lastTilePaintCount(), 2);
        QCOMPARE(canvas->currentFrame().pixelColor(10, 10).red() > 180, true);
        QCOMPARE(canvas->currentFrame().pixelColor(110, 10).green() > 150, true);
        QVERIFY(ws.liveStatusText().contains(QStringLiteral("全帧")));

        // Change-only delta: blue replaces ONLY the left block; the right one
        // stays green. A delta before any full frame is ignored.
        zshell::ui::ScreenCanvasWidget scratch;
        QCOMPARE(scratch.applyTileSignal(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("tiles")},
            {QStringLiteral("width"), 128}, {QStringLiteral("height"), 64},
            {QStringLiteral("full"), false},
            {QStringLiteral("tiles"), QJsonArray{QJsonObject{
                {QStringLiteral("x"), 0}, {QStringLiteral("y"), 0},
                {QStringLiteral("w"), 64}, {QStringLiteral("h"), 64},
                {QStringLiteral("data"), QString::fromLatin1(red.toBase64())}}}},
        }), false);
        const QByteArray blue = makeSolidJpeg(QColor(20, 30, 230), QSize(64, 64));
        ws.liveClient()->handleSignalFrame(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("tiles")},
            {QStringLiteral("width"), 128}, {QStringLiteral("height"), 64},
            {QStringLiteral("full"), false},
            {QStringLiteral("tiles"), QJsonArray{QJsonObject{
                {QStringLiteral("x"), 0}, {QStringLiteral("y"), 0},
                {QStringLiteral("w"), 64}, {QStringLiteral("h"), 64},
                {QStringLiteral("data"), QString::fromLatin1(blue.toBase64())}}}},
        });
        QCOMPARE(canvas->lastTilePaintCount(), 1);
        QCOMPARE(canvas->currentFrame().pixelColor(10, 10).blue() > 180, true);
        QCOMPARE(canvas->currentFrame().pixelColor(110, 10).green() > 150, true);

        // Control-capability frame: pointer + held input come from the agent.
        ws.liveClient()->handleSignalFrame(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("state")},
            {QStringLiteral("state"), QStringLiteral("input_capabilities")},
            {QStringLiteral("platform"), QStringLiteral("windows")},
            {QStringLiteral("pointer"), true},
            {QStringLiteral("held_input"), true},
        });

        // Input now travels on the signaling socket as {"type":"input","event":
        // {...}} and creates no HTTP task.
        ws.liveClient()->clearSentFrames();
        inputToggle->click();
        QVERIFY(canvas->interactiveInputEnabled());
        QTest::mouseClick(canvas, Qt::LeftButton, Qt::NoModifier, canvas->rect().center());
        QStringList inputTypes;
        QJsonObject downEvent;
        QJsonObject upEvent;
        for (const QString& raw : ws.liveClient()->sentFrames()) {
            const QJsonObject obj = QJsonDocument::fromJson(raw.toUtf8()).object();
            if (obj.value(QStringLiteral("type")).toString() == QLatin1String("input")) {
                const QJsonObject ev = obj.value(QStringLiteral("event")).toObject();
                const QString t = ev.value(QStringLiteral("type")).toString();
                inputTypes.append(t);
                if (t == QLatin1String("mouse_down")) downEvent = ev;
                if (t == QLatin1String("mouse_up")) upEvent = ev;
            }
        }
        // A click arrives as the held-input pair (press + release) when the
        // agent reports held_input capability; both carry remote coordinates.
        QVERIFY(inputTypes.contains(QStringLiteral("mouse_down")));
        QVERIFY(inputTypes.contains(QStringLiteral("mouse_up")));
        QVERIFY(downEvent.contains(QStringLiteral("x")));
        QVERIFY(downEvent.contains(QStringLiteral("y")));
        QCOMPARE(downEvent.value(QStringLiteral("button")).toString(), QStringLiteral("left"));
        QVERIFY(upEvent.contains(QStringLiteral("x")));
        QVERIFY(upEvent.contains(QStringLiteral("y")));
        for (const auto& req : api.requests) {
            QVERIFY(req.path != QLatin1String("/api/agents/b1/input"));
        }

        // Stop: socket `stop` frame plus POST webrtc/stop carrying the session.
        liveBtn->click();
        bool sawStop = false;
        for (const auto& req : api.requests) {
            if (req.method == QLatin1String("POST") && req.path == stopPath) {
                sawStop = true;
                QCOMPARE(req.jsonBody.toObject().value(QStringLiteral("session_id")).toString(),
                         QStringLiteral("sess-1"));
            }
        }
        QVERIFY(sawStop);
        QVERIFY(!ws.isLiveModeActive());
        QVERIFY(!liveBtn->isChecked());
        QVERIFY(ws.findChild<QPushButton*>(QStringLiteral("screenStartBtn"))->isEnabled());
    }

    // An operator who cancels while the start HTTP request is still in flight
    // must not end up with a live socket: the late start reply opens nothing,
    // does not resurrect the session, and a stale stop reply cannot tear down
    // a newer session.
    void liveDesktopClientCancelDuringStartInFlight() {
        using zshell::net::LiveDesktopClient;
        MockRemoteDesktopTransport api;
        const QString startPath = QStringLiteral("/agents/b1/webrtc/start");
        api.deferNextPost(startPath);

        LiveDesktopClient client(&api, QStringLiteral("b1"));
        QSignalSpy stoppedSpy(&client, &LiveDesktopClient::stopped);

        client.start(QStringLiteral("720p"), 0, false, QStringLiteral("screen"),
                     QStringLiteral("mic"), 0, QStringLiteral("standard"), 0);
        QVERIFY(api.deferredPosts.contains(startPath));
        QCOMPARE(api.deferredPosts[startPath].size(), 1);
        QCOMPARE(client.status(), QStringLiteral("connecting"));

        // Cancel before the start reply arrives. With no session id yet, stop
        // completes locally: stopped fires exactly once immediately.
        client.stop();
        QCOMPARE(stoppedSpy.count(), 1);
        QCOMPARE(client.status(), QStringLiteral("idle"));
        QVERIFY(client.sessionId().isEmpty());
        QVERIFY(!client.isActive());

        // The late start reply must be ignored (stale generation): no
        // session id, no socket, no status change.
        QVERIFY(api.releaseDeferredPost(startPath));
        QVERIFY(client.sessionId().isEmpty());
        QVERIFY(!client.isActive());
        QVERIFY(!client.isSocketOpen());
        QCOMPARE(client.status(), QStringLiteral("idle"));
        QCOMPARE(stoppedSpy.count(), 1);

        // Touchdown: the HTTP start never ran after the cancel, so there is
        // nothing to stop server-side yet.
        bool sawStopPost = false;
        for (const auto& req : api.requests) {
            if (req.path == QLatin1String("/agents/b1/webrtc/stop")) {
                sawStopPost = true;
            }
        }
        QVERIFY(!sawStopPost);
    }

    // Two overlapping start() calls: the first one's late reply must not
    // overwrite the second session.
    void liveDesktopClientStaleStartReplyDoesNotReplaceNewerSession() {
        using zshell::net::LiveDesktopClient;
        MockRemoteDesktopTransport api;
        const QString startPath = QStringLiteral("/agents/b1/webrtc/start");
        api.deferNextPost(startPath); // first start deferred
        api.queuedPosts[startPath].append(MockRemoteDesktopTransport::Reply{
            QByteArrayLiteral("{\"success\":true,\"data\":{\"session_id\":\"second-sess\",\"agent_id\":\"b1\"}}"),
            200, {}});

        LiveDesktopClient client(&api, QStringLiteral("b1"));
        client.start(QStringLiteral("720p"), 0, false, QStringLiteral("screen"),
                     QStringLiteral("mic"), 0, QStringLiteral("standard"), 0);
        QCOMPARE(api.deferredPosts[startPath].size(), 1);
        client.start(QStringLiteral("720p"), 0, false, QStringLiteral("screen"),
                     QStringLiteral("mic"), 0, QStringLiteral("standard"), 0);
        QCOMPARE(client.sessionId(), QStringLiteral("second-sess"));

        // Releasing the first (stale) start reply must not clobber it.
        QVERIFY(api.releaseDeferredPost(startPath));
        QCOMPARE(client.sessionId(), QStringLiteral("second-sess"));
        QVERIFY(client.isSocketOpen());
    }

    // An agent clipboard push must not overwrite an unsent operator draft;
    // an explicit history load still replaces it.
    void remoteDesktopWorkspaceAgentClipboardPreservesOperatorDraft() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;
        api.queuedPosts[QStringLiteral("/agents/b1/webrtc/start")].append(MockRemoteDesktopTransport::Reply{
            QByteArrayLiteral("{\"success\":true,\"data\":{\"session_id\":\"sess-draft\",\"agent_id\":\"b1\"}}"),
            200, {}});
        zshell::ui::RemoteDesktopWorkspace ws(makeTestBeacon(), &state, &api);
        ws.show();
        QVERIFY(QTest::qWaitForWindowExposed(&ws));
        auto* liveBtn = ws.findChild<QToolButton*>(QStringLiteral("screenLiveBtn"));
        auto* edit = ws.findChild<QPlainTextEdit*>(QStringLiteral("screenClipboardEdit"));
        QVERIFY(liveBtn && edit && ws.liveClient());
        liveBtn->click();
        QVERIFY(ws.liveClient()->isSocketOpen());

        // First push fills the empty editor.
        ws.liveClient()->handleSignalFrame(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("clipboard")},
            {QStringLiteral("text"), QStringLiteral("first target value")},
            {QStringLiteral("source"), QStringLiteral("agent")},
            {QStringLiteral("truncated"), false},
        });
        QCOMPARE(edit->toPlainText(), QStringLiteral("first target value"));

        // The operator starts typing a draft (not yet sent).
        edit->setPlainText(QStringLiteral("my unsent draft"));
        ws.liveClient()->handleSignalFrame(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("clipboard")},
            {QStringLiteral("text"), QStringLiteral("second target value")},
            {QStringLiteral("source"), QStringLiteral("agent")},
            {QStringLiteral("truncated"), false},
        });
        // Draft survived; the last-known remote value is still tracked.
        QCOMPARE(edit->toPlainText(), QStringLiteral("my unsent draft"));
        QCOMPARE(ws.lastClipboardText(), QStringLiteral("second target value"));

        // Explicit history load replaces it.
        ws.liveClient()->handleSignalFrame(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("clipboard")},
            {QStringLiteral("text"), QStringLiteral("from history")},
            {QStringLiteral("source"), QStringLiteral("history")},
            {QStringLiteral("truncated"), false},
        });
        QCOMPARE(edit->toPlainText(), QStringLiteral("from history"));
    }

    void remoteDesktopWorkspaceLiveClipboardSyncEndToEnd() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;
        const QString startPath = QStringLiteral("/agents/b1/webrtc/start");
        api.queuedPosts[startPath].append(MockRemoteDesktopTransport::Reply{
            QByteArrayLiteral("{\"success\":true,\"data\":{\"session_id\":\"sess-clip\",\"agent_id\":\"b1\"}}"),
            200, {}});

        zshell::ui::RemoteDesktopWorkspace ws(makeTestBeacon(), &state, &api);
        ws.resize(1100, 900);
        ws.show();
        QVERIFY(QTest::qWaitForWindowExposed(&ws));

        auto* liveBtn = ws.findChild<QToolButton*>(QStringLiteral("screenLiveBtn"));
        auto* syncBtn = ws.findChild<QToolButton*>(QStringLiteral("screenClipboardSyncBtn"));
        auto* sendBtn = ws.findChild<QPushButton*>(QStringLiteral("screenClipboardSendBtn"));
        auto* getBtn = ws.findChild<QPushButton*>(QStringLiteral("screenClipboardGetBtn"));
        auto* historyBtn = ws.findChild<QPushButton*>(QStringLiteral("screenClipboardHistoryBtn"));
        auto* copyBtn = ws.findChild<QPushButton*>(QStringLiteral("screenClipboardCopyBtn"));
        auto* edit = ws.findChild<QPlainTextEdit*>(QStringLiteral("screenClipboardEdit"));
        auto* historyCombo = ws.findChild<QComboBox*>(QStringLiteral("screenClipboardHistoryCombo"));
        auto* statusLabel = ws.findChild<QLabel*>(QStringLiteral("screenClipboardStatus"));
        auto* errorLabel = ws.findChild<QLabel*>(QStringLiteral("screenErrorLabel"));
        QVERIFY(liveBtn && syncBtn && sendBtn && getBtn && historyBtn && copyBtn && edit && historyCombo);
        QVERIFY(statusLabel && errorLabel && ws.liveClient());

        // Offline: every clipboard control that talks to the target is disabled
        // and clicking one creates no request and no signaling frame.
        QVERIFY(!sendBtn->isEnabled());
        QVERIFY(!getBtn->isEnabled());
        QVERIFY(!historyBtn->isEnabled());
        QVERIFY(ws.isClipboardSyncEnabled());
        QVERIFY(syncBtn->isChecked());
        sendBtn->click();
        getBtn->click();
        historyBtn->click();
        QVERIFY(ws.liveClient()->sentFrames().isEmpty());
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("未同步")));

        // Start live: on connected the client aligns the agent watcher with the
        // panel toggle (enabled by default).
        liveBtn->click();
        QVERIFY(ws.isLiveModeActive());
        QVERIFY(ws.liveClient()->sessionId() == QStringLiteral("sess-clip"));
        auto framesOfType = [&](const QString& type) {
            QList<QJsonObject> out;
            for (const QString& raw : ws.liveClient()->sentFrames()) {
                const QJsonObject obj = QJsonDocument::fromJson(raw.toUtf8()).object();
                if (obj.value(QStringLiteral("type")).toString() == type) {
                    out.append(obj);
                }
            }
            return out;
        };
        {
            const auto watch = framesOfType(QStringLiteral("clipboard_watch"));
            QVERIFY(!watch.isEmpty());
            QCOMPARE(watch.last().value(QStringLiteral("enabled")).toBool(), true);
        }
        QVERIFY(sendBtn->isEnabled() && getBtn->isEnabled() && historyBtn->isEnabled());
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("等待目标剪贴板")));

        // Agent -> operator: a target clipboard change arrives on the signaling
        // socket and fills the editor; nothing goes through HTTP.
        QSignalSpy clipSpy(ws.liveClient(), &zshell::net::LiveDesktopClient::clipboardReceived);
        const int requestsBefore = api.requests.size();
        ws.liveClient()->handleSignalFrame(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("clipboard")},
            {QStringLiteral("text"), QStringLiteral("from target\nline2")},
            {QStringLiteral("source"), QStringLiteral("agent")},
            {QStringLiteral("truncated"), false},
        });
        QCOMPARE(clipSpy.count(), 1);
        const QList<QVariant> sigArgs = clipSpy.takeFirst();
        QCOMPARE(sigArgs.at(0).toString(), QStringLiteral("from target\nline2"));
        QCOMPARE(sigArgs.at(1).toString(), QStringLiteral("agent"));
        QCOMPARE(sigArgs.at(2).toBool(), false);
        QCOMPARE(ws.lastClipboardText(), QStringLiteral("from target\nline2"));
        QCOMPARE(ws.lastClipboardSource(), QStringLiteral("agent"));
        QCOMPARE(edit->toPlainText(), QStringLiteral("from target\nline2"));
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("目标剪贴板已变化")));
        QVERIFY(copyBtn->isEnabled());
        QVERIFY(api.requests.size() == requestsBefore);

        // A truncated frame is reported as truncated in the status line.
        ws.liveClient()->handleSignalFrame(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("clipboard")},
            {QStringLiteral("text"), QString::fromUtf8(QByteArray(65536, 'a'))},
            {QStringLiteral("source"), QStringLiteral("agent")},
            {QStringLiteral("truncated"), true},
        });
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("已截断")));
        QCOMPARE(ws.lastClipboardText().size(), 65536);

        // History list: previews only, newest first; choosing an entry asks the
        // agent for that index and the full remembered value comes back as a
        // source=history clipboard frame.
        ws.liveClient()->handleSignalFrame(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("clipboard_history")},
            {QStringLiteral("total"), 2},
            {QStringLiteral("items"), QJsonArray{
                QJsonObject{{QStringLiteral("index"), 0}, {QStringLiteral("preview"), QStringLiteral("newest")},
                            {QStringLiteral("bytes"), 6}, {QStringLiteral("at"), QStringLiteral("2026-12-20T00:00:00Z")}},
                QJsonObject{{QStringLiteral("index"), 1}, {QStringLiteral("preview"), QStringLiteral("older")},
                            {QStringLiteral("bytes"), 5}, {QStringLiteral("at"), QStringLiteral("2026-12-20T00:00:01Z")}},
            }},
        });
        QCOMPARE(historyCombo->count(), 2);
        QCOMPARE(ws.clipboardHistoryCount(), 2);
        QVERIFY(historyCombo->itemText(0).contains(QStringLiteral("newest")));
        QCOMPARE(historyCombo->itemData(1).toInt(), 1);
        QVERIFY(historyCombo->isEnabled());
        historyCombo->setCurrentIndex(1);
        emit historyCombo->activated(1);
        {
            const auto gets = framesOfType(QStringLiteral("clipboard_history_get"));
            QVERIFY(!gets.isEmpty());
            QCOMPARE(gets.last().value(QStringLiteral("index")).toInt(), 1);
        }
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("正在载入历史条目 #1")));
        ws.liveClient()->handleSignalFrame(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("clipboard")},
            {QStringLiteral("text"), QStringLiteral("older full value")},
            {QStringLiteral("source"), QStringLiteral("history")},
            {QStringLiteral("truncated"), false},
        });
        QCOMPARE(edit->toPlainText(), QStringLiteral("older full value"));
        QCOMPARE(ws.lastClipboardSource(), QStringLiteral("history"));
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("已载入历史条目")));

        // Sync toggle off: clipboard_watch enabled=false goes out; the manual
        // read/send controls stay available.
        syncBtn->click();
        QVERIFY(!ws.isClipboardSyncEnabled());
        {
            const auto watch = framesOfType(QStringLiteral("clipboard_watch"));
            QVERIFY(!watch.isEmpty());
            QCOMPARE(watch.last().value(QStringLiteral("enabled")).toBool(), false);
        }
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("实时同步已关闭")));
        QVERIFY(sendBtn->isEnabled() && getBtn->isEnabled());

        // Operator -> target: the editor text is sent as clipboard_set on the
        // same socket; the agent's confirmation (source=operator) updates it.
        ws.liveClient()->clearSentFrames();
        edit->setPlainText(QStringLiteral("echo hello\n"));
        sendBtn->click();
        {
            const auto sets = framesOfType(QStringLiteral("clipboard_set"));
            QCOMPARE(sets.size(), 1);
            QCOMPARE(sets.first().value(QStringLiteral("text")).toString(), QStringLiteral("echo hello\n"));
        }
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("已发送到目标")));
        ws.liveClient()->handleSignalFrame(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("clipboard")},
            {QStringLiteral("text"), QStringLiteral("echo hello\n")},
            {QStringLiteral("source"), QStringLiteral("operator")},
            {QStringLiteral("truncated"), false},
        });
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("目标剪贴板已更新")));

        // Local validation: empty and oversized text create no frame.
        ws.liveClient()->clearSentFrames();
        edit->setPlainText(QString{});
        sendBtn->click();
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("剪贴板内容为空")));
        QVERIFY(framesOfType(QStringLiteral("clipboard_set")).isEmpty());
        edit->setPlainText(QString::fromUtf8(QByteArray(64 * 1024 + 1, 'x')));
        sendBtn->click();
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("超限")));
        QVERIFY(framesOfType(QStringLiteral("clipboard_set")).isEmpty());
        QVERIFY(errorLabel->text().contains(QStringLiteral("65536")));

        // Manual pull: clipboard_get goes out on the signaling socket.
        getBtn->click();
        QCOMPARE(framesOfType(QStringLiteral("clipboard_get")).size(), 1);
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("已请求目标剪贴板")));

        // History list request is a tiny clipboard_history frame with limit 20.
        historyBtn->click();
        {
            const auto lists = framesOfType(QStringLiteral("clipboard_history"));
            QVERIFY(!lists.isEmpty());
            QCOMPARE(lists.last().value(QStringLiteral("limit")).toInt(), 20);
        }

        // Server/agent refusal (rate limit, lost control lease, oversize) comes
        // back as clipboard_error and is shown without tearing the live session down.
        ws.liveClient()->handleSignalFrame(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("clipboard_error")},
            {QStringLiteral("reason"), QStringLiteral("clipboard rate limit exceeded")},
        });
        QVERIFY(ws.isLiveModeActive());
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("剪贴板失败")));
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("rate limit")));
        QVERIFY(errorLabel->text().contains(QStringLiteral("rate limit")));
        // Clear the banner for the next checks.
        ws.clearErrorBanner();

        // No clipboard frame ever became an HTTP request.
        for (const auto& req : api.requests) {
            QVERIFY(!req.path.contains(QStringLiteral("/clipboard")));
            QVERIFY(!req.path.contains(QStringLiteral("/input")));
        }

        // Stop: local clipboard state is reset and controls are disabled again.
        liveBtn->click();
        QVERIFY(!ws.isLiveModeActive());
        QVERIFY(ws.lastClipboardText().isEmpty());
        QVERIFY(edit->toPlainText().isEmpty());
        QCOMPARE(historyCombo->count(), 0);
        QVERIFY(ws.clipboardStatusText().contains(QStringLiteral("未同步")));
        QVERIFY(!sendBtn->isEnabled() && !getBtn->isEnabled() && !historyBtn->isEnabled());
        QVERIFY(!copyBtn->isEnabled());
    }

    void beaconManageWorkspaceCoversFiveTabs() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;
        api.configResponse = QJsonDocument(QJsonObject{
            {QStringLiteral("success"), true},
            {QStringLiteral("data"), QJsonObject{
                {QStringLiteral("agent_id"), QStringLiteral("b1")},
                {QStringLiteral("effective"), QJsonObject{
                    {QStringLiteral("sleep"), 15},
                    {QStringLiteral("jitter"), 25},
                }},
            }},
        }).toJson(QJsonDocument::Compact);

        api.tokensResponse = QJsonDocument(QJsonObject{
            {QStringLiteral("success"), true},
            {QStringLiteral("data"), QJsonArray{
                QJsonObject{
                    {QStringLiteral("id"), 7},
                    {QStringLiteral("pid"), 1024},
                    {QStringLiteral("process_name"), QStringLiteral("winlogon.exe")},
                    {QStringLiteral("domain"), QStringLiteral("NT AUTHORITY")},
                    {QStringLiteral("username"), QStringLiteral("SYSTEM")},
                    {QStringLiteral("integrity"), QStringLiteral("System")},
                    {QStringLiteral("source"), QStringLiteral("steal")},
                    {QStringLiteral("active"), true},
                },
            }},
        }).toJson(QJsonDocument::Compact);

        api.timelineResponse = QJsonDocument(QJsonObject{
            {QStringLiteral("success"), true},
            {QStringLiteral("data"), QJsonObject{
                {QStringLiteral("total"), 3},
                {QStringLiteral("events"), QJsonArray{
                    QJsonObject{
                        {QStringLiteral("time"), QStringLiteral("2026-12-17T03:00:00Z")},
                        {QStringLiteral("kind"), QStringLiteral("task")},
                        {QStringLiteral("type"), QStringLiteral("shell")},
                        {QStringLiteral("title"), QStringLiteral("whoami")},
                        {QStringLiteral("status"), QStringLiteral("completed")},
                    },
                }},
            }},
        }).toJson(QJsonDocument::Compact);

        zshell::ui::BeaconManageWorkspace manage(makeTestBeacon(), &state, &api);
        auto* tabs = manage.findChild<QTabWidget*>(QStringLiteral("manageTabs"));
        QVERIFY(tabs != nullptr);
        QCOMPARE(tabs->count(), 4);
        QCOMPARE(tabs->tabText(0), QStringLiteral("配置"));
        QCOMPARE(tabs->tabText(1), QStringLiteral("持久化"));
        QCOMPARE(tabs->tabText(2), QStringLiteral("Token"));
        QCOMPARE(tabs->tabText(3), QStringLiteral("系统管理"));
        QVERIFY(manage.findChild<QWidget*>(QStringLiteral("manageTrafficTab")) == nullptr);
        // P2 interaction/media actions are no longer buried in a workspace
        // tab; they live on the beacon right-click menu (see
        // test_beacon_table's interactionActions* cases).
        QVERIFY(manage.findChild<QWidget*>(QStringLiteral("manageP2Tab")) == nullptr);

        auto* sleepSpin = manage.findChild<QSpinBox*>(QStringLiteral("manageSleepSpin"));
        auto* jitterSpin = manage.findChild<QSpinBox*>(QStringLiteral("manageJitterSpin"));
        QVERIFY(sleepSpin && jitterSpin);
        QCOMPARE(sleepSpin->value(), 15);
        QCOMPARE(jitterSpin->value(), 25);

        // Apply Sleep/Jitter
        sleepSpin->setValue(30);
        jitterSpin->setValue(20);
        auto* applySleepBtn = manage.findChild<QPushButton*>(QStringLiteral("manageApplySleepBtn"));
        QVERIFY(applySleepBtn != nullptr);
        applySleepBtn->click();

        // Keep-Awake
        auto* keepAwakeBtn = manage.findChild<QPushButton*>(QStringLiteral("manageKeepAwakeBtn"));
        QVERIFY(keepAwakeBtn != nullptr);
        keepAwakeBtn->click();

        // Kill Date
        auto* setKillDateBtn = manage.findChild<QPushButton*>(QStringLiteral("manageSetKillDateBtn"));
        QVERIFY(setKillDateBtn != nullptr);
        setKillDateBtn->click();

        // Transport
        auto* migrateTransportBtn = manage.findChild<QPushButton*>(QStringLiteral("manageTransportBtn"));
        QVERIFY(migrateTransportBtn != nullptr);
        migrateTransportBtn->click();

        // Persistence
        auto* persistInstallBtn = manage.findChild<QPushButton*>(QStringLiteral("managePersistInstallBtn"));
        QVERIFY(persistInstallBtn != nullptr);
        persistInstallBtn->click();

        // Token
        auto* tokenTable = manage.findChild<QTableView*>(QStringLiteral("manageTokenTable"));
        QVERIFY(tokenTable && tokenTable->model());
        QCOMPARE(tokenTable->model()->rowCount(), 1);
        auto* makeUserEdit = manage.findChild<QLineEdit*>(QStringLiteral("manageTokenMakeUserEdit"));
        auto* makeBtn = manage.findChild<QPushButton*>(QStringLiteral("manageTokenMakeBtn"));
        auto* revertBtn = manage.findChild<QPushButton*>(QStringLiteral("manageTokenRevertBtn"));
        QVERIFY(makeUserEdit && makeBtn && revertBtn);
        makeUserEdit->setText(QStringLiteral("CORP\\admin"));
        makeBtn->click();
        revertBtn->click();

        // System administration tab dispatches to the new endpoints.
        auto* svcName = manage.findChild<QLineEdit*>(QStringLiteral("manageSysadminSvcNameEdit"));
        auto* svcBtn = manage.findChild<QPushButton*>(QStringLiteral("manageSysadminSvcBtn"));
        QVERIFY(svcName && svcBtn);
        svcName->setText(QStringLiteral("Spooler"));
        svcBtn->click();

        auto* proxyServer = manage.findChild<QLineEdit*>(QStringLiteral("manageSysadminProxyServerEdit"));
        auto* proxyBtn = manage.findChild<QPushButton*>(QStringLiteral("manageSysadminProxyBtn"));
        QVERIFY(proxyServer && proxyBtn);
        proxyServer->setText(QStringLiteral("127.0.0.1:8080"));
        proxyBtn->click();

        auto* hostsBtn = manage.findChild<QPushButton*>(QStringLiteral("manageSysadminHostsBtn"));
        QVERIFY(hostsBtn != nullptr);
        hostsBtn->click();

        auto* lockBtn = manage.findChild<QPushButton*>(QStringLiteral("manageSysadminLockBtn"));
        QVERIFY(lockBtn != nullptr);
        lockBtn->click();

        auto* regPath = manage.findChild<QLineEdit*>(QStringLiteral("manageSysadminRegPathEdit"));
        auto* regBtn = manage.findChild<QPushButton*>(QStringLiteral("manageSysadminRegBtn"));
        QVERIFY(regPath && regBtn);
        regPath->setText(QStringLiteral("HKLM\\Software"));
        regBtn->click();

        auto* msgEdit = manage.findChild<QPlainTextEdit*>(QStringLiteral("manageSysadminMsgEdit"));
        auto* msgBtn = manage.findChild<QPushButton*>(QStringLiteral("manageSysadminMsgBtn"));
        QVERIFY(msgEdit && msgBtn);
        msgEdit->setPlainText(QStringLiteral("Security notice"));
        msgBtn->click();

        auto hasReq = [&](const QString& method, const QString& pathSuffix) {
            for (const auto& r : api.requests) {
                if (r.method == method && r.path.contains(pathSuffix)) {
                    return true;
                }
            }
            return false;
        };

        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/set_sleep")));
        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/keep_awake")));
        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/kill_date")));
        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/transport")));
        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/persistence")));
        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/token/make")));
        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/token/revert")));
        QVERIFY(!hasReq(QStringLiteral("GET"), QStringLiteral("/api/agents/b1/timeline")));
        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/service_manage")));
        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/proxy")));
        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/hosts")));
        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/power")));
        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/reg_list")));
        QVERIFY(hasReq(QStringLiteral("POST"), QStringLiteral("/agents/b1/remote_message")));
    }

    void mainWindowMountsScreenAndManageWorkspaces() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;
        const auto b = makeTestBeacon();
        state.setBeacons({b});

        zshell::ui::MainWindow win(&state, &api);

        win.openBeaconWorkspace(QStringLiteral("screen"), b);
        QVERIFY(win.hasWorkspaceWindow(QStringLiteral("screen:b1")));
        auto* screenWindow = win.workspaceWindow(QStringLiteral("screen:b1"));
        QVERIFY(screenWindow != nullptr);
        QVERIFY(screenWindow->isWindow());
        QVERIFY(screenWindow->isVisible());
        QVERIFY(qobject_cast<zshell::ui::RemoteDesktopWorkspace*>(screenWindow->content()) != nullptr);

        win.openBeaconWorkspace(QStringLiteral("manage"), b);
        QVERIFY(win.hasWorkspaceWindow(QStringLiteral("manage:b1")));
        auto* manageWindow = win.workspaceWindow(QStringLiteral("manage:b1"));
        QVERIFY(manageWindow != nullptr);
        QVERIFY(manageWindow->isWindow());
        QVERIFY(manageWindow->isVisible());
        QVERIFY(manageWindow != screenWindow);
        QVERIFY(qobject_cast<zshell::ui::BeaconManageWorkspace*>(manageWindow->content()) != nullptr);
        QCOMPARE(win.workspaceWindowCount(), 2);
    }

    void remoteDesktopGuardsStaleStartAndInFlightChatSubmit() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;
        zshell::ui::RemoteDesktopWorkspace ws(makeTestBeacon(), &state, &api);

        // 1. Defer the first /screen/start POST, stop, and restart monitoring.
        api.deferredPaths.append(QStringLiteral("/agents/b1/screen/start"));
        ws.startMonitoring();
        QVERIFY(ws.isMonitoring());
        QCOMPARE(api.deferredPosts.value(QStringLiteral("/agents/b1/screen/start")).size(), 1);

        ws.stopMonitoring();
        QVERIFY(!ws.isMonitoring());

        // Second start succeeds immediately.
        ws.startMonitoring();
        QVERIFY(ws.isMonitoring());

        // Now deliver a late 500 failure for the superseded first start request:
        // it must NOT stop the active second monitoring session.
        auto staleStartCb = api.deferredPosts[QStringLiteral("/agents/b1/screen/start")].takeFirst();
        staleStartCb(QByteArrayLiteral("{\"error\":\"stale boom\"}"), 500, QStringLiteral("Internal Server Error"));
        QVERIFY(ws.isMonitoring());
        ws.stopMonitoring();

        // 2. Open a chat session so send/close are active, then defer POST /remote_chat for send.
        api.queuedPosts[QStringLiteral("/agents/b1/remote_chat")].append({
            QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":401}}"), 200, {}
        });
        api.queuedGets[QStringLiteral("/agents/b1/tasks/401")].append({
            QByteArrayLiteral("{\"success\":true,\"data\":{\"status\":\"completed\",\"result\":\"chat opened: id=chat-abc123\"}}"),
            200, {}
        });
        ws.openRemoteChat();
        ws.pollChatTask();
        QVERIFY(ws.isChatActive());

        auto* inputEdit = ws.findChild<QLineEdit*>(QStringLiteral("screenChatInputEdit"));
        auto* sendBtn = ws.findChild<QPushButton*>(QStringLiteral("screenChatSendBtn"));
        auto* closeBtn = ws.findChild<QPushButton*>(QStringLiteral("screenChatCloseBtn"));
        QVERIFY(inputEdit && sendBtn && closeBtn);
        inputEdit->setText(QStringLiteral("hello target"));

        auto countChatPosts = [&api]() {
            int n = 0;
            for (const auto& r : api.requests) {
                if (r.method == QLatin1String("POST") && r.path == QLatin1String("/agents/b1/remote_chat")) ++n;
            }
            return n;
        };
        const int beforePosts = countChatPosts();

        api.deferredPaths.append(QStringLiteral("/agents/b1/remote_chat"));
        ws.sendRemoteChat();
        QCOMPARE(countChatPosts(), beforePosts + 1);
        // While POST /remote_chat is still in flight (before task_id returns),
        // buttons must be disabled and duplicate calls must be ignored.
        QVERIFY(!sendBtn->isEnabled());
        QVERIFY(!closeBtn->isEnabled());
        ws.sendRemoteChat();
        ws.closeRemoteChat();
        QCOMPARE(countChatPosts(), beforePosts + 1);

        // Complete the deferred send with an error so buttons re-enable cleanly.
        auto sendCb = api.deferredPosts[QStringLiteral("/agents/b1/remote_chat")].takeFirst();
        sendCb(QByteArrayLiteral("{\"error\":\"offline\"}"), 503, QStringLiteral("Unavailable"));
        QVERIFY(sendBtn->isEnabled());
        QVERIFY(closeBtn->isEnabled());
    }

    void screenCanvasClearFrameDropsQueuedDecode() {
        zshell::ui::ScreenCanvasWidget canvas;
        auto* worker = canvas.decodeWorker();
        QVERIFY(worker != nullptr);

        // Pause the decode worker, submit a stale red frame, then clearFrame()
        // before unpausing: the stale frame must never paint onto the canvas.
        worker->setPaused(true);
        canvas.submitJpegFrame(makeSolidJpeg(QColor(230, 20, 20), QSize(320, 240)));
        canvas.clearFrame();
        worker->setPaused(false);
        QTest::qWait(80);
        QVERIFY(canvas.currentFrame().isNull());

        // A fresh green frame submitted after clearFrame() must still decode and render.
        canvas.submitJpegFrame(makeSolidJpeg(QColor(20, 210, 40), QSize(320, 240)));
        QTRY_VERIFY_WITH_TIMEOUT(!canvas.currentFrame().isNull(), 3000);
        QCOMPARE(canvas.remoteSize(), QSize(320, 240));
    }

    void remoteDesktopGuardsPollGenerationLiveFramesAndInFlightOps() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;
        const QString shotPath = QStringLiteral("/agents/b1/screenshot?format=json");
        zshell::ui::RemoteDesktopWorkspace ws(makeTestBeacon(), &state, &api);

        auto countShotGets = [&api, &shotPath]() {
            int n = 0;
            for (const auto& r : api.requests) {
                if (r.method == QLatin1String("GET") && r.path == shotPath) ++n;
            }
            return n;
        };

        // 1. Monitoring restart must not wedge behind an old in-flight screenshot GET,
        // and the old GET finishing late must not clear the new generation's in-flight flag.
        const int beforeGets = countShotGets();
        api.deferredGetPaths.append(shotPath);
        api.deferredGetPaths.append(shotPath);
        api.deferredPaths.append(QStringLiteral("/agents/b1/screen/start"));
        api.deferredPaths.append(QStringLiteral("/agents/b1/screen/start"));
        ws.startMonitoring();
        QCOMPARE(countShotGets(), beforeGets + 1);
        QCOMPARE(api.deferredGets[shotPath].size(), 1);

        ws.stopMonitoring();
        ws.startMonitoring();
        // New generation issued GET #2 immediately without waiting for stale GET #1.
        QCOMPARE(countShotGets(), beforeGets + 2);
        QCOMPARE(api.deferredGets[shotPath].size(), 2);

        // Stale GET #1 finishes late: must NOT clear GET #2's m_pollInFlight flag.
        auto staleGetCb = api.deferredGets[shotPath].takeFirst();
        staleGetCb(QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {});
        ws.fetchLatestScreenshot();
        QCOMPARE(countShotGets(), beforeGets + 2);

        // Finish GET #2 cleanly so polling unlocks.
        auto freshGetCb = api.deferredGets[shotPath].takeFirst();
        freshGetCb(QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {});
        ws.stopMonitoring();

        // 2. While live tile mode is active, legacy WS JPEG screen frames must be ignored.
        const QString startPath = QStringLiteral("/agents/b1/webrtc/start");
        api.queuedPosts[startPath].append(MockRemoteDesktopTransport::Reply{
            QByteArrayLiteral("{\"success\":true,\"data\":{\"session_id\":\"sess-live\",\"agent_id\":\"b1\"}}"), 200, {}
        });
        ws.startLiveDesktop();
        QVERIFY(ws.isLiveModeActive());
        const QByteArray greenTile = makeSolidJpeg(QColor(20, 220, 40), QSize(64, 64));
        ws.liveClient()->handleSignalFrame(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("tiles")},
            {QStringLiteral("width"), 64}, {QStringLiteral("height"), 64},
            {QStringLiteral("tile"), 64}, {QStringLiteral("full"), true},
            {QStringLiteral("tiles"), QJsonArray{QJsonObject{
                {QStringLiteral("x"), 0}, {QStringLiteral("y"), 0},
                {QStringLiteral("w"), 64}, {QStringLiteral("h"), 64},
                {QStringLiteral("data"), QString::fromLatin1(greenTile.toBase64())},
            }}},
        });
        QVERIFY(ws.canvas()->currentFrame().pixelColor(10, 10).green() > 150);

        emit state.screenFrameReceived(QStringLiteral("b1"), makeSolidJpeg(QColor(230, 20, 20), QSize(64, 64)), {});
        QTest::qWait(80);
        // Canvas must still show the green live tile, not the legacy red JPEG.
        QVERIFY(ws.canvas()->currentFrame().pixelColor(10, 10).green() > 150);
        QVERIFY(ws.canvas()->currentFrame().pixelColor(10, 10).red() < 80);
        ws.stopLiveDesktop();

        // 3. In-flight recording & hidden desktop start calls must ignore duplicate triggers.
        const QString recPath = QStringLiteral("/agents/b1/screen_record");
        const QString hdPath = QStringLiteral("/agents/b1/hidden_desktop");
        auto countPosts = [&api](const QString& path) {
            int n = 0;
            for (const auto& r : api.requests) {
                if (r.method == QLatin1String("POST") && r.path == path) ++n;
            }
            return n;
        };
        api.deferredPaths.append(recPath);
        ws.startScreenRecording();
        ws.startScreenRecording();
        QCOMPARE(countPosts(recPath), 1);
        api.deferredPosts[recPath].takeFirst()(QByteArrayLiteral("{\"success\":true}"), 200, {});
        QVERIFY(ws.isRecording());

        api.deferredPaths.append(hdPath);
        ws.startHiddenDesktop();
        ws.startHiddenDesktop();
        QCOMPARE(countPosts(hdPath), 1);
        api.deferredPosts[hdPath].takeFirst()(QByteArrayLiteral("{\"success\":true}"), 200, {});
        QVERIFY(ws.isHiddenDesktopActive());
    }

    void remoteDesktopAndManageLayoutSplittersAndCanvasProportion() {
        zshell::core::AppState state;
        MockRemoteDesktopTransport api;

        zshell::ui::RemoteDesktopWorkspace ws(makeTestBeacon(), &state, &api);
        ws.resize(900, 620);
        ws.show();
        QVERIFY(QTest::qWaitForWindowExposed(&ws));
        QCoreApplication::processEvents();

        auto* toolbar = ws.findChild<QFrame*>(QStringLiteral("screenToolbarCard"));
        auto* splitter = ws.findChild<QSplitter*>(QStringLiteral("screenBodySplitter"));
        auto* toolsTabs = ws.findChild<QTabWidget*>(QStringLiteral("screenToolsTabs"));
        auto* canvas = ws.findChild<QWidget*>(QStringLiteral("screenCanvas"));
        QVERIFY(toolbar && splitter && toolsTabs && canvas);
        QCOMPARE(splitter->orientation(), Qt::Vertical);
        QCOMPARE(toolsTabs->count(), 4);
        QVERIFY2(ws.minimumSizeHint().width() <= 760,
                 qPrintable(QStringLiteral("RemoteDesktopWorkspace min width too large: %1").arg(ws.minimumSizeHint().width())));
        QVERIFY2(canvas->height() > toolsTabs->height(),
                 qPrintable(QStringLiteral("Expected canvas (%1) taller than auxiliary tabs (%2)")
                                .arg(canvas->height()).arg(toolsTabs->height())));

        zshell::ui::BeaconManageWorkspace manage(makeTestBeacon(), &state, &api);
        auto* tokenSplitter = manage.findChild<QSplitter*>(QStringLiteral("manageTokenSplitter"));
        auto* sysadminSplitter = manage.findChild<QSplitter*>(QStringLiteral("manageSysadminSplitter"));
        QVERIFY(tokenSplitter && sysadminSplitter);
        QCOMPARE(tokenSplitter->orientation(), Qt::Vertical);
        QCOMPARE(sysadminSplitter->orientation(), Qt::Vertical);
    }
};

QTEST_MAIN(RemoteDesktopTest)
#include "test_remote_desktop.moc"
