#include <QtTest/QtTest>

#include <QApplication>
#include <QBuffer>
#include <QComboBox>
#include <QFrame>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QMenu>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QStandardPaths>
#include <QTabWidget>
#include <QTableView>
#include <QTemporaryDir>
#include <QUrl>
#include <QVector>
#include <memory>

#include "core/app_state.h"
#include "core/models.h"
#include "net/transport_iface.h"
#include "ui/main_window.h"
#include "ui/theme/light_palette.h"
#include "ui/workspaces/media_capture_workspace.h"
#include "ui/workspaces/workspace_window.h"
#include "ui/views/sessions_view.h"

namespace {

struct RecordedRequest {
    QString method;
    QString path;
    QJsonValue body;
    bool operator==(const RecordedRequest& other) const = default;
};

struct Reply {
    QByteArray body;
    int status = 200;
    QString error;
};

class MediaMockTransport : public zshell::net::TransportIface {
    Q_OBJECT
public:
    explicit MediaMockTransport(QObject* parent = nullptr) : TransportIface(parent) {}

    void setBaseUrl(const QUrl& url) override { m_baseUrl = url; }
    QUrl baseUrl() const override { return m_baseUrl; }
    void login(const QString&, const QString&, zshell::net::ApiCallback) override {}

    void get(const QString& path, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("GET"), path, {}});
        if (!cb) {
            return;
        }
        if (queuedGets.contains(path) && !queuedGets[path].isEmpty()) {
            const Reply r = queuedGets[path].takeFirst();
            cb(r.body, r.status, r.error);
            return;
        }
        cb(QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {});
    }

    void postJson(const QString& path, const QJsonValue& body, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("POST"), path, body});
        if (!cb) {
            return;
        }
        if (postRoute.contains(path)) {
            const Reply r = postRoute.value(path);
            cb(r.body, r.status, r.error);
            return;
        }
        if (nextPostStatus != 200 || !nextPostError.isEmpty()) {
            const int s = nextPostStatus;
            const QString e = nextPostError;
            nextPostStatus = 200;
            nextPostError.clear();
            cb(QByteArrayLiteral("{\"success\":false}"), s, e);
            return;
        }
        cb(QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":1,\"status\":\"queued\"}}"), 200, {});
    }

    void putJson(const QString&, const QJsonValue&, zshell::net::ApiCallback) override {}
    void deleteReq(const QString&, zshell::net::ApiCallback) override {}
    void postRaw(const QString&, const QByteArray&, const QString&, zshell::net::ApiCallback) override {}

    QList<RecordedRequest> requests;
    QHash<QString, QList<Reply>> queuedGets;
    QHash<QString, Reply> postRoute;
    int nextPostStatus = 200;
    QString nextPostError;

    int postCount(const QString& path) const {
        int n = 0;
        for (const auto& r : requests) {
            if (r.method == QLatin1String("POST") && r.path == path) ++n;
        }
        return n;
    }
    const RecordedRequest* lastPost() const {
        for (qint64 i = requests.size() - 1; i >= 0; --i) {
            if (requests.at(i).method == QLatin1String("POST")) return &requests.at(i);
        }
        return nullptr;
    }

private:
    QUrl m_baseUrl;
};

zshell::core::Beacon makeBeacon(const QString& id, const QString& hostname = QStringLiteral("WIN-MEDIA")) {
    zshell::core::Beacon b;
    b.id = id;
    b.hostname = hostname;
    b.internalIp = QStringLiteral("10.4.4.5");
    b.username = QStringLiteral("CORP\\ops");
    b.os = QStringLiteral("windows");
    b.arch = QStringLiteral("amd64");
    b.status = QStringLiteral("online");
    return b;
}

Reply taskReply(int id, const QString& status, const QString& result = {}, const QString& error = {}) {
    QJsonObject data{{QStringLiteral("id"), id},
                     {QStringLiteral("status"), status},
                     {QStringLiteral("result"), result}};
    if (!error.isEmpty()) data.insert(QStringLiteral("error"), error);
    const QJsonObject root{{QStringLiteral("success"), true}, {QStringLiteral("data"), data}};
    return {QJsonDocument(root).toJson(QJsonDocument::Compact), 200, {}};
}

QByteArray jpegBytes(int w = 64, int h = 48) {
    QImage img(w, h, QImage::Format_RGB32);
    img.fill(QColor(30, 120, 200));
    QByteArray out;
    QBuffer buf(&out);
    buf.open(QIODevice::WriteOnly);
    img.save(&buf, "JPG", 85);
    buf.close();
    return out;
}

QByteArray wavBytes(int samples = 800) {
    QByteArray out;
    out.append("RIFF", 4);
    const quint32 dataSize = static_cast<quint32>(samples * 2);
    const quint32 riffSize = 36 + dataSize;
    for (int i = 0; i < 4; ++i) out.append(static_cast<char>((riffSize >> (8 * i)) & 0xff));
    out.append("WAVEfmt ", 8);
    for (char c : {static_cast<char>(16), char(0), char(0), char(0), char(1), char(0), char(1), char(0)}) out.append(c);
    const quint32 rate = 16000;
    const quint32 byteRate = 32000;
    for (quint32 v : {rate, byteRate}) {
        for (int i = 0; i < 4; ++i) out.append(static_cast<char>((v >> (8 * i)) & 0xff));
    }
    for (char c : {char(2), char(0), char(16), char(0), 'd', 'a', 't', 'a'}) out.append(c);
    for (int i = 0; i < 4; ++i) out.append(static_cast<char>((dataSize >> (8 * i)) & 0xff));
    out.append(QByteArray(samples * 2, '\0'));
    return out;
}

QByteArray devicesJson() {
    const QJsonObject root{
        {QStringLiteral("cameras"), QJsonArray{QJsonObject{{QStringLiteral("index"), 0}, {QStringLiteral("name"), QStringLiteral("ASUS FHD webcam")}},
                                                QJsonObject{{QStringLiteral("index"), 1}, {QStringLiteral("name"), QStringLiteral("OBS Virtual Camera")}}}},
        {QStringLiteral("microphones"), QJsonArray{QJsonObject{{QStringLiteral("index"), 0}, {QStringLiteral("name"), QStringLiteral("Microphone Array")}}}}};
    return QJsonDocument(root).toJson(QJsonDocument::Compact);
}

} // namespace

class MediaCaptureTest : public QObject {
    Q_OBJECT

private:
    std::unique_ptr<QTemporaryDir> m_settingsDir;
    QString createOutDir() const {
        Q_ASSERT(m_settingsDir && m_settingsDir->isValid());
        return m_settingsDir->path();
    }

private slots:
    void initTestCase() {
        QStandardPaths::setTestModeEnabled(true);
        m_settingsDir = std::make_unique<QTemporaryDir>(
            QCoreApplication::applicationDirPath() + QStringLiteral("/media-test-settings-XXXXXX"));
        QVERIFY2(m_settingsDir->isValid(), qPrintable(m_settingsDir->errorString()));
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, m_settingsDir->path());
        if (auto* app = qobject_cast<QApplication*>(QCoreApplication::instance())) {
            zshell::theme::applyLightTheme(*app);
        }
    }

    void cleanupTestCase() { m_settingsDir.reset(); }

    void parseMediaDevicesJsonValidatesAndRejectsMalformed() {
        QList<QPair<int, QString>> cams, mics;
        QString err;
        QVERIFY(zshell::ui::MediaCaptureWorkspace::parseMediaDevicesJson(devicesJson(), &cams, &mics, &err));
        QCOMPARE(cams.size(), 2);
        QCOMPARE(cams.at(0).first, 0);
        QCOMPARE(cams.at(1).second, QStringLiteral("OBS Virtual Camera"));
        QCOMPARE(mics.size(), 1);

        // Non-JSON, missing fields, wrong types, out-of-range index, duplicate-free
        // parsing and empty lists.
        for (const QByteArray& bad : {QByteArrayLiteral("not json"),
                                      QByteArrayLiteral("{\"foo\":1}"),
                                      QByteArrayLiteral("{\"cameras\":\"x\"}"),
                                      QByteArrayLiteral("{\"cameras\":[{\"index\":\"0\",\"name\":\"a\"}]}"),
                                      QByteArrayLiteral("{\"cameras\":[{\"index\":16,\"name\":\"a\"}]}"),
                                      QByteArrayLiteral("{\"cameras\":[{\"index\":-1,\"name\":\"a\"}]}"),
                                      QByteArrayLiteral("{\"cameras\":[{\"index\":1.5,\"name\":\"a\"}]}"),
                                      QByteArrayLiteral("{\"microphones\":[{\"index\":0,\"name\":\"\"}]}")}) {
            cams.clear(); mics.clear(); err.clear();
            QVERIFY2(!zshell::ui::MediaCaptureWorkspace::parseMediaDevicesJson(bad, &cams, &mics, &err), bad.constData());
            QVERIFY2(!err.isEmpty(), bad.constData());
        }
        QVERIFY(zshell::ui::MediaCaptureWorkspace::parseMediaDevicesJson(
            QByteArrayLiteral("{\"cameras\":[],\"microphones\":[]}"), &cams, &mics, &err));
        QVERIFY(cams.isEmpty() && mics.isEmpty());
    }

    void refreshDevicesPollsTaskAndFillsDeviceLists() {
        zshell::core::AppState state;
        MediaMockTransport api;
        const auto beacon = makeBeacon(QStringLiteral("b-media1"));
        api.postRoute.insert(QStringLiteral("/agents/b-media1/media_devices"),
                             {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":501,\"status\":\"queued\"}}"), 200, {}});
        api.queuedGets[QStringLiteral("/agents/b-media1/tasks/501")] = {
            taskReply(501, QStringLiteral("running")),
            taskReply(501, QStringLiteral("completed"), QString::fromUtf8(devicesJson())),
        };

        zshell::ui::MediaCaptureWorkspace ws(beacon, &state, &api);
        QVERIFY(ws.hasPendingDevices());
        auto* status = ws.findChild<QLabel*>(QStringLiteral("mediaDevicesStatusLabel"));
        QVERIFY(status != nullptr);

        QTRY_VERIFY_WITH_TIMEOUT(!ws.hasPendingDevices(), 5000);
        QVERIFY2(ws.cameraCount() == 2, qPrintable(ws.errorText() + QStringLiteral(" | ") + ws.devicesStatusText()));
        QCOMPARE(ws.microphoneCount(), 1);
        auto* camCombo = ws.findChild<QComboBox*>(QStringLiteral("mediaCameraCombo"));
        auto* micCombo = ws.findChild<QComboBox*>(QStringLiteral("mediaMicCombo"));
        QVERIFY(camCombo != nullptr && micCombo != nullptr);
        QCOMPARE(camCombo->count(), 2);
        QCOMPARE(camCombo->itemData(1).toInt(), 1);
        QCOMPARE(micCombo->count(), 1);
        QVERIFY(status->text().contains(QStringLiteral("摄像头 2")));
        QVERIFY(status->text().contains(QStringLiteral("麦克风 1")));
        const RecordedRequest* post = api.lastPost();
        QVERIFY(post != nullptr);
        QCOMPARE(post->path, QStringLiteral("/agents/b-media1/media_devices"));
        QCOMPARE(post->body.toObject().value(QStringLiteral("kind")).toString(), QStringLiteral("all"));
        QVERIFY(api.requests.contains(RecordedRequest{QStringLiteral("GET"), QStringLiteral("/agents/b-media1/tasks/501"), {}}));
    }

    void devicesTaskErrorAndMalformedResultSurfaceBanner() {
        zshell::core::AppState state;
        MediaMockTransport api;
        const auto beacon = makeBeacon(QStringLiteral("b-media-err"));
        api.postRoute.insert(QStringLiteral("/agents/b-media-err/media_devices"),
                             {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":601}}"), 200, {}});
        api.queuedGets[QStringLiteral("/agents/b-media-err/tasks/601")] = {
            taskReply(601, QStringLiteral("failed"), {}, QStringLiteral("media_devices: ffmpeg not found")),
        };
        zshell::ui::MediaCaptureWorkspace ws(beacon, &state, &api);
        QTRY_VERIFY_WITH_TIMEOUT(!ws.hasPendingDevices(), 4000);
        QVERIFY(ws.errorText().contains(QStringLiteral("ffmpeg not found")));
        QCOMPARE(ws.cameraCount(), 0);
        QVERIFY(!ws.findChild<QPushButton*>(QStringLiteral("mediaCaptureBtn"))->isEnabled());
        QVERIFY(!ws.findChild<QPushButton*>(QStringLiteral("mediaRecordBtn"))->isEnabled());

        // A malformed success result is rejected rather than treated as "no devices".
        MediaMockTransport api2;
        api2.postRoute.insert(QStringLiteral("/agents/b-media-err/media_devices"),
                              {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":602}}"), 200, {}});
        api2.queuedGets[QStringLiteral("/agents/b-media-err/tasks/602")] = {
            taskReply(602, QStringLiteral("completed"), QStringLiteral("not-json")),
        };
        ws.clearErrorBanner();
        // New workspace because the old one already consumed its task id.
        zshell::ui::MediaCaptureWorkspace ws2(beacon, &state, &api2);
        QTRY_VERIFY_WITH_TIMEOUT(!ws2.hasPendingDevices(), 4000);
        QVERIFY(ws2.errorText().contains(QStringLiteral("解析设备列表失败")));
    }

    void capturePhotoPostsDeviceIndexPollsAndDecodesJpeg() {
        zshell::core::AppState state;
        MediaMockTransport api;
        const auto beacon = makeBeacon(QStringLiteral("b-cam"));
        api.postRoute.insert(QStringLiteral("/agents/b-cam/media_devices"),
                             {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":10}}"), 200, {}});
        api.queuedGets[QStringLiteral("/agents/b-cam/tasks/10")] = {
            taskReply(10, QStringLiteral("completed"), QString::fromUtf8(devicesJson()))};
        api.postRoute.insert(QStringLiteral("/agents/b-cam/webcam"),
                             {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":77,\"status\":\"queued\"}}"), 200, {}});
        const QByteArray jpg = jpegBytes();
        api.queuedGets[QStringLiteral("/agents/b-cam/tasks/77")] = {
            taskReply(77, QStringLiteral("running")),
            taskReply(77, QStringLiteral("completed"), QString::fromLatin1(jpg.toBase64())),
        };

        zshell::ui::MediaCaptureWorkspace ws(beacon, &state, &api);
        QTRY_VERIFY_WITH_TIMEOUT(ws.cameraCount() == 2 && !ws.hasPendingDevices(), 4000);
        auto* combo = ws.findChild<QComboBox*>(QStringLiteral("mediaCameraCombo"));
        QVERIFY(combo != nullptr);
        combo->setCurrentIndex(1); // OBS Virtual Camera => device_index 1
        auto* btn = ws.findChild<QPushButton*>(QStringLiteral("mediaCaptureBtn"));
        QVERIFY(btn != nullptr);
        QVERIFY(btn->isEnabled());
        btn->click();
        QVERIFY(ws.hasPendingPhoto());

        QTRY_VERIFY_WITH_TIMEOUT(!ws.hasPendingPhoto(), 5000);
        const RecordedRequest* post = api.lastPost();
        QVERIFY(post != nullptr);
        QCOMPARE(post->path, QStringLiteral("/agents/b-cam/webcam"));
        QCOMPARE(post->body.toObject().value(QStringLiteral("device_index")).toInt(), 1);
        QVERIFY(!post->body.toObject().contains(QStringLiteral("duration")));
        QVERIFY(!ws.lastImage().isNull());
        QCOMPARE(ws.lastImage().width(), 64);
        QCOMPARE(ws.lastImage().height(), 48);
        QCOMPARE(ws.lastImageBytes(), jpg);
        QVERIFY(ws.cameraStatusText().contains(QStringLiteral("拍照完成")));
        QVERIFY(ws.cameraStatusText().contains(QStringLiteral("#77")));
        auto* preview = ws.findChild<QLabel*>(QStringLiteral("mediaCameraPreview"));
        QVERIFY(preview != nullptr);
        QVERIFY(!preview->pixmap().isNull());
        QVERIFY(ws.errorText().isEmpty());

        auto* saveBtn = ws.findChild<QPushButton*>(QStringLiteral("mediaSaveImageBtn"));
        QVERIFY(saveBtn != nullptr && saveBtn->isEnabled());
        const QString path = createOutDir() + QStringLiteral("/snapshot.jpg");
        QString saveErr;
        QVERIFY2(ws.saveImageToFile(path, &saveErr), qPrintable(saveErr));
        QFile saved(path);
        QVERIFY(saved.open(QIODevice::ReadOnly));
        QCOMPARE(saved.readAll(), jpg);
        saved.close();
        QFile::remove(path);
    }

    void capturePhotoDoesNotPostWithoutCameraAndSurfacesFailures() {
        zshell::core::AppState state;
        MediaMockTransport api;
        const auto beacon = makeBeacon(QStringLiteral("b-cam-no"));
        // media_devices itself fails -> no devices, capture must not POST /webcam.
        api.postRoute.insert(QStringLiteral("/agents/b-cam-no/media_devices"),
                             {QByteArrayLiteral("{\"success\":false,\"error\":\"forbidden\"}"), 403, QStringLiteral("forbidden")});
        zshell::ui::MediaCaptureWorkspace ws(beacon, &state, &api);
        QTRY_VERIFY_WITH_TIMEOUT(!ws.hasPendingDevices(), 3000);
        QVERIFY(ws.errorText().contains(QStringLiteral("枚举设备失败")));
        auto* capture = ws.findChild<QPushButton*>(QStringLiteral("mediaCaptureBtn"));
        QVERIFY(capture != nullptr && !capture->isEnabled());
        QCOMPARE(api.postCount(QStringLiteral("/agents/b-cam-no/webcam")), 0);

        // Photo task completes with an empty result -> actionable failure, not a null preview.
        MediaMockTransport api2;
        api2.postRoute.insert(QStringLiteral("/agents/b-cam-no/media_devices"),
                              {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":11}}"), 200, {}});
        api2.queuedGets[QStringLiteral("/agents/b-cam-no/tasks/11")] = {
            taskReply(11, QStringLiteral("completed"), QString::fromUtf8(devicesJson()))};
        api2.postRoute.insert(QStringLiteral("/agents/b-cam-no/webcam"),
                              {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":88}}"), 200, {}});
        api2.queuedGets[QStringLiteral("/agents/b-cam-no/tasks/88")] = {
            taskReply(88, QStringLiteral("failed"), {}, QStringLiteral("webcam: ffmpeg produced no frame"))};
        zshell::ui::MediaCaptureWorkspace ws2(beacon, &state, &api2);
        QTRY_VERIFY_WITH_TIMEOUT(ws2.cameraCount() == 2 && !ws2.hasPendingDevices(), 4000);
        ws2.findChild<QPushButton*>(QStringLiteral("mediaCaptureBtn"))->click();
        QTRY_VERIFY_WITH_TIMEOUT(!ws2.hasPendingPhoto(), 4000);
        QVERIFY(ws2.lastImage().isNull());
        QVERIFY(ws2.lastImageBytes().isEmpty());
        QVERIFY(ws2.errorText().contains(QStringLiteral("ffmpeg produced no frame")));
        QVERIFY(ws2.cameraStatusText().contains(QStringLiteral("失败")));
        QVERIFY(!ws2.findChild<QPushButton*>(QStringLiteral("mediaSaveImageBtn"))->isEnabled());

        // Invalid base64 result must be rejected, not passed to QImage::fromData.
        MediaMockTransport api3;
        api3.postRoute.insert(QStringLiteral("/agents/b-cam-no/media_devices"),
                              {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":12}}"), 200, {}});
        api3.queuedGets[QStringLiteral("/agents/b-cam-no/tasks/12")] = {
            taskReply(12, QStringLiteral("completed"), QString::fromUtf8(devicesJson()))};
        api3.postRoute.insert(QStringLiteral("/agents/b-cam-no/webcam"),
                              {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":89}}"), 200, {}});
        api3.queuedGets[QStringLiteral("/agents/b-cam-no/tasks/89")] = {
            taskReply(89, QStringLiteral("completed"), QStringLiteral("!!!not-base64!!!"))};
        zshell::ui::MediaCaptureWorkspace ws3(beacon, &state, &api3);
        QTRY_VERIFY_WITH_TIMEOUT(ws3.cameraCount() == 2 && !ws3.hasPendingDevices(), 4000);
        ws3.findChild<QPushButton*>(QStringLiteral("mediaCaptureBtn"))->click();
        QTRY_VERIFY_WITH_TIMEOUT(!ws3.hasPendingPhoto(), 4000);
        QVERIFY(ws3.lastImageBytes().isEmpty());
        QVERIFY(ws3.errorText().contains(QStringLiteral("不是有效的 base64 图像")));
    }

    void recordAudioPostsDurationAndValidatesWav() {
        zshell::core::AppState state;
        MediaMockTransport api;
        const auto beacon = makeBeacon(QStringLiteral("b-mic"));
        api.postRoute.insert(QStringLiteral("/agents/b-mic/media_devices"),
                             {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":20}}"), 200, {}});
        api.queuedGets[QStringLiteral("/agents/b-mic/tasks/20")] = {
            taskReply(20, QStringLiteral("completed"), QString::fromUtf8(devicesJson()))};
        api.postRoute.insert(QStringLiteral("/agents/b-mic/mic"),
                             {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":99,\"status\":\"queued\"}}"), 200, {}});
        const QByteArray wav = wavBytes();
        api.queuedGets[QStringLiteral("/agents/b-mic/tasks/99")] = {
            taskReply(99, QStringLiteral("running")),
            taskReply(99, QStringLiteral("completed"), QString::fromLatin1(wav.toBase64())),
        };

        zshell::ui::MediaCaptureWorkspace ws(beacon, &state, &api);
        QTRY_VERIFY_WITH_TIMEOUT(ws.microphoneCount() == 1 && !ws.hasPendingDevices(), 4000);
        auto* spin = ws.findChild<QSpinBox*>(QStringLiteral("mediaDurationSpin"));
        QVERIFY(spin != nullptr);
        QCOMPARE(spin->minimum(), 1);
        QCOMPARE(spin->maximum(), 60);
        spin->setValue(12);
        auto* recBtn = ws.findChild<QPushButton*>(QStringLiteral("mediaRecordBtn"));
        QVERIFY(recBtn != nullptr && recBtn->isEnabled());
        recBtn->click();
        QVERIFY(ws.hasPendingAudio());

        QTRY_VERIFY_WITH_TIMEOUT(!ws.hasPendingAudio(), 5000);
        const RecordedRequest* post = api.lastPost();
        QVERIFY(post != nullptr);
        QCOMPARE(post->path, QStringLiteral("/agents/b-mic/mic"));
        QCOMPARE(post->body.toObject().value(QStringLiteral("device_index")).toInt(), 0);
        QCOMPARE(post->body.toObject().value(QStringLiteral("duration")).toInt(), 12);
        QCOMPARE(ws.lastAudioBytes(), wav);
        QVERIFY(ws.audioStatusText().contains(QStringLiteral("录音完成")));
        QVERIFY(ws.audioStatusText().contains(QStringLiteral("#99")));
        auto* saveBtn = ws.findChild<QPushButton*>(QStringLiteral("mediaSaveAudioBtn"));
        auto* playBtn = ws.findChild<QPushButton*>(QStringLiteral("mediaPlayAudioBtn"));
        QVERIFY(saveBtn != nullptr && saveBtn->isEnabled());
        QVERIFY(playBtn != nullptr && playBtn->isEnabled());
        const QString path = createOutDir() + QStringLiteral("/recording.wav");
        QString saveErr;
        QVERIFY2(ws.saveAudioToFile(path, &saveErr), qPrintable(saveErr));
        QFile saved(path);
        QVERIFY(saved.open(QIODevice::ReadOnly));
        QCOMPARE(saved.readAll(), wav);
        saved.close();
        QFile::remove(path);
    }

    void recordAudioRejectsNonWavResultAndTransferErrors() {
        zshell::core::AppState state;
        MediaMockTransport api;
        const auto beacon = makeBeacon(QStringLiteral("b-mic2"));
        api.postRoute.insert(QStringLiteral("/agents/b-mic2/media_devices"),
                             {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":30}}"), 200, {}});
        api.queuedGets[QStringLiteral("/agents/b-mic2/tasks/30")] = {
            taskReply(30, QStringLiteral("completed"), QString::fromUtf8(devicesJson()))};
        api.postRoute.insert(QStringLiteral("/agents/b-mic2/mic"),
                             {QByteArrayLiteral("{\"success\":true,\"data\":{\"task_id\":71}}"), 200, {}});
        api.queuedGets[QStringLiteral("/agents/b-mic2/tasks/71")] = {
            taskReply(71, QStringLiteral("completed"), QString::fromLatin1(QByteArrayLiteral("not-a-wave-file").toBase64()))};
        zshell::ui::MediaCaptureWorkspace ws(beacon, &state, &api);
        QTRY_VERIFY_WITH_TIMEOUT(ws.microphoneCount() == 1 && !ws.hasPendingDevices(), 4000);
        ws.findChild<QPushButton*>(QStringLiteral("mediaRecordBtn"))->click();
        QTRY_VERIFY_WITH_TIMEOUT(!ws.hasPendingAudio(), 4000);
        QVERIFY(ws.lastAudioBytes().isEmpty());
        QVERIFY(ws.errorText().contains(QStringLiteral("不是有效的 base64 WAV")));
        QVERIFY(ws.audioStatusText().contains(QStringLiteral("失败")));
        QVERIFY(!ws.findChild<QPushButton*>(QStringLiteral("mediaSaveAudioBtn"))->isEnabled());
        QVERIFY(!ws.findChild<QPushButton*>(QStringLiteral("mediaPlayAudioBtn"))->isEnabled());

        // POST failure (viewer/forbidden) leaves no pending task and reports the error.
        MediaMockTransport api2;
        api2.postRoute.insert(QStringLiteral("/agents/b-mic2/media_devices"),
                              {QByteArrayLiteral("{\"success\":false,\"error\":\"operator role required\"}"), 403, QStringLiteral("operator role required")});
        zshell::ui::MediaCaptureWorkspace ws2(beacon, &state, &api2);
        QTRY_VERIFY_WITH_TIMEOUT(!ws2.hasPendingDevices(), 3000);
        QVERIFY(ws2.errorText().contains(QStringLiteral("operator role required")));
        QCOMPARE(api2.postCount(QStringLiteral("/agents/b-mic2/mic")), 0);
    }

    void mainWindowMountsCameraAndMicrophoneWorkspaces() {
        zshell::core::AppState state;
        MediaMockTransport api;
        const auto beacon = makeBeacon(QStringLiteral("b-mount"));
        zshell::ui::MainWindow win(&state, &api);
        win.openBeaconWorkspace(QStringLiteral("camera"), beacon);
        QVERIFY(win.hasWorkspaceWindow(QStringLiteral("camera:b-mount")));
        auto* camWin = win.workspaceWindow(QStringLiteral("camera:b-mount"));
        QVERIFY(camWin != nullptr);
        QVERIFY(camWin->isWindow());
        auto* camWs = qobject_cast<zshell::ui::MediaCaptureWorkspace*>(camWin->content());
        QVERIFY(camWs != nullptr);
        auto* camTabs = camWs->findChild<QTabWidget*>(QStringLiteral("mediaTabs"));
        QVERIFY(camTabs != nullptr);
        QCOMPARE(camTabs->currentIndex(), 0);
        QVERIFY(win.workspaceWindowCount() == 1);

        win.openBeaconWorkspace(QStringLiteral("microphone"), beacon);
        QVERIFY(win.hasWorkspaceWindow(QStringLiteral("microphone:b-mount")));
        auto* micWin = win.workspaceWindow(QStringLiteral("microphone:b-mount"));
        QVERIFY(micWin != nullptr && micWin->isWindow());
        auto* micWs = qobject_cast<zshell::ui::MediaCaptureWorkspace*>(micWin->content());
        QVERIFY(micWs != nullptr);
        auto* micTabs = micWs->findChild<QTabWidget*>(QStringLiteral("mediaTabs"));
        QVERIFY(micTabs != nullptr);
        QCOMPARE(micTabs->currentIndex(), 1);
        QCOMPARE(win.workspaceWindowCount(), 2);

        // Opening the same kind again focuses the existing independent window.
        win.openBeaconWorkspace(QStringLiteral("camera"), beacon);
        QCOMPARE(win.workspaceWindowCount(), 2);
        QCOMPARE(win.workspaceWindow(QStringLiteral("camera:b-mount")), camWin);
        win.quitApplication();
        QCoreApplication::processEvents();
    }

    void sessionsContextMenuCameraActionOpensWorkspaceWithoutPost() {
        zshell::core::AppState state;
        MediaMockTransport api;
        state.setBeacons({makeBeacon(QStringLiteral("b-ctx"), QStringLiteral("CTX-HOST"))});
        zshell::ui::MainWindow win(&state, &api);
        win.show();
        QVERIFY(QTest::qWaitForWindowExposed(&win));
        win.switchDomain(zshell::ui::WorkDomain::Sessions);
        auto* table = win.sessionsView()->tableView();
        QVERIFY(table != nullptr);
        QCOMPARE(table->model()->rowCount(), 1);
        const QPoint rowCenter = table->visualRect(table->model()->index(0, 0)).center();
        bool sawCamera = false;
        bool sawMic = false;
        QTimer::singleShot(250, [&]() {
            QMenu* menu = qobject_cast<QMenu*>(QApplication::activePopupWidget());
            if (!menu) {
                for (QWidget* w : QApplication::topLevelWidgets()) {
                    if (auto* m = qobject_cast<QMenu*>(w); m && m->isVisible()) { menu = m; break; }
                }
            }
            if (!menu) return;
            QAction* cameraAction = nullptr;
            for (QAction* act : menu->actions()) {
                if (act->text() == QStringLiteral("摄像头拍照…")) sawCamera = true;
                if (act->text() == QStringLiteral("麦克风录音…")) sawMic = true;
                if (act->text() == QStringLiteral("摄像头拍照…")) {
                    cameraAction = act;
                }
            }
            if (cameraAction) {
                menu->setActiveAction(cameraAction);
                QTest::keyClick(menu, Qt::Key_Return);
            }
        });
        QMetaObject::invokeMethod(table, "customContextMenuRequested", Qt::QueuedConnection, Q_ARG(QPoint, rowCenter));
        QTRY_VERIFY_WITH_TIMEOUT(sawCamera, 2000);
        QVERIFY(sawMic);
        QTRY_VERIFY_WITH_TIMEOUT(win.workspaceWindow(QStringLiteral("camera:b-ctx")) != nullptr, 1500);
        QVERIFY(qobject_cast<zshell::ui::MediaCaptureWorkspace*>(win.workspaceWindow(QStringLiteral("camera:b-ctx"))->content()) != nullptr);
        // Opening the workspace only enumerates devices; it never captures automatically.
        QTRY_VERIFY_WITH_TIMEOUT(api.postCount(QStringLiteral("/agents/b-ctx/media_devices")) == 1, 1500);
        QCOMPARE(api.postCount(QStringLiteral("/agents/b-ctx/webcam")), 0);
        QCOMPARE(api.postCount(QStringLiteral("/agents/b-ctx/mic")), 0);
        win.quitApplication();
        QCoreApplication::processEvents();
    }
};

QTEST_MAIN(MediaCaptureTest)
#include "test_media_capture.moc"
