#include "ui/workspaces/media_capture_workspace.h"

#include "core/app_state.h"
#include "net/transport_iface.h"
#include "ui/theme/theme_tokens.h"

#include <QComboBox>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFrame>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTabWidget>
#include <QTemporaryFile>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>
#include <QVariant>

namespace zshell::ui {
namespace {

constexpr int kMaxDevices = 64;
constexpr qsizetype kMaxDeviceNameChars = 256;

QString formatHttpError(int status, const QString& err) {
    if (!err.isEmpty()) {
        return err;
    }
    return QObject::tr("HTTP %1").arg(status);
}

QString taskIdFromObject(const QJsonObject& obj) {
    return obj.value(QStringLiteral("task_id")).toVariant().toString().trimmed();
}

QJsonObject unwrapData(const QByteArray& body) {
    const QJsonDocument doc = QJsonDocument::fromJson(body);
    if (!doc.isObject()) {
        return {};
    }
    const QJsonObject root = doc.object();
    const QJsonValue data = root.value(QStringLiteral("data"));
    return data.isObject() ? data.toObject() : root;
}

bool isSuccessStatus(const QString& raw) {
    const QString status = raw.trimmed().toLower();
    return status == QLatin1String("completed") || status == QLatin1String("success") ||
           status == QLatin1String("succeeded");
}

bool isErrorStatus(const QString& raw) {
    const QString status = raw.trimmed().toLower();
    return status == QLatin1String("failed") || status == QLatin1String("error") ||
           status == QLatin1String("timeout") || status == QLatin1String("cancelled") ||
           status == QLatin1String("canceled");
}

// decodeCaptureBase64 validates a base64 result before it is allowed to reach
// QImage or a saved .wav file. A data:...;base64, prefix is tolerated, while
// whitespace, non-base64 characters, bad padding and oversized payloads are
// refused. rawLimit is the maximum decoded byte count.
QByteArray decodeCaptureBase64(const QString& value, qsizetype rawLimit, bool* ok) {
    if (ok) {
        *ok = false;
    }
    QString raw = value.trimmed();
    const qsizetype marker = raw.indexOf(QStringLiteral("base64,"));
    if (marker >= 0) {
        raw = raw.mid(marker + 7);
    }
    raw = raw.trimmed();
    if (raw.isEmpty() || (raw.size() % 4) != 0) {
        return {};
    }
    const qsizetype maxEncoded = ((rawLimit + 2) / 3) * 4;
    if (raw.size() > maxEncoded) {
        return {};
    }
    QByteArray encoded;
    encoded.reserve(raw.size());
    for (qsizetype i = 0; i < raw.size(); ++i) {
        const QChar ch = raw.at(i);
        const ushort u = ch.unicode();
        if (u >= 0x80) {
            return {};
        }
        const char c = static_cast<char>(u);
        const bool alpha = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                           (c >= '0' && c <= '9') || c == '+' || c == '/';
        if (alpha) {
            encoded.append(c);
        } else if (c == '=' && i >= raw.size() - 2) {
            encoded.append(c);
        } else {
            return {};
        }
    }
    const QByteArray decoded = QByteArray::fromBase64(encoded);
    if (decoded.isEmpty() || decoded.size() > rawLimit) {
        return {};
    }
    if (ok) {
        *ok = true;
    }
    return decoded;
}

bool parseDeviceArray(const QJsonValue& value,
                      const QString& label,
                      QList<QPair<int, QString>>* out,
                      QString* errorOut) {
    if (!out) {
        return false;
    }
    out->clear();
    if (!value.isArray()) {
        if (errorOut) *errorOut = QObject::tr("%1 不是数组").arg(label);
        return false;
    }
    const QJsonArray arr = value.toArray();
    if (arr.size() > kMaxDevices) {
        if (errorOut) *errorOut = QObject::tr("%1 数量超过上限").arg(label);
        return false;
    }
    for (const QJsonValue& item : arr) {
        if (!item.isObject()) {
            if (errorOut) *errorOut = QObject::tr("%1 条目不是对象").arg(label);
            return false;
        }
        const QJsonObject obj = item.toObject();
        const QJsonValue indexVal = obj.value(QStringLiteral("index"));
        const QJsonValue nameVal = obj.value(QStringLiteral("name"));
        if (!indexVal.isDouble() || !nameVal.isString()) {
            if (errorOut) *errorOut = QObject::tr("%1 条目缺少 index/name").arg(label);
            return false;
        }
        const double indexDouble = indexVal.toDouble();
        const int index = indexVal.toInt(-1);
        if (index < 0 || index > 15 || indexDouble != static_cast<double>(index)) {
            if (errorOut) *errorOut = QObject::tr("%1 条目的 index 超出范围").arg(label);
            return false;
        }
        const QString name = nameVal.toString().trimmed();
        if (name.isEmpty() || name.size() > kMaxDeviceNameChars) {
            if (errorOut) *errorOut = QObject::tr("%1 条目的 name 无效").arg(label);
            return false;
        }
        out->append({index, name});
    }
    return true;
}

} // namespace

MediaCaptureWorkspace::MediaCaptureWorkspace(const core::Beacon& beacon,
                                             core::AppState* state,
                                             net::TransportIface* api,
                                             QWidget* parent)
    : QWidget(parent),
      m_beacon(beacon),
      m_state(state),
      m_api(api) {
    setProperty("surface", QStringLiteral("canvas"));
    setMinimumSize(560, 400);
    setupUi();
    updateActionControls();
    if (m_api && !m_beacon.id.isEmpty()) {
        refreshDevices();
    }
}

MediaCaptureWorkspace::~MediaCaptureWorkspace() {
    if (m_devicesTimer) m_devicesTimer->stop();
    if (m_photoTimer) m_photoTimer->stop();
    if (m_audioTimer) m_audioTimer->stop();
    cleanupAudioPlaybackFiles();
}

void MediaCaptureWorkspace::cleanupAudioPlaybackFiles() {
    QStringList remaining;
    for (const QString& path : std::as_const(m_audioPlaybackPaths)) {
        if (path.isEmpty() || !QFile::exists(path)) {
            continue;
        }
        if (!QFile::remove(path)) {
            remaining.append(path);
        }
    }
    m_audioPlaybackPaths = remaining;
}

QString MediaCaptureWorkspace::agentPath(const QString& suffix) const {
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id));
    return QStringLiteral("/agents/%1%2").arg(encodedId, suffix);
}

void MediaCaptureWorkspace::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(16, 12, 16, 14);
    root->setSpacing(10);

    auto* toolbar = new QFrame(this);
    toolbar->setObjectName(QStringLiteral("mediaToolbarCard"));
    toolbar->setProperty("panel", QStringLiteral("surface"));
    auto* toolbarLayout = new QHBoxLayout(toolbar);
    toolbarLayout->setContentsMargins(12, 8, 12, 8);
    toolbarLayout->setSpacing(10);

    auto* devicesTitle = new QLabel(tr("摄像头与麦克风"), toolbar);
    devicesTitle->setProperty("role", QStringLiteral("sectionTitle"));
    toolbarLayout->addWidget(devicesTitle);

    m_refreshDevicesBtn = new QPushButton(tr("刷新设备"), toolbar);
    m_refreshDevicesBtn->setObjectName(QStringLiteral("mediaRefreshDevicesBtn"));
    m_refreshDevicesBtn->setFixedHeight(30);
    m_refreshDevicesBtn->setToolTip(tr("下发 media_devices 任务，枚举目标机摄像头与麦克风"));
    connect(m_refreshDevicesBtn, &QPushButton::clicked, this, &MediaCaptureWorkspace::refreshDevices);
    toolbarLayout->addWidget(m_refreshDevicesBtn);

    m_devicesStatusLabel = new QLabel(tr("设备: 未枚举"), toolbar);
    m_devicesStatusLabel->setObjectName(QStringLiteral("mediaDevicesStatusLabel"));
    m_devicesStatusLabel->setProperty("role", QStringLiteral("muted"));
    toolbarLayout->addWidget(m_devicesStatusLabel, 1);

    root->addWidget(toolbar);

    m_errorBanner = new QFrame(this);
    m_errorBanner->setObjectName(QStringLiteral("mediaErrorBanner"));
    m_errorBanner->setProperty("role", QStringLiteral("errorBanner"));
    auto* errLayout = new QHBoxLayout(m_errorBanner);
    errLayout->setContentsMargins(12, 8, 10, 8);
    errLayout->setSpacing(8);
    m_errorLabel = new QLabel(m_errorBanner);
    m_errorLabel->setObjectName(QStringLiteral("mediaErrorLabel"));
    m_errorLabel->setProperty("role", QStringLiteral("error"));
    m_errorLabel->setWordWrap(true);
    errLayout->addWidget(m_errorLabel, 1);
    auto* errCloseBtn = new QToolButton(m_errorBanner);
    errCloseBtn->setText(tr("关闭"));
    errCloseBtn->setProperty("role", QStringLiteral("errorLink"));
    connect(errCloseBtn, &QToolButton::clicked, this, &MediaCaptureWorkspace::clearErrorBanner);
    errLayout->addWidget(errCloseBtn);
    m_errorBanner->hide();
    root->addWidget(m_errorBanner);

    m_tabs = new QTabWidget(this);
    m_tabs->setObjectName(QStringLiteral("mediaTabs"));
    m_tabs->setDocumentMode(true);

    // ---- Camera tab ------------------------------------------------------
    auto* cameraTab = new QWidget(m_tabs);
    cameraTab->setObjectName(QStringLiteral("mediaCameraTab"));
    cameraTab->setProperty("surface", QStringLiteral("canvas"));
    auto* camLayout = new QVBoxLayout(cameraTab);
    camLayout->setContentsMargins(0, 10, 0, 0);
    camLayout->setSpacing(10);

    auto* camCtrlCard = new QFrame(cameraTab);
    camCtrlCard->setProperty("panel", QStringLiteral("surface"));
    auto* camCtrlWrap = new QVBoxLayout(camCtrlCard);
    camCtrlWrap->setContentsMargins(12, 10, 12, 10);
    camCtrlWrap->setSpacing(6);

    auto* camControls = new QHBoxLayout();
    camControls->setSpacing(8);
    auto* camLabel = new QLabel(tr("摄像头"), camCtrlCard);
    camLabel->setProperty("role", QStringLiteral("secondary"));
    camControls->addWidget(camLabel);
    m_cameraCombo = new QComboBox(camCtrlCard);
    m_cameraCombo->setObjectName(QStringLiteral("mediaCameraCombo"));
    m_cameraCombo->setMinimumWidth(180);
    m_cameraCombo->setFixedHeight(30);
    m_cameraCombo->setToolTip(tr("由 media_devices 返回的摄像头列表；device_index 即列表索引"));
    camControls->addWidget(m_cameraCombo, 1);
    m_captureBtn = new QPushButton(tr("拍照"), camCtrlCard);
    m_captureBtn->setObjectName(QStringLiteral("mediaCaptureBtn"));
    m_captureBtn->setProperty("variant", QStringLiteral("primary"));
    m_captureBtn->setFixedHeight(30);
    m_captureBtn->setToolTip(tr("下发 webcam 任务，从所选摄像头抓取一帧 JPEG"));
    connect(m_captureBtn, &QPushButton::clicked, this, &MediaCaptureWorkspace::capturePhoto);
    camControls->addWidget(m_captureBtn);
    m_saveImageBtn = new QPushButton(tr("保存图片…"), camCtrlCard);
    m_saveImageBtn->setObjectName(QStringLiteral("mediaSaveImageBtn"));
    m_saveImageBtn->setFixedHeight(30);
    m_saveImageBtn->setToolTip(tr("将最近一帧原始图像保存到本机"));
    connect(m_saveImageBtn, &QPushButton::clicked, this, &MediaCaptureWorkspace::saveImage);
    camControls->addWidget(m_saveImageBtn);
    camCtrlWrap->addLayout(camControls);

    m_cameraStatusLabel = new QLabel(tr("尚未拍照"), camCtrlCard);
    m_cameraStatusLabel->setObjectName(QStringLiteral("mediaCameraStatusLabel"));
    m_cameraStatusLabel->setProperty("role", QStringLiteral("muted"));
    camCtrlWrap->addWidget(m_cameraStatusLabel);
    camLayout->addWidget(camCtrlCard);

    m_imagePreview = new QLabel(cameraTab);
    m_imagePreview->setObjectName(QStringLiteral("mediaCameraPreview"));
    m_imagePreview->setProperty("role", QStringLiteral("thumbSurface"));
    m_imagePreview->setAlignment(Qt::AlignCenter);
    m_imagePreview->setMinimumSize(360, 220);
    m_imagePreview->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    m_imagePreview->setText(tr("拍照结果将在这里显示"));
    camLayout->addWidget(m_imagePreview, 1);

    auto* camHint = new QLabel(tr("目标机需安装 ffmpeg 并连接可用摄像头；照片由任务结果以 base64 JPEG 返回，仅保留在控制台内存/你保存的文件中。"), cameraTab);
    camHint->setProperty("role", QStringLiteral("muted"));
    camHint->setWordWrap(true);
    camLayout->addWidget(camHint);

    m_tabs->addTab(cameraTab, tr("摄像头"));

    // ---- Microphone tab --------------------------------------------------
    auto* audioTab = new QWidget(m_tabs);
    audioTab->setObjectName(QStringLiteral("mediaAudioTab"));
    audioTab->setProperty("surface", QStringLiteral("canvas"));
    auto* audLayout = new QVBoxLayout(audioTab);
    audLayout->setContentsMargins(0, 10, 0, 0);
    audLayout->setSpacing(10);

    auto* audCard = new QFrame(audioTab);
    audCard->setProperty("panel", QStringLiteral("surface"));
    auto* audCardLayout = new QVBoxLayout(audCard);
    audCardLayout->setContentsMargins(12, 10, 12, 10);
    audCardLayout->setSpacing(8);

    auto* audControls = new QHBoxLayout();
    audControls->setSpacing(8);
    auto* micLabel = new QLabel(tr("麦克风"), audCard);
    micLabel->setProperty("role", QStringLiteral("secondary"));
    audControls->addWidget(micLabel);
    m_micCombo = new QComboBox(audCard);
    m_micCombo->setObjectName(QStringLiteral("mediaMicCombo"));
    m_micCombo->setMinimumWidth(180);
    m_micCombo->setFixedHeight(30);
    m_micCombo->setToolTip(tr("由 media_devices 返回的麦克风列表；device_index 即列表索引"));
    audControls->addWidget(m_micCombo, 1);
    auto* durLabel = new QLabel(tr("时长"), audCard);
    durLabel->setProperty("role", QStringLiteral("secondary"));
    audControls->addWidget(durLabel);
    m_durationSpin = new QSpinBox(audCard);
    m_durationSpin->setObjectName(QStringLiteral("mediaDurationSpin"));
    m_durationSpin->setRange(1, kMaxDurationSeconds);
    m_durationSpin->setValue(5);
    m_durationSpin->setSuffix(tr(" 秒"));
    m_durationSpin->setFixedHeight(30);
    m_durationSpin->setMaximumWidth(100);
    audControls->addWidget(m_durationSpin);
    m_recordBtn = new QPushButton(tr("开始录音"), audCard);
    m_recordBtn->setObjectName(QStringLiteral("mediaRecordBtn"));
    m_recordBtn->setProperty("variant", QStringLiteral("primary"));
    m_recordBtn->setFixedHeight(30);
    m_recordBtn->setToolTip(tr("下发 mic 任务，按时长录制所选麦克风的 WAV"));
    connect(m_recordBtn, &QPushButton::clicked, this, &MediaCaptureWorkspace::recordAudio);
    audControls->addWidget(m_recordBtn);
    audCardLayout->addLayout(audControls);

    auto* audDivider = new QFrame(audCard);
    audDivider->setFrameShape(QFrame::HLine);
    audDivider->setProperty("role", QStringLiteral("divider"));
    audDivider->setFixedHeight(1);
    audCardLayout->addWidget(audDivider);

    auto* audioActions = new QHBoxLayout();
    audioActions->setSpacing(8);
    m_saveAudioBtn = new QPushButton(tr("保存录音…"), audCard);
    m_saveAudioBtn->setObjectName(QStringLiteral("mediaSaveAudioBtn"));
    m_saveAudioBtn->setFixedHeight(28);
    connect(m_saveAudioBtn, &QPushButton::clicked, this, &MediaCaptureWorkspace::saveAudio);
    audioActions->addWidget(m_saveAudioBtn);
    m_playAudioBtn = new QPushButton(tr("播放录音"), audCard);
    m_playAudioBtn->setObjectName(QStringLiteral("mediaPlayAudioBtn"));
    m_playAudioBtn->setFixedHeight(28);
    m_playAudioBtn->setToolTip(tr("写入临时 WAV 文件后交给系统默认播放器"));
    connect(m_playAudioBtn, &QPushButton::clicked, this, &MediaCaptureWorkspace::playAudio);
    audioActions->addWidget(m_playAudioBtn);
    audioActions->addStretch(1);
    audCardLayout->addLayout(audioActions);
    audLayout->addWidget(audCard);

    auto* audioInfoCard = new QFrame(audioTab);
    audioInfoCard->setProperty("panel", QStringLiteral("subtle"));
    auto* audioInfoLayout = new QVBoxLayout(audioInfoCard);
    audioInfoLayout->setContentsMargins(12, 10, 12, 10);
    audioInfoLayout->setSpacing(6);

    m_audioStatusLabel = new QLabel(tr("尚未录音"), audioInfoCard);
    m_audioStatusLabel->setObjectName(QStringLiteral("mediaAudioStatusLabel"));
    m_audioStatusLabel->setProperty("role", QStringLiteral("secondary"));
    audioInfoLayout->addWidget(m_audioStatusLabel);

    auto* audioHint = new QLabel(tr("录音为 16 kHz 单声道 PCM WAV，单次最长 60 秒、原始大小上限 4 MiB。需目标机安装 ffmpeg；没有录音时不会向目标发送任何请求。"), audioInfoCard);
    audioHint->setProperty("role", QStringLiteral("muted"));
    audioHint->setWordWrap(true);
    audioInfoLayout->addWidget(audioHint);
    audLayout->addWidget(audioInfoCard);
    audLayout->addStretch(1);

    m_tabs->addTab(audioTab, tr("麦克风"));
    root->addWidget(m_tabs, 1);

    m_devicesTimer = new QTimer(this);
    m_devicesTimer->setSingleShot(true);
    m_devicesTimer->setInterval(kPollIntervalMs);
    connect(m_devicesTimer, &QTimer::timeout, this, &MediaCaptureWorkspace::pollDevicesTask);

    m_photoTimer = new QTimer(this);
    m_photoTimer->setSingleShot(true);
    m_photoTimer->setInterval(kPollIntervalMs);
    connect(m_photoTimer, &QTimer::timeout, this, &MediaCaptureWorkspace::pollPhotoTask);

    m_audioTimer = new QTimer(this);
    m_audioTimer->setSingleShot(true);
    m_audioTimer->setInterval(kPollIntervalMs);
    connect(m_audioTimer, &QTimer::timeout, this, &MediaCaptureWorkspace::pollAudioTask);
}

QString MediaCaptureWorkspace::devicesStatusText() const {
    return m_devicesStatusLabel ? m_devicesStatusLabel->text() : QString{};
}

QString MediaCaptureWorkspace::cameraStatusText() const {
    return m_cameraStatusLabel ? m_cameraStatusLabel->text() : QString{};
}

QString MediaCaptureWorkspace::audioStatusText() const {
    return m_audioStatusLabel ? m_audioStatusLabel->text() : QString{};
}

QString MediaCaptureWorkspace::errorText() const {
    if (!m_errorBanner || m_errorBanner->isHidden() || !m_errorLabel) {
        return {};
    }
    return m_errorLabel->text();
}

bool MediaCaptureWorkspace::hasPendingDevices() const { return m_devicesBusy; }
bool MediaCaptureWorkspace::hasPendingPhoto() const { return m_photoBusy; }
bool MediaCaptureWorkspace::hasPendingAudio() const { return m_audioBusy; }

void MediaCaptureWorkspace::selectTab(const QString& kind) {
    if (!m_tabs) {
        return;
    }
    if (kind == QLatin1String("microphone")) {
        m_tabs->setCurrentIndex(1);
    } else if (kind == QLatin1String("camera")) {
        m_tabs->setCurrentIndex(0);
    }
}

void MediaCaptureWorkspace::showErrorBanner(const QString& message) {
    if (!m_errorBanner || !m_errorLabel) {
        return;
    }
    m_errorLabel->setText(message);
    m_errorBanner->show();
}

void MediaCaptureWorkspace::clearErrorBanner() {
    if (m_errorBanner) {
        m_errorBanner->hide();
    }
    if (m_errorLabel) {
        m_errorLabel->clear();
    }
}

void MediaCaptureWorkspace::updateActionControls() {
    const bool hasApi = m_api != nullptr && !m_beacon.id.isEmpty();
    if (m_refreshDevicesBtn) m_refreshDevicesBtn->setEnabled(hasApi && !m_devicesBusy);
    if (m_captureBtn) m_captureBtn->setEnabled(hasApi && !m_photoBusy && m_cameraCount > 0);
    if (m_recordBtn) m_recordBtn->setEnabled(hasApi && !m_audioBusy && m_microphoneCount > 0);
    if (m_cameraCombo) m_cameraCombo->setEnabled(!m_photoBusy && m_cameraCount > 0);
    if (m_micCombo) m_micCombo->setEnabled(!m_audioBusy && m_microphoneCount > 0);
    if (m_durationSpin) m_durationSpin->setEnabled(!m_audioBusy);
    if (m_saveImageBtn) m_saveImageBtn->setEnabled(!m_photoBusy && !m_lastImageBytes.isEmpty());
    if (m_saveAudioBtn) m_saveAudioBtn->setEnabled(!m_audioBusy && !m_lastAudioBytes.isEmpty());
    if (m_playAudioBtn) m_playAudioBtn->setEnabled(!m_audioBusy && !m_lastAudioBytes.isEmpty());
}

void MediaCaptureWorkspace::setDevicesBusy(bool busy) {
    m_devicesBusy = busy;
    updateActionControls();
}

void MediaCaptureWorkspace::setPhotoBusy(bool busy) {
    m_photoBusy = busy;
    updateActionControls();
}

void MediaCaptureWorkspace::setAudioBusy(bool busy) {
    m_audioBusy = busy;
    updateActionControls();
}

bool MediaCaptureWorkspace::parseMediaDevicesJson(const QByteArray& body,
                                                  QList<QPair<int, QString>>* cameras,
                                                  QList<QPair<int, QString>>* microphones,
                                                  QString* errorOut) {
    if (cameras) cameras->clear();
    if (microphones) microphones->clear();
    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (errorOut) *errorOut = QObject::tr("设备列表不是有效的 JSON 对象");
        return false;
    }
    const QJsonObject obj = doc.object();
    if (!obj.contains(QStringLiteral("cameras")) && !obj.contains(QStringLiteral("microphones"))) {
        if (errorOut) *errorOut = QObject::tr("设备列表缺少 cameras/microphones 字段");
        return false;
    }
    QList<QPair<int, QString>> cams;
    QList<QPair<int, QString>> mics;
    QJsonArray empty;
    if (!parseDeviceArray(obj.contains(QStringLiteral("cameras")) ? obj.value(QStringLiteral("cameras")) : QJsonValue(empty),
                          tr("摄像头列表"), &cams, errorOut)) {
        return false;
    }
    if (!parseDeviceArray(obj.contains(QStringLiteral("microphones")) ? obj.value(QStringLiteral("microphones")) : QJsonValue(empty),
                          tr("麦克风列表"), &mics, errorOut)) {
        return false;
    }
    if (cameras) *cameras = cams;
    if (microphones) *microphones = mics;
    return true;
}

void MediaCaptureWorkspace::applyDeviceList(const QList<QPair<int, QString>>& cameras,
                                            const QList<QPair<int, QString>>& microphones) {
    const int previousCam = m_cameraCombo ? m_cameraCombo->currentData().toInt() : -1;
    const int previousMic = m_micCombo ? m_micCombo->currentData().toInt() : -1;
    m_cameraCount = cameras.size();
    m_microphoneCount = microphones.size();

    if (m_cameraCombo) {
        const QSignalBlocker blocker(m_cameraCombo);
        m_cameraCombo->clear();
        for (const auto& dev : cameras) {
            m_cameraCombo->addItem(QStringLiteral("%1 · %2").arg(dev.first).arg(dev.second), dev.first);
        }
        const int restored = m_cameraCombo->findData(previousCam);
        if (restored >= 0) m_cameraCombo->setCurrentIndex(restored);
    }
    if (m_micCombo) {
        const QSignalBlocker blocker(m_micCombo);
        m_micCombo->clear();
        for (const auto& dev : microphones) {
            m_micCombo->addItem(QStringLiteral("%1 · %2").arg(dev.first).arg(dev.second), dev.first);
        }
        const int restored = m_micCombo->findData(previousMic);
        if (restored >= 0) m_micCombo->setCurrentIndex(restored);
    }
    if (cameras.isEmpty() && m_cameraCombo) {
        m_cameraCombo->setPlaceholderText(tr("未发现摄像头"));
    }
    if (microphones.isEmpty() && m_micCombo) {
        m_micCombo->setPlaceholderText(tr("未发现麦克风"));
    }
    if (m_devicesStatusLabel) {
        const int cam = cameras.size();
        const int mic = microphones.size();
        if (cam == 0 && mic == 0) {
            m_devicesStatusLabel->setText(tr("未发现摄像头或麦克风（请确认目标机 ffmpeg 与设备）"));
        } else {
            m_devicesStatusLabel->setText(tr("摄像头 %1 个 · 麦克风 %2 个").arg(cam).arg(mic));
        }
    }
    if (m_captureBtn) {
        m_captureBtn->setToolTip(m_cameraCount == 0
                                    ? tr("未发现摄像头，无法拍照")
                                    : tr("下发 webcam 任务，从所选摄像头抓取一帧 JPEG"));
    }
    if (m_recordBtn) {
        m_recordBtn->setToolTip(m_microphoneCount == 0
                                   ? tr("未发现麦克风，无法录音")
                                   : tr("下发 mic 任务，按时长录制所选麦克风的 WAV"));
    }
    updateActionControls();
}

void MediaCaptureWorkspace::handleDevicesFailure(const QString& message) {
    if (m_devicesTimer) m_devicesTimer->stop();
    m_devicesTaskId.clear();
    m_devicesPollInFlight = false;
    setDevicesBusy(false);
    if (m_devicesStatusLabel) {
        m_devicesStatusLabel->setText(tr("设备枚举失败"));
    }
    showErrorBanner(message);
}

void MediaCaptureWorkspace::refreshDevices() {
    if (!m_api || m_beacon.id.isEmpty() || m_devicesBusy) {
        return;
    }
    clearErrorBanner();
    if (m_devicesStatusLabel) {
        m_devicesStatusLabel->setText(tr("正在枚举设备…"));
    }
    m_devicesTaskId.clear();
    m_devicesPollInFlight = false;
    setDevicesBusy(true);

    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id));
    QPointer<MediaCaptureWorkspace> self(this);
    m_api->postJson(
        QStringLiteral("/agents/%1/media_devices").arg(encodedId),
        QJsonObject{{QStringLiteral("kind"), QStringLiteral("all")}},
        [self](const QByteArray& body, int status, const QString& err) {
            if (!self) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                self->handleDevicesFailure(
                    tr("枚举设备失败: %1").arg(formatHttpError(status, err)));
                return;
            }
            const QJsonObject data = unwrapData(body);
            const QString taskId = taskIdFromObject(data);
            if (taskId.isEmpty()) {
                self->handleDevicesFailure(tr("枚举设备失败: 响应中没有 task_id"));
                return;
            }
            self->m_devicesTaskId = taskId;
            self->m_devicesElapsed.start();
            self->m_devicesPollInFlight = false;
            self->m_devicesTimer->start();
        });
}

void MediaCaptureWorkspace::pollDevicesTask() {
    if (!m_api || m_devicesTaskId.isEmpty() || !m_devicesBusy || m_devicesPollInFlight) {
        return;
    }
    if (m_devicesElapsed.isValid() && m_devicesElapsed.elapsed() > kDevicesTimeoutMs) {
        handleDevicesFailure(tr("枚举设备超时（任务 #%1）").arg(m_devicesTaskId));
        return;
    }
    m_devicesPollInFlight = true;
    const QString taskId = m_devicesTaskId;
    const QString encodedTask = QString::fromLatin1(QUrl::toPercentEncoding(taskId));
    const QString path = agentPath(QStringLiteral("/tasks/%1").arg(encodedTask));
    QPointer<MediaCaptureWorkspace> self(this);
    m_api->get(path, [self, taskId](const QByteArray& body, int status, const QString& err) {
        if (!self) {
            return;
        }
        if (self->m_devicesTaskId != taskId) {
            return;
        }
        self->m_devicesPollInFlight = false;
        if (!err.isEmpty() || status < 200 || status >= 300) {
            self->handleDevicesFailure(tr("查询设备任务失败: %1").arg(formatHttpError(status, err)));
            return;
        }
        const QJsonObject data = unwrapData(body);
        const QString st = data.value(QStringLiteral("status")).toString();
        if (isErrorStatus(st)) {
            const QString detail = data.value(QStringLiteral("error")).toString().trimmed();
            self->handleDevicesFailure(tr("枚举设备失败: %1").arg(detail.isEmpty() ? st : detail));
            return;
        }
        if (!isSuccessStatus(st)) {
            if (self->m_devicesTimer) self->m_devicesTimer->start();
            return;
        }
        if (self->m_devicesTimer) self->m_devicesTimer->stop();
        self->m_devicesTaskId.clear();
        QByteArray raw = data.value(QStringLiteral("result")).toString().toUtf8();
        if (raw.isEmpty()) {
            raw = data.value(QStringLiteral("output")).toString().toUtf8();
        }
        QList<QPair<int, QString>> cameras;
        QList<QPair<int, QString>> microphones;
        QString parseError;
        if (!parseMediaDevicesJson(raw, &cameras, &microphones, &parseError)) {
            self->handleDevicesFailure(tr("解析设备列表失败: %1").arg(parseError));
            return;
        }
        self->setDevicesBusy(false);
        self->applyDeviceList(cameras, microphones);
    });
}

void MediaCaptureWorkspace::handlePhotoFailure(const QString& message) {
    if (m_photoTimer) m_photoTimer->stop();
    m_photoTaskId.clear();
    m_photoPollInFlight = false;
    setPhotoBusy(false);
    if (m_cameraStatusLabel) {
        m_cameraStatusLabel->setText(tr("拍照失败"));
    }
    showErrorBanner(message);
}

void MediaCaptureWorkspace::capturePhoto() {
    if (!m_api || m_beacon.id.isEmpty() || m_photoBusy) {
        return;
    }
    if (m_cameraCount <= 0 || !m_cameraCombo || m_cameraCombo->currentIndex() < 0) {
        showErrorBanner(tr("未发现可用摄像头，请先刷新设备。"));
        return;
    }
    clearErrorBanner();
    const int deviceIndex = m_cameraCombo->currentData().toInt();
    m_photoTaskId.clear();
    m_photoPollInFlight = false;
    if (m_cameraStatusLabel) {
        m_cameraStatusLabel->setText(tr("正在下发拍照任务…"));
    }
    setPhotoBusy(true);

    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id));
    QPointer<MediaCaptureWorkspace> self(this);
    m_api->postJson(
        QStringLiteral("/agents/%1/webcam").arg(encodedId),
        QJsonObject{{QStringLiteral("device_index"), deviceIndex}},
        [self](const QByteArray& body, int status, const QString& err) {
            if (!self) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                self->handlePhotoFailure(tr("下发拍照失败: %1").arg(formatHttpError(status, err)));
                return;
            }
            const QJsonObject data = unwrapData(body);
            const QString taskId = taskIdFromObject(data);
            if (taskId.isEmpty()) {
                self->handlePhotoFailure(tr("下发拍照失败: 响应中没有 task_id"));
                return;
            }
            self->m_photoTaskId = taskId;
            self->m_photoElapsed.start();
            self->m_photoPollInFlight = false;
            const QString taskStatus = data.value(QStringLiteral("status")).toString();
            if (self->m_cameraStatusLabel) {
                if (taskStatus == QLatin1String("pending_approval")) {
                    self->m_cameraStatusLabel->setText(tr("拍照任务 #%1 已提交审批，等待批准后抓取…").arg(taskId));
                } else {
                    self->m_cameraStatusLabel->setText(tr("拍照任务 #%1 已下发，等待目标回传…").arg(taskId));
                }
            }
            self->m_photoTimer->start();
        });
}

void MediaCaptureWorkspace::pollPhotoTask() {
    if (!m_api || m_photoTaskId.isEmpty() || !m_photoBusy || m_photoPollInFlight) {
        return;
    }
    if (m_photoElapsed.isValid() && m_photoElapsed.elapsed() > kPhotoTimeoutMs) {
        handlePhotoFailure(tr("拍照超时（任务 #%1），请确认目标机 ffmpeg 可用且摄像头未被占用。").arg(m_photoTaskId));
        return;
    }
    m_photoPollInFlight = true;
    const QString taskId = m_photoTaskId;
    const QString encodedTask = QString::fromLatin1(QUrl::toPercentEncoding(taskId));
    const QString path = agentPath(QStringLiteral("/tasks/%1").arg(encodedTask));
    QPointer<MediaCaptureWorkspace> self(this);
    m_api->get(path, [self, taskId](const QByteArray& body, int status, const QString& err) {
        if (!self) {
            return;
        }
        if (self->m_photoTaskId != taskId) {
            return;
        }
        self->m_photoPollInFlight = false;
        if (!err.isEmpty() || status < 200 || status >= 300) {
            self->handlePhotoFailure(tr("查询拍照任务失败: %1").arg(formatHttpError(status, err)));
            return;
        }
        const QJsonObject data = unwrapData(body);
        const QString st = data.value(QStringLiteral("status")).toString();
        if (isErrorStatus(st)) {
            QString detail = data.value(QStringLiteral("error")).toString().trimmed();
            if (detail.isEmpty()) detail = data.value(QStringLiteral("result")).toString().trimmed();
            self->handlePhotoFailure(tr("拍照失败: %1").arg(detail.isEmpty() ? st : detail));
            return;
        }
        if (!isSuccessStatus(st)) {
            if (self->m_photoTimer) self->m_photoTimer->start();
            return;
        }
        if (self->m_photoTimer) self->m_photoTimer->stop();
        const QString raw = data.value(QStringLiteral("result")).toString().trimmed();
        if (raw.isEmpty()) {
            self->handlePhotoFailure(tr("拍照失败: 任务结果为空（目标机可能没有 ffmpeg 或摄像头不可用）。"));
            return;
        }
        bool decodedOk = false;
        const QByteArray bytes = decodeCaptureBase64(raw, kMaxImageBytes, &decodedOk);
        if (!decodedOk) {
            self->handlePhotoFailure(tr("拍照结果不是有效的 base64 图像（任务 #%1）。").arg(taskId));
            return;
        }
        const QImage image = QImage::fromData(bytes);
        if (image.isNull()) {
            self->handlePhotoFailure(tr("拍照结果无法解码为图像（任务 #%1）。").arg(taskId));
            return;
        }
        self->m_photoTaskId.clear();
        self->m_lastImage = image;
        self->m_lastImageBytes = bytes;
        if (self->m_imagePreview) {
            const QPixmap pix = QPixmap::fromImage(image).scaled(480, 320, Qt::KeepAspectRatio, Qt::SmoothTransformation);
            self->m_imagePreview->setPixmap(pix);
        }
        if (self->m_cameraStatusLabel) {
            self->m_cameraStatusLabel->setText(tr("拍照完成（任务 #%1 · %2×%3 · %4 字节）")
                                                   .arg(taskId)
                                                   .arg(image.width())
                                                   .arg(image.height())
                                                   .arg(bytes.size()));
        }
        self->setPhotoBusy(false);
    });
}

void MediaCaptureWorkspace::handleAudioFailure(const QString& message) {
    if (m_audioTimer) m_audioTimer->stop();
    m_audioTaskId.clear();
    m_audioPollInFlight = false;
    setAudioBusy(false);
    if (m_audioStatusLabel) {
        m_audioStatusLabel->setText(tr("录音失败"));
    }
    showErrorBanner(message);
}

void MediaCaptureWorkspace::recordAudio() {
    if (!m_api || m_beacon.id.isEmpty() || m_audioBusy) {
        return;
    }
    if (m_microphoneCount <= 0 || !m_micCombo || m_micCombo->currentIndex() < 0) {
        showErrorBanner(tr("未发现可用麦克风，请先刷新设备。"));
        return;
    }
    const int duration = m_durationSpin ? m_durationSpin->value() : 5;
    if (duration < 1 || duration > kMaxDurationSeconds) {
        showErrorBanner(tr("录音时长必须在 1–%1 秒之间。").arg(kMaxDurationSeconds));
        return;
    }
    const int deviceIndex = m_micCombo->currentData().toInt();
    clearErrorBanner();
    m_audioTaskId.clear();
    m_audioPollInFlight = false;
    m_audioDuration = duration;
    if (m_audioStatusLabel) {
        m_audioStatusLabel->setText(tr("正在下发录音任务（%1 秒）…").arg(duration));
    }
    setAudioBusy(true);

    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id));
    QPointer<MediaCaptureWorkspace> self(this);
    m_api->postJson(
        QStringLiteral("/agents/%1/mic").arg(encodedId),
        QJsonObject{{QStringLiteral("device_index"), deviceIndex},
                    {QStringLiteral("duration"), duration}},
        [self](const QByteArray& body, int status, const QString& err) {
            if (!self) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                self->handleAudioFailure(tr("下发录音失败: %1").arg(formatHttpError(status, err)));
                return;
            }
            const QJsonObject data = unwrapData(body);
            const QString taskId = taskIdFromObject(data);
            if (taskId.isEmpty()) {
                self->handleAudioFailure(tr("下发录音失败: 响应中没有 task_id"));
                return;
            }
            self->m_audioTaskId = taskId;
            self->m_audioElapsed.start();
            self->m_audioPollInFlight = false;
            const QString taskStatus = data.value(QStringLiteral("status")).toString();
            if (self->m_audioStatusLabel) {
                if (taskStatus == QLatin1String("pending_approval")) {
                    self->m_audioStatusLabel->setText(tr("录音任务 #%1 已提交审批，等待批准后录制…").arg(taskId));
                } else {
                    self->m_audioStatusLabel->setText(tr("录音任务 #%1 已下发，正在录制 %2 秒…").arg(taskId).arg(self->m_audioDuration));
                }
            }
            self->m_audioTimer->start();
        });
}

void MediaCaptureWorkspace::pollAudioTask() {
    if (!m_api || m_audioTaskId.isEmpty() || !m_audioBusy || m_audioPollInFlight) {
        return;
    }
    const qint64 timeoutMs = static_cast<qint64>(m_audioDuration * 1000) + kAudioTimeoutPaddingMs;
    if (m_audioElapsed.isValid() && m_audioElapsed.elapsed() > timeoutMs) {
        handleAudioFailure(tr("录音超时（任务 #%1），请确认目标机 ffmpeg 可用且麦克风未被占用。").arg(m_audioTaskId));
        return;
    }
    m_audioPollInFlight = true;
    const QString taskId = m_audioTaskId;
    const QString encodedTask = QString::fromLatin1(QUrl::toPercentEncoding(taskId));
    const QString path = agentPath(QStringLiteral("/tasks/%1").arg(encodedTask));
    QPointer<MediaCaptureWorkspace> self(this);
    m_api->get(path, [self, taskId](const QByteArray& body, int status, const QString& err) {
        if (!self) {
            return;
        }
        if (self->m_audioTaskId != taskId) {
            return;
        }
        self->m_audioPollInFlight = false;
        if (!err.isEmpty() || status < 200 || status >= 300) {
            self->handleAudioFailure(tr("查询录音任务失败: %1").arg(formatHttpError(status, err)));
            return;
        }
        const QJsonObject data = unwrapData(body);
        const QString st = data.value(QStringLiteral("status")).toString();
        if (isErrorStatus(st)) {
            QString detail = data.value(QStringLiteral("error")).toString().trimmed();
            if (detail.isEmpty()) detail = data.value(QStringLiteral("result")).toString().trimmed();
            self->handleAudioFailure(tr("录音失败: %1").arg(detail.isEmpty() ? st : detail));
            return;
        }
        if (!isSuccessStatus(st)) {
            if (self->m_audioTimer) self->m_audioTimer->start();
            return;
        }
        if (self->m_audioTimer) self->m_audioTimer->stop();
        const QString raw = data.value(QStringLiteral("result")).toString().trimmed();
        if (raw.isEmpty()) {
            self->handleAudioFailure(tr("录音失败: 任务结果为空（目标机可能没有 ffmpeg 或麦克风不可用）。"));
            return;
        }
        bool decodedOk = false;
        const QByteArray bytes = decodeCaptureBase64(raw, kMaxAudioBytes, &decodedOk);
        if (!decodedOk || bytes.size() < 12 || !bytes.startsWith(QByteArrayLiteral("RIFF")) ||
            bytes.mid(8, 4) != QByteArrayLiteral("WAVE")) {
            self->handleAudioFailure(tr("录音结果不是有效的 base64 WAV（任务 #%1）。").arg(taskId));
            return;
        }
        self->m_audioTaskId.clear();
        self->m_lastAudioBytes = bytes;
        if (self->m_audioStatusLabel) {
            self->m_audioStatusLabel->setText(tr("录音完成（任务 #%1 · %2 秒 · %3 字节）")
                                                   .arg(taskId)
                                                   .arg(self->m_audioDuration)
                                                   .arg(bytes.size()));
        }
        self->setAudioBusy(false);
    });
}

bool MediaCaptureWorkspace::saveImageToFile(const QString& filePath, QString* errorOut) const {
    if (m_lastImageBytes.isEmpty() || m_lastImage.isNull()) {
        if (errorOut) *errorOut = tr("当前没有可保存的照片。");
        return false;
    }
    if (filePath.isEmpty()) {
        if (errorOut) *errorOut = tr("保存路径为空。");
        return false;
    }
    QFile file(filePath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (errorOut) *errorOut = tr("无法写入图像文件: %1 (%2)").arg(filePath, file.errorString());
        return false;
    }
    const qint64 written = file.write(m_lastImageBytes);
    const bool flushed = file.flush();
    file.close();
    if (written != m_lastImageBytes.size() || !flushed) {
        if (errorOut) *errorOut = tr("写入图像文件失败: %1").arg(filePath);
        return false;
    }
    return true;
}

bool MediaCaptureWorkspace::saveAudioToFile(const QString& filePath, QString* errorOut) const {
    if (m_lastAudioBytes.isEmpty()) {
        if (errorOut) *errorOut = tr("当前没有可保存的录音。");
        return false;
    }
    if (filePath.isEmpty()) {
        if (errorOut) *errorOut = tr("保存路径为空。");
        return false;
    }
    QFile file(filePath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (errorOut) *errorOut = tr("无法写入录音文件: %1 (%2)").arg(filePath, file.errorString());
        return false;
    }
    const qint64 written = file.write(m_lastAudioBytes);
    const bool flushed = file.flush();
    file.close();
    if (written != m_lastAudioBytes.size() || !flushed) {
        if (errorOut) *errorOut = tr("写入录音文件失败: %1").arg(filePath);
        return false;
    }
    return true;
}

void MediaCaptureWorkspace::saveImage() {
    if (m_lastImageBytes.isEmpty() || m_lastImage.isNull()) {
        showErrorBanner(tr("当前没有可保存的照片。"));
        return;
    }
    const QString host = m_beacon.hostname.isEmpty() ? m_beacon.id : m_beacon.hostname;
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    const QString path = QFileDialog::getSaveFileName(
        this, tr("保存摄像头照片"), QStringLiteral("%1-webcam-%2.jpg").arg(host, stamp),
        tr("JPEG 图像 (*.jpg *.jpeg);;所有文件 (*)"));
    if (path.isEmpty()) {
        return;
    }
    QString error;
    if (!saveImageToFile(path, &error)) {
        showErrorBanner(error);
    }
}

void MediaCaptureWorkspace::saveAudio() {
    if (m_lastAudioBytes.isEmpty()) {
        showErrorBanner(tr("当前没有可保存的录音。"));
        return;
    }
    const QString host = m_beacon.hostname.isEmpty() ? m_beacon.id : m_beacon.hostname;
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    const QString path = QFileDialog::getSaveFileName(
        this, tr("保存麦克风录音"), QStringLiteral("%1-mic-%2.wav").arg(host, stamp),
        tr("WAV 音频 (*.wav);;所有文件 (*)"));
    if (path.isEmpty()) {
        return;
    }
    QString error;
    if (!saveAudioToFile(path, &error)) {
        showErrorBanner(error);
    }
}

void MediaCaptureWorkspace::playAudio() {
    if (m_lastAudioBytes.isEmpty()) {
        showErrorBanner(tr("当前没有可播放的录音。"));
        return;
    }
    QTemporaryFile temp(QDir::tempPath() + QStringLiteral("/zshell-media-XXXXXX.wav"));
    temp.setAutoRemove(false);
    if (!temp.open()) {
        showErrorBanner(tr("无法创建临时录音文件: %1").arg(temp.errorString()));
        return;
    }
    const qint64 written = temp.write(m_lastAudioBytes);
    const bool flushed = temp.flush();
    temp.close();
    if (written != m_lastAudioBytes.size() || !flushed) {
        const QString failedPath = temp.fileName();
        temp.remove();
        showErrorBanner(tr("写入临时录音文件失败: %1").arg(failedPath));
        return;
    }
    const QString path = temp.fileName();
    cleanupAudioPlaybackFiles();
    if (!QDesktopServices::openUrl(QUrl::fromLocalFile(path))) {
        QFile::remove(path);
        showErrorBanner(tr("无法调用系统默认播放器播放录音。"));
        return;
    }
    m_audioPlaybackPaths.append(path);
}

} // namespace zshell::ui
