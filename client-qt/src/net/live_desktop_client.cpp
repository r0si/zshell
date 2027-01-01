#include "net/live_desktop_client.h"

#include "net/api_client.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QJsonValue>
#include <QNetworkCookie>
#include <QNetworkRequest>
#include <QPointer>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslError>
#include <QTimer>
#include <QUrlQuery>
#include <QWebSocket>
#include <algorithm>
#include <cmath>

namespace zshell::net {
namespace {

constexpr int kOpenTimeoutMs = 20000;
constexpr int kMaxSentFrames = 4096;

QString extractHttpError(const QByteArray& body, int status, const QString& err) {
    if (!err.isEmpty()) {
        return err;
    }
    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
    if (pe.error == QJsonParseError::NoError && doc.isObject()) {
        const QString e = doc.object().value(QStringLiteral("error")).toString();
        if (!e.isEmpty()) {
            return e;
        }
    }
    return QStringLiteral("HTTP %1").arg(status);
}

QSslCertificate peerCertFromSocket(const QWebSocket* sock) {
    if (!sock) {
        return QSslCertificate();
    }
    const QSslConfiguration cfg = sock->sslConfiguration();
    QSslCertificate cert = cfg.peerCertificate();
    if (cert.isNull()) {
        const QList<QSslCertificate> chain = cfg.peerCertificateChain();
        if (!chain.isEmpty()) {
            cert = chain.first();
        }
    }
    return cert;
}

} // namespace

std::optional<TileFrame> parseTileSignal(const QJsonObject& obj) {
    if (obj.value(QStringLiteral("type")).toString() != QLatin1String("tiles")) {
        return std::nullopt;
    }
    TileFrame frame;
    frame.width = obj.value(QStringLiteral("width")).toInt(0);
    frame.height = obj.value(QStringLiteral("height")).toInt(0);
    frame.tile = obj.value(QStringLiteral("tile")).toInt(0);
    frame.full = obj.value(QStringLiteral("full")).toBool(false);
    if (frame.width <= 0 || frame.height <= 0 || frame.width > 16384 || frame.height > 16384) {
        return std::nullopt;
    }
    const QJsonArray tiles = obj.value(QStringLiteral("tiles")).toArray();
    for (const QJsonValue& v : tiles) {
        if (!v.isObject()) {
            continue;
        }
        const QJsonObject t = v.toObject();
        LiveTile tile;
        tile.x = t.value(QStringLiteral("x")).toInt(-1);
        tile.y = t.value(QStringLiteral("y")).toInt(-1);
        tile.w = t.value(QStringLiteral("w")).toInt(0);
        tile.h = t.value(QStringLiteral("h")).toInt(0);
        tile.data = t.value(QStringLiteral("data")).toString();
        if (tile.x < 0 || tile.y < 0 || tile.w <= 0 || tile.h <= 0 || tile.data.isEmpty()) {
            continue;
        }
        if (tile.x + tile.w > frame.width || tile.y + tile.h > frame.height) {
            continue;
        }
        frame.tiles.append(tile);
    }
    if (frame.tiles.isEmpty()) {
        return std::nullopt;
    }
    return frame;
}

std::optional<QPoint> mapTileCanvasPointToCapture(const QPointF& widgetPt,
                                                  const QSize& widgetSize,
                                                  const QSize& captureSize) {
    if (widgetSize.isEmpty() || captureSize.isEmpty()) {
        return std::nullopt;
    }
    const double scaleX = widgetSize.width() / static_cast<double>(captureSize.width());
    const double scaleY = widgetSize.height() / static_cast<double>(captureSize.height());
    const double scale = std::min(scaleX, scaleY);
    const double contentW = captureSize.width() * scale;
    const double contentH = captureSize.height() * scale;
    const double offX = (widgetSize.width() - contentW) * 0.5;
    const double offY = (widgetSize.height() - contentH) * 0.5;
    constexpr double kEps = 1e-6;
    if (widgetPt.x() < offX - kEps || widgetPt.x() > offX + contentW + kEps ||
        widgetPt.y() < offY - kEps || widgetPt.y() > offY + contentH + kEps) {
        return std::nullopt;
    }
    int rx = static_cast<int>(std::floor((widgetPt.x() - offX) / scale));
    int ry = static_cast<int>(std::floor((widgetPt.y() - offY) / scale));
    rx = std::clamp(rx, 0, captureSize.width() - 1);
    ry = std::clamp(ry, 0, captureSize.height() - 1);
    return QPoint(rx, ry);
}

QUrl buildOperatorSignalUrl(const QUrl& baseUrl, const QString& sessionId) {
    QUrl url = baseUrl;
    const QString scheme = url.scheme().toLower();
    url.setScheme((scheme == QLatin1String("https") || scheme == QLatin1String("wss"))
                      ? QStringLiteral("wss")
                      : QStringLiteral("ws"));
    QString path = url.path();
    while (path.endsWith(QLatin1Char('/'))) {
        path.chop(1);
    }
    /* A base URL may carry a reverse-proxy prefix (e.g. https://host/zshell);
     * the operator socket lives under that same prefix. */
    path += QStringLiteral("/ws/rd/operator");
    url.setPath(path);
    QUrlQuery query;
    query.addQueryItem(QStringLiteral("session"), sessionId);
    url.setQuery(query);
    return url;
}

LiveDesktopClient::LiveDesktopClient(TransportIface* api, const QString& beaconId, QObject* parent)
    : QObject(parent),
      m_api(api),
      m_apiClient(qobject_cast<ApiClient*>(api)),
      m_beaconId(beaconId),
      m_socket(new QWebSocket(QString(), QWebSocketProtocol::VersionLatest, this)) {
    connect(m_socket, &QWebSocket::connected, this, &LiveDesktopClient::onSocketConnected);
    connect(m_socket, &QWebSocket::disconnected, this, &LiveDesktopClient::onSocketDisconnected);
    connect(m_socket, &QWebSocket::errorOccurred, this, &LiveDesktopClient::onSocketError);
    connect(m_socket, &QWebSocket::textMessageReceived, this, &LiveDesktopClient::onSocketTextMessage);
    connect(m_socket, &QWebSocket::sslErrors, this, &LiveDesktopClient::onSocketSslErrors);
}

LiveDesktopClient::~LiveDesktopClient() {
    m_stopping = true;
    if (m_socket && m_socket->state() != QAbstractSocket::UnconnectedState) {
        m_socket->abort();
    }
}

void LiveDesktopClient::setStatus(const QString& status) {
    if (m_status != status) {
        m_status = status;
        emit statusChanged(status);
    }
}

void LiveDesktopClient::resetLocal() {
    m_sessionId.clear();
    m_socketOpen = false;
    m_simulated = false;
    m_startInFlight = false;
}

void LiveDesktopClient::start(const QString& presetValue,
                              int display,
                              bool /*audio*/,
                              const QString& source,
                              const QString& audioMode,
                              int audioDevice,
                              const QString& audioQuality,
                              int webcamDevice) {
    if (!m_api || m_beaconId.isEmpty()) {
        return;
    }
    const quint64 generation = ++m_generation;
    if (isActive() || m_socket->state() != QAbstractSocket::UnconnectedState) {
        resetLocal();
        m_stopping = true;
        closeSocket();
        m_stopping = false;
    }
    m_error.clear();
    m_sentFrames.clear();
    m_startInFlight = true;
    m_stopping = false;
    const bool hd = presetValue == QLatin1String("1080p");
    const int width = hd ? 1920 : 1280;
    const int height = hd ? 1080 : 720;
    const int kbps = hd ? 4500 : 2500;
    const QString mode = audioMode.isEmpty() ? QStringLiteral("mic") : audioMode;
    const QString quality = audioQuality.isEmpty() ? QStringLiteral("standard") : audioQuality;
    QJsonObject payload{
        {QStringLiteral("width"), width},
        {QStringLiteral("height"), height},
        {QStringLiteral("fps"), 30},
        {QStringLiteral("bitrate_kbps"), kbps},
        {QStringLiteral("encoder"), QStringLiteral("auto")},
        {QStringLiteral("display"), display},
        {QStringLiteral("differential"), false},
        {QStringLiteral("audio"), false},
        {QStringLiteral("audio_mode"), mode},
        {QStringLiteral("audio_device"), audioDevice},
        {QStringLiteral("audio_quality"), quality},
        {QStringLiteral("region"), true},
        {QStringLiteral("source"), source.isEmpty() ? QStringLiteral("screen") : source},
        {QStringLiteral("webcam_device"), webcamDevice},
    };
    setStatus(QStringLiteral("connecting"));
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beaconId));
    QPointer<LiveDesktopClient> self(this);
    m_api->postJson(QStringLiteral("/agents/%1/webrtc/start").arg(encodedId),
                    payload,
                    [self, generation](const QByteArray& body, int httpStatus, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (self->m_generation != generation) {
                            /* The operator cancelled while the start request was
                             * in flight: never open a socket nobody owns. The
                             * server's session expires by itself. */
                            return;
                        }
                        self->m_startInFlight = false;
                        if (self->m_stopping) {
                            return;
                        }
                        if (!err.isEmpty() || httpStatus < 200 || httpStatus >= 300) {
                            const QString detail = extractHttpError(body, httpStatus, err);
                            self->m_error = detail;
                            self->setStatus(QStringLiteral("error"));
                            emit self->sessionFailed(QStringLiteral("启动实时桌面失败：%1").arg(detail));
                            return;
                        }
                        QJsonParseError pe{};
                        const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
                        QJsonObject root = doc.object();
                        if (root.value(QStringLiteral("data")).isObject()) {
                            root = root.value(QStringLiteral("data")).toObject();
                        }
                        const QString sid = root.value(QStringLiteral("session_id")).toString();
                        if (sid.isEmpty()) {
                            self->m_error = QStringLiteral("启动实时桌面失败：响应中没有 session_id");
                            self->setStatus(QStringLiteral("error"));
                            emit self->sessionFailed(QStringLiteral("启动实时桌面失败：响应中没有 session_id"));
                            return;
                        }
                        if (self->m_stopping) {
                            return;
                        }
                        self->m_sessionId = sid;
                        self->setStatus(QStringLiteral("waiting"));
                        self->openOperatorSocket();
                    });
}

void LiveDesktopClient::stop() {
    if (m_sessionId.isEmpty() && !m_startInFlight) {
        return;
    }
    // Invalidate any in-flight start/stop callback from the previous session.
    const quint64 generation = ++m_generation;
    m_stopping = true;
    const QString sid = m_sessionId;
    m_startInFlight = false;
    if (m_socketOpen) {
        sendRaw(QJsonObject{{QStringLiteral("type"), QStringLiteral("stop")}});
    }
    if (m_socket && m_socket->state() == QAbstractSocket::ConnectedState) {
        m_socket->flush();
        m_socket->close();
    } else {
        closeSocket();
    }
    resetLocal();
    setStatus(QStringLiteral("idle"));
    if (m_api && !sid.isEmpty() && !m_beaconId.isEmpty()) {
        const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beaconId));
        QPointer<LiveDesktopClient> self(this);
        m_api->postJson(QStringLiteral("/agents/%1/webrtc/stop").arg(encodedId),
                        QJsonObject{{QStringLiteral("session_id"), sid}},
                        [self, generation](const QByteArray&, int, const QString&) {
                            if (!self) {
                                return;
                            }
                            if (self->m_generation != generation) {
                                return;
                            }
                            self->m_stopping = false;
                            emit self->stopped();
                        });
    } else {
        m_stopping = false;
        emit stopped();
    }
}

void LiveDesktopClient::closeSocket() {
    if (!m_socket) {
        return;
    }
    if (m_socket->state() != QAbstractSocket::UnconnectedState) {
        m_socket->abort();
    }
}

void LiveDesktopClient::openOperatorSocket() {
    const QUrl wsUrl = buildOperatorSignalUrl(m_api->baseUrl(), m_sessionId);
    m_lastUrl = wsUrl.toString();
    if (!m_apiClient) {
        /* No real network transport (tests / offline mock): keep the entire
         * signaling surface available in simulated connected state. */
        m_simulated = true;
        m_socketOpen = true;
        setStatus(QStringLiteral("connected"));
        return;
    }
    QNetworkRequest req(wsUrl);
    const QUrl cookieUrl = m_api->baseUrl();
    if (cookieUrl.isValid()) {
        const QList<QNetworkCookie> cookies = m_apiClient->cookiesForUrl(cookieUrl);
        if (!cookies.isEmpty()) {
            req.setHeader(QNetworkRequest::CookieHeader, QVariant::fromValue(cookies));
        }
    }
    if (wsUrl.scheme() == QLatin1String("wss")) {
        if (m_apiClient->hasClientCertificate()) {
            m_socket->setSslConfiguration(m_apiClient->sslConfigurationForHost());
        } else {
            m_socket->setSslConfiguration(QSslConfiguration::defaultConfiguration());
        }
    }
    QPointer<LiveDesktopClient> self(this);
    const QString pendingSession = m_sessionId;
    const quint64 generation = m_generation;
    QTimer::singleShot(kOpenTimeoutMs, this, [self, pendingSession, generation]() {
        if (!self || self->m_socketOpen || self->m_generation != generation || self->m_sessionId != pendingSession) {
            return;
        }
        self->m_error = QStringLiteral("实时桌面信令连接超时");
        self->setStatus(QStringLiteral("error"));
        emit self->sessionFailed(self->m_error);
        self->stop();
    });
    m_simulated = false;
    m_socket->open(req);
}

bool LiveDesktopClient::sendRaw(const QJsonObject& obj) {
    const QString text = QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Compact));
    if (m_sentFrames.size() >= kMaxSentFrames) {
        m_sentFrames.removeFirst();
    }
    if (m_simulated) {
        m_sentFrames.append(text);
        return true;
    }
    if (!m_socketOpen || m_socket->state() != QAbstractSocket::ConnectedState) {
        return false;
    }
    m_sentFrames.append(text);
    m_socket->sendTextMessage(text);
    return true;
}

bool LiveDesktopClient::sendInput(const QJsonObject& event) {
    if (m_sessionId.isEmpty()) {
        return sendRaw(QJsonObject{{QStringLiteral("type"), QStringLiteral("input")},
                                   {QStringLiteral("event"), event}});
    }
    if (!m_socketOpen) {
        return false;
    }
    return sendRaw(QJsonObject{{QStringLiteral("type"), QStringLiteral("input")},
                               {QStringLiteral("event"), event}});
}

bool LiveDesktopClient::sendControl(const QString& action) {
    return sendRaw(QJsonObject{{QStringLiteral("type"), QStringLiteral("control")},
                               {QStringLiteral("action"), action}});
}

bool LiveDesktopClient::sendClipboardGet() {
    if (m_sessionId.isEmpty() || !m_socketOpen) {
        return false;
    }
    return sendRaw(QJsonObject{{QStringLiteral("type"), QStringLiteral("clipboard_get")}});
}

bool LiveDesktopClient::sendClipboardSet(const QString& text) {
    if (m_sessionId.isEmpty() || !m_socketOpen) {
        return false;
    }
    return sendRaw(QJsonObject{{QStringLiteral("type"), QStringLiteral("clipboard_set")},
                               {QStringLiteral("text"), text}});
}

bool LiveDesktopClient::sendClipboardWatch(bool enabled) {
    if (m_sessionId.isEmpty() || !m_socketOpen) {
        return false;
    }
    return sendRaw(QJsonObject{{QStringLiteral("type"), QStringLiteral("clipboard_watch")},
                               {QStringLiteral("enabled"), enabled}});
}

bool LiveDesktopClient::requestClipboardHistory(int limit) {
    if (m_sessionId.isEmpty() || !m_socketOpen) {
        return false;
    }
    return sendRaw(QJsonObject{{QStringLiteral("type"), QStringLiteral("clipboard_history")},
                               {QStringLiteral("limit"), limit}});
}

bool LiveDesktopClient::requestClipboardHistoryGet(int index) {
    if (m_sessionId.isEmpty() || !m_socketOpen) {
        return false;
    }
    return sendRaw(QJsonObject{{QStringLiteral("type"), QStringLiteral("clipboard_history_get")},
                               {QStringLiteral("index"), index}});
}

void LiveDesktopClient::notifySocketOpened() {
    m_socketOpen = true;
    if (m_status == QLatin1String("waiting") || m_status == QLatin1String("connecting")) {
        setStatus(QStringLiteral("connected"));
    }
}

void LiveDesktopClient::notifySocketClosed() {
    m_socketOpen = false;
    if (m_stopping || m_sessionId.isEmpty()) {
        return;
    }
    resetLocal();
    m_error = QStringLiteral("实时桌面信令连接已断开");
    setStatus(QStringLiteral("idle"));
    emit sessionEnded(m_error);
}

void LiveDesktopClient::onSocketConnected() {
    if (m_apiClient && buildOperatorSignalUrl(m_api->baseUrl(), m_sessionId).scheme() == QLatin1String("wss")) {
        const QString host = m_api->baseUrl().host().trimmed().toLower();
        const QString expectedFp = m_apiClient->lookupExpectedFingerprint(host);
        if (!expectedFp.isEmpty()) {
            const QString actualFp = formatCertSha256(peerCertFromSocket(m_socket));
            if (verifyTlsFingerprint(host, actualFp, m_apiClient->trustedFingerprints()) ==
                TlsTrustDecision::FingerprintMismatch) {
                const QString sid = m_sessionId;
                m_error = QStringLiteral("实时桌面 TLS 指纹不匹配");
                setStatus(QStringLiteral("error"));
                resetLocal();
                m_socketOpen = false;
                m_socket->abort();
                if (m_api && !sid.isEmpty() && !m_beaconId.isEmpty()) {
                    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beaconId));
                    m_api->postJson(QStringLiteral("/agents/%1/webrtc/stop").arg(encodedId),
                                    QJsonObject{{QStringLiteral("session_id"), sid}},
                                    nullptr);
                }
                m_apiClient->reportTlsMismatch(host, expectedFp, actualFp);
                emit sessionFailed(m_error);
                return;
            }
        }
    }
    notifySocketOpened();
}

void LiveDesktopClient::onSocketDisconnected() {
    notifySocketClosed();
}

void LiveDesktopClient::onSocketError() {
    if (m_stopping || m_socketOpen) {
        return;
    }
    m_error = m_socket->errorString();
    if (m_error.isEmpty()) {
        m_error = QStringLiteral("实时桌面信令连接失败");
    }
    if (m_status == QLatin1String("waiting")) {
        setStatus(QStringLiteral("error"));
        emit sessionFailed(m_error);
        stop();
    }
}

void LiveDesktopClient::onSocketSslErrors(const QList<QSslError>& errors) {
    if (!m_apiClient || !m_socket) {
        return;
    }
    const QString host = m_api->baseUrl().host().trimmed().toLower();
    const QString actualFp = formatCertSha256(peerCertFromSocket(m_socket));
    const TlsTrustDecision decision =
        verifyTlsFingerprint(host, actualFp, m_apiClient->trustedFingerprints());
    if (decision == TlsTrustDecision::TrustedMatch) {
        m_socket->ignoreSslErrors(errors);
        return;
    }
    const QString sid = m_sessionId;
    m_error = QStringLiteral("实时桌面 TLS 校验失败");
    setStatus(QStringLiteral("error"));
    // Clear the local session before aborting: the abort synchronously emits
    // disconnected, and notifySocketClosed must not raise a second
    // sessionEnded after sessionFailed for the same failure.
    resetLocal();
    m_socketOpen = false;
    m_socket->abort();
    if (m_api && !sid.isEmpty() && !m_beaconId.isEmpty()) {
        const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beaconId));
        m_api->postJson(QStringLiteral("/agents/%1/webrtc/stop").arg(encodedId),
                        QJsonObject{{QStringLiteral("session_id"), sid}},
                        nullptr);
    }
    if (decision == TlsTrustDecision::FingerprintMismatch) {
        m_apiClient->reportTlsMismatch(host, m_apiClient->lookupExpectedFingerprint(host), actualFp);
    } else {
        m_apiClient->reportTlsUntrusted(host, actualFp);
    }
    emit sessionFailed(m_error);
}

void LiveDesktopClient::onSocketTextMessage(const QString& message) {
    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(message.toUtf8(), &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        return;
    }
    handleSignalFrame(doc.object());
}

void LiveDesktopClient::handleSignalFrame(const QJsonObject& obj) {
    const QString type = obj.value(QStringLiteral("type")).toString();
    if (type == QLatin1String("pong") || type == QLatin1String("waiting") ||
        type == QLatin1String("agent_ready") || type == QLatin1String("answer") ||
        type == QLatin1String("ice")) {
        return;
    }
    if (type == QLatin1String("tiles")) {
        if (m_status != QLatin1String("connected")) {
            setStatus(QStringLiteral("connected"));
        }
        emit tileFrameReceived(obj);
        return;
    }
    if (type == QLatin1String("state")) {
        const QString st = obj.value(QStringLiteral("state")).toString();
        if (st == QLatin1String("connected") || st == QLatin1String("streaming") ||
            st == QLatin1String("region")) {
            if (m_status != QLatin1String("connected")) {
                setStatus(QStringLiteral("connected"));
            }
        }
        return;
    }
    if (type == QLatin1String("control")) {
        emit controlChanged(obj.value(QStringLiteral("holder")).toString(),
                            obj.value(QStringLiteral("you")).toBool(false));
        return;
    }
    if (type == QLatin1String("input_error")) {
        emit inputError(obj.value(QStringLiteral("reason")).toString());
        return;
    }
    if (type == QLatin1String("input_rejected")) {
        QString reason = obj.value(QStringLiteral("error")).toString();
        if (reason.isEmpty()) {
            reason = obj.value(QStringLiteral("reason")).toString();
        }
        emit inputRejected(reason);
        return;
    }
    if (type == QLatin1String("clipboard")) {
        // Live clipboard value from the agent (source=agent|operator|history).
        // The server relay already bounded the frame; an empty text is a
        // legitimate "clipboard cleared" value and must still reach the panel.
        emit clipboardReceived(obj.value(QStringLiteral("text")).toString(),
                               obj.value(QStringLiteral("source")).toString(),
                               obj.value(QStringLiteral("truncated")).toBool(false));
        return;
    }
    if (type == QLatin1String("clipboard_error")) {
        QString reason = obj.value(QStringLiteral("reason")).toString();
        if (reason.isEmpty()) {
            reason = obj.value(QStringLiteral("error")).toString();
        }
        emit clipboardError(reason);
        return;
    }
    if (type == QLatin1String("clipboard_history")) {
        emit clipboardHistoryReceived(obj.value(QStringLiteral("items")).toArray(),
                                      obj.value(QStringLiteral("total")).toInt(0));
        return;
    }
    if (type == QLatin1String("error")) {
        QString reason = obj.value(QStringLiteral("reason")).toString();
        if (reason.isEmpty()) {
            reason = obj.value(QStringLiteral("error")).toString();
        }
        m_error = reason;
        emit sessionFailed(reason.isEmpty() ? QStringLiteral("实时桌面错误") : reason);
        return;
    }
    if (type == QLatin1String("session_end")) {
        const QString reason = obj.value(QStringLiteral("reason")).toString();
        const bool wasStopping = m_stopping;
        m_stopping = true;
        resetLocal();
        closeSocket();
        m_stopping = wasStopping;
        if (!wasStopping) {
            setStatus(QStringLiteral("idle"));
            emit sessionEnded(reason.isEmpty() ? QStringLiteral("实时桌面会话已结束") : reason);
        }
        return;
    }
}

} // namespace zshell::net
