#include "net/ws_client.h"

#include "net/api_client.h"
#include "net/transport_iface.h"

#include <QJsonDocument>
#include <QJsonParseError>
#include <QNetworkCookie>
#include <QNetworkRequest>
#include <QSslConfiguration>
#include <QtGlobal>

namespace zshell::net {
namespace {

QSslCertificate peerCertFromSocket(const QWebSocket* sock) {
    if (!sock) return QSslCertificate();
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

int defaultPortForScheme(const QString& scheme) {
    const QString s = scheme.toLower();
    if (s == QLatin1String("https") || s == QLatin1String("wss")) {
        return 443;
    }
    if (s == QLatin1String("http") || s == QLatin1String("ws")) {
        return 80;
    }
    return -1;
}

bool sameHttpOrigin(const QUrl& a, const QUrl& b) {
    if (!a.isValid() || !b.isValid()) {
        return false;
    }
    const QString sa = a.scheme().toLower();
    const QString sb = b.scheme().toLower();
    if (sa != sb) {
        return false;
    }
    if (a.host().compare(b.host(), Qt::CaseInsensitive) != 0) {
        return false;
    }
    return a.port(defaultPortForScheme(sa)) == b.port(defaultPortForScheme(sb));
}

} // namespace

int computeReconnectDelayMs(int attempt) {
    if (attempt <= 0) {
        return 1000;
    }
    if (attempt >= 10) {
        return WsClient::kMaxReconnectDelayMs;
    }
    const int delay = 1000 * (1 << attempt);
    return qMin(delay, WsClient::kMaxReconnectDelayMs);
}

WsClient::WsClient(ApiClient* apiClient, QObject* parent)
    : QObject(parent),
      m_apiClient(apiClient),
      m_socket(new QWebSocket(QString(), QWebSocketProtocol::VersionLatest, this)) {
    m_heartbeatTimer.setInterval(kHeartbeatIntervalMs);
    m_heartbeatTimer.setSingleShot(false);

    m_pongTimeoutTimer.setInterval(kPongTimeoutMs);
    m_pongTimeoutTimer.setSingleShot(true);

    m_reconnectTimer.setSingleShot(true);

    connect(m_socket, &QWebSocket::connected, this, &WsClient::onSocketConnected);
    connect(m_socket, &QWebSocket::disconnected, this, &WsClient::onSocketDisconnected);
    connect(m_socket, &QWebSocket::errorOccurred, this, &WsClient::onSocketError);
    connect(m_socket, &QWebSocket::textMessageReceived, this, &WsClient::onTextMessageReceived);
    connect(m_socket, &QWebSocket::pong, this, &WsClient::onNativePong);
    connect(m_socket, &QWebSocket::sslErrors, this, &WsClient::onSslErrors);

    connect(&m_heartbeatTimer, &QTimer::timeout, this, &WsClient::sendHeartbeatPing);
    connect(&m_pongTimeoutTimer, &QTimer::timeout, this, &WsClient::onPongTimeout);
    connect(&m_reconnectTimer, &QTimer::timeout, this, &WsClient::attemptReconnect);
}

WsClient::~WsClient() {
    m_manualDisconnect = true;
    m_heartbeatTimer.stop();
    m_pongTimeoutTimer.stop();
    m_reconnectTimer.stop();
    if (m_socket) {
        QObject::disconnect(m_socket, nullptr, this, nullptr);
        m_socket->abort();
    }
}

void WsClient::setApiClient(ApiClient* apiClient) {
    m_apiClient = apiClient;
}

void WsClient::connectToServer(const QUrl& baseUrl) {
    if (m_baseUrl.isValid() && m_baseUrl != baseUrl) {
        m_outbox.clear();
    }
    m_baseUrl = baseUrl;
    m_manualDisconnect = false;
    m_tlsBlocked = false;
    m_reconnectAttempt = 0;
    m_awaitingPong = false;
    m_heartbeatTimer.stop();
    m_pongTimeoutTimer.stop();
    m_reconnectTimer.stop();
    openSocket();
}

void WsClient::disconnectFromServer() {
    m_manualDisconnect = true;
    m_outbox.clear();
    m_heartbeatTimer.stop();
    m_pongTimeoutTimer.stop();
    m_reconnectTimer.stop();
    m_awaitingPong = false;
    if (m_socket && m_socket->state() != QAbstractSocket::UnconnectedState) {
        m_socket->close();
    }
}

bool WsClient::isConnected() const {
    return m_socket && m_socket->state() == QAbstractSocket::ConnectedState;
}

void WsClient::sendFrame(const QString& type, const QJsonObject& payload) {
    QJsonObject frame = payload;
    frame.insert(QStringLiteral("type"), type);
    const QString text = QString::fromUtf8(QJsonDocument(frame).toJson(QJsonDocument::Compact));

    if (isConnected()) {
        m_socket->sendTextMessage(text);
        return;
    }

    while (m_outbox.size() >= kMaxOutboxSize) {
        m_outbox.removeFirst();
    }
    m_outbox.append(text);
}

QUrl WsClient::buildWsUrl(const QUrl& baseUrl) const {
    QUrl url = baseUrl;
    const QString scheme = url.scheme().toLower();
    if (scheme == QLatin1String("https") || scheme == QLatin1String("wss")) {
        url.setScheme(QStringLiteral("wss"));
    } else {
        url.setScheme(QStringLiteral("ws"));
    }

    QString path = url.path(QUrl::FullyEncoded);
    while (path.endsWith(QLatin1Char('/'))) {
        path.chop(1);
    }
    if (!path.endsWith(QLatin1String("/ws"))) {
        path += QStringLiteral("/ws");
    }
    url.setPath(path, QUrl::TolerantMode);
    return url;
}

QUrl WsClient::httpEquivalentUrl(const QUrl& baseUrl) const {
    QUrl url = buildWsUrl(baseUrl);
    if (url.scheme() == QLatin1String("wss")) {
        url.setScheme(QStringLiteral("https"));
    } else {
        url.setScheme(QStringLiteral("http"));
    }
    return url;
}

void WsClient::openSocket() {
    if (!m_baseUrl.isValid()) {
        return;
    }

    if (m_socket->state() != QAbstractSocket::UnconnectedState) {
        m_reopening = true;
        m_socket->abort();
        m_reopening = false;
    }

    const QUrl wsUrl = buildWsUrl(m_baseUrl);
    QNetworkRequest req(wsUrl);

    if (m_apiClient) {
        const QUrl cookieUrl = httpEquivalentUrl(m_baseUrl);
        const bool apiHasDifferentOrigin =
            m_apiClient->baseUrl().isValid() && !sameHttpOrigin(m_apiClient->baseUrl(), cookieUrl);
        QList<QNetworkCookie> cookies;
        if (!apiHasDifferentOrigin) {
            cookies = m_apiClient->cookiesForUrl(cookieUrl);
            if (cookies.isEmpty() && m_apiClient->baseUrl().isValid()) {
                cookies = m_apiClient->cookiesForUrl(m_apiClient->baseUrl());
            }
        }
        if (!cookies.isEmpty()) {
            req.setHeader(QNetworkRequest::CookieHeader, QVariant::fromValue(cookies));
        }

        if (wsUrl.scheme() == QLatin1String("wss")) {
            if (m_apiClient->hasClientCertificate()) {
                m_socket->setSslConfiguration(m_apiClient->sslConfigurationForHost());
            } else {
                m_socket->setSslConfiguration(QSslConfiguration::defaultConfiguration());
            }
        }
    } else if (wsUrl.scheme() == QLatin1String("wss")) {
        m_socket->setSslConfiguration(QSslConfiguration::defaultConfiguration());
    }

    m_socket->open(req);
}

void WsClient::flushOutbox() {
    while (!m_outbox.isEmpty() && isConnected()) {
        const QString next = m_outbox.takeFirst();
        m_socket->sendTextMessage(next);
    }
}

void WsClient::onSocketConnected() {
    if (m_manualDisconnect) {
        if (m_socket) {
            m_socket->abort();
        }
        return;
    }
    if (m_apiClient && buildWsUrl(m_baseUrl).scheme() == QLatin1String("wss")) {
        const QString host = m_baseUrl.host().trimmed().toLower();
        const QString expectedFp = m_apiClient->lookupExpectedFingerprint(host);
        if (!expectedFp.isEmpty()) {
            const QString actualFp = formatCertSha256(peerCertFromSocket(m_socket));
            if (verifyTlsFingerprint(host, actualFp, m_apiClient->trustedFingerprints()) ==
                TlsTrustDecision::FingerprintMismatch) {
                m_tlsBlocked = true;
                m_reconnectTimer.stop();
                m_apiClient->reportTlsMismatch(host, expectedFp, actualFp);
                m_socket->abort();
                return;
            }
        }
    }

    m_reconnectAttempt = 0;
    m_reconnectTimer.stop();
    m_awaitingPong = false;
    flushOutbox();
    m_heartbeatTimer.start();
    emit connected();
}

void WsClient::onSocketDisconnected() {
    m_heartbeatTimer.stop();
    m_pongTimeoutTimer.stop();
    m_awaitingPong = false;
    if (m_reopening) {
        return;
    }
    emit disconnected();
    scheduleReconnect();
}

void WsClient::onSocketError(QAbstractSocket::SocketError) {
    if (m_reopening) {
        return;
    }
    if (m_socket && m_socket->state() == QAbstractSocket::UnconnectedState) {
        scheduleReconnect();
    }
}

void WsClient::scheduleReconnect() {
    if (m_manualDisconnect || m_tlsBlocked || !m_baseUrl.isValid() || m_reconnectTimer.isActive()) {
        return;
    }
    const int delayMs = computeReconnectDelayMs(m_reconnectAttempt);
    ++m_reconnectAttempt;
    m_reconnectTimer.start(delayMs);
}

void WsClient::attemptReconnect() {
    if (m_manualDisconnect || !m_baseUrl.isValid() || isConnected()) {
        return;
    }
    openSocket();
}

void WsClient::sendHeartbeatPing() {
    if (!isConnected()) {
        return;
    }
    m_pingElapsed.restart();
    m_awaitingPong = true;
    if (!m_pongTimeoutTimer.isActive()) {
        m_pongTimeoutTimer.start();
    }
    const QJsonObject pingObj{{QStringLiteral("type"), QStringLiteral("ping")}};
    m_socket->sendTextMessage(QString::fromUtf8(QJsonDocument(pingObj).toJson(QJsonDocument::Compact)));
}

void WsClient::onPongTimeout() {
    if (!m_awaitingPong) {
        return;
    }
    m_awaitingPong = false;
    if (m_socket) {
        m_socket->abort();
    }
}

void WsClient::onNativePong(quint64 elapsedTime, const QByteArray&) {
    if (m_manualDisconnect) {
        return;
    }
    m_awaitingPong = false;
    m_pongTimeoutTimer.stop();
    emit latencyMeasured(static_cast<int>(elapsedTime));
}

void WsClient::onTextMessageReceived(const QString& message) {
    if (m_manualDisconnect) {
        return;
    }
    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(message.toUtf8(), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        return;
    }

    const QJsonObject obj = doc.object();
    const QString type = obj.value(QStringLiteral("type")).toString();
    if (type.isEmpty()) {
        return;
    }

    if (type == QLatin1String("pong")) {
        m_awaitingPong = false;
        m_pongTimeoutTimer.stop();
        if (m_pingElapsed.isValid()) {
            emit latencyMeasured(static_cast<int>(m_pingElapsed.elapsed()));
        }
        return;
    }

    emit frameReceived(type, obj);
}

void WsClient::onSslErrors(const QList<QSslError>& errors) {
    if (m_manualDisconnect || !m_apiClient || !m_socket) {
        return;
    }
    const QString host = m_baseUrl.host().trimmed().toLower();
    const QString actualFp = formatCertSha256(peerCertFromSocket(m_socket));
    const TlsTrustDecision decision =
        verifyTlsFingerprint(host, actualFp, m_apiClient->trustedFingerprints());
    if (decision == TlsTrustDecision::TrustedMatch) {
        m_socket->ignoreSslErrors(errors);
        return;
    }
    m_tlsBlocked = true;
    m_reconnectTimer.stop();
    if (decision == TlsTrustDecision::FingerprintMismatch) {
        m_apiClient->reportTlsMismatch(host, m_apiClient->lookupExpectedFingerprint(host), actualFp);
        return;
    }
    m_apiClient->reportTlsUntrusted(host, actualFp);
}

} // namespace zshell::net
