#include "net/api_client.h"

#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QNetworkReply>
#include <QPointer>
#include <QUrlQuery>

namespace zshell::net {
namespace {

QString normalizeHost(const QString& host) {
    return host.trimmed().toLower();
}

QString normalizeFingerprint(QString fp) {
    fp = fp.trimmed().toLower();
    if (fp.startsWith(QLatin1String("sha256:"))) {
        fp = fp.mid(7);
    } else if (fp.startsWith(QLatin1String("sha-256:"))) {
        fp = fp.mid(8);
    }
    fp.remove(QLatin1Char(':'));
    fp.remove(QLatin1Char('-'));
    fp.remove(QLatin1Char(' '));
    return fp;
}

QString extractApiErrorMessage(const QByteArray& body, const QString& fallback) {
    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(body, &err);
    if (err.error == QJsonParseError::NoError && doc.isObject()) {
        const QJsonObject obj = doc.object();
        const QString msg = obj.value(QStringLiteral("error")).toString();
        if (!msg.isEmpty()) return msg;
        const QString detail = obj.value(QStringLiteral("message")).toString();
        if (!detail.isEmpty()) return detail;
    }
    return fallback;
}

QSslCertificate peerCertFromReply(const QNetworkReply* reply) {
    const QSslConfiguration cfg = reply->sslConfiguration();
    QSslCertificate cert = cfg.peerCertificate();
    if (cert.isNull()) {
        const QList<QSslCertificate> chain = cfg.peerCertificateChain();
        if (!chain.isEmpty()) {
            cert = chain.first();
        }
    }
    return cert;
}

QByteArray serializeJsonValue(const QJsonValue& body) {
    if (body.isObject()) {
        return QJsonDocument(body.toObject()).toJson(QJsonDocument::Compact);
    }
    if (body.isArray()) {
        return QJsonDocument(body.toArray()).toJson(QJsonDocument::Compact);
    }
    return QByteArrayLiteral("{}");
}

} // namespace

QString formatCertSha256(const QSslCertificate& cert) {
    if (cert.isNull()) {
        return {};
    }
    const QByteArray digest = cert.digest(QCryptographicHash::Sha256).toHex(':').toUpper();
    return QString::fromLatin1(digest);
}

TlsTrustDecision verifyTlsFingerprint(const QString& host,
                                      const QString& actualSha256Hex,
                                      const QHash<QString, QString>& trustedFingerprints) {
    const QString normHost = normalizeHost(host);
    if (normHost.isEmpty()) {
        return TlsTrustDecision::UnknownHost;
    }

    QString expectedRaw;
    if (trustedFingerprints.contains(normHost)) {
        expectedRaw = trustedFingerprints.value(normHost);
    } else {
        for (auto it = trustedFingerprints.cbegin(); it != trustedFingerprints.cend(); ++it) {
            if (normalizeHost(it.key()) == normHost) {
                expectedRaw = it.value();
                break;
            }
        }
    }

    const QString expectedNorm = normalizeFingerprint(expectedRaw);
    if (expectedNorm.isEmpty()) {
        return TlsTrustDecision::UnknownHost;
    }

    const QString actualNorm = normalizeFingerprint(actualSha256Hex);
    if (actualNorm.isEmpty() || actualNorm != expectedNorm) {
        return TlsTrustDecision::FingerprintMismatch;
    }

    return TlsTrustDecision::TrustedMatch;
}

ApiClient::ApiClient(QObject* parent)
    : TransportIface(parent),
      m_nam(new QNetworkAccessManager(this)),
      m_cookieJar(new QNetworkCookieJar(this)) {
    m_nam->setCookieJar(m_cookieJar);
    connect(m_nam, &QNetworkAccessManager::sslErrors, this, &ApiClient::onSslErrors);
    connect(m_nam, &QNetworkAccessManager::encrypted, this, &ApiClient::onEncrypted);
}

void ApiClient::setBaseUrl(const QUrl& url) {
    if (m_baseUrl != url) {
        ++m_connectionGen;
    }
    m_baseUrl = url;
    m_sessionExpiredEmitted = false;
}

ApiClient::ConnectionSnapshot ApiClient::snapshotConnection() const {
    return {
        m_baseUrl,
        m_trustedFingerprints,
        m_hasClientCert,
        m_clientCert,
        m_clientCaChain,
        m_clientKey,
        m_sessionExpiredEmitted,
    };
}

void ApiClient::restoreConnection(const ConnectionSnapshot& snapshot) {
    if (m_baseUrl != snapshot.baseUrl) {
        ++m_connectionGen;
    }
    m_baseUrl = snapshot.baseUrl;
    m_trustedFingerprints = snapshot.trustedFingerprints;
    m_hasClientCert = snapshot.hasClientCert;
    m_clientCert = snapshot.clientCert;
    m_clientCaChain = snapshot.clientCaChain;
    m_clientKey = snapshot.clientKey;
    m_sessionExpiredEmitted = snapshot.sessionExpiredEmitted;
}

void ApiClient::trustHostFingerprint(const QString& host, const QString& sha256Hex) {
    const QString normHost = normalizeHost(host);
    if (normHost.isEmpty()) return;
    const QString cleaned = sha256Hex.trimmed();
    if (cleaned.isEmpty()) {
        m_trustedFingerprints.remove(normHost);
    } else {
        m_trustedFingerprints.insert(normHost, cleaned);
    }
}

void ApiClient::untrustHost(const QString& host) {
    m_trustedFingerprints.remove(normalizeHost(host));
}

bool ApiClient::setClientCertificate(const QString& certPath,
                                     const QString& keyPath,
                                     const QString& passphrase) {
    clearClientCertificate();
    if (certPath.trimmed().isEmpty()) {
        return false;
    }

    QFile certFile(certPath);
    if (!certFile.open(QIODevice::ReadOnly)) {
        return false;
    }

    const QString ext = QFileInfo(certPath).suffix().toLower();
    if (ext == QLatin1String("p12") || ext == QLatin1String("pfx")) {
        QSslKey key;
        QSslCertificate cert;
        QList<QSslCertificate> caCerts;
        if (!QSslCertificate::importPkcs12(&certFile, &key, &cert, &caCerts, passphrase.toUtf8())) {
            return false;
        }
        if (cert.isNull() || key.isNull()) {
            return false;
        }
        m_clientCert = cert;
        m_clientKey = key;
        m_clientCaChain = caCerts;
        m_hasClientCert = true;
        return true;
    }

    const QByteArray certBytes = certFile.readAll();
    const QList<QSslCertificate> certs = QSslCertificate::fromData(certBytes, QSsl::Pem);
    if (certs.isEmpty() || certs.first().isNull()) {
        return false;
    }

    QByteArray keyBytes;
    if (!keyPath.trimmed().isEmpty()) {
        QFile keyFile(keyPath);
        if (!keyFile.open(QIODevice::ReadOnly)) {
            return false;
        }
        keyBytes = keyFile.readAll();
    } else {
        keyBytes = certBytes;
    }

    QSslKey loadedKey;
    for (QSsl::KeyAlgorithm alg : {QSsl::Rsa, QSsl::Ec, QSsl::Dsa}) {
        QSslKey candidate(keyBytes, alg, QSsl::Pem, QSsl::PrivateKey, passphrase.toUtf8());
        if (!candidate.isNull()) {
            loadedKey = candidate;
            break;
        }
    }
    if (loadedKey.isNull()) {
        return false;
    }

    m_clientCert = certs.first();
    m_clientCaChain = certs.mid(1);
    m_clientKey = loadedKey;
    m_hasClientCert = true;
    return true;
}

void ApiClient::clearClientCertificate() {
    m_hasClientCert = false;
    m_clientCert = QSslCertificate();
    m_clientCaChain.clear();
    m_clientKey = QSslKey();
}

QSslConfiguration ApiClient::sslConfigurationForHost() const {
    QSslConfiguration cfg = QSslConfiguration::defaultConfiguration();
    if (m_hasClientCert) {
        QList<QSslCertificate> chain;
        chain.append(m_clientCert);
        chain.append(m_clientCaChain);
        cfg.setLocalCertificateChain(chain);
        cfg.setPrivateKey(m_clientKey);
    }
    return cfg;
}

QList<QNetworkCookie> ApiClient::cookiesForUrl(const QUrl& url) const {
    if (!m_cookieJar) return {};
    return m_cookieJar->cookiesForUrl(url);
}

QByteArray ApiClient::latestCsrfToken(const QUrl& url) const {
    if (!m_cookieJar) return {};

    auto findInList = [](const QList<QNetworkCookie>& cookies) -> QByteArray {
        QByteArray best;
        qsizetype bestPathLen = -1;
        for (const QNetworkCookie& cookie : cookies) {
            if (cookie.name() == QByteArrayLiteral("zshell_csrf")) {
                const qsizetype pathLen = cookie.path().size();
                if (pathLen >= bestPathLen) {
                    bestPathLen = pathLen;
                    best = cookie.value();
                }
            }
        }
        return best;
    };

    QByteArray token = findInList(m_cookieJar->cookiesForUrl(url));
    if (token.isEmpty() && m_baseUrl.isValid()) {
        token = findInList(m_cookieJar->cookiesForUrl(m_baseUrl));
    }
    return token;
}

QUrl ApiClient::resolveUrl(const QString& path) const {
    const QUrl input(path);
    if (!input.isRelative() && !input.scheme().isEmpty()) {
        return input;
    }

    QUrl resolved = m_baseUrl;
    if (!resolved.isValid()) {
        return input;
    }

    const qsizetype qIdx = path.indexOf(QLatin1Char('?'));
    QString rawPath = (qIdx >= 0) ? path.left(qIdx) : path;
    const QString rawQuery = (qIdx >= 0) ? path.mid(qIdx + 1) : QString();

    if (!rawPath.isEmpty() && !rawPath.startsWith(QLatin1Char('/'))) {
        rawPath.prepend(QLatin1Char('/'));
    }

    QString basePath = resolved.path(QUrl::FullyEncoded);
    while (basePath.endsWith(QLatin1Char('/'))) {
        basePath.chop(1);
    }
    // Use TolerantMode so pre-encoded path/query segments (e.g. %2F, %20, %2B)
    // are preserved instead of being double-encoded into %25XX by DecodedMode.
    resolved.setPath(basePath + rawPath, QUrl::TolerantMode);
    if (qIdx >= 0) {
        resolved.setQuery(rawQuery, QUrl::TolerantMode);
    } else {
        resolved.setQuery(QString());
    }
    return resolved;
}

QNetworkRequest ApiClient::buildRequest(const QUrl& url, bool isMutation) const {
    QNetworkRequest req(url);
    req.setAttribute(QNetworkRequest::CookieLoadControlAttribute, QNetworkRequest::Automatic);
    req.setAttribute(QNetworkRequest::CookieSaveControlAttribute, QNetworkRequest::Automatic);

    if (url.scheme().compare(QLatin1String("https"), Qt::CaseInsensitive) == 0 && m_hasClientCert) {
        req.setSslConfiguration(sslConfigurationForHost());
    }

    if (isMutation) {
        const QByteArray csrf = latestCsrfToken(url);
        if (!csrf.isEmpty()) {
            req.setRawHeader("X-CSRF-Token", csrf);
        }
    }
    return req;
}

void ApiClient::login(const QString& username, const QString& password, ApiCallback cb) {
    QUrlQuery form;
    form.addQueryItem(QStringLiteral("username"), username);
    form.addQueryItem(QStringLiteral("password"), password);
    QByteArray formBytes = form.toString(QUrl::FullyEncoded).toUtf8();
    // application/x-www-form-urlencoded treats '+' as space on the Go server (url.ParseQuery).
    formBytes.replace("+", "%2B");

    const quint64 connGen = m_connectionGen;
    QPointer<ApiClient> self(this);
    sendRequest(QByteArrayLiteral("POST"),
                QStringLiteral("/api/login"),
                formBytes,
                QStringLiteral("application/x-www-form-urlencoded"),
                true,
                false,
                [self, connGen, cb = std::move(cb)](const QByteArray& body, int status, const QString& err) mutable {
                    if (!self) {
                        return;
                    }
                    if (connGen != self->m_connectionGen) {
                        if (cb) cb({}, 0, QStringLiteral("connection changed"));
                        return;
                    }
                    if (!err.isEmpty() || status < 200 || status >= 300) {
                        if (cb) cb(body, status, err);
                        return;
                    }
                    self->m_sessionExpiredEmitted = false;
                    // Prime/rotate CSRF token via GET /api/me after login succeeds without
                    // firing sessionExpired() if the handshake check itself returns 401.
                    self->sendRequest(QByteArrayLiteral("GET"),
                                      QStringLiteral("/api/me"),
                                      {},
                                      {},
                                      false,
                                      false,
                                      std::move(cb));
                });
}

void ApiClient::get(const QString& path, ApiCallback cb) {
    sendRequest(QByteArrayLiteral("GET"), path, {}, {}, false, true, std::move(cb));
}

void ApiClient::postJson(const QString& path, const QJsonValue& body, ApiCallback cb) {
    sendRequest(QByteArrayLiteral("POST"), path, serializeJsonValue(body),
                QStringLiteral("application/json"), true, true, std::move(cb));
}

void ApiClient::putJson(const QString& path, const QJsonValue& body, ApiCallback cb) {
    sendRequest(QByteArrayLiteral("PUT"), path, serializeJsonValue(body),
                QStringLiteral("application/json"), true, true, std::move(cb));
}

void ApiClient::patchJson(const QString& path, const QJsonValue& body, ApiCallback cb) {
    sendRequest(QByteArrayLiteral("PATCH"), path, serializeJsonValue(body),
                QStringLiteral("application/json"), true, true, std::move(cb));
}

void ApiClient::deleteReq(const QString& path, ApiCallback cb) {
    sendRequest(QByteArrayLiteral("DELETE"), path, {}, {}, true, true, std::move(cb));
}

void ApiClient::postRaw(const QString& path,
                        const QByteArray& data,
                        const QString& contentType,
                        ApiCallback cb) {
    sendRequest(QByteArrayLiteral("POST"), path, data, contentType, true, true, std::move(cb));
}

QNetworkReply* ApiClient::getStream(const QString& path) {
    const QUrl url = resolveUrl(path);
    QNetworkRequest req = buildRequest(url, false);
    const quint64 connGen = m_connectionGen;

    QNetworkReply* reply = m_nam->get(req);
    reply->setProperty("zshell_conn_gen", QVariant::fromValue(connGen));
    connect(reply, &QNetworkReply::finished, this, [this, reply, connGen]() {
        if (connGen != m_connectionGen) {
            return;
        }
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (status == 401) {
            notifyUnauthorizedOnce();
        }
    });
    return reply;
}

QNetworkReply* ApiClient::postSseStream(const QString& path, const QJsonValue& body) {
    const QUrl url = resolveUrl(path);
    QNetworkRequest req = buildRequest(url, true);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setRawHeader("Accept", "text/event-stream");
    const quint64 connGen = m_connectionGen;

    QNetworkReply* reply = m_nam->post(req, serializeJsonValue(body));
    reply->setProperty("zshell_conn_gen", QVariant::fromValue(connGen));
    connect(reply, &QNetworkReply::finished, this, [this, reply, connGen]() {
        if (connGen != m_connectionGen) {
            return;
        }
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (status == 401) {
            notifyUnauthorizedOnce();
        }
    });
    return reply;
}

void ApiClient::sendRequest(const QByteArray& verb,
                            const QString& path,
                            const QByteArray& payload,
                            const QString& contentType,
                            bool isMutation,
                            bool emitExpiredOn401,
                            ApiCallback cb) {
    const QUrl url = resolveUrl(path);
    QNetworkRequest req = buildRequest(url, isMutation);
    if (!contentType.isEmpty()) {
        req.setHeader(QNetworkRequest::ContentTypeHeader, contentType);
    }
    const quint64 connGen = m_connectionGen;

    QNetworkReply* reply = nullptr;
    if (verb == QByteArrayLiteral("GET")) {
        reply = m_nam->get(req);
    } else if (verb == QByteArrayLiteral("POST")) {
        reply = m_nam->post(req, payload);
    } else if (verb == QByteArrayLiteral("PUT")) {
        reply = m_nam->put(req, payload);
    } else if (verb == QByteArrayLiteral("DELETE")) {
        reply = m_nam->deleteResource(req);
    } else {
        reply = m_nam->sendCustomRequest(req, verb, payload);
    }
    reply->setProperty("zshell_conn_gen", QVariant::fromValue(connGen));

    connect(reply, &QNetworkReply::finished, this,
            [this, reply, emitExpiredOn401, connGen, cb = std::move(cb)]() {
                handleFinishedReply(reply, emitExpiredOn401, connGen, cb);
            });
}

void ApiClient::handleFinishedReply(QNetworkReply* reply,
                                    bool emitExpiredOn401,
                                    quint64 connectionGen,
                                    const ApiCallback& cb) {
    const int httpStatus = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const QByteArray body = reply->readAll();
    const QNetworkReply::NetworkError netErr = reply->error();
    const QString netErrStr = reply->errorString();
    reply->deleteLater();

    if (httpStatus == 401 && emitExpiredOn401 && connectionGen == m_connectionGen) {
        notifyUnauthorizedOnce();
    }

    QString errMsg;
    if (netErr != QNetworkReply::NoError || httpStatus >= 400) {
        errMsg = extractApiErrorMessage(body, netErrStr);
        if (errMsg.isEmpty() && httpStatus >= 400) {
            errMsg = QStringLiteral("HTTP %1").arg(httpStatus);
        }
    }

    if (cb) {
        cb(body, httpStatus, errMsg);
    }
}

void ApiClient::notifyUnauthorizedOnce() {
    if (m_sessionExpiredEmitted) {
        return;
    }
    m_sessionExpiredEmitted = true;
    emit sessionExpired();
}

QString ApiClient::lookupExpectedFingerprint(const QString& host) const {
    const QString normHost = normalizeHost(host);
    if (m_trustedFingerprints.contains(normHost)) {
        return m_trustedFingerprints.value(normHost);
    }
    for (auto it = m_trustedFingerprints.cbegin(); it != m_trustedFingerprints.cend(); ++it) {
        if (normalizeHost(it.key()) == normHost) {
            return it.value();
        }
    }
    return {};
}

void ApiClient::reportTlsMismatch(const QString& host,
                                    const QString& expectedFp,
                                    const QString& actualFp) {
    emit tlsCertificateMismatch(host, expectedFp, actualFp);
}

void ApiClient::reportTlsUntrusted(const QString& host, const QString& actualFp) {
    emit tlsUntrustedCertificate(host, actualFp);
}

void ApiClient::onSslErrors(QNetworkReply* reply, const QList<QSslError>& errors) {
    if (!reply) return;
    const QVariant genProp = reply->property("zshell_conn_gen");
    if (genProp.isValid() && genProp.toULongLong() != m_connectionGen) {
        reply->abort();
        return;
    }
    const QString host = normalizeHost(reply->url().host());
    const QSslCertificate cert = peerCertFromReply(reply);
    const QString actualFp = formatCertSha256(cert);

    const TlsTrustDecision decision = verifyTlsFingerprint(host, actualFp, m_trustedFingerprints);
    if (decision == TlsTrustDecision::TrustedMatch) {
        reply->ignoreSslErrors(errors);
        return;
    }
    if (decision == TlsTrustDecision::FingerprintMismatch) {
        emit tlsCertificateMismatch(host, lookupExpectedFingerprint(host), actualFp);
        return;
    }
    emit tlsUntrustedCertificate(host, actualFp);
}

void ApiClient::onEncrypted(QNetworkReply* reply) {
    if (!reply) return;
    const QVariant genProp = reply->property("zshell_conn_gen");
    if (genProp.isValid() && genProp.toULongLong() != m_connectionGen) {
        reply->abort();
        return;
    }
    const QString host = normalizeHost(reply->url().host());
    if (lookupExpectedFingerprint(host).isEmpty()) {
        return;
    }

    const QSslCertificate cert = peerCertFromReply(reply);
    const QString actualFp = formatCertSha256(cert);
    if (verifyTlsFingerprint(host, actualFp, m_trustedFingerprints) == TlsTrustDecision::FingerprintMismatch) {
        emit tlsCertificateMismatch(host, lookupExpectedFingerprint(host), actualFp);
        reply->abort();
    }
}

} // namespace zshell::net
