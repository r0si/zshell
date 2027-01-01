#pragma once

#include "net/transport_iface.h"

#include <QHash>
#include <QNetworkAccessManager>
#include <QNetworkCookie>
#include <QNetworkCookieJar>
#include <QNetworkRequest>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslError>
#include <QSslKey>

namespace zshell::net {

class ApiClient : public TransportIface {
    Q_OBJECT

public:
    struct ConnectionSnapshot {
        QUrl baseUrl;
        QHash<QString, QString> trustedFingerprints;
        bool hasClientCert = false;
        QSslCertificate clientCert;
        QList<QSslCertificate> clientCaChain;
        QSslKey clientKey;
        bool sessionExpiredEmitted = false;
    };

    explicit ApiClient(QObject* parent = nullptr);
    ~ApiClient() override = default;

    void setBaseUrl(const QUrl& url) override;
    QUrl baseUrl() const override { return m_baseUrl; }
    ConnectionSnapshot snapshotConnection() const;
    void restoreConnection(const ConnectionSnapshot& snapshot);

    void login(const QString& username, const QString& password, ApiCallback cb) override;
    void get(const QString& path, ApiCallback cb) override;
    void postJson(const QString& path, const QJsonValue& body, ApiCallback cb) override;
    void putJson(const QString& path, const QJsonValue& body, ApiCallback cb) override;
    void patchJson(const QString& path, const QJsonValue& body, ApiCallback cb) override;
    void deleteReq(const QString& path, ApiCallback cb) override;
    void postRaw(const QString& path,
                 const QByteArray& data,
                 const QString& contentType,
                 ApiCallback cb) override;
    QNetworkReply* getStream(const QString& path) override;
    QNetworkReply* postSseStream(const QString& path, const QJsonValue& body) override;

    void trustHostFingerprint(const QString& host, const QString& sha256Hex);
    void untrustHost(const QString& host);
    QHash<QString, QString> trustedFingerprints() const { return m_trustedFingerprints; }
    QString lookupExpectedFingerprint(const QString& host) const;
    void reportTlsMismatch(const QString& host, const QString& expectedFp, const QString& actualFp);
    void reportTlsUntrusted(const QString& host, const QString& actualFp);

    bool setClientCertificate(const QString& certPath,
                              const QString& keyPath = {},
                              const QString& passphrase = {});
    void clearClientCertificate();
    bool hasClientCertificate() const { return m_hasClientCert; }
    QSslConfiguration sslConfigurationForHost() const;

    QNetworkCookieJar* cookieJar() const { return m_cookieJar; }
    QList<QNetworkCookie> cookiesForUrl(const QUrl& url) const;
    QByteArray latestCsrfToken(const QUrl& url) const;

private slots:
    void onSslErrors(QNetworkReply* reply, const QList<QSslError>& errors);
    void onEncrypted(QNetworkReply* reply);

private:
    QUrl resolveUrl(const QString& path) const;
    QNetworkRequest buildRequest(const QUrl& url, bool isMutation) const;
    void sendRequest(const QByteArray& verb,
                     const QString& path,
                     const QByteArray& payload,
                     const QString& contentType,
                     bool isMutation,
                     bool emitExpiredOn401,
                     ApiCallback cb);
    void handleFinishedReply(QNetworkReply* reply,
                             bool emitExpiredOn401,
                             quint64 connectionGen,
                             const ApiCallback& cb);
    void notifyUnauthorizedOnce();

    QUrl m_baseUrl;
    QNetworkAccessManager* m_nam = nullptr;
    QNetworkCookieJar* m_cookieJar = nullptr;
    QHash<QString, QString> m_trustedFingerprints;
    quint64 m_connectionGen = 0;
    bool m_sessionExpiredEmitted = false;

    bool m_hasClientCert = false;
    QSslCertificate m_clientCert;
    QList<QSslCertificate> m_clientCaChain;
    QSslKey m_clientKey;
};

} // namespace zshell::net
