#include <QtTest/QtTest>

#include <QCoreApplication>
#include <QHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QList>
#include <QNetworkReply>
#include <QSignalSpy>
#include <QSslCertificate>
#include <QTcpServer>
#include <QTcpSocket>
#include <QUrl>
#include <QUrlQuery>
#include <QWebSocket>
#include <QWebSocketServer>

#include "core/models.h"
#include "net/api_client.h"
#include "net/transport_iface.h"
#include "net/ws_client.h"

namespace {

class MiniHttpServer : public QObject {
    Q_OBJECT
public:
    struct RecordedRequest {
        QByteArray method;
        QByteArray path;
        QHash<QByteArray, QByteArray> headers; // lowercased header names
        QByteArray body;
    };

    using Handler = std::function<QByteArray(const RecordedRequest&)>;

    explicit MiniHttpServer(QObject* parent = nullptr) : QObject(parent) {
        connect(&m_server, &QTcpServer::newConnection, this, &MiniHttpServer::onNewConnection);
    }

    bool start() {
        return m_server.listen(QHostAddress::LocalHost, 0);
    }

    QUrl baseUrl() const {
        return QUrl(QStringLiteral("http://127.0.0.1:%1").arg(m_server.serverPort()));
    }

    void setHandler(Handler handler) { m_handler = std::move(handler); }

    QList<RecordedRequest> requests;

private slots:
    void onNewConnection() {
        while (QTcpSocket* sock = m_server.nextPendingConnection()) {
            auto buffer = std::make_shared<QByteArray>();
            connect(sock, &QTcpSocket::readyRead, this, [this, sock, buffer]() {
                buffer->append(sock->readAll());
                processBuffer(sock, *buffer);
            });
            connect(sock, &QTcpSocket::disconnected, sock, &QObject::deleteLater);
        }
    }

private:
    void processBuffer(QTcpSocket* sock, QByteArray& buffer) {
        const int headerEnd = buffer.indexOf("\r\n\r\n");
        if (headerEnd < 0) return;

        const QByteArray headerBlock = buffer.left(headerEnd);
        const QList<QByteArray> lines = headerBlock.split('\n');
        if (lines.isEmpty()) return;

        const QList<QByteArray> reqLine = lines.first().trimmed().split(' ');
        if (reqLine.size() < 2) return;

        RecordedRequest req;
        req.method = reqLine.at(0).trimmed();
        req.path = reqLine.at(1).trimmed();

        int contentLength = 0;
        for (int i = 1; i < lines.size(); ++i) {
            const QByteArray line = lines.at(i).trimmed();
            const int colon = line.indexOf(':');
            if (colon <= 0) continue;
            const QByteArray name = line.left(colon).trimmed().toLower();
            const QByteArray val = line.mid(colon + 1).trimmed();
            req.headers.insert(name, val);
            if (name == "content-length") {
                contentLength = val.toInt();
            }
        }

        const int totalNeeded = headerEnd + 4 + contentLength;
        if (buffer.size() < totalNeeded) return;

        req.body = buffer.mid(headerEnd + 4, contentLength);
        buffer.remove(0, totalNeeded);
        requests.append(req);

        QByteArray response;
        if (m_handler) {
            response = m_handler(req);
        } else {
            response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        }
        sock->write(response);
        sock->flush();
        sock->disconnectFromHost();
    }

    QTcpServer m_server;
    Handler m_handler;
};

QByteArray httpResponse(int status,
                        const QByteArray& reason,
                        const QByteArray& body,
                        const QList<QByteArray>& extraHeaders = {}) {
    QByteArray out;
    out += "HTTP/1.1 " + QByteArray::number(status) + " " + reason + "\r\n";
    out += "Content-Type: application/json\r\n";
    out += "Content-Length: " + QByteArray::number(body.size()) + "\r\n";
    out += "Connection: close\r\n";
    for (const QByteArray& hdr : extraHeaders) {
        out += hdr + "\r\n";
    }
    out += "\r\n";
    out += body;
    return out;
}

// Self-signed test X.509 certificate in PEM format (generated via openssl req -x509).
constexpr const char kTestCertPem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDHzCCAgegAwIBAgIUNPPitEhSxPMCBsEOTyI0tW74rGYwDQYJKoZIhvcNAQEL\n"
    "BQAwHzEdMBsGA1UEAwwUdGVzdC5zb3ZlcmVpZ24ubG9jYWwwHhcNMjYxMjE3MDI1\n"
    "NTQ3WhcNMzYxMjE0MDI1NTQ3WjAfMR0wGwYDVQQDDBR0ZXN0LnNvdmVyZWlnbi5s\n"
    "b2NhbDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJ5iVVlC0f7q8w85\n"
    "/Lxt6GyGJO694hFzXNiH5etuQ1mbCVSRYyujJdzbSqz+cV8iN7B7F9vyXiAmuaFo\n"
    "I9p2W+DqjhpBwh5npUu8h1Un5B8mhpFdZjl7zMMhlaBDgyCebTmABnsNs83Hub+D\n"
    "WpgXNBAja3mb1wFqmH5mr+nqB+XD3szdpEYbxZjpsVrNXkkzy0YYG50UPJ8rChpj\n"
    "pdRn3ozrFTXfpPH/vqqkq1WeINUtjJ0WZ89pVn7q7INo33IAyd4Z5pIlucdoGz5T\n"
    "3mp+R95d4Us8W6zoXxrKtMGJto4bo+T3rgAfsQJmIZMVjyiRxLXG/S0lmLUh5wew\n"
    "yUs/7bcCAwEAAaNTMFEwHQYDVR0OBBYEFISmEE8z5n32MloX8KXbUC7/9NinMB8G\n"
    "A1UdIwQYMBaAFISmEE8z5n32MloX8KXbUC7/9NinMA8GA1UdEwEB/wQFMAMBAf8w\n"
    "DQYJKoZIhvcNAQELBQADggEBAErcKwQysAe68F14aP/yIQgVtgZHs9/AP2fH1Usy\n"
    "4grhxlDt/fQStMqBSsblnlyYhdF9OwGRcZNW0XzBXeMOrHxzxFL/G3kbJi13C3LS\n"
    "Q5ou4YaBbL8Mylo1v2a6z8VI976GLAV0moh/vlaWuj+K8BbJ3ZNNm8zWgjRiIyzU\n"
    "eR+VMRMjZrxnFlyfv6kXuy7JoNMRxxOw5FI46vk0O+9/VwwZkAQkE95j9HbvXArX\n"
    "EJNPVffmEKM4k7S4a0aP9dZo/WZxOkM67MDyGg8KOm/42yHMTNK8KwOGMpRqm4TP\n"
    "tyTjyMeQPcABJLFQ9efDVxQu70c3QGhNcc3v+Z7o4HU+GYY=\n"
    "-----END CERTIFICATE-----\n";

constexpr const char kTestCertSha256[] =
    "3C:FB:3A:98:71:D5:B6:1D:89:43:8E:3C:C3:43:3E:7C:"
    "0B:F9:DC:87:E8:77:D3:FC:AD:5E:E7:0A:6A:AC:55:D3";

} // namespace

class NetProtocolTest : public QObject {
    Q_OBJECT

private slots:
    void csrfHeaderAttachedFromLatestCookie() {
        MiniHttpServer server;
        QVERIFY(server.start());

        server.setHandler([](const MiniHttpServer::RecordedRequest& req) -> QByteArray {
            if (req.method == "POST" && req.path == "/api/login") {
                return httpResponse(
                    200,
                    "OK",
                    R"({"success":true})",
                    {
                        "Set-Cookie: zshell_session=sess1; Path=/; HttpOnly",
                        "Set-Cookie: zshell_csrf=tok1; Path=/",
                    });
            }
            if (req.method == "GET" && req.path == "/api/me") {
                return httpResponse(
                    200,
                    "OK",
                    R"({"success":true,"data":{"username":"operator"}})",
                    {
                        "Set-Cookie: zshell_csrf=tok2; Path=/",
                    });
            }
            if (req.method == "POST" && req.path == "/api/tasks") {
                return httpResponse(
                    200,
                    "OK",
                    R"({"success":true})",
                    {
                        "Set-Cookie: zshell_csrf=tok3; Path=/",
                    });
            }
            if ((req.method == "PUT" || req.method == "PATCH" || req.method == "DELETE") &&
                req.path == "/api/agents/a1") {
                return httpResponse(200, "OK", R"({"success":true})");
            }
            if (req.method == "POST" && req.path == "/api/bofs/upload") {
                return httpResponse(200, "OK", R"({"success":true})");
            }
            if (req.method == "POST" && req.path == "/api/ai/stream") {
                return httpResponse(200, "OK", "data: {}\n\n");
            }
            return httpResponse(404, "Not Found", R"({"error":"not found"})");
        });

        zshell::net::ApiClient api;
        api.setBaseUrl(server.baseUrl());

        bool loginDone = false;
        int loginStatus = 0;
        api.login(QStringLiteral("operator"), QStringLiteral("secret"),
                  [&](const QByteArray&, int status, const QString& err) {
                      QVERIFY2(err.isEmpty(), qPrintable(err));
                      loginStatus = status;
                      loginDone = true;
                  });
        QTRY_VERIFY_WITH_TIMEOUT(loginDone, 3000);
        QCOMPARE(loginStatus, 200);

        bool postDone = false;
        api.postJson(QStringLiteral("/api/tasks"), QJsonObject{{QStringLiteral("cmd"), QStringLiteral("whoami")}},
                     [&](const QByteArray&, int status, const QString& err) {
                         QVERIFY2(err.isEmpty(), qPrintable(err));
                         QCOMPARE(status, 200);
                         postDone = true;
                     });
        QTRY_VERIFY_WITH_TIMEOUT(postDone, 3000);

        bool putDone = false;
        api.putJson(QStringLiteral("/api/agents/a1"), QJsonObject{{QStringLiteral("note"), QStringLiteral("hi")}},
                    [&](const QByteArray&, int status, const QString&) {
                        QCOMPARE(status, 200);
                        putDone = true;
                    });
        QTRY_VERIFY_WITH_TIMEOUT(putDone, 3000);

        bool patchDone = false;
        zshell::net::TransportIface* iface = &api;
        iface->patchJson(QStringLiteral("/api/agents/a1"),
                         QJsonObject{{QStringLiteral("note"), QStringLiteral("patched")}},
                         [&](const QByteArray&, int status, const QString&) {
                             QCOMPARE(status, 200);
                             patchDone = true;
                         });
        QTRY_VERIFY_WITH_TIMEOUT(patchDone, 3000);

        bool delDone = false;
        api.deleteReq(QStringLiteral("/api/agents/a1"),
                      [&](const QByteArray&, int status, const QString&) {
                          QCOMPARE(status, 200);
                          delDone = true;
                      });
        QTRY_VERIFY_WITH_TIMEOUT(delDone, 3000);

        bool rawDone = false;
        api.postRaw(QStringLiteral("/api/bofs/upload"),
                    QByteArrayLiteral("raw-bytes"),
                    QStringLiteral("application/octet-stream"),
                    [&](const QByteArray&, int status, const QString&) {
                        QCOMPARE(status, 200);
                        rawDone = true;
                    });
        QTRY_VERIFY_WITH_TIMEOUT(rawDone, 3000);

        QNetworkReply* sseReply = api.postSseStream(
            QStringLiteral("/api/ai/stream"), QJsonObject{{QStringLiteral("prompt"), QStringLiteral("hi")}});
        QVERIFY(sseReply != nullptr);
        QTRY_VERIFY_WITH_TIMEOUT(sseReply->isFinished(), 3000);
        sseReply->deleteLater();

        QCOMPARE(server.requests.size(), 8);
        QCOMPARE(server.requests[0].path, QByteArray("/api/login"));
        QCOMPARE(server.requests[0].headers.value("content-type"),
                 QByteArray("application/x-www-form-urlencoded"));
        {
            const QUrlQuery loginForm(QString::fromUtf8(server.requests[0].body));
            QCOMPARE(loginForm.queryItemValue(QStringLiteral("username"), QUrl::FullyDecoded),
                     QStringLiteral("operator"));
            QCOMPARE(loginForm.queryItemValue(QStringLiteral("password"), QUrl::FullyDecoded),
                     QStringLiteral("secret"));
        }
        QCOMPARE(server.requests[1].path, QByteArray("/api/me"));
        QCOMPARE(server.requests[2].path, QByteArray("/api/tasks"));
        QCOMPARE(server.requests[2].headers.value("x-csrf-token"), QByteArray("tok2"));
        QCOMPARE(server.requests[3].headers.value("x-csrf-token"), QByteArray("tok3"));
        QCOMPARE(server.requests[4].method, QByteArray("PATCH"));
        QCOMPARE(server.requests[4].headers.value("x-csrf-token"), QByteArray("tok3"));
        QCOMPARE(server.requests[5].headers.value("x-csrf-token"), QByteArray("tok3"));
        QCOMPARE(server.requests[6].headers.value("x-csrf-token"), QByteArray("tok3"));
        QCOMPARE(server.requests[6].headers.value("content-type"), QByteArray("application/octet-stream"));
        QCOMPARE(server.requests[6].body, QByteArray("raw-bytes"));
        QCOMPARE(server.requests[7].headers.value("x-csrf-token"), QByteArray("tok3"));
        QCOMPARE(server.requests[7].headers.value("accept"), QByteArray("text/event-stream"));

        // Verify special form characters (+, &, =, space) survive application/x-www-form-urlencoded login.
        bool specialDone = false;
        api.login(QStringLiteral("op+admin"), QStringLiteral("p@ss+w0rd&1=2 ok"),
                  [&](const QByteArray&, int status, const QString& err) {
                      QVERIFY2(err.isEmpty(), qPrintable(err));
                      QCOMPARE(status, 200);
                      specialDone = true;
                  });
        QTRY_VERIFY_WITH_TIMEOUT(specialDone, 3000);
        QCOMPARE(server.requests.size(), 10);
        QCOMPARE(server.requests[8].path, QByteArray("/api/login"));
        QCOMPARE(server.requests[8].headers.value("content-type"),
                 QByteArray("application/x-www-form-urlencoded"));
        QVERIFY(!server.requests[8].body.contains('+'));
        {
            const QUrlQuery specialForm(QString::fromUtf8(server.requests[8].body));
            QCOMPARE(specialForm.queryItemValue(QStringLiteral("username"), QUrl::FullyDecoded),
                     QStringLiteral("op+admin"));
            QCOMPARE(specialForm.queryItemValue(QStringLiteral("password"), QUrl::FullyDecoded),
                     QStringLiteral("p@ss+w0rd&1=2 ok"));
        }
    }

    void sessionExpiredEmittedOnceOn401() {
        MiniHttpServer server;
        QVERIFY(server.start());

        server.setHandler([](const MiniHttpServer::RecordedRequest&) -> QByteArray {
            return httpResponse(401, "Unauthorized", R"({"error":"session expired"})");
        });

        zshell::net::ApiClient api;
        api.setBaseUrl(server.baseUrl());

        QSignalSpy expiredSpy(&api, &zshell::net::TransportIface::sessionExpired);

        int completed = 0;
        api.get(QStringLiteral("/api/agents"), [&](const QByteArray&, int status, const QString&) {
            QCOMPARE(status, 401);
            ++completed;
        });
        api.get(QStringLiteral("/api/listeners"), [&](const QByteArray&, int status, const QString&) {
            QCOMPARE(status, 401);
            ++completed;
        });

        QTRY_COMPARE_WITH_TIMEOUT(completed, 2, 3000);
        QCOMPARE(expiredSpy.count(), 1);

        // Re-login resets the guard so a future 401 emits sessionExpired() once again.
        server.setHandler([](const MiniHttpServer::RecordedRequest& req) -> QByteArray {
            if (req.method == "POST" && req.path == "/api/login") {
                return httpResponse(200, "OK", R"({"success":true})");
            }
            if (req.method == "GET" && req.path == "/api/me") {
                return httpResponse(200, "OK", R"({"success":true})");
            }
            return httpResponse(401, "Unauthorized", R"({"error":"expired again"})");
        });

        bool reloginDone = false;
        api.login(QStringLiteral("operator"), QStringLiteral("secret"),
                  [&](const QByteArray&, int status, const QString&) {
                      QCOMPARE(status, 200);
                      reloginDone = true;
                  });
        QTRY_VERIFY_WITH_TIMEOUT(reloginDone, 3000);

        bool thirdDone = false;
        api.get(QStringLiteral("/api/agents"), [&](const QByteArray&, int status, const QString&) {
            QCOMPARE(status, 401);
            thirdDone = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(thirdDone, 3000);
        QCOMPARE(expiredSpy.count(), 2);

        // A 401 on the chained GET /api/me during login() must NOT emit sessionExpired().
        server.setHandler([](const MiniHttpServer::RecordedRequest& req) -> QByteArray {
            if (req.method == "POST" && req.path == "/api/login") {
                return httpResponse(200, "OK", R"({"success":true})");
            }
            return httpResponse(401, "Unauthorized", R"({"error":"handshake rejected"})");
        });
        bool me401Done = false;
        api.login(QStringLiteral("operator"), QStringLiteral("secret"),
                  [&](const QByteArray&, int status, const QString&) {
                      QCOMPARE(status, 401);
                      me401Done = true;
                  });
        QTRY_VERIFY_WITH_TIMEOUT(me401Done, 3000);
        QCOMPARE(expiredSpy.count(), 2);
    }

    void tofuRejectsChangedCertFingerprint() {
        using zshell::net::TlsTrustDecision;
        using zshell::net::formatCertSha256;
        using zshell::net::verifyTlsFingerprint;

        QHash<QString, QString> trusted;
        QCOMPARE(verifyTlsFingerprint(QStringLiteral("c2.example.local"),
                                      QStringLiteral("AA:BB:CC:DD"),
                                      trusted),
                 TlsTrustDecision::UnknownHost);

        trusted.insert(QStringLiteral("c2.example.local"), QStringLiteral("AA:BB:CC:DD"));
        QCOMPARE(verifyTlsFingerprint(QStringLiteral("c2.example.local"),
                                      QStringLiteral("AA:BB:CC:DD"),
                                      trusted),
                 TlsTrustDecision::TrustedMatch);
        QCOMPARE(verifyTlsFingerprint(QStringLiteral("C2.EXAMPLE.LOCAL"),
                                      QStringLiteral("aabbccdd"),
                                      trusted),
                 TlsTrustDecision::TrustedMatch);
        QCOMPARE(verifyTlsFingerprint(QStringLiteral("c2.example.local"),
                                      QStringLiteral("11:22:33:44"),
                                      trusted),
                 TlsTrustDecision::FingerprintMismatch);

        QCOMPARE(formatCertSha256(QSslCertificate()), QString());

        const QList<QSslCertificate> certs = QSslCertificate::fromData(QByteArray(kTestCertPem), QSsl::Pem);
        QVERIFY(!certs.isEmpty());
        QVERIFY(!certs.first().isNull());
        const QString fp = formatCertSha256(certs.first());
        QCOMPARE(fp, QString::fromLatin1(kTestCertSha256));
    }

    void wsBackoffAndOutboxCap() {
        using zshell::net::WsClient;
        using zshell::net::computeReconnectDelayMs;

        QCOMPARE(computeReconnectDelayMs(-1), 1000);
        QCOMPARE(computeReconnectDelayMs(0), 1000);
        QCOMPARE(computeReconnectDelayMs(1), 2000);
        QCOMPARE(computeReconnectDelayMs(2), 4000);
        QCOMPARE(computeReconnectDelayMs(3), 8000);
        QCOMPARE(computeReconnectDelayMs(4), 16000);
        QCOMPARE(computeReconnectDelayMs(5), 30000);
        QCOMPARE(computeReconnectDelayMs(6), 30000);
        QCOMPARE(computeReconnectDelayMs(20), 30000);

        WsClient ws;
        for (int i = 0; i < 60; ++i) {
            ws.sendFrame(QStringLiteral("test_event"), QJsonObject{{QStringLiteral("seq"), i}});
        }

        QCOMPARE(ws.outboxCount(), 50);
        const QStringList queued = ws.queuedFrames();
        QCOMPARE(queued.size(), 50);

        const QJsonObject firstObj = QJsonDocument::fromJson(queued.first().toUtf8()).object();
        const QJsonObject lastObj = QJsonDocument::fromJson(queued.last().toUtf8()).object();
        QCOMPARE(firstObj.value(QStringLiteral("seq")).toInt(), 10);
        QCOMPARE(lastObj.value(QStringLiteral("seq")).toInt(), 59);

        // Verify live WebSocket connection flushes outbox in order and receives frames + pong latency.
        QWebSocketServer wsServer(QStringLiteral("test-ws"), QWebSocketServer::NonSecureMode);
        QVERIFY(wsServer.listen(QHostAddress::LocalHost, 0));

        QStringList serverReceived;
        QObject::connect(&wsServer, &QWebSocketServer::newConnection, &wsServer, [&]() {
            QWebSocket* clientSock = wsServer.nextPendingConnection();
            QObject::connect(clientSock, &QWebSocket::textMessageReceived, clientSock,
                             [&, clientSock](const QString& msg) {
                                 serverReceived.append(msg);
                                 if (serverReceived.size() == 50) {
                                     clientSock->sendTextMessage(
                                         QStringLiteral(R"({"type":"agent_online","agent_id":"b-1"})"));
                                 }
                             });
        });

        QSignalSpy frameSpy(&ws, &WsClient::frameReceived);
        const QUrl wsBaseUrl(QStringLiteral("http://127.0.0.1:%1").arg(wsServer.serverPort()));
        ws.connectToServer(wsBaseUrl);

        QTRY_COMPARE_WITH_TIMEOUT(serverReceived.size(), 50, 3000);
        QCOMPARE(ws.outboxCount(), 0);
        QTRY_COMPARE_WITH_TIMEOUT(frameSpy.count(), 1, 3000);
        QCOMPARE(frameSpy.at(0).at(0).toString(), QStringLiteral("agent_online"));
        QCOMPARE(frameSpy.at(0).at(1).toJsonObject().value(QStringLiteral("agent_id")).toString(),
                 QStringLiteral("b-1"));

        ws.disconnectFromServer();
    }

    void resolveUrlPreservesPercentEncoding() {
        MiniHttpServer server;
        QVERIFY(server.start());
        server.setHandler([](const MiniHttpServer::RecordedRequest&) -> QByteArray {
            return httpResponse(200, "OK", R"({"success":true})");
        });

        zshell::net::ApiClient api;
        api.setBaseUrl(server.baseUrl());

        bool firstDone = false;
        const QString encodedPath = QStringLiteral("/api/agents/a%2Fb/uploads/my%20file%2B1.dat?q=x%2By&dir=%2Ftmp%20dir");
        api.get(encodedPath, [&](const QByteArray&, int status, const QString& err) {
            QVERIFY2(err.isEmpty(), qPrintable(err));
            QCOMPARE(status, 200);
            firstDone = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(firstDone, 3000);
        QCOMPARE(server.requests.size(), 1);
        QCOMPARE(server.requests[0].path,
                 QByteArray("/api/agents/a%2Fb/uploads/my%20file%2B1.dat?q=x%2By&dir=%2Ftmp%20dir"));

        // Encoded prefix on baseUrl must not be double-encoded either.
        QUrl prefixed = server.baseUrl();
        prefixed.setPath(QStringLiteral("/tenant%20a/"), QUrl::TolerantMode);
        api.setBaseUrl(prefixed);

        bool secondDone = false;
        api.get(QStringLiteral("/api/agents/id%2F1?filter=a%20b"),
                [&](const QByteArray&, int status, const QString& err) {
                    QVERIFY2(err.isEmpty(), qPrintable(err));
                    QCOMPARE(status, 200);
                    secondDone = true;
                });
        QTRY_VERIFY_WITH_TIMEOUT(secondDone, 3000);
        QCOMPARE(server.requests.size(), 2);
        QCOMPARE(server.requests[1].path,
                 QByteArray("/tenant%20a/api/agents/id%2F1?filter=a%20b"));
    }

    void wsClearsOutboxOnDisconnectAndServerSwitch() {
        using zshell::net::WsClient;

        QWebSocketServer serverA(QStringLiteral("ws-a"), QWebSocketServer::NonSecureMode);
        QWebSocketServer serverB(QStringLiteral("ws-b"), QWebSocketServer::NonSecureMode);
        QVERIFY(serverA.listen(QHostAddress::LocalHost, 0));
        QVERIFY(serverB.listen(QHostAddress::LocalHost, 0));

        QStringList receivedB;
        QObject::connect(&serverB, &QWebSocketServer::newConnection, &serverB, [&]() {
            QWebSocket* sock = serverB.nextPendingConnection();
            QObject::connect(sock, &QWebSocket::textMessageReceived, sock,
                             [&](const QString& msg) { receivedB.append(msg); });
        });

        const QUrl urlA(QStringLiteral("http://127.0.0.1:%1").arg(serverA.serverPort()));
        const QUrl urlB(QStringLiteral("http://127.0.0.1:%1").arg(serverB.serverPort()));

        WsClient ws;
        ws.connectToServer(urlA);
        QTRY_VERIFY_WITH_TIMEOUT(ws.isConnected(), 3000);

        // Switching directly to Server B must not emit a spurious disconnected()
        // signal during reopen and must connect cleanly to Server B.
        QSignalSpy disconnectedSpy(&ws, &WsClient::disconnected);
        QSignalSpy connectedSpy(&ws, &WsClient::connected);
        ws.connectToServer(urlB);
        QTRY_COMPARE_WITH_TIMEOUT(connectedSpy.count(), 1, 3000);
        QCOMPARE(disconnectedSpy.count(), 0);

        // Frames queued while disconnected must be cleared by disconnectFromServer()
        // so they cannot leak onto a later session.
        ws.disconnectFromServer();
        QTRY_VERIFY_WITH_TIMEOUT(!ws.isConnected(), 3000);
        ws.sendFrame(QStringLiteral("stale_event"), QJsonObject{{QStringLiteral("secret"), QStringLiteral("serverA")}});
        QCOMPARE(ws.outboxCount(), 1);
        ws.disconnectFromServer();
        QCOMPARE(ws.outboxCount(), 0);

        // Switching baseUrl while offline with queued frames also drops stale frames.
        ws.connectToServer(urlA);
        QTRY_VERIFY_WITH_TIMEOUT(ws.isConnected(), 3000);
        ws.disconnectFromServer();
        QTRY_VERIFY_WITH_TIMEOUT(!ws.isConnected(), 3000);
        ws.sendFrame(QStringLiteral("queued_for_a"), QJsonObject{{QStringLiteral("n"), 1}});
        QCOMPARE(ws.outboxCount(), 1);
        ws.connectToServer(urlB);
        QTRY_VERIFY_WITH_TIMEOUT(ws.isConnected(), 3000);
        QCOMPARE(ws.outboxCount(), 0);
        QTest::qWait(50);
        QVERIFY(receivedB.isEmpty());

        ws.disconnectFromServer();
    }

    void beaconJsonRoundTrip() {
        using zshell::core::Beacon;
        using zshell::core::parseBeaconsResponse;

        Beacon b;
        b.id = QStringLiteral("agent-001");
        b.hostname = QStringLiteral("DC01");
        b.internalIp = QStringLiteral("10.10.0.5");
        b.externalIp = QStringLiteral("198.51.100.42");
        b.username = QStringLiteral("CORP\\Administrator");
        b.os = QStringLiteral("windows");
        b.arch = QStringLiteral("amd64");
        b.pid = 4120;
        b.processName = QStringLiteral("svchost.exe");
        b.integrity = QStringLiteral("System");
        b.status = QStringLiteral("online");
        b.activeWindow = QStringLiteral("Quarterly Report - Word");
        b.sleepSec = 5;
        b.jitterPct = 15;
        b.lastSeen = QStringLiteral("2026-12-17T02:00:00Z");
        b.note = QStringLiteral("Primary DC");
        b.tags = QStringList{QStringLiteral("dc"), QStringLiteral("prod")};
        b.listenerId = QStringLiteral("1");
        b.parentId = QStringLiteral("agent-000");

        const Beacon roundTripped = Beacon::fromJson(b.toJson());
        QCOMPARE(roundTripped, b);

        const QByteArray envDataAgents = R"({
            "success": true,
            "data": {
                "agents": [
                    {
                        "id": "ag-1",
                        "hostname": "WS01",
                        "ip": "192.168.1.20",
                        "public_ip": "203.0.113.9",
                        "username": "alice",
                        "os": "windows",
                        "arch": "amd64",
                        "pid": 1004,
                        "process_name": "explorer.exe",
                        "integrity": "Medium",
                        "status": "online",
                        "current_interval": 10,
                        "current_jitter": 20,
                        "active_window": "Outlook - Inbox",
                        "last_seen": "2026-12-17T01:00:00Z",
                        "notes": "workstation",
                        "tags": "corp,fin",
                        "listener_id": 2,
                        "parent_id": ""
                    }
                ]
            }
        })";

        const QList<Beacon> fromDataAgents = parseBeaconsResponse(envDataAgents);
        QCOMPARE(fromDataAgents.size(), 1);
        QCOMPARE(fromDataAgents[0].id, QStringLiteral("ag-1"));
        QCOMPARE(fromDataAgents[0].internalIp, QStringLiteral("192.168.1.20"));
        QCOMPARE(fromDataAgents[0].externalIp, QStringLiteral("203.0.113.9"));
        QCOMPARE(fromDataAgents[0].sleepSec, 10);
        QCOMPARE(fromDataAgents[0].jitterPct, 20);
        QCOMPARE(fromDataAgents[0].activeWindow, QStringLiteral("Outlook - Inbox"));
        QCOMPARE(fromDataAgents[0].tags, QStringList({QStringLiteral("corp"), QStringLiteral("fin")}));
        QCOMPARE(fromDataAgents[0].listenerId, QStringLiteral("2"));

        const QByteArray envAgents = R"({"agents":[{"id":"ag-2","hostname":"SRV02","status":"sleep"}]})";
        QCOMPARE(parseBeaconsResponse(envAgents).size(), 1);
        QCOMPARE(parseBeaconsResponse(envAgents)[0].id, QStringLiteral("ag-2"));

        const QByteArray envDataArray = R"({"data":[{"id":"ag-3","hostname":"SRV03","status":"offline"}]})";
        QCOMPARE(parseBeaconsResponse(envDataArray).size(), 1);
        QCOMPARE(parseBeaconsResponse(envDataArray)[0].id, QStringLiteral("ag-3"));

        const QByteArray envRawArray = R"([{"id":"ag-4","hostname":"SRV04","status":"online"}])";
        QCOMPARE(parseBeaconsResponse(envRawArray).size(), 1);
        QCOMPARE(parseBeaconsResponse(envRawArray)[0].id, QStringLiteral("ag-4"));

        // Verify all remaining domain structs round-trip cleanly.
        using namespace zshell::core;
        const Task task{"t1", "ag-1", "shell", "whoami", "completed", "corp\\user", "c1", "u1"};
        QCOMPARE(Task::fromJson(task.toJson()), task);

        const Listener lst{"l1", "https-edge", "https", "0.0.0.0", 443, "running", "default", true};
        QCOMPARE(Listener::fromJson(lst.toJson()), lst);

        const EventItem ev{"e1", "info", "beacon", "checked in", "ag-1", "ts1"};
        QCOMPARE(EventItem::fromJson(ev.toJson()), ev);

        const FileEntry fe{"notes.txt", "C:/Users/notes.txt", false, 2048, "m1", "rw-"};
        QCOMPARE(FileEntry::fromJson(fe.toJson()), fe);

        const ProcessNode pn{4200, 1000, "beacon.exe", "SYSTEM", "amd64", "C:/beacon.exe"};
        QCOMPARE(ProcessNode::fromJson(pn.toJson()), pn);

        const CredentialItem cr{"c1", "admin", "Passw0rd!", "plaintext", "DC01", "lsass", "ts1"};
        QCOMPARE(CredentialItem::fromJson(cr.toJson()), cr);

        const LootItem lo{"lo1", "ag-1", "sam.hiv", "registry", 65536, "ts1"};
        QCOMPARE(LootItem::fromJson(lo.toJson()), lo);

        const BofItem bo{"bof1", "whoami.x64.o", "Get current user", "amd64", "ts1"};
        QCOMPARE(BofItem::fromJson(bo.toJson()), bo);

        const PivotItem pv{"pv1", "ag-1", "socks5", "127.0.0.1:1080", "10.0.0.0/24", "active"};
        QCOMPARE(PivotItem::fromJson(pv.toJson()), pv);

        const AuditRow ar{"au1", "task.create", "operator", "ag-1", "abc", "000", true, "ts1"};
        QCOMPARE(AuditRow::fromJson(ar.toJson()), ar);

        const AiSession as{"s1", "Enumerate DC", "ts1"};
        QCOMPARE(AiSession::fromJson(as.toJson()), as);

        const AiMessage am{"m1", "assistant", "Running survey", "ts1"};
        QCOMPARE(AiMessage::fromJson(am.toJson()), am);

        const AiToolApproval aa{"call1", "s1", "run_task", R"({"cmd":"id"})", "pending"};
        QCOMPARE(AiToolApproval::fromJson(aa.toJson()), aa);

        const ConnectionProfile cp{"prod", "https://10.0.0.1:8000", "op", false, "AA:BB", "client.p12"};
        QCOMPARE(ConnectionProfile::fromJson(cp.toJson()), cp);
    }

    void stale401FromPreviousServerDoesNotEmitSessionExpired() {
        MiniHttpServer serverA;
        QVERIFY(serverA.start());
        serverA.setHandler([](const MiniHttpServer::RecordedRequest&) -> QByteArray {
            return httpResponse(401, "Unauthorized", R"({"error":"server A expired"})");
        });

        MiniHttpServer serverB;
        QVERIFY(serverB.start());
        serverB.setHandler([](const MiniHttpServer::RecordedRequest&) -> QByteArray {
            return httpResponse(200, "OK", R"({"success":true})");
        });

        zshell::net::ApiClient api;
        api.setBaseUrl(serverA.baseUrl());

        QSignalSpy expiredSpy(&api, &zshell::net::TransportIface::sessionExpired);

        bool reqADone = false;
        api.get(QStringLiteral("/api/agents"), [&](const QByteArray&, int status, const QString&) {
            QCOMPARE(status, 401);
            reqADone = true;
        });

        // Switch server BEFORE Server A's 401 reply finishes.
        api.setBaseUrl(serverB.baseUrl());

        QTRY_VERIFY_WITH_TIMEOUT(reqADone, 3000);
        // The stale 401 from Server A must NOT trigger sessionExpired() on Server B.
        QCOMPARE(expiredSpy.count(), 0);
    }

    void staleLoginFromPreviousServerDoesNotRequestMeOnNewServer() {
        QTcpServer slowServerA;
        QVERIFY(slowServerA.listen(QHostAddress::LocalHost, 0));
        QList<QTcpSocket*> pendingSocketsA;
        QObject::connect(&slowServerA, &QTcpServer::newConnection, &slowServerA, [&]() {
            while (QTcpSocket* sock = slowServerA.nextPendingConnection()) {
                pendingSocketsA.append(sock);
            }
        });

        MiniHttpServer serverB;
        QVERIFY(serverB.start());
        serverB.setHandler([](const MiniHttpServer::RecordedRequest&) -> QByteArray {
            return httpResponse(200, "OK", R"({"success":true})");
        });

        zshell::net::ApiClient api;
        api.setBaseUrl(QUrl(QStringLiteral("http://127.0.0.1:%1").arg(slowServerA.serverPort())));

        bool loginDone = false;
        QString loginErr;
        api.login(QStringLiteral("operator"), QStringLiteral("secret"),
                  [&](const QByteArray&, int, const QString& err) {
                      loginErr = err;
                      loginDone = true;
                  });

        QTRY_VERIFY_WITH_TIMEOUT(!pendingSocketsA.isEmpty(), 3000);
        // Wait until Server A has received the POST /api/login request bytes.
        QTRY_VERIFY_WITH_TIMEOUT(pendingSocketsA.first()->bytesAvailable() > 0, 3000);
        pendingSocketsA.first()->readAll();

        // Switch ApiClient to Server B before Server A responds.
        api.setBaseUrl(serverB.baseUrl());

        // Now Server A completes POST /api/login with 200 OK.
        const QByteArray loginResp = httpResponse(200, "OK", R"({"success":true})");
        pendingSocketsA.first()->write(loginResp);
        pendingSocketsA.first()->flush();
        pendingSocketsA.first()->disconnectFromHost();

        QTRY_VERIFY_WITH_TIMEOUT(loginDone, 3000);
        QVERIFY(!loginErr.isEmpty());
        // Let event loop spin briefly to ensure no stray GET /api/me hits Server B.
        QTest::qWait(150);
        QCOMPARE(serverB.requests.size(), 0);
    }

    void wsDoesNotLeakCookiesAcrossDifferentOrigins() {
        MiniHttpServer serverA;
        QVERIFY(serverA.start());
        serverA.setHandler([](const MiniHttpServer::RecordedRequest&) -> QByteArray {
            return httpResponse(
                200, "OK", R"({"success":true})",
                {"Set-Cookie: zshell_session=secret-token-A; Path=/; HttpOnly"});
        });

        zshell::net::ApiClient api;
        api.setBaseUrl(serverA.baseUrl());
        bool seeded = false;
        api.get(QStringLiteral("/api/me"), [&](const QByteArray&, int status, const QString&) {
            QCOMPARE(status, 200);
            seeded = true;
        });
        QTRY_VERIFY_WITH_TIMEOUT(seeded, 3000);
        QVERIFY(!api.cookiesForUrl(serverA.baseUrl()).isEmpty());

        // Stand up a second server on a DIFFERENT port (different origin) and capture the raw WS upgrade request.
        QTcpServer serverB;
        QVERIFY(serverB.listen(QHostAddress::LocalHost, 0));
        QByteArray receivedUpgrade;
        QObject::connect(&serverB, &QTcpServer::newConnection, &serverB, [&]() {
            while (QTcpSocket* sock = serverB.nextPendingConnection()) {
                QObject::connect(sock, &QTcpSocket::readyRead, sock, [sock, &receivedUpgrade]() {
                    receivedUpgrade.append(sock->readAll());
                    if (receivedUpgrade.contains("\r\n\r\n")) {
                        sock->write("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        sock->flush();
                        sock->disconnectFromHost();
                    }
                });
            }
        });

        zshell::net::WsClient ws(&api);
        ws.connectToServer(QUrl(QStringLiteral("http://127.0.0.1:%1").arg(serverB.serverPort())));
        QTRY_VERIFY_WITH_TIMEOUT(receivedUpgrade.contains("\r\n\r\n"), 3000);
        ws.disconnectFromServer();

        QVERIFY2(!receivedUpgrade.contains("secret-token-A"),
                 qPrintable(QString::fromLatin1(receivedUpgrade)));
    }
};

QTEST_MAIN(NetProtocolTest)
#include "test_net_protocol.moc"
