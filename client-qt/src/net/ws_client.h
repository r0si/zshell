#pragma once

#include <QElapsedTimer>
#include <QJsonObject>
#include <QList>
#include <QObject>
#include <QSslError>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QUrl>
#include <QWebSocket>

namespace zshell::net {

class ApiClient;

int computeReconnectDelayMs(int attempt);

class WsClient : public QObject {
    Q_OBJECT

public:
    static constexpr int kHeartbeatIntervalMs = 60000;
    static constexpr int kPongTimeoutMs = 120000;
    static constexpr int kMaxOutboxSize = 50;
    static constexpr int kMaxReconnectDelayMs = 30000;

    explicit WsClient(ApiClient* apiClient = nullptr, QObject* parent = nullptr);
    ~WsClient() override;

    void setApiClient(ApiClient* apiClient);

    void connectToServer(const QUrl& baseUrl);
    void disconnectFromServer();
    bool isConnected() const;
    bool isTlsBlocked() const { return m_tlsBlocked; }

    void sendFrame(const QString& type, const QJsonObject& payload = {});
    int outboxCount() const { return m_outbox.size(); }
    QStringList queuedFrames() const { return m_outbox; }
    void clearOutbox() { m_outbox.clear(); }

signals:
    void connected();
    void disconnected();
    void frameReceived(const QString& type, const QJsonObject& payload);
    void latencyMeasured(int rttMs);

private slots:
    void onSocketConnected();
    void onSocketDisconnected();
    void onSocketError(QAbstractSocket::SocketError error);
    void onTextMessageReceived(const QString& message);
    void onNativePong(quint64 elapsedTime, const QByteArray& payload);
    void onSslErrors(const QList<QSslError>& errors);
    void sendHeartbeatPing();
    void onPongTimeout();
    void attemptReconnect();

private:
    QUrl buildWsUrl(const QUrl& baseUrl) const;
    QUrl httpEquivalentUrl(const QUrl& baseUrl) const;
    void openSocket();
    void flushOutbox();
    void scheduleReconnect();

    ApiClient* m_apiClient = nullptr;
    QWebSocket* m_socket = nullptr;
    QUrl m_baseUrl;
    QTimer m_heartbeatTimer;
    QTimer m_pongTimeoutTimer;
    QTimer m_reconnectTimer;
    QElapsedTimer m_pingElapsed;
    QStringList m_outbox;
    int m_reconnectAttempt = 0;
    bool m_manualDisconnect = false;
    bool m_reopening = false;
    bool m_tlsBlocked = false;
    bool m_awaitingPong = false;
};

} // namespace zshell::net
