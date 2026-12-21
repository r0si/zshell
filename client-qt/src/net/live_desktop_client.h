#pragma once

#include "net/transport_iface.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QList>
#include <QObject>
#include <QPoint>
#include <QPointF>
#include <QSize>
#include <QString>
#include <QStringList>
#include <QUrl>
#include <optional>

class QWebSocket;
class QSslError;

namespace zshell::net {

class ApiClient;

// One encoded region tile received on a live desktop session. Coordinates are
// in the capture's native pixel space; data is the base64 JPEG of that block.
struct LiveTile {
    int x = 0;
    int y = 0;
    int w = 0;
    int h = 0;
    QString data;
};

// A "tiles" frame from the agent's change-only capture mode. full=true means
// every pixel is repainted by this frame; full=false means the listed blocks
// are the only changed areas and the rest of the canvas stays as it was.
struct TileFrame {
    int width = 0;
    int height = 0;
    int tile = 0;
    bool full = false;
    QList<LiveTile> tiles;
    bool isValid() const { return width > 0 && height > 0 && !tiles.isEmpty(); }
};

// Parses a decoded signaling object into a tile frame. Anything that is not a
// well-formed "tiles" frame (or whose blocks fall outside the announced
// capture size) is dropped rather than painted half-way.
std::optional<TileFrame> parseTileSignal(const QJsonObject& obj);

// Maps a pointer on the tile canvas (which keeps the capture's aspect ratio
// and may be letterboxed inside its widget) to native capture pixels. Tiles
// are never scaled, so clicks stay in exactly the space the agent captures.
std::optional<QPoint> mapTileCanvasPointToCapture(const QPointF& widgetPt,
                                                  const QSize& widgetSize,
                                                  const QSize& captureSize);

// Builds the operator signaling URL for a session, keeping any reverse-proxy
// path prefix on baseUrl (e.g. https://host/zshell -> wss://host/zshell/ws/rd/operator).
QUrl buildOperatorSignalUrl(const QUrl& baseUrl, const QString& sessionId);

// Native Qt transport for the live desktop: the agent's change-only 64 px
// tile stream over the operator signaling socket.
//
// One instance owns one live session: POST /agents/:id/webrtc/start with
// region=true, then a QWebSocket to /ws/rd/operator?session=.... No H.264,
// PeerConnection or ffmpeg is involved, so this works with the stock Qt 6
// Widgets/WebSockets build (no QtWebEngine / QtMultimedia modules needed).
// Input events go out on the same socket; the server validates them, applies
// the exclusive control lease and relays them to the agent.
//
// Incoming frames are decoded and dispatched by handleSignalFrame(); it is
// public so tests can drive the state machine without a live server.
class LiveDesktopClient : public QObject {
    Q_OBJECT

public:
    explicit LiveDesktopClient(TransportIface* api,
                               const QString& beaconId,
                               QObject* parent = nullptr);
    ~LiveDesktopClient() override;

    const QString& sessionId() const { return m_sessionId; }
    bool isActive() const { return !m_sessionId.isEmpty(); }
    bool isSocketOpen() const { return m_socketOpen; }
    QString status() const { return m_status; }
    QString lastError() const { return m_error; }
    QString lastOperatorUrl() const { return m_lastUrl; }
    bool isSimulatedTransport() const { return m_simulated; }
    QStringList sentFrames() const { return m_sentFrames; }
    void clearSentFrames() { m_sentFrames.clear(); }

    // Starts a tile-mode session. presetValue ("720p"|"1080p") only affects
    // the video dimensions recorded on the session; tile mode always sends at
    // native capture resolution. region is always true for this transport.
    void start(const QString& presetValue,
               int display,
               bool audio,
               const QString& source,
               const QString& audioMode,
               int audioDevice,
               const QString& audioQuality,
               int webcamDevice);
    // Ends the session locally and asks the server to stop it. Completion is
    // reported through stopped(); calling stop() while idle is a no-op.
    void stop();

    bool sendInput(const QJsonObject& event);
    bool sendControl(const QString& action);

    // Live clipboard frames on the same operator socket. The server validates,
    // rate-limits and audits clipboard_set/history; agent->operator frames are
    // bounded text (<= 64 KiB) and surface as clipboardReceived()/
    // clipboardHistoryReceived()/clipboardError(). All return false when the
    // session has no open signaling socket.
    bool sendClipboardGet();
    bool sendClipboardSet(const QString& text);
    bool sendClipboardWatch(bool enabled);
    bool requestClipboardHistory(int limit = 20);
    bool requestClipboardHistoryGet(int index);

    // Feeds one decoded signaling frame (the socket path calls this too).
    void handleSignalFrame(const QJsonObject& obj);

    // Transport open/close hooks. With a non-ApiClient transport (tests,
    // offline) the socket is simulated: opening marks it connected so sent
    // frames are captured in sentFrames() for inspection.
    void notifySocketOpened();
    void notifySocketClosed();

signals:
    void statusChanged(QString status); // idle|connecting|connected|error
    void sessionFailed(QString message);
    void sessionEnded(QString reason);
    void tileFrameReceived(QJsonObject frame);
    void controlChanged(QString holder, bool you);
    void inputError(QString reason);
    void inputRejected(QString reason);
    void clipboardReceived(QString text, QString source, bool truncated);
    void clipboardHistoryReceived(QJsonArray items, int total);
    void clipboardError(QString reason);
    void stopped();

private:
    void setStatus(const QString& status);
    void openOperatorSocket();
    void closeSocket();
    void resetLocal();
    bool sendRaw(const QJsonObject& obj);
    void onSocketConnected();
    void onSocketDisconnected();
    void onSocketError();
    void onSocketTextMessage(const QString& message);
    void onSocketSslErrors(const QList<QSslError>& errors);

    TransportIface* m_api = nullptr;
    ApiClient* m_apiClient = nullptr;
    QString m_beaconId;
    QString m_sessionId;
    QWebSocket* m_socket = nullptr;
    bool m_simulated = false;
    bool m_socketOpen = false;
    bool m_stopping = false;
    bool m_startInFlight = false;
    // Monotonic session generation. Every start()/stop() bumps it so an
    // in-flight start or stop HTTP callback from an earlier attempt can never
    // re-open or tear down the session that is current now.
    quint64 m_generation = 0;
    QString m_status = QStringLiteral("idle");
    QString m_error;
    QString m_lastUrl;
    QStringList m_sentFrames;
};

} // namespace zshell::net
