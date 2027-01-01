#pragma once

#include <QByteArray>
#include <QElapsedTimer>
#include <QImage>
#include <QJsonObject>
#include <QMutex>
#include <QObject>
#include <QPoint>
#include <QPointF>
#include <QRectF>
#include <QSize>
#include <QSizeF>
#include <QString>
#include <QWidget>
#include <optional>

class QKeyEvent;
class QMouseEvent;
class QPaintEvent;
class QThread;
class QWheelEvent;

namespace zshell::ui {

QRectF computeLetterboxRect(const QSizeF& widgetSize, const QSize& remoteSize);

std::optional<QPoint> mapWidgetPointToRemote(const QPointF& widgetPt,
                                             const QSize& widgetSize,
                                             const QSize& remoteSize);

class JpegDecodeWorker : public QObject {
    Q_OBJECT

public:
    explicit JpegDecodeWorker(QObject* parent = nullptr);
    ~JpegDecodeWorker() override = default;

    void submitFrame(const QByteArray& jpegBytes);
    quint64 clearPending();
    void setPaused(bool paused);
    bool isPaused() const;

    int decodedCount() const;
    int droppedCount() const;
    void resetCounters();

signals:
    void frameDecoded(QImage image);
    void frameDecodedWithGeneration(QImage image, quint64 generation);

private slots:
    void processPending();

private:
    mutable QMutex m_mutex;
    QByteArray m_pendingJpeg;
    bool m_hasPending = false;
    bool m_scheduled = false;
    bool m_paused = false;
    quint64 m_generation = 0;
    int m_decodedCount = 0;
    int m_droppedCount = 0;
};

class ScreenCanvasWidget : public QWidget {
    Q_OBJECT

public:
    static constexpr int kMoveThrottleMs = 60;

    explicit ScreenCanvasWidget(QWidget* parent = nullptr);
    ~ScreenCanvasWidget() override;

    void submitJpegFrame(const QByteArray& jpegBytes);
    // Applies a live "tiles" signaling frame (change-only 64 px blocks, or a
    // full repaint when full=true) to the current canvas. Tiles are decoded on
    // the UI thread and never dropped: unlike snapshot polling, a skipped
    // partial patch would leave a stale rectangle until the next keyframe.
    // Returns false for malformed/empty frames, which are then ignored.
    bool applyTileSignal(const QJsonObject& signal);
    int lastTilePaintCount() const { return m_lastTilePaintCount; }
    void setInteractiveInputEnabled(bool enabled);
    bool interactiveInputEnabled() const { return m_interactiveInputEnabled; }

    QImage currentFrame() const { return m_currentFrame; }
    QSize remoteSize() const { return m_currentFrame.size(); }
    void clearFrame();

    JpegDecodeWorker* decodeWorker() const { return m_worker; }

signals:
    void remoteMouseEvent(QString action, int x, int y, int button);
    void remoteKeyEvent(QString action, QString key, int modifiers);
    void frameUpdated(QSize remoteSize, int decodedCount, int droppedCount);

protected:
    void paintEvent(QPaintEvent* event) override;
    void mousePressEvent(QMouseEvent* event) override;
    void mouseReleaseEvent(QMouseEvent* event) override;
    void mouseDoubleClickEvent(QMouseEvent* event) override;
    void mouseMoveEvent(QMouseEvent* event) override;
    void wheelEvent(QWheelEvent* event) override;
    void keyPressEvent(QKeyEvent* event) override;
    void keyReleaseEvent(QKeyEvent* event) override;

private slots:
    void onFrameDecoded(const QImage& image, quint64 generation);

private:
    static QString mapQtKeyToRemoteKey(const QKeyEvent* event);

    QThread* m_decodeThread = nullptr;
    JpegDecodeWorker* m_worker = nullptr;
    quint64 m_frameGeneration = 0;
    QImage m_currentFrame;
    bool m_interactiveInputEnabled = false;
    int m_lastTilePaintCount = 0;
    QElapsedTimer m_moveThrottleTimer;
};

} // namespace zshell::ui
