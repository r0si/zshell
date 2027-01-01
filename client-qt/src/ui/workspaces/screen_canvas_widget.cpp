#include "ui/workspaces/screen_canvas_widget.h"

#include "net/live_desktop_client.h"
#include "ui/theme/theme_tokens.h"

#include <QKeyEvent>
#include <QMetaObject>
#include <QMouseEvent>
#include <QMutexLocker>
#include <QPaintEvent>
#include <QPainter>
#include <QThread>
#include <QWheelEvent>
#include <algorithm>
#include <cmath>
#include <utility>

namespace zshell::ui {

QRectF computeLetterboxRect(const QSizeF& widgetSize, const QSize& remoteSize) {
    if (widgetSize.width() <= 0.0 || widgetSize.height() <= 0.0 ||
        remoteSize.width() <= 0 || remoteSize.height() <= 0) {
        return {};
    }
    const double scaleX = widgetSize.width() / static_cast<double>(remoteSize.width());
    const double scaleY = widgetSize.height() / static_cast<double>(remoteSize.height());
    const double scale = std::min(scaleX, scaleY);
    const double contentW = static_cast<double>(remoteSize.width()) * scale;
    const double contentH = static_cast<double>(remoteSize.height()) * scale;
    const double offsetX = (widgetSize.width() - contentW) * 0.5;
    const double offsetY = (widgetSize.height() - contentH) * 0.5;
    return QRectF(offsetX, offsetY, contentW, contentH);
}

std::optional<QPoint> mapWidgetPointToRemote(const QPointF& widgetPt,
                                             const QSize& widgetSize,
                                             const QSize& remoteSize) {
    if (widgetSize.isEmpty() || remoteSize.isEmpty()) {
        return std::nullopt;
    }
    const QRectF contentRect = computeLetterboxRect(QSizeF(widgetSize), remoteSize);
    if (contentRect.isEmpty()) {
        return std::nullopt;
    }
    constexpr double kEps = 1e-6;
    if (widgetPt.x() < contentRect.left() - kEps ||
        widgetPt.x() > contentRect.right() + kEps ||
        widgetPt.y() < contentRect.top() - kEps ||
        widgetPt.y() > contentRect.bottom() + kEps) {
        return std::nullopt;
    }
    const double nx = std::clamp((widgetPt.x() - contentRect.left()) / contentRect.width(), 0.0, 1.0);
    const double ny = std::clamp((widgetPt.y() - contentRect.top()) / contentRect.height(), 0.0, 1.0);
    const int rx = std::clamp(static_cast<int>(std::floor(nx * remoteSize.width())), 0, remoteSize.width() - 1);
    const int ry = std::clamp(static_cast<int>(std::floor(ny * remoteSize.height())), 0, remoteSize.height() - 1);
    return QPoint(rx, ry);
}

JpegDecodeWorker::JpegDecodeWorker(QObject* parent) : QObject(parent) {}

void JpegDecodeWorker::submitFrame(const QByteArray& jpegBytes) {
    if (jpegBytes.isEmpty()) {
        return;
    }
    QMutexLocker lock(&m_mutex);
    if (m_hasPending) {
        ++m_droppedCount;
    }
    m_pendingJpeg = jpegBytes;
    m_hasPending = true;
    if (!m_scheduled && !m_paused) {
        m_scheduled = true;
        QMetaObject::invokeMethod(this, &JpegDecodeWorker::processPending, Qt::QueuedConnection);
    }
}

quint64 JpegDecodeWorker::clearPending() {
    QMutexLocker lock(&m_mutex);
    m_pendingJpeg.clear();
    m_hasPending = false;
    return ++m_generation;
}

void JpegDecodeWorker::setPaused(bool paused) {
    QMutexLocker lock(&m_mutex);
    m_paused = paused;
    if (!m_paused && m_hasPending && !m_scheduled) {
        m_scheduled = true;
        QMetaObject::invokeMethod(this, &JpegDecodeWorker::processPending, Qt::QueuedConnection);
    }
}

bool JpegDecodeWorker::isPaused() const {
    QMutexLocker lock(&m_mutex);
    return m_paused;
}

int JpegDecodeWorker::decodedCount() const {
    QMutexLocker lock(&m_mutex);
    return m_decodedCount;
}

int JpegDecodeWorker::droppedCount() const {
    QMutexLocker lock(&m_mutex);
    return m_droppedCount;
}

void JpegDecodeWorker::resetCounters() {
    QMutexLocker lock(&m_mutex);
    m_decodedCount = 0;
    m_droppedCount = 0;
}

void JpegDecodeWorker::processPending() {
    for (;;) {
        if (QThread::currentThread() && QThread::currentThread()->isInterruptionRequested()) {
            QMutexLocker lock(&m_mutex);
            m_scheduled = false;
            return;
        }

        QByteArray bytes;
        quint64 generation = 0;
        {
            QMutexLocker lock(&m_mutex);
            if (m_paused || !m_hasPending) {
                m_scheduled = false;
                return;
            }
            bytes = std::move(m_pendingJpeg);
            m_pendingJpeg.clear();
            m_hasPending = false;
            generation = m_generation;
        }

        if (!bytes.isEmpty()) {
            const QImage img = QImage::fromData(bytes);
            if (!img.isNull()) {
                bool stale = false;
                {
                    QMutexLocker lock(&m_mutex);
                    if (generation != m_generation) {
                        stale = true;
                    } else {
                        ++m_decodedCount;
                    }
                }
                if (!stale) {
                    emit frameDecoded(img);
                    emit frameDecodedWithGeneration(img, generation);
                }
            }
        }
    }
}

ScreenCanvasWidget::ScreenCanvasWidget(QWidget* parent)
    : QWidget(parent),
      m_decodeThread(new QThread(this)),
      m_worker(new JpegDecodeWorker()) {
    setMinimumSize(320, 200);
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    setMouseTracking(false);
    setFocusPolicy(Qt::ClickFocus);
    setAttribute(Qt::WA_OpaquePaintEvent, true);

    m_worker->moveToThread(m_decodeThread);
    connect(m_worker, &JpegDecodeWorker::frameDecodedWithGeneration,
            this, &ScreenCanvasWidget::onFrameDecoded);
    m_decodeThread->start();
    m_moveThrottleTimer.start();
}

ScreenCanvasWidget::~ScreenCanvasWidget() {
    if (m_decodeThread) {
        m_decodeThread->requestInterruption();
        m_decodeThread->quit();
        m_decodeThread->wait();
    }
    delete m_worker;
    m_worker = nullptr;
}

void ScreenCanvasWidget::submitJpegFrame(const QByteArray& jpegBytes) {
    if (m_worker) {
        m_worker->submitFrame(jpegBytes);
    }
}

bool ScreenCanvasWidget::applyTileSignal(const QJsonObject& signal) {
    const auto frame = zshell::net::parseTileSignal(signal);
    if (!frame.has_value() || !frame->isValid()) {
        return false;
    }
    QImage composed;
    if (frame->full) {
        composed = QImage(frame->width, frame->height, QImage::Format_RGB32);
        if (composed.isNull()) {
            return false;
        }
        composed.fill(Qt::black);
    } else {
        // A delta frame only makes sense on top of a full frame of exactly
        // this capture size; anything else is stale and is dropped.
        if (m_currentFrame.isNull() || m_currentFrame.width() != frame->width ||
            m_currentFrame.height() != frame->height) {
            return false;
        }
        composed = m_currentFrame;
    }

    QPainter painter(&composed);
    int painted = 0;
    for (const zshell::net::LiveTile& tile : frame->tiles) {
        const QByteArray bytes = QByteArray::fromBase64(tile.data.toLatin1());
        QImage image;
        if (!image.loadFromData(bytes) || image.isNull()) {
            continue;
        }
        if (image.width() != tile.w || image.height() != tile.h) {
            image = image.scaled(tile.w, tile.h, Qt::IgnoreAspectRatio, Qt::SmoothTransformation);
        }
        painter.drawImage(tile.x, tile.y, image);
        ++painted;
    }
    painter.end();
    if (painted == 0) {
        return false;
    }
    m_currentFrame = composed;
    m_lastTilePaintCount = painted;
    update();
    if (m_worker) {
        emit frameUpdated(m_currentFrame.size(), m_worker->decodedCount(), m_worker->droppedCount());
    }
    return true;
}

void ScreenCanvasWidget::setInteractiveInputEnabled(bool enabled) {
    if (m_interactiveInputEnabled == enabled) {
        return;
    }
    m_interactiveInputEnabled = enabled;
    setMouseTracking(enabled);
    setFocusPolicy(enabled ? Qt::StrongFocus : Qt::ClickFocus);
    setCursor(enabled ? Qt::CrossCursor : Qt::ArrowCursor);
    update();
}

void ScreenCanvasWidget::clearFrame() {
    m_frameGeneration = m_worker ? m_worker->clearPending() : (m_frameGeneration + 1);
    m_currentFrame = QImage();
    update();
}

void ScreenCanvasWidget::onFrameDecoded(const QImage& image, quint64 generation) {
    if (generation != m_frameGeneration || image.isNull()) {
        return;
    }
    m_currentFrame = image;
    update();
    if (m_worker) {
        emit frameUpdated(m_currentFrame.size(), m_worker->decodedCount(), m_worker->droppedCount());
    }
}

void ScreenCanvasWidget::paintEvent(QPaintEvent* event) {
    Q_UNUSED(event);
    QPainter painter(this);
    painter.fillRect(rect(), theme::Tokens::terminalSlateBg);

    if (m_currentFrame.isNull()) {
        painter.setPen(QColor(0x9C, 0xA3, 0xAF));
        painter.setFont(theme::Tokens::uiFont(10.0));
        painter.drawText(rect(),
                         Qt::AlignCenter,
                         tr("暂无画面 · 点击「开始监控」或「单次截屏」获取远程屏幕"));
        return;
    }

    const QRectF targetRect = computeLetterboxRect(QSizeF(size()), m_currentFrame.size());
    if (!targetRect.isEmpty()) {
        painter.setRenderHint(QPainter::SmoothPixmapTransform, true);
        painter.drawImage(targetRect, m_currentFrame);
    }

    if (m_interactiveInputEnabled) {
        QPen borderPen(theme::Tokens::accent, 2.0);
        painter.setPen(borderPen);
        painter.setBrush(Qt::NoBrush);
        painter.drawRect(rect().adjusted(1, 1, -1, -1));
    }
}

void ScreenCanvasWidget::mousePressEvent(QMouseEvent* event) {
    if (!m_interactiveInputEnabled || !event) {
        QWidget::mousePressEvent(event);
        return;
    }
    setFocus(Qt::MouseFocusReason);
    const auto pt = mapWidgetPointToRemote(event->position(), size(), m_currentFrame.size());
    if (pt.has_value()) {
        emit remoteMouseEvent(QStringLiteral("mouse_down"), pt->x(), pt->y(), static_cast<int>(event->button()));
        event->accept();
        return;
    }
    QWidget::mousePressEvent(event);
}

void ScreenCanvasWidget::mouseReleaseEvent(QMouseEvent* event) {
    if (!m_interactiveInputEnabled || !event) {
        QWidget::mouseReleaseEvent(event);
        return;
    }
    const auto pt = mapWidgetPointToRemote(event->position(), size(), m_currentFrame.size());
    if (pt.has_value()) {
        emit remoteMouseEvent(QStringLiteral("mouse_up"), pt->x(), pt->y(), static_cast<int>(event->button()));
        event->accept();
        return;
    }
    QWidget::mouseReleaseEvent(event);
}

void ScreenCanvasWidget::mouseDoubleClickEvent(QMouseEvent* event) {
    if (!m_interactiveInputEnabled || !event) {
        QWidget::mouseDoubleClickEvent(event);
        return;
    }
    const auto pt = mapWidgetPointToRemote(event->position(), size(), m_currentFrame.size());
    if (pt.has_value()) {
        emit remoteMouseEvent(QStringLiteral("dblclick"), pt->x(), pt->y(), static_cast<int>(event->button()));
        event->accept();
        return;
    }
    QWidget::mouseDoubleClickEvent(event);
}

void ScreenCanvasWidget::mouseMoveEvent(QMouseEvent* event) {
    if (!m_interactiveInputEnabled || !event) {
        QWidget::mouseMoveEvent(event);
        return;
    }
    if (m_moveThrottleTimer.elapsed() < kMoveThrottleMs) {
        return;
    }
    const auto pt = mapWidgetPointToRemote(event->position(), size(), m_currentFrame.size());
    if (pt.has_value()) {
        m_moveThrottleTimer.restart();
        emit remoteMouseEvent(QStringLiteral("move"), pt->x(), pt->y(), static_cast<int>(event->buttons()));
        event->accept();
        return;
    }
    QWidget::mouseMoveEvent(event);
}

void ScreenCanvasWidget::wheelEvent(QWheelEvent* event) {
    if (!m_interactiveInputEnabled || !event) {
        QWidget::wheelEvent(event);
        return;
    }
    const auto pt = mapWidgetPointToRemote(event->position(), size(), m_currentFrame.size());
    if (pt.has_value()) {
        const int rawY = event->angleDelta().y();
        if (rawY != 0) {
            int delta = rawY / 120;
            if (delta == 0) {
                delta = (rawY > 0) ? 1 : -1;
            }
            delta = std::clamp(delta, -10, 10);
            emit remoteMouseEvent(QStringLiteral("wheel"), pt->x(), pt->y(), delta);
        }
        event->accept();
        return;
    }
    QWidget::wheelEvent(event);
}

void ScreenCanvasWidget::keyPressEvent(QKeyEvent* event) {
    if (!m_interactiveInputEnabled || !event) {
        QWidget::keyPressEvent(event);
        return;
    }
    const QString keyName = mapQtKeyToRemoteKey(event);
    if (!keyName.isEmpty()) {
        emit remoteKeyEvent(QStringLiteral("key_down"), keyName, static_cast<int>(event->modifiers()));
        event->accept();
        return;
    }
    QWidget::keyPressEvent(event);
}

void ScreenCanvasWidget::keyReleaseEvent(QKeyEvent* event) {
    if (!m_interactiveInputEnabled || !event) {
        QWidget::keyReleaseEvent(event);
        return;
    }
    const QString keyName = mapQtKeyToRemoteKey(event);
    if (!keyName.isEmpty()) {
        emit remoteKeyEvent(QStringLiteral("key_up"), keyName, static_cast<int>(event->modifiers()));
        event->accept();
        return;
    }
    QWidget::keyReleaseEvent(event);
}

QString ScreenCanvasWidget::mapQtKeyToRemoteKey(const QKeyEvent* event) {
    if (!event) {
        return {};
    }
    switch (event->key()) {
    case Qt::Key_Return:
    case Qt::Key_Enter:
        return QStringLiteral("enter");
    case Qt::Key_Escape:
        return QStringLiteral("escape");
    case Qt::Key_Backspace:
        return QStringLiteral("backspace");
    case Qt::Key_Tab:
        return QStringLiteral("tab");
    case Qt::Key_Space:
        return QStringLiteral("space");
    case Qt::Key_Delete:
        return QStringLiteral("delete");
    case Qt::Key_Insert:
        return QStringLiteral("insert");
    case Qt::Key_Home:
        return QStringLiteral("home");
    case Qt::Key_End:
        return QStringLiteral("end");
    case Qt::Key_PageUp:
        return QStringLiteral("pageup");
    case Qt::Key_PageDown:
        return QStringLiteral("pagedown");
    case Qt::Key_Up:
        return QStringLiteral("up");
    case Qt::Key_Down:
        return QStringLiteral("down");
    case Qt::Key_Left:
        return QStringLiteral("left");
    case Qt::Key_Right:
        return QStringLiteral("right");
    case Qt::Key_Shift:
        return QStringLiteral("shift");
    case Qt::Key_Control:
        return QStringLiteral("ctrl");
    case Qt::Key_Alt:
        return QStringLiteral("alt");
    case Qt::Key_Meta:
        return QStringLiteral("meta");
    default:
        break;
    }

    if (event->key() >= Qt::Key_F1 && event->key() <= Qt::Key_F12) {
        return QStringLiteral("f%1").arg(event->key() - Qt::Key_F1 + 1);
    }

    const QString text = event->text();
    if (!text.isEmpty() && text.at(0).isPrint()) {
        return text.toLower();
    }
    const QKeySequence seq(event->key());
    return seq.toString(QKeySequence::PortableText).toLower();
}

} // namespace zshell::ui
