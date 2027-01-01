#include "ui/views/topology_view.h"

#include "ui/theme/svg_icon_provider.h"
#include "ui/theme/theme_tokens.h"

#include <QAction>
#include <QBrush>
#include <QFont>
#include <QFontMetrics>
#include <QFrame>
#include <QGraphicsItem>
#include <QGraphicsPathItem>
#include <QGraphicsScene>
#include <QGraphicsSceneContextMenuEvent>
#include <QGraphicsSceneMouseEvent>
#include <QGraphicsView>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineF>
#include <QMenu>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QPixmap>
#include <QPointer>
#include <QSet>
#include <QStyleOptionGraphicsItem>
#include <QToolButton>
#include <QTransform>
#include <QVBoxLayout>
#include <QWheelEvent>

#include <algorithm>
#include <cmath>
#include <limits>

namespace zshell::ui {
namespace {

constexpr qreal kSlotWidth = 236.0;
constexpr qreal kLevelHeight = 134.0;
constexpr qreal kGridStep = 20.0;

QColor statusColorForBeacon(const QString& status) {
    if (status.compare(QStringLiteral("online"), Qt::CaseInsensitive) == 0) {
        return QColor(QStringLiteral("#047857"));
    }
    if (status.compare(QStringLiteral("sleep"), Qt::CaseInsensitive) == 0) {
        return QColor(QStringLiteral("#B45309"));
    }
    if (status.compare(QStringLiteral("offline"), Qt::CaseInsensitive) == 0) {
        return QColor(QStringLiteral("#B91C1C"));
    }
    return theme::Tokens::textMuted;
}

QColor statusColorForListener(const QString& status) {
    if (status.compare(QStringLiteral("stopped"), Qt::CaseInsensitive) == 0 ||
        status.compare(QStringLiteral("offline"), Qt::CaseInsensitive) == 0 ||
        status.compare(QStringLiteral("error"), Qt::CaseInsensitive) == 0) {
        return QColor(QStringLiteral("#B91C1C"));
    }
    return QColor(QStringLiteral("#047857"));
}

QPointF rectBorderPoint(const QRectF& rect, const QPointF& toward) {
    const QPointF c = rect.center();
    const QPointF d = toward - c;
    if (qFuzzyIsNull(d.x()) && qFuzzyIsNull(d.y())) {
        return c;
    }
    const qreal halfW = rect.width() * 0.5;
    const qreal halfH = rect.height() * 0.5;
    const qreal tx = qFuzzyIsNull(d.x()) ? std::numeric_limits<qreal>::infinity() : halfW / std::abs(d.x());
    const qreal ty = qFuzzyIsNull(d.y()) ? std::numeric_limits<qreal>::infinity() : halfH / std::abs(d.y());
    const qreal t = std::min(tx, ty);
    return c + d * t;
}

QString edgeKey(const QString& fromKey, const QString& toKey) {
    return fromKey + QStringLiteral("->") + toKey;
}

struct ParentMapResult {
    QHash<QString, QString> parentByKey;
    QHash<QString, bool> isPivotByKey;
    QSet<QString> activeKeys;
};

ParentMapResult buildParentMap(const QList<core::Listener>& listeners,
                               const QList<core::Beacon>& beacons) {
    ParentMapResult res;
    const QString teamserverKey = QStringLiteral("teamserver");
    res.activeKeys.insert(teamserverKey);

    QSet<QString> listenerIds;
    for (const core::Listener& l : listeners) {
        if (!l.id.isEmpty()) {
            listenerIds.insert(l.id);
        }
    }

    QSet<QString> beaconIds;
    for (const core::Beacon& b : beacons) {
        if (!b.id.isEmpty()) {
            beaconIds.insert(b.id);
        }
    }

    for (const core::Listener& l : listeners) {
        if (l.id.isEmpty()) {
            continue;
        }
        const QString key = QStringLiteral("listener:") + l.id;
        res.activeKeys.insert(key);
        res.parentByKey.insert(key, teamserverKey);
    }

    for (const core::Beacon& b : beacons) {
        if (b.id.isEmpty()) {
            continue;
        }
        const QString key = QStringLiteral("beacon:") + b.id;
        res.activeKeys.insert(key);

        if (!b.parentId.isEmpty() && b.parentId != b.id && beaconIds.contains(b.parentId)) {
            res.parentByKey.insert(key, QStringLiteral("beacon:") + b.parentId);
            res.isPivotByKey.insert(key, true);
        } else if (!b.listenerId.isEmpty() && listenerIds.contains(b.listenerId)) {
            res.parentByKey.insert(key, QStringLiteral("listener:") + b.listenerId);
        } else {
            res.parentByKey.insert(key, teamserverKey);
        }
    }

    // Break any beacon-parent cycles so hierarchical layout cannot loop infinitely.
    for (const core::Beacon& b : beacons) {
        if (b.id.isEmpty()) {
            continue;
        }
        const QString startKey = QStringLiteral("beacon:") + b.id;
        QSet<QString> visited;
        QString cur = startKey;
        while (res.parentByKey.contains(cur)) {
            if (visited.contains(cur)) {
                res.parentByKey.insert(startKey, teamserverKey);
                res.isPivotByKey.remove(startKey);
                break;
            }
            visited.insert(cur);
            cur = res.parentByKey.value(cur);
        }
    }

    return res;
}

QWidget* makeLegendDot(const QString& tone, const QString& text, QWidget* parent) {
    auto* host = new QWidget(parent);
    auto* layout = new QHBoxLayout(host);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(4);

    auto* dot = new QLabel(host);
    dot->setFixedSize(8, 8);
    dot->setProperty("role", QStringLiteral("statusDot"));
    dot->setProperty("tone", tone);
    layout->addWidget(dot);

    auto* label = new QLabel(text, host);
    label->setProperty("role", QStringLiteral("muted"));
    layout->addWidget(label);
    return host;
}

} // namespace

class TopologyEdgeItem : public QGraphicsPathItem {
public:
    TopologyEdgeItem(TopologyNodeItem* from,
                     TopologyNodeItem* to,
                     QString fromKey,
                     QString toKey,
                     bool isPivot)
        : m_from(from),
          m_to(to),
          m_fromKey(std::move(fromKey)),
          m_toKey(std::move(toKey)),
          m_isPivot(isPivot) {
        setZValue(0.0);
        setAcceptedMouseButtons(Qt::NoButton);

        QPen pen(m_isPivot ? QColor(QStringLiteral("#2563EB")) : QColor(QStringLiteral("#9CA3AF")),
                 m_isPivot ? 1.8 : 1.5,
                 m_isPivot ? Qt::DashLine : Qt::SolidLine,
                 Qt::RoundCap,
                 Qt::RoundJoin);
        setPen(pen);
        setBrush(Qt::NoBrush);
    }

    TopologyNodeItem* fromNode() const { return m_from; }
    TopologyNodeItem* toNode() const { return m_to; }
    const QString& fromKey() const { return m_fromKey; }
    const QString& toKey() const { return m_toKey; }
    bool isPivot() const { return m_isPivot; }

    void updateGeometry();

private:
    TopologyNodeItem* m_from = nullptr;
    TopologyNodeItem* m_to = nullptr;
    QString m_fromKey;
    QString m_toKey;
    bool m_isPivot = false;
};

class TopologyNodeItem : public QGraphicsItem {
public:
    enum class Kind {
        Teamserver,
        Listener,
        Beacon,
    };

    TopologyNodeItem(TopologyView* owner, QString key, Kind kind)
        : m_owner(owner),
          m_key(std::move(key)),
          m_kind(kind) {
        setFlags(QGraphicsItem::ItemIsMovable |
                 QGraphicsItem::ItemIsSelectable |
                 QGraphicsItem::ItemSendsGeometryChanges);
        setZValue(1.0);
        setCursor(Qt::OpenHandCursor);
    }

    const QString& key() const { return m_key; }
    Kind kind() const { return m_kind; }
    QColor statusColor() const { return m_statusColor; }
    const core::Beacon& beacon() const { return m_beacon; }

    void setTeamserverData(const QString& title, const QString& subtitle) {
        if (m_title == title && m_subtitle == subtitle && m_meta.isEmpty() &&
            m_statusColor == theme::Tokens::accent) {
            return;
        }
        m_title = title;
        m_subtitle = subtitle;
        m_meta.clear();
        m_statusColor = theme::Tokens::accent;
        update();
    }

    void setListenerData(const core::Listener& listener) {
        m_listener = listener;
        const QString title = listener.name.isEmpty() ? listener.id : listener.name;
        const QString proto = listener.protocol.isEmpty() ? QStringLiteral("http") : listener.protocol;
        const QString host = listener.host.isEmpty() ? QStringLiteral("0.0.0.0") : listener.host;
        const QString subtitle = QStringLiteral("%1://%2:%3").arg(proto, host).arg(listener.port);
        const QString meta = listener.tlsEnabled ? QStringLiteral("TLS · %1").arg(listener.status)
                                                 : listener.status;
        const QColor statusColor = statusColorForListener(listener.status);
        if (m_title == title && m_subtitle == subtitle && m_meta == meta &&
            m_statusColor == statusColor) {
            return;
        }
        m_title = title;
        m_subtitle = subtitle;
        m_meta = meta;
        m_statusColor = statusColor;
        update();
    }

    void setBeaconData(const core::Beacon& beacon, bool isPivot = false) {
        m_beacon = beacon;
        const QString title = beacon.hostname.isEmpty() ? beacon.id : beacon.hostname;
        const QString user = beacon.username.isEmpty() ? QStringLiteral("-") : beacon.username;
        const QString ip = beacon.internalIp.isEmpty()
                               ? (beacon.externalIp.isEmpty() ? QStringLiteral("-") : beacon.externalIp)
                               : beacon.internalIp;
        const QString subtitle = QStringLiteral("%1 · %2").arg(user, ip);
        const QString osArch = QStringLiteral("%1/%2").arg(
            beacon.os.isEmpty() ? QStringLiteral("?") : beacon.os,
            beacon.arch.isEmpty() ? QStringLiteral("?") : beacon.arch);
        const QString meta = beacon.integrity.isEmpty()
                                 ? osArch
                                 : QStringLiteral("%1 · %2").arg(osArch, beacon.integrity);
        const QColor statusColor = statusColorForBeacon(beacon.status);
        if (m_isPivot == isPivot && m_title == title && m_subtitle == subtitle &&
            m_meta == meta && m_statusColor == statusColor) {
            return;
        }
        m_isPivot = isPivot;
        m_title = title;
        m_subtitle = subtitle;
        m_meta = meta;
        m_statusColor = statusColor;
        update();
    }

    void addEdge(TopologyEdgeItem* edge) {
        if (edge && !m_edges.contains(edge)) {
            m_edges.append(edge);
        }
    }

    void removeEdge(TopologyEdgeItem* edge) {
        m_edges.removeAll(edge);
    }

    QRectF cardRect() const {
        switch (m_kind) {
        case Kind::Teamserver:
            return QRectF(-86.0, -29.0, 172.0, 58.0);
        case Kind::Listener:
            return QRectF(-92.0, -30.0, 184.0, 60.0);
        case Kind::Beacon:
            return QRectF(-102.0, -34.0, 204.0, 68.0);
        }
        return QRectF(-96.0, -32.0, 192.0, 64.0);
    }

    QRectF boundingRect() const override {
        return cardRect().adjusted(-2.0, -2.0, 2.0, 2.0);
    }

    void paint(QPainter* painter, const QStyleOptionGraphicsItem* option, QWidget* widget) override {
        Q_UNUSED(option);
        Q_UNUSED(widget);

        painter->save();
        painter->setRenderHint(QPainter::Antialiasing, true);

        const QRectF rect = cardRect();
        const bool selected = isSelected();

        painter->setBrush(QColor(QStringLiteral("#FFFFFF")));
        painter->setPen(QPen(selected ? QColor(QStringLiteral("#2563EB"))
                                      : QColor(QStringLiteral("#D1D5DB")),
                             selected ? 1.8 : 1.0));
        painter->drawRoundedRect(rect, 8.0, 8.0);

        // Left semantic stripe / dot
        const qreal padX = 12.0;
        const qreal dotSize = 8.0;
        const qreal dotY = rect.top() + 14.0;

        painter->setPen(Qt::NoPen);
        painter->setBrush(m_statusColor);
        painter->drawEllipse(QRectF(rect.left() + padX, dotY, dotSize, dotSize));

        // Kind pill badge in top-right
        QString kindBadge;
        QColor badgeBg = theme::Tokens::pillNeutralBg;
        QColor badgeFg = theme::Tokens::pillNeutralFg;
        if (m_kind == Kind::Teamserver) {
            kindBadge = QStringLiteral("C2");
            badgeBg = theme::Tokens::accentSelectedBg;
            badgeFg = theme::Tokens::accent;
        } else if (m_kind == Kind::Listener) {
            kindBadge = QStringLiteral("LISTENER");
            badgeBg = theme::Tokens::pillElevatedBg;
            badgeFg = theme::Tokens::pillElevatedFg;
        } else if (m_isPivot) {
            kindBadge = QStringLiteral("PIVOT");
            badgeBg = theme::Tokens::accentSelectedBg;
            badgeFg = theme::Tokens::accent;
        }

        const QRectF contentRect = rect.adjusted(padX + dotSize + 8.0, 9.0, -10.0, -8.0);
        qreal titleRight = contentRect.right();

        if (!kindBadge.isEmpty()) {
            QFont badgeFont = theme::Tokens::uiFont(7.5);
            badgeFont.setWeight(QFont::DemiBold);
            painter->setFont(badgeFont);
            const QFontMetrics fmBadge(badgeFont);
            const int bw = fmBadge.horizontalAdvance(kindBadge) + 10;
            const QRectF badgeRect(contentRect.right() - bw, rect.top() + 9.0, bw, 16.0);
            painter->setPen(Qt::NoPen);
            painter->setBrush(badgeBg);
            painter->drawRoundedRect(badgeRect, 4.0, 4.0);
            painter->setPen(badgeFg);
            painter->drawText(badgeRect, Qt::AlignCenter, kindBadge);
            titleRight = badgeRect.left() - 6.0;
        }

        // Title
        QFont titleFont = theme::Tokens::uiFont(9.5);
        titleFont.setWeight(QFont::DemiBold);
        painter->setFont(titleFont);
        painter->setPen(theme::Tokens::textPrimary);
        const QFontMetrics fmTitle(titleFont);
        const int titleAvailW = std::max(24, static_cast<int>(titleRight - contentRect.left()));
        const QString elidedTitle = fmTitle.elidedText(m_title, Qt::ElideRight, titleAvailW);
        painter->drawText(QRectF(contentRect.left(), rect.top() + 8.0, titleAvailW, 18.0),
                          Qt::AlignLeft | Qt::AlignVCenter,
                          elidedTitle);

        // Subtitle
        QFont subFont = theme::Tokens::uiFont(8.5);
        painter->setFont(subFont);
        painter->setPen(theme::Tokens::textSecondary);
        const QFontMetrics fmSub(subFont);
        const int fullAvailW = std::max(24, static_cast<int>(contentRect.width()));
        const QString elidedSub = fmSub.elidedText(m_subtitle, Qt::ElideRight, fullAvailW);
        painter->drawText(QRectF(contentRect.left(), rect.top() + 28.0, fullAvailW, 16.0),
                          Qt::AlignLeft | Qt::AlignVCenter,
                          elidedSub);

        // Meta line
        if (!m_meta.isEmpty() && rect.height() >= 60.0) {
            QFont metaFont = theme::Tokens::monoFont(7.8);
            painter->setFont(metaFont);
            painter->setPen(theme::Tokens::textMuted);
            const QFontMetrics fmMeta(metaFont);
            const QString elidedMeta = fmMeta.elidedText(m_meta, Qt::ElideRight, fullAvailW);
            painter->drawText(QRectF(contentRect.left(), rect.top() + 45.0, fullAvailW, 15.0),
                              Qt::AlignLeft | Qt::AlignVCenter,
                              elidedMeta);
        }

        painter->restore();
    }

protected:
    QVariant itemChange(GraphicsItemChange change, const QVariant& value) override {
        if (change == QGraphicsItem::ItemPositionHasChanged) {
            for (TopologyEdgeItem* edge : std::as_const(m_edges)) {
                if (edge) {
                    edge->updateGeometry();
                }
            }
        } else if (change == QGraphicsItem::ItemSelectedHasChanged && value.toBool()) {
            if (m_kind == Kind::Beacon && m_owner) {
                emit m_owner->beaconSelected(m_beacon);
            }
        }
        return QGraphicsItem::itemChange(change, value);
    }

    void mousePressEvent(QGraphicsSceneMouseEvent* event) override {
        if (event->button() == Qt::LeftButton) {
            setCursor(Qt::ClosedHandCursor);
        }
        QGraphicsItem::mousePressEvent(event);
    }

    void mouseReleaseEvent(QGraphicsSceneMouseEvent* event) override {
        setCursor(Qt::OpenHandCursor);
        QGraphicsItem::mouseReleaseEvent(event);
    }

    void mouseDoubleClickEvent(QGraphicsSceneMouseEvent* event) override {
        if (m_kind == Kind::Beacon && m_owner && event->button() == Qt::LeftButton) {
            event->accept();
            emit m_owner->openWorkspaceRequested(QStringLiteral("terminal"), m_beacon);
            return;
        }
        QGraphicsItem::mouseDoubleClickEvent(event);
    }

    void contextMenuEvent(QGraphicsSceneContextMenuEvent* event) override {
        if (m_kind == Kind::Beacon && m_owner) {
            event->accept();
            if (scene()) {
                scene()->clearSelection();
            }
            setSelected(true);
            m_owner->showBeaconContextMenu(m_beacon, event->screenPos());
            return;
        }
        QGraphicsItem::contextMenuEvent(event);
    }

private:
    TopologyView* m_owner = nullptr;
    QString m_key;
    Kind m_kind = Kind::Beacon;
    QString m_title;
    QString m_subtitle;
    QString m_meta;
    QColor m_statusColor = theme::Tokens::textMuted;
    core::Beacon m_beacon;
    core::Listener m_listener;
    bool m_isPivot = false;
    QList<TopologyEdgeItem*> m_edges;
};

void TopologyEdgeItem::updateGeometry() {
    if (!m_from || !m_to) {
        return;
    }

    const QRectF fromRect = m_from->cardRect().translated(m_from->pos());
    const QRectF toRect = m_to->cardRect().translated(m_to->pos());

    const QPointF p1 = rectBorderPoint(fromRect, m_to->pos());
    const QPointF p2 = rectBorderPoint(toRect, m_from->pos());

    const QLineF line(p1, p2);
    QPainterPath path;
    if (line.length() < 2.0) {
        setPath(path);
        return;
    }

    path.moveTo(p1);
    path.lineTo(p2);

    // Crisp open-V arrowhead at target end
    const qreal arrowLen = 8.0;
    const qreal angle = std::atan2(line.dy(), line.dx());
    const qreal wing = 0.45;
    const QPointF arrowLeft(
        p2.x() - arrowLen * std::cos(angle - wing),
        p2.y() - arrowLen * std::sin(angle - wing));
    const QPointF arrowRight(
        p2.x() - arrowLen * std::cos(angle + wing),
        p2.y() - arrowLen * std::sin(angle + wing));

    path.moveTo(arrowLeft);
    path.lineTo(p2);
    path.lineTo(arrowRight);

    setPath(path);
}

class TopologyGraphicsView : public QGraphicsView {
public:
    explicit TopologyGraphicsView(QGraphicsScene* scene, TopologyView* owner)
        : QGraphicsView(scene, owner),
          m_owner(owner) {
        setDragMode(QGraphicsView::ScrollHandDrag);
        setRenderHints(QPainter::Antialiasing |
                       QPainter::TextAntialiasing |
                       QPainter::SmoothPixmapTransform);
        setTransformationAnchor(QGraphicsView::AnchorUnderMouse);
        setResizeAnchor(QGraphicsView::AnchorViewCenter);
        setViewportUpdateMode(QGraphicsView::SmartViewportUpdate);
        setFrameShape(QFrame::NoFrame);

        const int step = static_cast<int>(kGridStep);
        QPixmap tile(step, step);
        tile.fill(theme::Tokens::bgCanvas);
        QPainter tilePainter(&tile);
        tilePainter.setRenderHint(QPainter::Antialiasing, true);
        tilePainter.setPen(Qt::NoPen);
        tilePainter.setBrush(theme::Tokens::borderSubtle);
        tilePainter.drawEllipse(QPointF(step * 0.5, step * 0.5), 1.0, 1.0);
        tilePainter.end();
        m_dotBrush = QBrush(tile);
    }

protected:
    void drawBackground(QPainter* painter, const QRectF& rect) override {
        painter->fillRect(rect, m_dotBrush);
    }

    void wheelEvent(QWheelEvent* event) override {
        const int delta = event->angleDelta().y();
        if (delta == 0) {
            QGraphicsView::wheelEvent(event);
            return;
        }
        const qreal step = delta > 0 ? 1.15 : (1.0 / 1.15);
        if (m_owner) {
            m_owner->setZoomFactor(m_owner->zoomFactor() * step);
        }
        event->accept();
    }

private:
    TopologyView* m_owner = nullptr;
    QBrush m_dotBrush;
};

TopologyView::TopologyView(QWidget* parent)
    : QWidget(parent) {
    setProperty("surface", QStringLiteral("canvas"));
    m_scene = new QGraphicsScene(this);
    setupUi();
    syncGraph({}, {});
}

TopologyView::~TopologyView() {
    clearEdges();
    for (TopologyNodeItem* node : std::as_const(m_nodes)) {
        if (m_scene) {
            m_scene->removeItem(node);
        }
        delete node;
    }
    m_nodes.clear();
}

void TopologyView::setupUi() {
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    rootLayout->setSpacing(8);

    // Top mini-toolbar
    auto* toolbarFrame = new QFrame(this);
    toolbarFrame->setProperty("panel", QStringLiteral("surface"));
    auto* toolbarLayout = new QHBoxLayout(toolbarFrame);
    toolbarLayout->setContentsMargins(10, 6, 10, 6);
    toolbarLayout->setSpacing(6);

    auto makeToolBtn = [toolbarFrame](const QString& text, const QString& objectName) {
        auto* btn = new QToolButton(toolbarFrame);
        btn->setObjectName(objectName);
        btn->setProperty("chip", true);
        btn->setText(text);
        btn->setFixedHeight(26);
        return btn;
    };

    m_fitBtn = makeToolBtn(tr("适应视图"), QStringLiteral("topoFitBtn"));
    m_zoomInBtn = makeToolBtn(tr("放大"), QStringLiteral("topoZoomInBtn"));
    m_zoomOutBtn = makeToolBtn(tr("缩小"), QStringLiteral("topoZoomOutBtn"));
    m_resetLayoutBtn = makeToolBtn(tr("重置布局"), QStringLiteral("topoResetLayoutBtn"));

    connect(m_fitBtn, &QToolButton::clicked, this, &TopologyView::fitView);
    connect(m_zoomInBtn, &QToolButton::clicked, this, &TopologyView::zoomIn);
    connect(m_zoomOutBtn, &QToolButton::clicked, this, &TopologyView::zoomOut);
    connect(m_resetLayoutBtn, &QToolButton::clicked, this, &TopologyView::resetLayout);

    toolbarLayout->addWidget(m_fitBtn);
    toolbarLayout->addWidget(m_zoomInBtn);
    toolbarLayout->addWidget(m_zoomOutBtn);
    toolbarLayout->addWidget(m_resetLayoutBtn);

    m_zoomLabel = new QLabel(QStringLiteral("100%"), toolbarFrame);
    m_zoomLabel->setProperty("role", QStringLiteral("muted"));
    m_zoomLabel->setMinimumWidth(42);
    toolbarLayout->addWidget(m_zoomLabel);

    toolbarLayout->addStretch(1);

    toolbarLayout->addWidget(makeLegendDot(QStringLiteral("online"), tr("在线"), toolbarFrame));
    toolbarLayout->addWidget(makeLegendDot(QStringLiteral("sleep"), tr("休眠"), toolbarFrame));
    toolbarLayout->addWidget(makeLegendDot(QStringLiteral("offline"), tr("离线"), toolbarFrame));

    auto* pivotLegend = new QLabel(tr("虚线: 枢轴"), toolbarFrame);
    pivotLegend->setProperty("role", QStringLiteral("accent"));
    toolbarLayout->addWidget(pivotLegend);

    rootLayout->addWidget(toolbarFrame);

    auto* canvasFrame = new QFrame(this);
    canvasFrame->setProperty("panel", QStringLiteral("surface"));
    auto* canvasLayout = new QVBoxLayout(canvasFrame);
    canvasLayout->setContentsMargins(1, 1, 1, 1);

    m_view = new TopologyGraphicsView(m_scene, this);
    m_view->setObjectName(QStringLiteral("topologyGraphicsView"));
    canvasLayout->addWidget(m_view);

    rootLayout->addWidget(canvasFrame, 1);
}

void TopologyView::clearEdges() {
    for (TopologyEdgeItem* edge : std::as_const(m_edges)) {
        if (edge->fromNode()) {
            edge->fromNode()->removeEdge(edge);
        }
        if (edge->toNode()) {
            edge->toNode()->removeEdge(edge);
        }
        if (m_scene) {
            m_scene->removeItem(edge);
        }
        delete edge;
    }
    m_edges.clear();
}

void TopologyView::syncGraph(const QList<core::Listener>& listeners, const QList<core::Beacon>& beacons) {
    m_lastListeners = listeners;
    m_lastBeacons = beacons;

    const ParentMapResult graph = buildParentMap(listeners, beacons);
    const QString teamserverKey = QStringLiteral("teamserver");

    // Diff edges incrementally so routine heartbeat updates do not tear down
    // and re-allocate every edge item in the scene.
    QHash<QString, bool> desiredEdges;
    desiredEdges.reserve(graph.parentByKey.size());
    for (auto it = graph.parentByKey.cbegin(); it != graph.parentByKey.cend(); ++it) {
        desiredEdges.insert(edgeKey(it.value(), it.key()), graph.isPivotByKey.value(it.key(), false));
    }

    bool topologyChanged = false;
    const QList<QString> existingEdgeKeys = m_edges.keys();
    for (const QString& ek : existingEdgeKeys) {
        TopologyEdgeItem* edge = m_edges.value(ek, nullptr);
        const auto desiredIt = desiredEdges.constFind(ek);
        const bool keep = edge && desiredIt != desiredEdges.cend() &&
                          edge->isPivot() == desiredIt.value() &&
                          graph.activeKeys.contains(edge->fromKey()) &&
                          graph.activeKeys.contains(edge->toKey());
        if (!keep) {
            m_edges.remove(ek);
            if (edge) {
                if (edge->fromNode()) {
                    edge->fromNode()->removeEdge(edge);
                }
                if (edge->toNode()) {
                    edge->toNode()->removeEdge(edge);
                }
                if (m_scene) {
                    m_scene->removeItem(edge);
                }
                delete edge;
            }
            topologyChanged = true;
        }
    }

    // Remove stale nodes (all incident edges were dropped above).
    const QList<QString> existingKeys = m_nodes.keys();
    for (const QString& key : existingKeys) {
        if (!graph.activeKeys.contains(key)) {
            TopologyNodeItem* stale = m_nodes.take(key);
            if (stale) {
                m_scene->removeItem(stale);
                delete stale;
                topologyChanged = true;
            }
        }
    }

    // Compute hierarchical layout only when at least one new node needs placement.
    bool needsLayout = !m_nodes.contains(teamserverKey);
    if (!needsLayout) {
        for (const QString& key : graph.activeKeys) {
            if (!m_nodes.contains(key)) {
                needsLayout = true;
                break;
            }
        }
    }
    QHash<QString, QPointF> layoutPositions;
    if (needsLayout) {
        layoutPositions = computeHierarchicalLayout(listeners, beacons, graph.parentByKey);
    }

    // Upsert teamserver node
    TopologyNodeItem* tsNode = m_nodes.value(teamserverKey, nullptr);
    if (!tsNode) {
        tsNode = new TopologyNodeItem(this, teamserverKey, TopologyNodeItem::Kind::Teamserver);
        tsNode->setPos(layoutPositions.value(teamserverKey, QPointF(0.0, 0.0)));
        m_scene->addItem(tsNode);
        m_nodes.insert(teamserverKey, tsNode);
        topologyChanged = true;
    }
    tsNode->setTeamserverData(
        tr("Teamserver"),
        tr("%1 监听 · %2 会话").arg(listeners.size()).arg(beacons.size()));

    // Upsert listener nodes
    for (const core::Listener& l : listeners) {
        if (l.id.isEmpty()) {
            continue;
        }
        const QString key = QStringLiteral("listener:") + l.id;
        TopologyNodeItem* node = m_nodes.value(key, nullptr);
        if (!node) {
            node = new TopologyNodeItem(this, key, TopologyNodeItem::Kind::Listener);
            node->setPos(layoutPositions.value(key, QPointF(0.0, kLevelHeight)));
            m_scene->addItem(node);
            m_nodes.insert(key, node);
            topologyChanged = true;
        }
        node->setListenerData(l);
    }

    // Upsert beacon nodes
    for (const core::Beacon& b : beacons) {
        if (b.id.isEmpty()) {
            continue;
        }
        const QString key = QStringLiteral("beacon:") + b.id;
        TopologyNodeItem* node = m_nodes.value(key, nullptr);
        if (!node) {
            node = new TopologyNodeItem(this, key, TopologyNodeItem::Kind::Beacon);
            node->setPos(layoutPositions.value(key, QPointF(0.0, kLevelHeight * 2.0)));
            m_scene->addItem(node);
            m_nodes.insert(key, node);
            topologyChanged = true;
        }
        node->setBeaconData(b, graph.isPivotByKey.value(key, false));
    }

    // Add only newly introduced edges.
    for (auto it = graph.parentByKey.cbegin(); it != graph.parentByKey.cend(); ++it) {
        const QString& toKey = it.key();
        const QString& fromKey = it.value();
        const QString ek = edgeKey(fromKey, toKey);
        if (m_edges.contains(ek)) {
            continue;
        }
        TopologyNodeItem* fromNode = m_nodes.value(fromKey, nullptr);
        TopologyNodeItem* toNode = m_nodes.value(toKey, nullptr);
        if (!fromNode || !toNode) {
            continue;
        }
        const bool isPivot = graph.isPivotByKey.value(toKey, false);
        auto* edge = new TopologyEdgeItem(fromNode, toNode, fromKey, toKey, isPivot);
        fromNode->addEdge(edge);
        toNode->addEdge(edge);
        edge->updateGeometry();
        m_scene->addItem(edge);
        m_edges.insert(ek, edge);
        topologyChanged = true;
    }

    if (topologyChanged) {
        updateSceneRect();
    }
}

QHash<QString, QPointF> TopologyView::computeHierarchicalLayout(
    const QList<core::Listener>& listeners,
    const QList<core::Beacon>& beacons,
    const QHash<QString, QString>& parentByKey) const {
    const QString teamserverKey = QStringLiteral("teamserver");

    QHash<QString, QList<QString>> childrenByKey;
    for (const core::Listener& l : listeners) {
        if (!l.id.isEmpty()) {
            const QString key = QStringLiteral("listener:") + l.id;
            const QString parent = parentByKey.value(key, teamserverKey);
            childrenByKey[parent].append(key);
        }
    }
    for (const core::Beacon& b : beacons) {
        if (!b.id.isEmpty()) {
            const QString key = QStringLiteral("beacon:") + b.id;
            const QString parent = parentByKey.value(key, teamserverKey);
            childrenByKey[parent].append(key);
        }
    }

    QHash<QString, qreal> subtreeWidths;
    auto calcWidth = [&](auto& self, const QString& key) -> qreal {
        const QList<QString> children = childrenByKey.value(key);
        if (children.isEmpty()) {
            subtreeWidths.insert(key, kSlotWidth);
            return kSlotWidth;
        }
        qreal sum = 0.0;
        for (const QString& child : children) {
            sum += self(self, child);
        }
        const qreal w = std::max(kSlotWidth, sum);
        subtreeWidths.insert(key, w);
        return w;
    };
    calcWidth(calcWidth, teamserverKey);

    QHash<QString, QPointF> positions;
    auto assignPos = [&](auto& self, const QString& key, qreal centerX, int depth) -> void {
        positions.insert(key, QPointF(centerX, depth * kLevelHeight));
        const QList<QString> children = childrenByKey.value(key);
        if (children.isEmpty()) {
            return;
        }
        qreal totalW = 0.0;
        for (const QString& child : children) {
            totalW += subtreeWidths.value(child, kSlotWidth);
        }
        qreal cursor = centerX - totalW * 0.5;
        for (const QString& child : children) {
            const qreal childW = subtreeWidths.value(child, kSlotWidth);
            self(self, child, cursor + childW * 0.5, depth + 1);
            cursor += childW;
        }
    };
    assignPos(assignPos, teamserverKey, 0.0, 0);

    return positions;
}

void TopologyView::fitView() {
    if (!m_view || !m_scene) {
        return;
    }
    QRectF bounds = m_scene->itemsBoundingRect();
    if (bounds.isEmpty()) {
        bounds = QRectF(-160.0, -100.0, 320.0, 200.0);
    } else {
        bounds.adjust(-48.0, -48.0, 48.0, 48.0);
    }
    m_view->fitInView(bounds, Qt::KeepAspectRatio);
    const qreal fitted = m_view->transform().m11();
    setZoomFactor(std::clamp(fitted, kMinZoom, 1.25));
    m_view->centerOn(bounds.center());
}

void TopologyView::zoomIn() {
    setZoomFactor(m_zoomFactor * 1.15);
}

void TopologyView::zoomOut() {
    setZoomFactor(m_zoomFactor / 1.15);
}

void TopologyView::resetLayout() {
    const ParentMapResult graph = buildParentMap(m_lastListeners, m_lastBeacons);
    const QHash<QString, QPointF> positions =
        computeHierarchicalLayout(m_lastListeners, m_lastBeacons, graph.parentByKey);

    for (auto it = positions.cbegin(); it != positions.cend(); ++it) {
        if (TopologyNodeItem* node = m_nodes.value(it.key(), nullptr)) {
            node->setPos(it.value());
        }
    }
    for (TopologyEdgeItem* edge : std::as_const(m_edges)) {
        if (edge) {
            edge->updateGeometry();
        }
    }
    updateSceneRect();
    fitView();
}

void TopologyView::setZoomFactor(qreal factor) {
    const qreal clamped = std::clamp(factor, kMinZoom, kMaxZoom);
    m_zoomFactor = clamped;
    if (m_view) {
        QTransform transform;
        transform.scale(m_zoomFactor, m_zoomFactor);
        m_view->setTransform(transform);
    }
    updateZoomLabel();
}

int TopologyView::nodeCount() const {
    return m_nodes.size();
}

int TopologyView::edgeCount() const {
    return m_edges.size();
}

QColor TopologyView::beaconStatusColor(const QString& beaconId) const {
    const QString key = QStringLiteral("beacon:") + beaconId;
    const TopologyNodeItem* node = m_nodes.value(key, nullptr);
    return node ? node->statusColor() : QColor();
}

bool TopologyView::hasEdge(const QString& fromKey, const QString& toKey) const {
    return m_edges.contains(edgeKey(fromKey, toKey));
}

QGraphicsView* TopologyView::graphicsView() const {
    return m_view;
}

QGraphicsItem* TopologyView::nodeItem(const QString& key) const {
    return m_nodes.value(key, nullptr);
}

void TopologyView::showBeaconContextMenu(core::Beacon beacon, const QPoint& globalPos) {
    QMenu menu(this);
    QAction* termAct = menu.addAction(
        theme::svgIcon(QStringLiteral("terminal"), theme::Tokens::accent, 15),
        tr("交互终端"));
    QAction* filesAct = menu.addAction(
        theme::svgIcon(QStringLiteral("folder"), theme::Tokens::textSecondary, 15),
        tr("文件浏览"));
    QAction* procAct = menu.addAction(
        theme::svgIcon(QStringLiteral("ops"), theme::Tokens::textSecondary, 15),
        tr("进程树"));
    QAction* screenAct = menu.addAction(
        theme::svgIcon(QStringLiteral("screen"), theme::Tokens::textSecondary, 15),
        tr("远程桌面"));
    QAction* manageAct = menu.addAction(
        theme::svgIcon(QStringLiteral("settings"), theme::Tokens::textSecondary, 15),
        tr("配置管理（工作区）"));

    menu.addSeparator();
    // P2 interaction / media / browser automation actions are directly
    // reachable from a topology beacon node too.
    m_interactionActions = addInteractionActions(menu);

    QPointer<TopologyView> self(this);
    QAction* chosen = menu.exec(globalPos);
    if (!self || !chosen) {
        return;
    }

    if (m_api && runInteractionMenuAction(chosen, m_interactionActions, this, m_api, beacon,
                                          [self](const QString& msg) {
                                              if (self) emit self->interactionNotice(msg);
                                          },
                                          [self](const QString& msg) {
                                              if (self) emit self->interactionError(msg);
                                          },
                                          [self, beacon](const QString& kind) {
                                              if (self) emit self->openWorkspaceRequested(kind, beacon);
                                          })) {
        return;
    }

    if (chosen == termAct) {
        emit openWorkspaceRequested(QStringLiteral("terminal"), beacon);
    } else if (chosen == filesAct) {
        emit openWorkspaceRequested(QStringLiteral("files"), beacon);
    } else if (chosen == procAct) {
        emit openWorkspaceRequested(QStringLiteral("process"), beacon);
    } else if (chosen == screenAct) {
        emit openWorkspaceRequested(QStringLiteral("screen"), beacon);
    } else if (chosen == manageAct) {
        emit openWorkspaceRequested(QStringLiteral("manage"), beacon);
    }
}

void TopologyView::updateZoomLabel() {
    if (m_zoomLabel) {
        m_zoomLabel->setText(QStringLiteral("%1%").arg(qRound(m_zoomFactor * 100.0)));
    }
}

void TopologyView::updateSceneRect() {
    if (!m_scene) {
        return;
    }
    QRectF bounds = m_scene->itemsBoundingRect();
    if (bounds.isEmpty()) {
        bounds = QRectF(-400.0, -300.0, 800.0, 600.0);
    } else {
        bounds.adjust(-300.0, -240.0, 300.0, 240.0);
    }
    m_scene->setSceneRect(bounds);
}

} // namespace zshell::ui
