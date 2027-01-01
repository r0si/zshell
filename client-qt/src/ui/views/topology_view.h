#pragma once

#include "core/models.h"
#include "ui/beacon_interaction_actions.h"

#include <QColor>
#include <QHash>
#include <QList>
#include <QPoint>
#include <QString>
#include <QWidget>

class QGraphicsItem;
class QGraphicsScene;
class QGraphicsView;
class QLabel;
class QToolButton;

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

class TopologyEdgeItem;
class TopologyGraphicsView;
class TopologyNodeItem;

class TopologyView : public QWidget {
    Q_OBJECT

public:
    static constexpr qreal kMinZoom = 0.25;
    static constexpr qreal kMaxZoom = 2.5;

    explicit TopologyView(QWidget* parent = nullptr);
    ~TopologyView() override;

    void syncGraph(const QList<core::Listener>& listeners, const QList<core::Beacon>& beacons);
    // Optional API used to run the "互动与媒体" right-click actions directly.
    void setTransport(net::TransportIface* api) { m_api = api; }

    void fitView();
    void zoomIn();
    void zoomOut();
    void resetLayout();
    void setZoomFactor(qreal factor);
    qreal zoomFactor() const { return m_zoomFactor; }

    int nodeCount() const;
    int edgeCount() const;
    QColor beaconStatusColor(const QString& beaconId) const;
    bool hasEdge(const QString& fromKey, const QString& toKey) const;

    QGraphicsScene* scene() const { return m_scene; }
    QGraphicsView* graphicsView() const;
    QGraphicsItem* nodeItem(const QString& key) const;

signals:
    void openWorkspaceRequested(const QString& kind, const zshell::core::Beacon& beacon);
    void beaconSelected(const zshell::core::Beacon& beacon);
    void interactionNotice(const QString& message);
    void interactionError(const QString& message);

private:
    friend class TopologyGraphicsView;
    friend class TopologyNodeItem;

    void setupUi();
    void showBeaconContextMenu(core::Beacon beacon, const QPoint& globalPos);
    void clearEdges();
    QHash<QString, QPointF> computeHierarchicalLayout(
        const QList<core::Listener>& listeners,
        const QList<core::Beacon>& beacons,
        const QHash<QString, QString>& parentByKey) const;
    void updateZoomLabel();
    void updateSceneRect();

    QGraphicsScene* m_scene = nullptr;
    TopologyGraphicsView* m_view = nullptr;
    net::TransportIface* m_api = nullptr;
    InteractionMenuActions m_interactionActions;

    QToolButton* m_fitBtn = nullptr;
    QToolButton* m_zoomInBtn = nullptr;
    QToolButton* m_zoomOutBtn = nullptr;
    QToolButton* m_resetLayoutBtn = nullptr;
    QLabel* m_zoomLabel = nullptr;

    qreal m_zoomFactor = 1.0;
    QList<core::Listener> m_lastListeners;
    QList<core::Beacon> m_lastBeacons;
    QHash<QString, TopologyNodeItem*> m_nodes;
    QHash<QString, TopologyEdgeItem*> m_edges;
};

} // namespace zshell::ui
