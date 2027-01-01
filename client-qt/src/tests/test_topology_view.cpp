#include <QtTest/QtTest>

#include <QApplication>
#include <QGraphicsPathItem>
#include <QGraphicsItem>
#include <QGraphicsScene>
#include <QGraphicsView>
#include <QSet>
#include <QSettings>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QToolButton>
#include <QUrl>
#include <QWheelEvent>
#include <memory>

#include "core/app_state.h"
#include "core/models.h"
#include "net/transport_iface.h"
#include "ui/main_window.h"
#include "ui/theme/light_palette.h"
#include "ui/views/sessions_view.h"
#include "ui/views/topology_view.h"

namespace {

class DummyTransport : public zshell::net::TransportIface {
    Q_OBJECT
public:
    explicit DummyTransport(QObject* parent = nullptr) : TransportIface(parent) {}

    void setBaseUrl(const QUrl& url) override { m_baseUrl = url; }
    QUrl baseUrl() const override { return m_baseUrl; }

    void login(const QString&, const QString&, zshell::net::ApiCallback) override {}
    void get(const QString&, zshell::net::ApiCallback) override {}
    void postJson(const QString&, const QJsonValue&, zshell::net::ApiCallback) override {}
    void putJson(const QString&, const QJsonValue&, zshell::net::ApiCallback) override {}
    void deleteReq(const QString&, zshell::net::ApiCallback) override {}
    void postRaw(const QString&, const QByteArray&, const QString&, zshell::net::ApiCallback) override {}

private:
    QUrl m_baseUrl;
};

zshell::core::Listener makeListener(const QString& id, const QString& name, int port = 8443) {
    zshell::core::Listener l;
    l.id = id;
    l.name = name;
    l.protocol = QStringLiteral("https");
    l.host = QStringLiteral("0.0.0.0");
    l.port = port;
    l.status = QStringLiteral("running");
    return l;
}

zshell::core::Beacon makeBeacon(const QString& id,
                                   const QString& hostname,
                                   const QString& status,
                                   const QString& listenerId,
                                   const QString& parentId = {}) {
    zshell::core::Beacon b;
    b.id = id;
    b.hostname = hostname;
    b.internalIp = QStringLiteral("10.10.0.10");
    b.username = QStringLiteral("CORP\\ops");
    b.os = QStringLiteral("windows");
    b.arch = QStringLiteral("amd64");
    b.status = status;
    b.listenerId = listenerId;
    b.parentId = parentId;
    return b;
}

} // namespace

class TopologyViewTest : public QObject {
    Q_OBJECT

private:
    std::unique_ptr<QTemporaryDir> m_settingsDir;

private slots:
    void initTestCase() {
        QStandardPaths::setTestModeEnabled(true);
        m_settingsDir = std::make_unique<QTemporaryDir>(
            QCoreApplication::applicationDirPath() + QStringLiteral("/topo-settings-XXXXXX"));
        QVERIFY2(m_settingsDir->isValid(), qPrintable(m_settingsDir->errorString()));
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, m_settingsDir->path());
        if (auto* app = qobject_cast<QApplication*>(QCoreApplication::instance())) {
            zshell::theme::applyLightTheme(*app);
        }
    }

    void cleanupTestCase() {
        m_settingsDir.reset();
    }

    void syncCreatesNodesAndPivotEdges() {
        zshell::ui::TopologyView view;

        const QList<zshell::core::Listener> listeners = {
            makeListener(QStringLiteral("l1"), QStringLiteral("https-main")),
        };
        const QList<zshell::core::Beacon> beacons = {
            makeBeacon(QStringLiteral("a"), QStringLiteral("EDGE-01"), QStringLiteral("online"),
                       QStringLiteral("l1")),
            makeBeacon(QStringLiteral("b"), QStringLiteral("DC-01"), QStringLiteral("sleep"),
                       QStringLiteral("l1"), QStringLiteral("a")),
        };

        view.syncGraph(listeners, beacons);

        QCOMPARE(view.nodeCount(), 4);
        QCOMPARE(view.edgeCount(), 3);
        QVERIFY(view.hasEdge(QStringLiteral("teamserver"), QStringLiteral("listener:l1")));
        QVERIFY(view.hasEdge(QStringLiteral("listener:l1"), QStringLiteral("beacon:a")));
        QVERIFY(view.hasEdge(QStringLiteral("beacon:a"), QStringLiteral("beacon:b")));
        QCOMPARE(view.beaconStatusColor(QStringLiteral("a")), QColor(QStringLiteral("#047857")));
        QCOMPARE(view.beaconStatusColor(QStringLiteral("b")), QColor(QStringLiteral("#B45309")));

        // Unknown listener falls back to Teamserver -> Beacon, and stale nodes are pruned.
        const QList<zshell::core::Beacon> nextBeacons = {
            makeBeacon(QStringLiteral("c"), QStringLiteral("ORPHAN-01"), QStringLiteral("online"),
                       QStringLiteral("missing-listener")),
        };
        view.syncGraph(listeners, nextBeacons);
        QCOMPARE(view.nodeCount(), 3);
        QCOMPARE(view.edgeCount(), 2);
        QVERIFY(view.hasEdge(QStringLiteral("teamserver"), QStringLiteral("beacon:c")));
        QVERIFY(!view.hasEdge(QStringLiteral("beacon:a"), QStringLiteral("beacon:b")));
    }

    void statusUpdateMutatesInPlaceWithoutRecreatingNodes() {
        zshell::ui::TopologyView view;

        const QList<zshell::core::Listener> listeners = {
            makeListener(QStringLiteral("l1"), QStringLiteral("https-main")),
        };
        QList<zshell::core::Beacon> beacons = {
            makeBeacon(QStringLiteral("a"), QStringLiteral("EDGE-01"), QStringLiteral("online"),
                       QStringLiteral("l1")),
            makeBeacon(QStringLiteral("b"), QStringLiteral("DC-01"), QStringLiteral("sleep"),
                       QStringLiteral("l1"), QStringLiteral("a")),
        };

        view.syncGraph(listeners, beacons);
        QCOMPARE(view.beaconStatusColor(QStringLiteral("a")), QColor(QStringLiteral("#047857")));

        QGraphicsItem* itemBefore = view.nodeItem(QStringLiteral("beacon:a"));
        QVERIFY(itemBefore != nullptr);

        auto collectEdgeItems = [&]() -> QSet<QGraphicsPathItem*> {
            QSet<QGraphicsPathItem*> out;
            for (QGraphicsItem* item : view.scene()->items()) {
                if (auto* pathItem = dynamic_cast<QGraphicsPathItem*>(item)) {
                    out.insert(pathItem);
                }
            }
            return out;
        };
        const QSet<QGraphicsPathItem*> edgesBefore = collectEdgeItems();
        QCOMPARE(edgesBefore.size(), 3);

        auto findEdgeEndTo = [&](const QPointF& targetCenter) -> QPointF {
            for (QGraphicsItem* item : view.scene()->items()) {
                if (auto* pathItem = dynamic_cast<QGraphicsPathItem*>(item)) {
                    const QPainterPath p = pathItem->path();
                    if (p.elementCount() >= 2) {
                        const QPointF endPt(p.elementAt(1).x, p.elementAt(1).y);
                        if (QLineF(endPt, targetCenter).length() < 120.0) {
                            return endPt;
                        }
                    }
                }
            }
            return {};
        };
        const QPointF edgeEndBefore = findEdgeEndTo(itemBefore->pos());
        QVERIFY(!edgeEndBefore.isNull());

        const QPointF draggedPos(320.0, 260.0);
        itemBefore->setPos(draggedPos);

        const QPointF edgeEndAfter = findEdgeEndTo(draggedPos);
        QVERIFY(!edgeEndAfter.isNull());
        QVERIFY(edgeEndAfter != edgeEndBefore);

        // Mutate status of beacon "a" from online -> offline.
        beacons[0].status = QStringLiteral("offline");
        view.syncGraph(listeners, beacons);

        QCOMPARE(view.nodeCount(), 4);
        QCOMPARE(view.beaconStatusColor(QStringLiteral("a")), QColor(QStringLiteral("#B91C1C")));

        QGraphicsItem* itemAfter = view.nodeItem(QStringLiteral("beacon:a"));
        QCOMPARE(itemAfter, itemBefore);
        QCOMPARE(itemAfter->pos(), draggedPos);
        // Unchanged topology must preserve existing edge items in place instead
        // of tearing down and re-allocating every edge on heartbeat updates.
        QCOMPARE(collectEdgeItems(), edgesBefore);

        // Reset layout restores automatic tree coordinates.
        view.resetLayout();
        QVERIFY(itemAfter->pos() != draggedPos);
    }

    void zoomClampsWithinBoundsAndToolbarButtonsExist() {
        zshell::ui::TopologyView view;
        auto* fitBtn = view.findChild<QToolButton*>(QStringLiteral("topoFitBtn"));
        auto* zoomInBtn = view.findChild<QToolButton*>(QStringLiteral("topoZoomInBtn"));
        auto* zoomOutBtn = view.findChild<QToolButton*>(QStringLiteral("topoZoomOutBtn"));
        auto* resetBtn = view.findChild<QToolButton*>(QStringLiteral("topoResetLayoutBtn"));
        QVERIFY(fitBtn && zoomInBtn && zoomOutBtn && resetBtn);

        for (int i = 0; i < 20; ++i) {
            zoomInBtn->click();
        }
        QVERIFY(view.zoomFactor() <= 2.5 + 1e-6);

        for (int i = 0; i < 40; ++i) {
            zoomOutBtn->click();
        }
        QVERIFY(view.zoomFactor() >= 0.25 - 1e-6);

        // Verify wheel zoom also respects [0.25, 2.5] bounds.
        view.setZoomFactor(1.0);
        QWheelEvent wheelUp(QPointF(50, 50), QPointF(50, 50), QPoint(0, 0), QPoint(0, 120),
                            Qt::NoButton, Qt::NoModifier, Qt::NoScrollPhase, false);
        QCoreApplication::sendEvent(view.graphicsView()->viewport(), &wheelUp);
        QVERIFY(view.zoomFactor() > 1.0);
        QVERIFY(view.zoomFactor() <= 2.5 + 1e-6);
    }

    void doubleClickEmitsOpenWorkspaceAndMainWindowWiresTopology() {
        zshell::core::AppState state;
        DummyTransport transport;
        zshell::ui::MainWindow win(&state, &transport);

        auto* topo = win.findChild<zshell::ui::TopologyView*>();
        QVERIFY(topo != nullptr);

        state.setListeners({
            makeListener(QStringLiteral("l1"), QStringLiteral("https-main")),
        });
        state.setBeacons({
            makeBeacon(QStringLiteral("b1"), QStringLiteral("APP-01"), QStringLiteral("online"),
                       QStringLiteral("l1")),
        });

        QCOMPARE(topo->nodeCount(), 3);
        QCOMPARE(topo->edgeCount(), 2);

        win.switchDomain(zshell::ui::WorkDomain::Sessions);
        auto* topoToggle = win.sessionsView()->findChild<QToolButton*>(QStringLiteral("viewToggleTopology"));
        QVERIFY(topoToggle != nullptr);
        topoToggle->click();
        win.show();
        QVERIFY(QTest::qWaitForWindowExposed(&win));

        QGraphicsItem* node = topo->nodeItem(QStringLiteral("beacon:b1"));
        QVERIFY(node != nullptr);
        topo->fitView();

        QSignalSpy openSpy(topo, &zshell::ui::TopologyView::openWorkspaceRequested);
        const QPoint viewportPt = topo->graphicsView()->mapFromScene(node->scenePos());
        QTest::mouseDClick(topo->graphicsView()->viewport(), Qt::LeftButton, Qt::NoModifier, viewportPt);

        QCOMPARE(openSpy.count(), 1);
        QCOMPARE(openSpy.at(0).at(0).toString(), QStringLiteral("terminal"));
        QCOMPARE(openSpy.at(0).at(1).value<zshell::core::Beacon>().id, QStringLiteral("b1"));
        QVERIFY(win.hasWorkspaceWindow(QStringLiteral("terminal:b1")));
    }
};

QTEST_MAIN(TopologyViewTest)
#include "test_topology_view.moc"
