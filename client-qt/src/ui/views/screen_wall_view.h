#pragma once

#include "core/models.h"

#include <QByteArray>
#include <QHash>
#include <QLabel>
#include <QList>
#include <QPixmap>
#include <QString>
#include <QStringList>
#include <QWidget>

class QFrame;
class QGridLayout;
class QPushButton;
class QResizeEvent;
class QScrollArea;
class QShowEvent;
class QTimer;
class QToolButton;

namespace zshell::core {
class AppState;
}

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

class PageHeader;

// ScreenWallView (P2 parity): tiles the latest screenshot of every beacon on
// the wall as thumbnail cards. Latest frames come from three sources:
//   * live WebSocket `screenshot` broadcasts forwarded by AppState's
//     screenFrameReceived signal (keyed by agent id),
//   * first-load / manual refresh via the aggregate read
//     GET /api/screens/latest?limit=64 (one request for the whole wall), and
//   * a per-tile refresh button using GET /agents/:id/screenshot?format=json.
// If the aggregate read is unavailable or incomplete, the view transparently
// falls back to the per-beacon request for any tile it did not cover.
// It only requests/reads screenshots; it never injects input.
class ScreenWallView : public QWidget {
    Q_OBJECT

public:
    explicit ScreenWallView(core::AppState* state,
                            net::TransportIface* api,
                            QWidget* parent = nullptr);
    ~ScreenWallView() override;

    // Number of beacon cards currently on the wall.
    int tileCount() const { return m_tiles.size(); }
    // True when the given beacon already has a decoded thumbnail.
    bool hasThumbnail(const QString& beaconId) const;
    // The decoded thumbnail for a beacon (empty QPixmap when none yet).
    QPixmap thumbnail(const QString& beaconId) const;
    // Beacon ids currently shown on the wall, in state order.
    QStringList wallBeaconIds() const { return m_order; }
    // Short status text of the last refresh (for tests / the header line).
    QString statusText() const;
    // Current responsive column count of the thumbnail grid.
    int columnCount() const { return m_columns; }
    void resetForServerSwitch();

public slots:
    // Rebuild the tile list from AppState's beacons and fetch a thumbnail for
    // every beacon that has none yet.
    void refreshAll();
    // Re-fetch only the beacons that do not have a frame yet.
    void refreshMissing();

private slots:
    void onScreenFrame(const QString& beaconId, const QByteArray& imageBytes, const QString& rect);
    void onBeaconsReset();
    void onBeaconUpserted(const zshell::core::Beacon& beacon);
    void onBeaconRemoved(const QString& beaconId);

protected:
    void resizeEvent(QResizeEvent* event) override;
    void showEvent(QShowEvent* event) override;

private:
    struct Tile {
        QString beaconId;
        QLabel* image = nullptr;
        QLabel* caption = nullptr;
        QLabel* meta = nullptr;
        QLabel* state = nullptr;
        QToolButton* refresh = nullptr;
        bool loading = false;
    };

    void setupUi();
    int effectiveColumns() const;
    void reflowGrid();
    void reconcileTiles();
    void rebuildTileIndex();
    void updateTile(Tile& tile);
    void onThumbnail(const QString& beaconId, const QPixmap& pixmap);
    void markTileFailed(const QString& beaconId, const QString& error);
    void setStatus(const QString& text);
    void showErrorBanner(const QString& message);
    void clearErrorBanner();
    void requestThumbnail(const QString& beaconId);
    // One aggregate first-load/refresh read (GET /api/screens/latest). forceAll
    // refreshes every tile through the aggregate; otherwise only tiles without
    // a frame are considered. Falls back to per-beacon reads on failure.
    void requestAggregate(bool forceAll);
    void refreshPerBeaconFallback(bool forceAll);
    static QString agentPath(const QString& beaconId, const QString& suffix);

    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    QScrollArea* m_scroll = nullptr;
    QGridLayout* m_grid = nullptr;
    QLabel* m_emptyHint = nullptr;
    QLabel* m_statusLabel = nullptr;
    QFrame* m_errorBanner = nullptr;
    QLabel* m_errorLabel = nullptr;
    PageHeader* m_header = nullptr;

    QList<Tile> m_tiles;
    QHash<QString, qsizetype> m_tileIndex;
    QStringList m_order;
    QHash<QString, QPixmap> m_pix;
    QHash<QString, QString> m_errorText;
    QHash<QString, bool> m_failed;
    bool m_aggregateInFlight = false;
    bool m_aggregatePendingForce = false;
    quint64 m_wallGen = 0;
    int m_columns = 3;
};

} // namespace zshell::ui
