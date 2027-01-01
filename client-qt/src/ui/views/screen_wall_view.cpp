#include "ui/views/screen_wall_view.h"

#include "core/app_state.h"
#include "net/transport_iface.h"
#include "ui/theme/page_header.h"
#include "ui/theme/style_property.h"
#include "ui/theme/theme_tokens.h"

#include <QFrame>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QPixmap>
#include <QPointer>
#include <QPushButton>
#include <QResizeEvent>
#include <QScrollArea>
#include <QSet>
#include <QShowEvent>
#include <QStyle>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>
#include <algorithm>

namespace zshell::ui {
namespace {

QJsonObject unwrapWallData(const QByteArray& body, bool* ok = nullptr) {
    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
    if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
        if (ok) *ok = false;
        return {};
    }
    if (ok) *ok = true;
    const QJsonObject root = doc.object();
    const QJsonValue data = root.value(QStringLiteral("data"));
    return data.isObject() ? data.toObject() : root;
}

QByteArray decodeWallImage(const QString& rawValue) {
    QString raw = rawValue.trimmed();
    if (raw.isEmpty()) return {};
    const qsizetype marker = raw.indexOf(QStringLiteral("base64,"));
    if (marker >= 0) raw = raw.mid(marker + 7);
    return QByteArray::fromBase64(raw.toLatin1());
}

constexpr int kThumbWidth = 236;
constexpr int kThumbHeight = 132;
constexpr int kTileCardWidth = kThumbWidth + 22;
constexpr int kWallGridSpacing = 12;
constexpr int kDefaultWallColumns = 3;
// Server maximum for GET /api/screens/latest?limit= — ask for as many beacons
// as the endpoint will give in one read; anything beyond it falls back to the
// per-beacon request.
constexpr int kWallAggregateLimit = 64;

} // namespace

ScreenWallView::ScreenWallView(core::AppState* state,
                               net::TransportIface* api,
                               QWidget* parent)
    : QWidget(parent),
      m_state(state),
      m_api(api) {
    setProperty("surface", QStringLiteral("canvas"));
    setupUi();

    if (m_state) {
        connect(m_state, &core::AppState::screenFrameReceived,
                this, &ScreenWallView::onScreenFrame);
        connect(m_state, &core::AppState::beaconsReset, this, &ScreenWallView::onBeaconsReset);
        connect(m_state, &core::AppState::beaconUpserted, this, &ScreenWallView::onBeaconUpserted);
        connect(m_state, &core::AppState::beaconRemoved, this, &ScreenWallView::onBeaconRemoved);
    }
    reconcileTiles();
}

ScreenWallView::~ScreenWallView() = default;

void ScreenWallView::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(16, 14, 16, 14);
    root->setSpacing(10);

    m_header = new PageHeader(tr("POST-EXPLOIT"), tr("屏幕墙"),
                              tr("按 Beacon 平铺最新截屏缩略图；来自 WebSocket 实时广播与按需拉取。"), this);
    auto* refreshBtn = new QPushButton(tr("刷新全部"), this);
    refreshBtn->setObjectName(QStringLiteral("screenWallRefreshBtn"));
    refreshBtn->setFixedHeight(28);
    connect(refreshBtn, &QPushButton::clicked, this, &ScreenWallView::refreshAll);
    m_header->addAction(refreshBtn);
    root->addWidget(m_header);

    m_errorBanner = new QFrame(this);
    m_errorBanner->setObjectName(QStringLiteral("screenWallErrorBanner"));
    m_errorBanner->setProperty("role", QStringLiteral("errorBanner"));
    auto* errLayout = new QHBoxLayout(m_errorBanner);
    errLayout->setContentsMargins(12, 8, 10, 8);
    errLayout->setSpacing(8);
    m_errorLabel = new QLabel(m_errorBanner);
    m_errorLabel->setProperty("role", QStringLiteral("error"));
    m_errorLabel->setWordWrap(true);
    errLayout->addWidget(m_errorLabel, 1);
    auto* errClose = new QToolButton(m_errorBanner);
    errClose->setText(tr("关闭"));
    errClose->setProperty("role", QStringLiteral("errorLink"));
    connect(errClose, &QToolButton::clicked, this, &ScreenWallView::clearErrorBanner);
    errLayout->addWidget(errClose);
    m_errorBanner->hide();
    root->addWidget(m_errorBanner);

    m_statusLabel = new QLabel(this);
    m_statusLabel->setObjectName(QStringLiteral("screenWallStatus"));
    m_statusLabel->setProperty("role", QStringLiteral("secondary"));
    m_statusLabel->setWordWrap(true);
    root->addWidget(m_statusLabel);

    m_scroll = new QScrollArea(this);
    m_scroll->setObjectName(QStringLiteral("screenWallScroll"));
    m_scroll->setWidgetResizable(true);
    m_scroll->setFrameShape(QFrame::NoFrame);
    auto* host = new QWidget(m_scroll);
    host->setObjectName(QStringLiteral("screenWallGrid"));
    host->setProperty("surface", QStringLiteral("canvas"));
    m_grid = new QGridLayout(host);
    m_grid->setContentsMargins(0, 0, 4, 4);
    m_grid->setHorizontalSpacing(kWallGridSpacing);
    m_grid->setVerticalSpacing(kWallGridSpacing);
    m_grid->setAlignment(Qt::AlignTop | Qt::AlignLeft);
    m_scroll->setWidget(host);
    root->addWidget(m_scroll, 1);

    m_emptyHint = new QLabel(tr("暂无 Beacon。Beacon 上线后这里会自动出现缩略图卡片。"), this);
    m_emptyHint->setObjectName(QStringLiteral("screenWallEmptyHint"));
    m_emptyHint->setProperty("role", QStringLiteral("muted"));
    m_emptyHint->setAlignment(Qt::AlignCenter);
    m_emptyHint->setMinimumHeight(120);
    m_emptyHint->setVisible(true);
    m_grid->addWidget(m_emptyHint, 0, 0);
}

int ScreenWallView::effectiveColumns() const {
    const int avail = (m_scroll && m_scroll->viewport() && m_scroll->viewport()->width() > 100)
                          ? m_scroll->viewport()->width()
                          : (width() > 100 ? width() - 36 : 0);
    if (avail <= 0) {
        return kDefaultWallColumns;
    }
    return std::max(1, (avail + kWallGridSpacing) / (kTileCardWidth + kWallGridSpacing));
}

void ScreenWallView::reflowGrid() {
    if (!m_grid) return;
    const int cols = effectiveColumns();
    m_columns = cols;
    for (int i = m_grid->count() - 1; i >= 0; --i) {
        QLayoutItem* item = m_grid->takeAt(i);
        if (item) delete item;
    }
    if (m_emptyHint) {
        m_emptyHint->setVisible(m_tiles.isEmpty());
        if (m_tiles.isEmpty()) {
            m_grid->addWidget(m_emptyHint, 0, 0, 1, cols);
        }
    }
    for (int i = 0; i < m_tiles.size(); ++i) {
        Tile& t = m_tiles[i];
        QWidget* card = t.image ? t.image->parentWidget() : nullptr;
        if (!card) continue;
        m_grid->addWidget(card, i / cols, i % cols);
    }
}

void ScreenWallView::resizeEvent(QResizeEvent* event) {
    QWidget::resizeEvent(event);
    const int cols = effectiveColumns();
    if (cols != m_columns) {
        reflowGrid();
    }
}

void ScreenWallView::showEvent(QShowEvent* event) {
    QWidget::showEvent(event);
    const int cols = effectiveColumns();
    if (cols != m_columns) {
        reflowGrid();
    }
}

QString ScreenWallView::agentPath(const QString& beaconId, const QString& suffix) {
    return QStringLiteral("/agents/%1%2").arg(QString::fromLatin1(QUrl::toPercentEncoding(beaconId)), suffix);
}

QString ScreenWallView::statusText() const {
    return m_statusLabel ? m_statusLabel->text() : QString();
}

void ScreenWallView::setStatus(const QString& text) {
    if (m_statusLabel) m_statusLabel->setText(text);
}

bool ScreenWallView::hasThumbnail(const QString& beaconId) const {
    return m_pix.contains(beaconId) && !m_pix.value(beaconId).isNull();
}

QPixmap ScreenWallView::thumbnail(const QString& beaconId) const {
    return m_pix.value(beaconId);
}

void ScreenWallView::showErrorBanner(const QString& message) {
    if (m_errorLabel) m_errorLabel->setText(message);
    if (m_errorBanner) m_errorBanner->show();
}

void ScreenWallView::clearErrorBanner() {
    if (m_errorBanner) m_errorBanner->hide();
    if (m_errorLabel) m_errorLabel->clear();
}

void ScreenWallView::refreshAll() {
    clearErrorBanner();
    reconcileTiles();
    requestAggregate(true);
}

void ScreenWallView::refreshMissing() {
    if (!m_api || !m_state) return;
    bool hasUnprobed = false;
    for (const Tile& t : m_tiles) {
        if (!hasThumbnail(t.beaconId) && !m_failed.value(t.beaconId, false) && !t.loading) {
            hasUnprobed = true;
            break;
        }
    }
    if (!hasUnprobed) return;
    requestAggregate(false);
}

// requestAggregate reads the screen wall in one request. Entries in the
// response that decode to an image fill their tile; an explicit "no image"
// entry shows the placeholder without a second request; any beacon the
// aggregate did not cover (server truncated at its limit, older server, or an
// error status) falls back to the existing per-beacon GET. An aggregate
// failure alone never shows the error banner: the per-tile fallback reports
// real failures the way it always did.
void ScreenWallView::requestAggregate(bool forceAll) {
    if (!m_api) {
        refreshPerBeaconFallback(forceAll);
        return;
    }
    if (m_aggregateInFlight) {
        if (forceAll) {
            m_aggregatePendingForce = true;
        }
        return;
    }
    m_aggregateInFlight = true;
    const quint64 gen = m_wallGen;
    const QString path = QStringLiteral("/api/screens/latest?limit=%1").arg(kWallAggregateLimit);
    QPointer<ScreenWallView> self(this);
    m_api->get(path, [self, forceAll, gen](const QByteArray& body, int status, const QString& err) {
        if (!self || self->m_wallGen != gen) return;
        self->m_aggregateInFlight = false;
        const bool pendingForce = self->m_aggregatePendingForce;
        self->m_aggregatePendingForce = false;
        QJsonArray screens;
        bool parsed = false;
        if (status >= 200 && status < 300 && err.isEmpty()) {
            bool ok = false;
            const QJsonObject obj = unwrapWallData(body, &ok);
            if (ok) {
                const QJsonValue value = obj.value(QStringLiteral("screens"));
                if (value.isArray()) {
                    screens = value.toArray();
                    parsed = true;
                }
            }
        }
        if (!parsed) {
            self->refreshPerBeaconFallback(forceAll || pendingForce);
            return;
        }
        QSet<QString> covered;
        for (const QJsonValue& value : screens) {
            if (!value.isObject()) continue;
            const QJsonObject entry = value.toObject();
            QString beaconId = entry.value(QStringLiteral("agent_id")).toString();
            if (beaconId.isEmpty()) beaconId = entry.value(QStringLiteral("id")).toString();
            if (beaconId.isEmpty()) continue;
            if (!self->m_tileIndex.contains(beaconId)) continue;
            covered.insert(beaconId);
            const QString rawImage = entry.value(QStringLiteral("image")).toString();
            const QByteArray decoded = decodeWallImage(rawImage);
            QPixmap pix;
            if (!decoded.isEmpty() && pix.loadFromData(decoded)) {
                self->onThumbnail(beaconId, pix);
            } else if (rawImage.isEmpty() || entry.value(QStringLiteral("has_image")).toBool(false) == false) {
                self->markTileFailed(beaconId, tr("暂无截屏"));
            } else {
                self->markTileFailed(beaconId, tr("图像无法解码"));
            }
        }
        // Any beacon the aggregate response did not include gets the old
        // per-beacon request so the wall never stays blank because of a
        // truncation or an older server.
        for (const Tile& t : self->m_tiles) {
            if (!covered.contains(t.beaconId)) self->requestThumbnail(t.beaconId);
        }
        if (pendingForce) {
            self->requestAggregate(true);
        }
    });
}

void ScreenWallView::refreshPerBeaconFallback(bool forceAll) {
    if (!m_api || !m_state) return;
    for (const Tile& t : m_tiles) {
        if (forceAll || !hasThumbnail(t.beaconId)) requestThumbnail(t.beaconId);
    }
}

void ScreenWallView::rebuildTileIndex() {
    m_tileIndex.clear();
    m_tileIndex.reserve(m_tiles.size());
    for (qsizetype i = 0; i < m_tiles.size(); ++i) {
        m_tileIndex.insert(m_tiles.at(i).beaconId, i);
    }
}

void ScreenWallView::reconcileTiles() {
    if (!m_grid || !m_state) return;
    const QList<core::Beacon>& beacons = m_state->beacons();
    QStringList want;
    want.reserve(beacons.size());
    QSet<QString> wantSet;
    wantSet.reserve(beacons.size());
    for (const core::Beacon& b : beacons) {
        if (!b.id.isEmpty() && !wantSet.contains(b.id)) {
            want.append(b.id);
            wantSet.insert(b.id);
        }
    }
    // Drop tiles whose beacon disappeared.
    bool removedAny = false;
    for (qsizetype i = m_tiles.size() - 1; i >= 0; --i) {
        if (!wantSet.contains(m_tiles.at(i).beaconId)) {
            const QString gone = m_tiles.at(i).beaconId;
            if (m_tiles.at(i).image && m_tiles.at(i).image->parentWidget()) {
                QWidget* card = m_tiles.at(i).image->parentWidget();
                m_grid->removeWidget(card);
                card->hide();
                card->deleteLater();
            }
            m_pix.remove(gone);
            m_errorText.remove(gone);
            m_failed.remove(gone);
            m_tiles.removeAt(i);
            removedAny = true;
        }
    }
    if (removedAny) {
        rebuildTileIndex();
    }
    // Add tiles for new beacons, or refresh caption/meta on existing tiles.
    for (const core::Beacon& b : beacons) {
        if (b.id.isEmpty()) continue;
        const QString captionText = b.hostname.isEmpty() ? b.id : b.hostname;
        const QString metaText = QStringLiteral("%1 · %2").arg(
            b.os.isEmpty() ? QStringLiteral("?") : b.os,
            b.status.isEmpty() ? QStringLiteral("?") : b.status);
        const auto existing = m_tileIndex.constFind(b.id);
        if (existing != m_tileIndex.cend()) {
            Tile& t = m_tiles[existing.value()];
            if (t.caption && t.caption->text() != captionText) {
                t.caption->setText(captionText);
            }
            if (t.meta && t.meta->text() != metaText) {
                t.meta->setText(metaText);
            }
            continue;
        }
        {
            auto* card = new QFrame();
            card->setObjectName(QStringLiteral("screenWallTile_%1").arg(b.id));
            card->setProperty("panel", QStringLiteral("surface"));
            card->setFixedWidth(kTileCardWidth);
            auto* layout = new QVBoxLayout(card);
            layout->setContentsMargins(10, 10, 10, 10);
            layout->setSpacing(6);
            auto* head = new QHBoxLayout();
            head->setContentsMargins(0, 0, 0, 0);
            head->setSpacing(6);
            Tile t;
            t.beaconId = b.id;
            t.caption = new QLabel(card);
            t.caption->setObjectName(QStringLiteral("screenWallTileCaption_%1").arg(b.id));
            t.caption->setProperty("role", QStringLiteral("sectionTitle"));
            t.caption->setText(captionText);
            t.caption->setToolTip(b.id);
            head->addWidget(t.caption, 1);
            t.refresh = new QToolButton(card);
            t.refresh->setObjectName(QStringLiteral("screenWallTileRefresh_%1").arg(b.id));
            t.refresh->setText(tr("刷新"));
            t.refresh->setProperty("chip", true);
            t.refresh->setFixedHeight(24);
            const QString id = b.id;
            connect(t.refresh, &QToolButton::clicked, this, [this, id]() { requestThumbnail(id); });
            head->addWidget(t.refresh);
            layout->addLayout(head);
            t.image = new QLabel(card);
            t.image->setObjectName(QStringLiteral("screenWallTileImage_%1").arg(b.id));
            t.image->setFixedSize(kThumbWidth, kThumbHeight);
            t.image->setAlignment(Qt::AlignCenter);
            t.image->setProperty("role", QStringLiteral("thumbSurface"));
            t.image->setText(tr("无画面"));
            layout->addWidget(t.image);
            t.meta = new QLabel(card);
            t.meta->setObjectName(QStringLiteral("screenWallTileMeta_%1").arg(b.id));
            t.meta->setProperty("role", QStringLiteral("secondary"));
            t.meta->setText(metaText);
            layout->addWidget(t.meta);
            t.state = new QLabel(card);
            t.state->setObjectName(QStringLiteral("screenWallTileState_%1").arg(b.id));
            t.state->setProperty("role", QStringLiteral("muted"));
            layout->addWidget(t.state);
            m_tileIndex.insert(t.beaconId, m_tiles.size());
            m_tiles.append(t);
        }
    }
    const bool orderChanged = (m_order != want) || (m_grid->count() == 0);
    m_order = want;
    if (orderChanged) {
        // Keep m_tiles ordered strictly alongside m_order.
        QList<Tile> orderedTiles;
        orderedTiles.reserve(want.size());
        for (const QString& id : want) {
            const auto it = m_tileIndex.constFind(id);
            if (it != m_tileIndex.cend()) {
                orderedTiles.append(m_tiles.at(it.value()));
            }
        }
        m_tiles = std::move(orderedTiles);
        rebuildTileIndex();
        reflowGrid();
        for (Tile& t : m_tiles) {
            updateTile(t);
        }
    }
    setStatus(want.isEmpty() ? tr("屏幕墙为空")
                             : tr("%1 个 Beacon · %2 个已有缩略图").arg(want.size()).arg(m_pix.size()));
}

void ScreenWallView::updateTile(Tile& tile) {
    if (!tile.image || !tile.state) return;
    if (hasThumbnail(tile.beaconId)) {
        tile.image->setPixmap(m_pix.value(tile.beaconId));
        tile.state->setText(tr("已更新"));
        theme::setStyleProperty(tile.state, "role", QStringLiteral("success"));
    } else if (m_failed.value(tile.beaconId, false)) {
        tile.image->setText(tr("暂无截屏"));
        tile.state->setText(m_errorText.value(tile.beaconId));
        theme::setStyleProperty(tile.state, "role", QStringLiteral("muted"));
    } else if (tile.loading) {
        tile.image->setText(tr("加载中..."));
        tile.state->setText(tr("正在请求截屏"));
        theme::setStyleProperty(tile.state, "role", QStringLiteral("muted"));
    } else {
        tile.image->setText(tr("无画面"));
        tile.state->setText(tr("尚未拉取"));
        theme::setStyleProperty(tile.state, "role", QStringLiteral("muted"));
    }
}

void ScreenWallView::requestThumbnail(const QString& beaconId) {
    if (!m_api || beaconId.isEmpty()) return;
    const auto it = m_tileIndex.constFind(beaconId);
    if (it == m_tileIndex.cend()) return;
    Tile& tile = m_tiles[it.value()];
    if (tile.loading) return;
    tile.loading = true;
    updateTile(tile);
    const quint64 gen = m_wallGen;
    QPointer<ScreenWallView> self(this);
    m_api->get(agentPath(beaconId, QStringLiteral("/screenshot?format=json")),
               [self, beaconId, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_wallGen != gen) return;
                   const auto fit = self->m_tileIndex.constFind(beaconId);
                   if (fit != self->m_tileIndex.cend()) {
                       self->m_tiles[fit.value()].loading = false;
                   }
                   if (status == 404) {
                       // No screenshot captured yet: not an error for the wall.
                       self->markTileFailed(beaconId, tr("暂无截屏"));
                       return;
                   }
                   if (status < 200 || status >= 300 || !err.isEmpty()) {
                       const QString detail = err.isEmpty() ? QStringLiteral("HTTP %1").arg(status) : err;
                       self->markTileFailed(beaconId, tr("获取失败：%1").arg(detail));
                       return;
                   }
                   bool ok = false;
                   const QJsonObject obj = unwrapWallData(body, &ok);
                   if (!ok) {
                       self->markTileFailed(beaconId, tr("解析截屏响应失败"));
                       return;
                   }
                   QByteArray decoded = decodeWallImage(obj.value(QStringLiteral("image")).toString());
                   if (decoded.isEmpty()) decoded = decodeWallImage(obj.value(QStringLiteral("data")).toString());
                   QPixmap pix;
                   if (!pix.loadFromData(decoded)) {
                       self->markTileFailed(beaconId, tr("图像无法解码"));
                       return;
                   }
                   self->onThumbnail(beaconId, pix);
               });
}

void ScreenWallView::onThumbnail(const QString& beaconId, const QPixmap& pixmap) {
    if (pixmap.isNull()) return;
    const auto it = m_tileIndex.constFind(beaconId);
    if (it == m_tileIndex.cend()) return;
    // Scale once on arrival instead of re-running SmoothTransformation on every updateTile().
    const QPixmap scaled = (pixmap.width() > kThumbWidth || pixmap.height() > kThumbHeight)
        ? pixmap.scaled(kThumbWidth, kThumbHeight, Qt::KeepAspectRatio, Qt::SmoothTransformation)
        : pixmap;
    m_pix.insert(beaconId, scaled);
    m_failed.remove(beaconId);
    m_errorText.remove(beaconId);
    updateTile(m_tiles[it.value()]);
    setStatus(tr("%1 个 Beacon · %2 个已有缩略图").arg(m_tiles.size()).arg(m_pix.size()));
}

void ScreenWallView::markTileFailed(const QString& beaconId, const QString& error) {
    const auto it = m_tileIndex.constFind(beaconId);
    if (it == m_tileIndex.cend()) return;
    m_failed.insert(beaconId, true);
    m_errorText.insert(beaconId, error);
    Tile& t = m_tiles[it.value()];
    t.loading = false;
    if (!hasThumbnail(beaconId)) updateTile(t);
}

void ScreenWallView::onScreenFrame(const QString& beaconId, const QByteArray& imageBytes, const QString& rect) {
    Q_UNUSED(rect);
    if (beaconId.isEmpty() || imageBytes.isEmpty()) return;
    if (!m_state || m_state->beaconById(beaconId) == std::nullopt) return;
    QPixmap pix;
    if (!pix.loadFromData(imageBytes)) return;
    onThumbnail(beaconId, pix);
}

void ScreenWallView::resetForServerSwitch() {
    ++m_wallGen;
    m_aggregateInFlight = false;
    m_aggregatePendingForce = false;
    m_pix.clear();
    m_failed.clear();
    m_errorText.clear();
    for (Tile& t : m_tiles) {
        t.loading = false;
        updateTile(t);
    }
    clearErrorBanner();
    reconcileTiles();
}

void ScreenWallView::onBeaconsReset() {
    ++m_wallGen;
    m_aggregateInFlight = false;
    m_aggregatePendingForce = false;
    m_failed.clear();
    m_errorText.clear();
    for (Tile& t : m_tiles) {
        if (t.loading) {
            t.loading = false;
            updateTile(t);
        }
    }
    reconcileTiles();
    refreshMissing();
}

void ScreenWallView::onBeaconUpserted(const core::Beacon& beacon) {
    Q_UNUSED(beacon);
    reconcileTiles();
    refreshMissing();
}

void ScreenWallView::onBeaconRemoved(const QString& beaconId) {
    Q_UNUSED(beaconId);
    reconcileTiles();
}

} // namespace zshell::ui
