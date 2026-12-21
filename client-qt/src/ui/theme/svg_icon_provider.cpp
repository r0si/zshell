#include "ui/theme/svg_icon_provider.h"

#include <QByteArray>
#include <QCache>
#include <QCoreApplication>
#include <QFile>
#include <QPainter>
#include <QPixmap>
#include <QSvgRenderer>

static void ensureIconResources() {
    Q_INIT_RESOURCE(resources);
}

namespace zshell::theme {
namespace {

constexpr int kMaxCachedIcons = 512;

QCache<QString, QIcon>* svgIconCache = nullptr;

void releaseSvgIconCache() {
    delete svgIconCache;
    svgIconCache = nullptr;
}

QString cacheKeyFor(const QString& canonicalName, const QColor& color, int sizePx) {
    const QString tint = color.isValid() ? color.name(QColor::HexArgb) : QStringLiteral("untinted");
    return QStringLiteral("%1|%2|%3").arg(canonicalName, tint).arg(sizePx);
}

}  // namespace

// svgIcon is called from item-model data() paths (for example the file tree
// decoration role), so a repaint must not re-read the .qrc file and re-parse
// the SVG every time. Rendered icons are immutable and implicitly shared, so
// caching QIcon values keyed by canonical name, ARGB tint and pixel size is
// safe and makes repeated lookups constant-time. Must be used from the GUI
// thread, like every other QIcon/QPixmap producer.
QIcon svgIcon(const QString& name, const QColor& color, int sizePx) {
    if (name.isEmpty() || sizePx <= 0) {
        return {};
    }

    QString canonicalName = name.trimmed();
    if (!canonicalName.endsWith(QStringLiteral(".svg"), Qt::CaseInsensitive)) {
        canonicalName += QStringLiteral(".svg");
    }

    if (!svgIconCache) {
        svgIconCache = new QCache<QString, QIcon>(kMaxCachedIcons);
        // QIcon owns pixmaps, which must not outlive QGuiApplication. Release
        // the cache when the application posts its cleanup routines instead of
        // relying on a static destructor that runs after main() returns.
        qAddPostRoutine(&releaseSvgIconCache);
    }
    const QString cacheKey = cacheKeyFor(canonicalName, color, sizePx);
    if (const QIcon* cached = svgIconCache->object(cacheKey)) {
        return *cached;
    }

    ensureIconResources();

    const QString resourcePath = QStringLiteral(":/icons/%1").arg(canonicalName);

    QFile file(resourcePath);
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }

    QByteArray svgBytes = file.readAll();
    if (svgBytes.isEmpty()) {
        return {};
    }

    // QtSvg does not resolve CSS `currentColor`; normalize to black before rendering and tinting.
    svgBytes.replace("currentColor", "#000000");

    QSvgRenderer renderer(svgBytes);
    if (!renderer.isValid()) {
        return {};
    }

    QIcon icon;
    for (const qreal dpr : {1.0, 2.0}) {
        const int pixelSize = qRound(sizePx * dpr);
        QPixmap pm(pixelSize, pixelSize);
        pm.setDevicePixelRatio(dpr);
        pm.fill(Qt::transparent);

        QPainter painter(&pm);
        painter.setRenderHint(QPainter::Antialiasing, true);
        renderer.render(&painter, QRectF(0.0, 0.0, sizePx, sizePx));

        if (color.isValid()) {
            painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
            painter.fillRect(QRectF(0.0, 0.0, sizePx, sizePx), color);
        }
        painter.end();

        icon.addPixmap(pm);
    }

    svgIconCache->insert(cacheKey, new QIcon(icon));
    return icon;
}

}  // namespace zshell::theme
