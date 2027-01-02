#include <QtTest/QtTest>

#include <QApplication>
#include <QImage>
#include <QLabel>
#include <QPainter>
#include <QPalette>
#include <QPixmap>
#include <QStandardItem>
#include <QStandardItemModel>
#include <QStyle>
#include <QStyleOptionViewItem>

#include "ui/theme/light_palette.h"
#include "ui/theme/pill_delegate.h"
#include "ui/theme/style_property.h"
#include "ui/theme/svg_icon_provider.h"
#include "ui/theme/theme_tokens.h"

class ThemeTest : public QObject {
    Q_OBJECT

private slots:
    void buildLightPaletteMatchesSpec() {
        const QPalette pal = zshell::theme::buildLightPalette();
        QCOMPARE(pal.color(QPalette::Window), QColor(QStringLiteral("#F7F8FA")));
        QCOMPARE(pal.color(QPalette::Base), QColor(QStringLiteral("#FFFFFF")));
        QCOMPARE(pal.color(QPalette::WindowText), QColor(QStringLiteral("#111827")));
        QCOMPARE(pal.color(QPalette::Highlight), QColor(QStringLiteral("#2563EB")));
    }

    void svgIconsLoadAndRender() {
        const QStringList iconNames = {
            QStringLiteral("overview"),
            QStringLiteral("sessions"),
            QStringLiteral("infra"),
            QStringLiteral("ops"),
            QStringLiteral("events"),
            QStringLiteral("ai"),
            QStringLiteral("settings"),
            QStringLiteral("terminal"),
            QStringLiteral("folder"),
            QStringLiteral("screen"),
            QStringLiteral("topology"),
            QStringLiteral("search"),
            QStringLiteral("lock"),
            QStringLiteral("plus"),
            QStringLiteral("trash"),
            QStringLiteral("refresh"),
            QStringLiteral("panel-collapse"),
            QStringLiteral("panel-expand"),
            QStringLiteral("check"),
            QStringLiteral("chevron-down"),
            QStringLiteral("chevron-up"),
        };

        const QColor tint(QStringLiteral("#111827"));
        for (const QString& name : iconNames) {
            const QIcon icon = zshell::theme::svgIcon(name, tint, 20);
            QVERIFY2(!icon.isNull(), qPrintable(QStringLiteral("Icon is null: ") + name));
            const QPixmap pm = icon.pixmap(20, 20);
            QVERIFY2(!pm.isNull(), qPrintable(QStringLiteral("Pixmap is null: ") + name));
            QCOMPARE(pm.deviceIndependentSize().toSize(), QSize(20, 20));
        }

        const QIcon missing = zshell::theme::svgIcon(QStringLiteral("does-not-exist"), tint, 18);
        QVERIFY(missing.isNull());
    }

    void svgIconCacheHitsAreStableAndKeyedByAppearance() {
        const QColor tint(QStringLiteral("#2563EB"));
        const QIcon first = zshell::theme::svgIcon(QStringLiteral("folder"), tint, 18);
        QVERIFY(!first.isNull());

        // A repeat lookup must hit the cache instead of re-parsing and
        // re-rendering the SVG. QIcon is implicitly shared, so the cache key
        // identifies the same rendered pixmaps.
        const QIcon second = zshell::theme::svgIcon(QStringLiteral("folder.svg"), tint, 18);
        QVERIFY(!second.isNull());
        QCOMPARE(second.cacheKey(), first.cacheKey());

        // Different tint, size or name must never alias a cached entry.
        const QIcon otherTint = zshell::theme::svgIcon(QStringLiteral("folder"), QColor(QStringLiteral("#B91C1C")), 18);
        const QIcon otherSize = zshell::theme::svgIcon(QStringLiteral("folder"), tint, 20);
        const QIcon otherName = zshell::theme::svgIcon(QStringLiteral("terminal"), tint, 18);
        QVERIFY(otherTint.cacheKey() != first.cacheKey());
        QVERIFY(otherSize.cacheKey() != first.cacheKey());
        QVERIFY(otherName.cacheKey() != first.cacheKey());
        QVERIFY(!otherTint.isNull());
        QVERIFY(!otherSize.isNull());
        QVERIFY(!otherName.isNull());

        // Invalid requests stay empty and never enter the cache.
        QVERIFY(zshell::theme::svgIcon(QString(), tint, 18).isNull());
        QVERIFY(zshell::theme::svgIcon(QStringLiteral("folder"), tint, 0).isNull());
    }

    void appliedQssDefinesSemanticComponentRoles() {
        auto* app = qobject_cast<QApplication*>(QCoreApplication::instance());
        QVERIFY(app != nullptr);
        zshell::theme::applyLightTheme(*app);
        const QString qss = app->styleSheet();
        QVERIFY(!qss.isEmpty());
        const QStringList requiredSelectors = {
            QStringLiteral("QLabel[role=\"riskPill\"][tone=\"low\"]"),
            QStringLiteral("QLabel[role=\"riskPill\"][tone=\"high\"]"),
            QStringLiteral("QFrame[role=\"approvalCard\"]"),
            QStringLiteral("QLabel[role=\"workspaceBadge\"]"),
            QStringLiteral("QLabel[role=\"connectIconTile\"]"),
            QStringLiteral("QLabel[role=\"thumbSurface\"]"),
            QStringLiteral("QLabel[role=\"statusDot\"][tone=\"online\"]"),
            QStringLiteral("QLabel[role=\"statusDot\"][tone=\"offline\"]"),
            QStringLiteral("QFrame[role=\"statusSeparator\"]"),
            QStringLiteral("QLabel[role=\"alertBanner\"]"),
            QStringLiteral("QPlainTextEdit[role=\"terminalOutput\"][tone=\"paper\"]"),
            QStringLiteral("QPlainTextEdit[role=\"terminalOutput\"][tone=\"slate\"]"),
        };
        for (const QString& selector : requiredSelectors) {
            QVERIFY2(qss.contains(selector), qPrintable(QStringLiteral("Missing QSS selector: ") + selector));
        }
    }

    void setStylePropertyRepolishesAndPreservesOtherProperties() {
        QLabel label(QStringLiteral("risk"));
        label.setProperty("role", QStringLiteral("riskPill"));
        label.setProperty("tone", QStringLiteral("low"));
        QVERIFY(label.property("role").toString() == QStringLiteral("riskPill"));

        // Setting the same value is a no-op; changing it updates the property
        // and leaves sibling dynamic properties intact.
        zshell::theme::setStyleProperty(&label, "tone", QStringLiteral("low"));
        QCOMPARE(label.property("tone").toString(), QStringLiteral("low"));
        zshell::theme::setStyleProperty(&label, "tone", QStringLiteral("high"));
        QCOMPARE(label.property("tone").toString(), QStringLiteral("high"));
        QCOMPARE(label.property("role").toString(), QStringLiteral("riskPill"));
        zshell::theme::setStyleProperty(nullptr, "tone", QStringLiteral("x"));
    }

    void pillStylesMatchSpec() {
        using zshell::theme::PillKind;
        using zshell::theme::PillStyle;
        using zshell::theme::pillStyle;

        const PillStyle online = pillStyle(PillKind::Online);
        QCOMPARE(online.bg, QColor(QStringLiteral("#ECFDF5")));
        QCOMPARE(online.fg, QColor(QStringLiteral("#047857")));

        const PillStyle offline = pillStyle(PillKind::Offline);
        QCOMPARE(offline.bg, QColor(QStringLiteral("#FEF2F2")));
        QCOMPARE(offline.fg, QColor(QStringLiteral("#B91C1C")));

        const PillStyle sleep = pillStyle(PillKind::Sleep);
        QCOMPARE(sleep.bg, QColor(QStringLiteral("#FFFBEB")));
        QCOMPARE(sleep.fg, QColor(QStringLiteral("#B45309")));

        const PillStyle elevated = pillStyle(PillKind::Elevated);
        QCOMPARE(elevated.bg, QColor(QStringLiteral("#EEF2FF")));
        QCOMPARE(elevated.fg, QColor(QStringLiteral("#4338CA")));

        const PillStyle neutral = pillStyle(PillKind::Neutral);
        QCOMPARE(neutral.bg, QColor(QStringLiteral("#F3F4F6")));
        QCOMPARE(neutral.fg, QColor(QStringLiteral("#374151")));
    }

    void applyLightThemeLoadsQssAndStyle() {
        auto* app = qobject_cast<QApplication*>(QCoreApplication::instance());
        QVERIFY(app != nullptr);

        zshell::theme::applyLightTheme(*app);
        QVERIFY(app->style() != nullptr);
        const QString appliedQss = app->styleSheet();
        QVERIFY(!appliedQss.trimmed().isEmpty());
        QCOMPARE(app->palette().color(QPalette::Window), QColor(QStringLiteral("#F7F8FA")));
        QCOMPARE(app->palette().color(QPalette::Highlight), QColor(QStringLiteral("#2563EB")));

        // Verify the underlying base style behind QStyleSheetStyle is Fusion.
        app->setStyleSheet(QString());
        QCOMPARE(qApp->style()->objectName().compare(QStringLiteral("fusion"), Qt::CaseInsensitive), 0);
        zshell::theme::applyLightTheme(*app);
        QCOMPARE(app->styleSheet(), appliedQss);
    }

    void pillDelegatePaintsNonTransparentPixels() {
        QStandardItemModel model(1, 1);
        auto* item = new QStandardItem(QStringLiteral("Online"));
        item->setData(QVariant::fromValue(zshell::theme::PillKind::Online), Qt::UserRole + 1);
        model.setItem(0, 0, item);

        zshell::theme::PillDelegate delegate;

        QImage canvas(140, 36, QImage::Format_ARGB32_Premultiplied);
        canvas.fill(Qt::transparent);

        QPainter painter(&canvas);
        QStyleOptionViewItem option;
        option.rect = QRect(0, 0, 140, 36);
        option.font = zshell::theme::Tokens::uiFont();
        option.palette = zshell::theme::buildLightPalette();

        delegate.paint(&painter, option, model.index(0, 0));
        painter.end();

        int nonTransparent = 0;
        for (int y = 0; y < canvas.height(); ++y) {
            for (int x = 0; x < canvas.width(); ++x) {
                if (qAlpha(canvas.pixel(x, y)) > 0) {
                    ++nonTransparent;
                }
            }
        }
        QVERIFY2(nonTransparent > 50, "Expected PillDelegate to paint visible pill pixels");
    }

    void disabledAndMutedLabelsRespectThemeColors() {
        auto* app = qobject_cast<QApplication*>(QCoreApplication::instance());
        QVERIFY(app != nullptr);
        zshell::theme::applyLightTheme(*app);

        QLabel disabledLabel(QStringLiteral("Disabled"));
        disabledLabel.setEnabled(false);
        disabledLabel.ensurePolished();
        QCOMPARE(disabledLabel.palette().color(QPalette::Disabled, QPalette::WindowText),
                 zshell::theme::Tokens::textMuted);

        QLabel secondaryLabel(QStringLiteral("Secondary"));
        secondaryLabel.setProperty("role", QStringLiteral("secondary"));
        secondaryLabel.ensurePolished();
        QCOMPARE(secondaryLabel.palette().color(QPalette::Active, QPalette::WindowText),
                 zshell::theme::Tokens::textSecondary);
    }

    void appliedQssCoversLayoutPolishSelectors() {
        auto* app = qobject_cast<QApplication*>(QCoreApplication::instance());
        QVERIFY(app != nullptr);
        zshell::theme::applyLightTheme(*app);
        const QString qss = app->styleSheet();
        const QStringList selectors = {
            QStringLiteral("QLabel[navSectionLabel=\"true\"]"),
            QStringLiteral("QFrame[panel=\"subtle\"]"),
            QStringLiteral("QFrame[panel=\"drawer\"]"),
            QStringLiteral("QFrame[role=\"continueBanner\"]"),
            QStringLiteral("QLabel[role=\"tokenPill\"]"),
            QStringLiteral("QPushButton[variant=\"chip\"]"),
            QStringLiteral("QDateEdit"),
            QStringLiteral("QTabWidget[compact=\"true\"] QTabBar::tab"),
            QStringLiteral("QSplitter::handle"),
        };
        for (const QString& sel : selectors) {
            QVERIFY2(qss.contains(sel), qPrintable(QStringLiteral("Missing QSS selector: ") + sel));
        }
    }
};

QTEST_MAIN(ThemeTest)
#include "test_theme.moc"
