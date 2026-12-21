#pragma once

#include <QStyle>
#include <QVariant>
#include <QWidget>

namespace zshell::theme {

// Sets a dynamic property that QSS selectors depend on and re-polishes the
// widget so a value change (for example a status tone) is painted at once.
// Qt only evaluates property selectors during polish, not on property writes.
inline void setStyleProperty(QWidget* widget, const char* name, const QVariant& value) {
    if (!widget) {
        return;
    }
    if (widget->property(name) == value) {
        return;
    }
    widget->setProperty(name, value);
    if (QStyle* style = widget->style()) {
        style->unpolish(widget);
        style->polish(widget);
    }
    widget->update();
}

}  // namespace zshell::theme
