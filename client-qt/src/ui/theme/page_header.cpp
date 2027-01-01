#include "ui/theme/page_header.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QVBoxLayout>

namespace zshell::ui {

PageHeader::PageHeader(const QString& eyebrow,
                       const QString& title,
                       const QString& subtitle,
                       QWidget* parent)
    : QWidget(parent) {
    setObjectName(QStringLiteral("pageHeader"));
    setAttribute(Qt::WA_StyledBackground, true);

    auto* root = new QHBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);
    root->setSpacing(12);

    auto* titleCol = new QVBoxLayout();
    titleCol->setContentsMargins(0, 0, 0, 0);
    titleCol->setSpacing(2);

    m_eyebrow = new QLabel(this);
    m_eyebrow->setObjectName(QStringLiteral("pageHeaderEyebrow"));
    m_eyebrow->setProperty("role", QStringLiteral("overline"));
    titleCol->addWidget(m_eyebrow);

    m_title = new QLabel(this);
    m_title->setObjectName(QStringLiteral("pageHeaderTitle"));
    m_title->setProperty("role", QStringLiteral("pageTitle"));
    titleCol->addWidget(m_title);

    m_subtitle = new QLabel(this);
    m_subtitle->setObjectName(QStringLiteral("pageHeaderSubtitle"));
    m_subtitle->setProperty("role", QStringLiteral("pageSubtitle"));
    m_subtitle->setWordWrap(true);
    m_subtitle->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
    titleCol->addWidget(m_subtitle);

    setTexts(eyebrow, title, subtitle);

    root->addLayout(titleCol, 1);

    m_actions = new QHBoxLayout();
    m_actions->setContentsMargins(0, 0, 0, 0);
    m_actions->setSpacing(8);
    m_actions->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
    root->addLayout(m_actions);
}

void PageHeader::addAction(QWidget* widget, int stretch, Qt::Alignment alignment) {
    if (!m_actions || !widget) {
        return;
    }
    m_actions->addWidget(widget, stretch, alignment);
}

void PageHeader::setTexts(const QString& eyebrow, const QString& title, const QString& subtitle) {
    if (m_eyebrow) {
        m_eyebrow->setText(eyebrow);
        m_eyebrow->setVisible(!eyebrow.isEmpty());
    }
    if (m_title) {
        m_title->setText(title);
        m_title->setVisible(!title.isEmpty());
    }
    if (m_subtitle) {
        m_subtitle->setText(subtitle);
        m_subtitle->setVisible(!subtitle.isEmpty());
    }
}

} // namespace zshell::ui
