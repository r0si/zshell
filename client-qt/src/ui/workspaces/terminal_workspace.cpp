#include "ui/workspaces/terminal_workspace.h"

#include "core/app_state.h"
#include "net/transport_iface.h"
#include "ui/theme/style_property.h"
#include "ui/theme/svg_icon_provider.h"
#include "ui/theme/theme_tokens.h"

#include <QClipboard>
#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFrame>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QInputMethodEvent>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPainter>
#include <QPalette>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QScrollBar>
#include <QShortcut>
#include <QTextBlock>
#include <QTextCharFormat>
#include <QTextCursor>
#include <QTextDocument>
#include <QTextFragment>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <functional>

namespace zshell::ui {
namespace {

constexpr int kKindFormatProperty = QTextFormat::UserProperty + 1;
constexpr int kMaxTrackedTasks = 2000;

// Console surface whose only mutable text is the prompt line rendered by
// TerminalWorkspace at the end of the document. It forwards committed IME
// text (e.g. Chinese input) to that editor state so typing happens directly
// inside the console, without a separate bottom input widget.
class ConsoleView : public QPlainTextEdit {
public:
    explicit ConsoleView(QWidget* parent = nullptr) : QPlainTextEdit(parent) {}
    std::function<void(const QString&)> onCommittedText;

protected:
    // The console is read-only to Qt's own text editing (all input is applied
    // by TerminalWorkspace's inline editor), but the operator still sees a
    // caret at the editing position of the prompt line.
    void paintEvent(QPaintEvent* event) override {
        QPlainTextEdit::paintEvent(event);
        // Draw the caret only while the editing cursor is parked on the
        // trailing prompt line; a selection elsewhere (e.g. Ctrl+A copy or a
        // drag-selected scrollback region) must not also show a typing caret.
        if (!hasFocus() || !document()->lastBlock().isValid() ||
            textCursor().block() != document()->lastBlock()) {
            return;
        }
        QPainter painter(viewport());
        painter.setPen(Qt::NoPen);
        painter.setBrush(palette().color(QPalette::Text));
        const QRect r = cursorRect();
        const int caretWidth = 2;
        painter.drawRect(QRect(r.left(), r.top(), caretWidth, r.height()));
    }

    void inputMethodEvent(QInputMethodEvent* event) override {
        if (!event->commitString().isEmpty() && onCommittedText) {
            onCommittedText(event->commitString());
        }
        event->accept();
    }
};

const QStringList& builtinCommands() {
    static const QStringList kCommands{
        QStringLiteral("shell"),
        QStringLiteral("ls"),
        QStringLiteral("ps"),
        QStringLiteral("download"),
        QStringLiteral("upload"),
        QStringLiteral("sleep"),
        QStringLiteral("bof"),
        QStringLiteral("screenshot"),
        QStringLiteral("whoami"),
        QStringLiteral("pwd"),
        QStringLiteral("cd"),
        QStringLiteral("cat"),
        QStringLiteral("kill"),
        QStringLiteral("persist"),
        QStringLiteral("token"),
        QStringLiteral("help"),
    };
    return kCommands;
}

QString normalizeLineEndings(QString text) {
    text.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
    text.replace(QLatin1Char('\r'), QLatin1Char('\n'));
    if (!text.endsWith(QLatin1Char('\n'))) {
        text.append(QLatin1Char('\n'));
    }
    return text;
}

bool isErrorTaskStatus(const QString& status) {
    const QString lower = status.trimmed().toLower();
    return lower == QLatin1String("failed") ||
           lower == QLatin1String("error") ||
           lower == QLatin1String("timeout") ||
           lower == QLatin1String("cancelled") ||
           lower == QLatin1String("canceled");
}

bool isCompletedTaskStatus(const QString& status) {
    const QString lower = status.trimmed().toLower();
    return lower == QLatin1String("completed") ||
           lower == QLatin1String("success") ||
           lower == QLatin1String("succeeded");
}

} // namespace

TerminalWorkspace::TerminalWorkspace(const core::Beacon& beacon,
                                     core::AppState* state,
                                     net::TransportIface* api,
                                     QWidget* parent)
    : QWidget(parent),
      m_beacon(beacon),
      m_state(state),
      m_api(api) {
    setProperty("surface", QStringLiteral("canvas"));
    setMinimumHeight(240);

    m_flushTimer = new QTimer(this);
    m_flushTimer->setSingleShot(true);
    m_flushTimer->setInterval(kCoalesceIntervalMs);
    connect(m_flushTimer, &QTimer::timeout, this, &TerminalWorkspace::flushOutputNow);

    setupUi();
    applyTheme();
    updateBeaconBadge();

    if (m_state) {
        connect(m_state, &core::AppState::taskUpdated,
                this, &TerminalWorkspace::onTaskUpdated);
        connect(m_state, &core::AppState::beaconOutputChunk,
                this, &TerminalWorkspace::onBeaconOutputChunk);
        connect(m_state, &core::AppState::beaconUpserted,
                this, &TerminalWorkspace::onBeaconUpserted);
    }

    setFocusPolicy(Qt::StrongFocus);
    setFocusProxy(m_outputView);
}

void TerminalWorkspace::setupUi() {
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(16, 12, 16, 14);
    rootLayout->setSpacing(10);

    // Toolbar (2 clean rows so it fits comfortably inside the 760px min workspace width)
    auto* toolbar = new QFrame(this);
    toolbar->setObjectName(QStringLiteral("terminalToolbarCard"));
    toolbar->setProperty("panel", QStringLiteral("surface"));
    auto* tbVBox = new QVBoxLayout(toolbar);
    tbVBox->setContentsMargins(12, 8, 12, 8);
    tbVBox->setSpacing(6);

    auto* primaryRow = new QHBoxLayout();
    primaryRow->setContentsMargins(0, 0, 0, 0);
    primaryRow->setSpacing(6);

    m_beaconBadge = new QLabel(toolbar);
    m_beaconBadge->setObjectName(QStringLiteral("terminalBeaconBadge"));
    m_beaconBadge->setProperty("role", QStringLiteral("workspaceBadge"));
    m_beaconBadge->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    m_beaconBadge->setMaximumWidth(280);
    primaryRow->addWidget(m_beaconBadge);

    primaryRow->addStretch(1);

    m_themeToggleBtn = new QToolButton(toolbar);
    m_themeToggleBtn->setObjectName(QStringLiteral("terminalThemeToggleBtn"));
    m_themeToggleBtn->setProperty("chip", true);
    m_themeToggleBtn->setCheckable(true);
    m_themeToggleBtn->setFixedHeight(28);
    m_themeToggleBtn->setText(tr("浅色终端"));
    m_themeToggleBtn->setToolTip(tr("切换浅色纸面 / 暗色石板终端主题"));
    connect(m_themeToggleBtn, &QToolButton::toggled, this, [this](bool checked) {
        setTerminalTheme(checked ? TerminalTheme::DarkSlate : TerminalTheme::PaperLight);
    });
    primaryRow->addWidget(m_themeToggleBtn);

    m_searchToggleBtn = new QToolButton(toolbar);
    m_searchToggleBtn->setObjectName(QStringLiteral("terminalSearchToggleBtn"));
    m_searchToggleBtn->setProperty("chip", true);
    m_searchToggleBtn->setCheckable(true);
    m_searchToggleBtn->setFixedHeight(28);
    m_searchToggleBtn->setIcon(theme::svgIcon(QStringLiteral("search"), theme::Tokens::textSecondary, 14));
    m_searchToggleBtn->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    m_searchToggleBtn->setText(tr("搜索"));
    m_searchToggleBtn->setToolTip(tr("搜索终端输出 (Ctrl+F)"));
    connect(m_searchToggleBtn, &QToolButton::clicked, this, &TerminalWorkspace::toggleSearchBar);
    primaryRow->addWidget(m_searchToggleBtn);

    m_clearBtn = new QPushButton(tr("清空"), toolbar);
    m_clearBtn->setObjectName(QStringLiteral("terminalClearBtn"));
    m_clearBtn->setFixedHeight(28);
    connect(m_clearBtn, &QPushButton::clicked, this, &TerminalWorkspace::clearOutput);
    primaryRow->addWidget(m_clearBtn);

    m_exportBtn = new QPushButton(tr("导出日志"), toolbar);
    m_exportBtn->setObjectName(QStringLiteral("terminalExportBtn"));
    m_exportBtn->setFixedHeight(28);
    connect(m_exportBtn, &QPushButton::clicked, this, &TerminalWorkspace::exportLog);
    primaryRow->addWidget(m_exportBtn);
    tbVBox->addLayout(primaryRow);

    auto* tbDivider = new QFrame(toolbar);
    tbDivider->setProperty("role", QStringLiteral("divider"));
    tbDivider->setFixedHeight(1);
    tbVBox->addWidget(tbDivider);

    auto* quickRow = new QHBoxLayout();
    quickRow->setContentsMargins(0, 0, 0, 0);
    quickRow->setSpacing(6);

    auto* quickLabel = new QLabel(tr("快捷采集:"), toolbar);
    quickLabel->setProperty("role", QStringLiteral("muted"));
    quickRow->addWidget(quickLabel);

    m_browserHistoryBtn = new QPushButton(tr("浏览器历史"), toolbar);
    m_browserHistoryBtn->setObjectName(QStringLiteral("terminalBrowserHistoryBtn"));
    m_browserHistoryBtn->setIcon(theme::svgIcon(QStringLiteral("events"), theme::Tokens::textSecondary, 14));
    m_browserHistoryBtn->setIconSize(QSize(14, 14));
    m_browserHistoryBtn->setFixedHeight(28);
    m_browserHistoryBtn->setToolTip(tr("下发 browser_history 任务（browser=all），读取目标本机 Chromium/Firefox/Safari 浏览历史"));
    connect(m_browserHistoryBtn, &QPushButton::clicked, this, &TerminalWorkspace::collectBrowserHistory);
    quickRow->addWidget(m_browserHistoryBtn);

    m_qqContactsBtn = new QPushButton(tr("QQ 联系人"), toolbar);
    m_qqContactsBtn->setObjectName(QStringLiteral("terminalQQContactsBtn"));
    m_qqContactsBtn->setIcon(theme::svgIcon(QStringLiteral("profile"), theme::Tokens::textSecondary, 14));
    m_qqContactsBtn->setIconSize(QSize(14, 14));
    m_qqContactsBtn->setFixedHeight(28);
    m_qqContactsBtn->setToolTip(tr("下发 qq_contacts 任务，读取目标本机已登录 QQ 的好友与群列表"));
    connect(m_qqContactsBtn, &QPushButton::clicked, this, &TerminalWorkspace::collectQQContacts);
    quickRow->addWidget(m_qqContactsBtn);

    m_wechatContactsBtn = new QPushButton(tr("微信联系人"), toolbar);
    m_wechatContactsBtn->setObjectName(QStringLiteral("terminalWechatContactsBtn"));
    m_wechatContactsBtn->setIcon(theme::svgIcon(QStringLiteral("profile"), theme::Tokens::textSecondary, 14));
    m_wechatContactsBtn->setIconSize(QSize(14, 14));
    m_wechatContactsBtn->setFixedHeight(28);
    m_wechatContactsBtn->setToolTip(tr("下发 wechat_history 任务（filter=contacts），读取目标本机微信联系人"));
    connect(m_wechatContactsBtn, &QPushButton::clicked, this, &TerminalWorkspace::collectWechatContacts);
    quickRow->addWidget(m_wechatContactsBtn);

    quickRow->addStretch(1);

    m_aiAnalyzeBtn = new QPushButton(tr("AI 分析"), toolbar);
    m_aiAnalyzeBtn->setObjectName(QStringLiteral("terminalAiAnalyzeBtn"));
    m_aiAnalyzeBtn->setProperty("variant", QStringLiteral("chip"));
    m_aiAnalyzeBtn->setIcon(theme::svgIcon(QStringLiteral("ai"), theme::Tokens::accent, 13));
    m_aiAnalyzeBtn->setIconSize(QSize(13, 13));
    m_aiAnalyzeBtn->setFixedHeight(26);
    m_aiAnalyzeBtn->setToolTip(tr("使用 AI 分析最近一条已完成任务的输出"));
    connect(m_aiAnalyzeBtn, &QPushButton::clicked, this, &TerminalWorkspace::analyzeLastOutputWithAi);
    quickRow->addWidget(m_aiAnalyzeBtn);

    m_askAiBtn = new QPushButton(tr("问 AI"), toolbar);
    m_askAiBtn->setObjectName(QStringLiteral("terminalAskAiBtn"));
    m_askAiBtn->setProperty("variant", QStringLiteral("chip"));
    m_askAiBtn->setFixedHeight(26);
    m_askAiBtn->setToolTip(tr("携带当前 Beacon 上下文跳转 AI 控制台"));
    connect(m_askAiBtn, &QPushButton::clicked, this, [this]() {
        const QString host = m_beacon.hostname.isEmpty() ? m_beacon.id : m_beacon.hostname;
        const QString prefill = m_lastCompletedTaskId.isEmpty()
            ? tr("请分析主机 %1 (%2) 的当前状态并建议下一步操作。").arg(host, m_beacon.id)
            : tr("请结合主机 %1 (%2) 最近任务 #%3 的输出，分析关键发现并建议下一步。").arg(host, m_beacon.id, m_lastCompletedTaskId);
        emit askAiRequested(m_beacon.id, prefill);
    });
    quickRow->addWidget(m_askAiBtn);

    tbVBox->addLayout(quickRow);

    rootLayout->addWidget(toolbar);

    // Inline search bar (hidden unless Ctrl+F / search button toggled)
    m_searchBar = new QFrame(this);
    m_searchBar->setObjectName(QStringLiteral("terminalSearchBar"));
    m_searchBar->setProperty("panel", QStringLiteral("surface"));
    auto* searchLayout = new QHBoxLayout(m_searchBar);
    searchLayout->setContentsMargins(10, 6, 10, 6);
    searchLayout->setSpacing(8);

    m_searchEdit = new QLineEdit(m_searchBar);
    m_searchEdit->setObjectName(QStringLiteral("terminalSearchEdit"));
    m_searchEdit->setPlaceholderText(tr("在终端输出中搜索..."));
    m_searchEdit->setClearButtonEnabled(true);
    m_searchEdit->installEventFilter(this);
    connect(m_searchEdit, &QLineEdit::returnPressed, this, &TerminalWorkspace::findNext);
    connect(m_searchEdit, &QLineEdit::textChanged, this, [this](const QString& text) {
        if (text.isEmpty() && m_searchStatusLabel) {
            m_searchStatusLabel->clear();
        }
    });
    searchLayout->addWidget(m_searchEdit, 1);

    m_searchStatusLabel = new QLabel(m_searchBar);
    m_searchStatusLabel->setObjectName(QStringLiteral("terminalSearchStatusLabel"));
    m_searchStatusLabel->setProperty("role", QStringLiteral("muted"));
    searchLayout->addWidget(m_searchStatusLabel);

    m_searchPrevBtn = new QToolButton(m_searchBar);
    m_searchPrevBtn->setObjectName(QStringLiteral("terminalSearchPrevBtn"));
    m_searchPrevBtn->setText(tr("上一个"));
    connect(m_searchPrevBtn, &QToolButton::clicked, this, &TerminalWorkspace::findPrevious);
    searchLayout->addWidget(m_searchPrevBtn);

    m_searchNextBtn = new QToolButton(m_searchBar);
    m_searchNextBtn->setObjectName(QStringLiteral("terminalSearchNextBtn"));
    m_searchNextBtn->setText(tr("下一个"));
    connect(m_searchNextBtn, &QToolButton::clicked, this, &TerminalWorkspace::findNext);
    searchLayout->addWidget(m_searchNextBtn);

    m_searchCloseBtn = new QToolButton(m_searchBar);
    m_searchCloseBtn->setObjectName(QStringLiteral("terminalSearchCloseBtn"));
    m_searchCloseBtn->setText(tr("关闭"));
    connect(m_searchCloseBtn, &QToolButton::clicked, this, [this]() {
        m_searchBar->hide();
        m_searchToggleBtn->setChecked(false);
        if (m_outputView) {
            m_outputView->setFocus();
        }
    });
    searchLayout->addWidget(m_searchCloseBtn);

    m_searchBar->hide();
    rootLayout->addWidget(m_searchBar);

    // Console surface. It is read-only for typed edits: the only mutable part
    // is the trailing prompt line, which this workspace renders and advances
    // itself (renderInputLine / handleConsoleKeyPress).
    auto* consoleView = new ConsoleView(this);
    consoleView->onCommittedText = [this](const QString& text) { insertInputText(text); };
    m_outputView = consoleView;
    m_outputView->setObjectName(QStringLiteral("terminalOutputView"));
    m_outputView->setProperty("role", QStringLiteral("terminalOutput"));
    m_outputView->setReadOnly(true);
    m_outputView->setUndoRedoEnabled(false);
    m_outputView->setMaximumBlockCount(kMaxOutputBlocks);
    m_outputView->setFont(theme::Tokens::monoFont());
    m_outputView->setLineWrapMode(QPlainTextEdit::WidgetWidth);
    m_outputView->setFocusPolicy(Qt::StrongFocus);
    m_outputView->setCursorWidth(2);
    m_outputView->setContextMenuPolicy(Qt::DefaultContextMenu);
    m_outputView->installEventFilter(this);
    m_outputView->viewport()->installEventFilter(this);
    rootLayout->addWidget(m_outputView, 1);

    m_findShortcut = new QShortcut(QKeySequence::Find, this);
    m_findShortcut->setContext(Qt::WidgetWithChildrenShortcut);
    connect(m_findShortcut, &QShortcut::activated, this, [this]() {
        if (m_searchBar->isHidden()) {
            m_searchBar->show();
            m_searchToggleBtn->setChecked(true);
        }
        m_searchEdit->setFocus();
        m_searchEdit->selectAll();
    });
}

void TerminalWorkspace::updateBeaconBadge() {
    const QString host = m_beacon.hostname.isEmpty() ? m_beacon.id : m_beacon.hostname;
    const QString user = m_beacon.username.isEmpty() ? QStringLiteral("unknown") : m_beacon.username;
    const QString ip = !m_beacon.internalIp.isEmpty()
        ? m_beacon.internalIp
        : (!m_beacon.externalIp.isEmpty() ? m_beacon.externalIp : QStringLiteral("-"));

    if (m_beaconBadge) {
        const QString badgeText = QStringLiteral("%1 / %2@%3").arg(host, user, ip);
        m_beaconBadge->setText(badgeText);
        m_beaconBadge->setToolTip(badgeText);
    }
    const QString prompt = QStringLiteral("%1> ").arg(host);
    if (prompt != m_promptText) {
        m_promptText = prompt;
        removeInputLine();
        renderInputLine();
        syncConsoleCursor();
    }
}

TerminalWorkspace::ChunkKind TerminalWorkspace::parseChunkKind(const QString& kind) {
    const QString lower = kind.trimmed().toLower();
    if (lower == QLatin1String("prompt") || lower == QLatin1String("command")) {
        return ChunkKind::Command;
    }
    if (lower == QLatin1String("success")) {
        return ChunkKind::Success;
    }
    if (lower == QLatin1String("error") || lower == QLatin1String("stderr")) {
        return ChunkKind::Error;
    }
    if (lower == QLatin1String("muted") || lower == QLatin1String("timestamp") || lower == QLatin1String("system")) {
        return ChunkKind::Muted;
    }
    return ChunkKind::Stdout;
}

QColor TerminalWorkspace::colorForKind(ChunkKind kind) const {
    if (m_theme == TerminalTheme::DarkSlate) {
        switch (kind) {
        case ChunkKind::Command:
            return QColor(QStringLiteral("#60A5FA"));
        case ChunkKind::Success:
            return QColor(QStringLiteral("#34D399"));
        case ChunkKind::Error:
            return QColor(QStringLiteral("#F87171"));
        case ChunkKind::Muted:
            return QColor(QStringLiteral("#9CA3AF"));
        case ChunkKind::Stdout:
        default:
            return QColor(QStringLiteral("#E5E7EB"));
        }
    }

    switch (kind) {
    case ChunkKind::Command:
        return theme::Tokens::accent;          // #2563EB
    case ChunkKind::Success:
        return theme::Tokens::pillOnlineFg;    // #047857
    case ChunkKind::Error:
        return theme::Tokens::pillOfflineFg;   // #B91C1C
    case ChunkKind::Muted:
        return theme::Tokens::textMuted;       // #6B7280
    case ChunkKind::Stdout:
    default:
        return theme::Tokens::terminalPaperFg; // #111827
    }
}

void TerminalWorkspace::applyTheme() {
    const bool dark = (m_theme == TerminalTheme::DarkSlate);
    const QColor bg = dark ? theme::Tokens::terminalSlateBg : theme::Tokens::terminalPaperBg;
    const QColor fg = dark ? QColor(QStringLiteral("#E5E7EB")) : theme::Tokens::terminalPaperFg;

    if (m_themeToggleBtn) {
        const bool blocked = m_themeToggleBtn->blockSignals(true);
        m_themeToggleBtn->setChecked(dark);
        m_themeToggleBtn->setText(dark ? tr("暗色终端") : tr("浅色终端"));
        m_themeToggleBtn->blockSignals(blocked);
    }

    if (m_outputView) {
        QPalette pal = m_outputView->palette();
        pal.setColor(QPalette::Base, bg);
        pal.setColor(QPalette::Text, fg);
        m_outputView->setPalette(pal);

        // The QSS rules for QPlainTextEdit[role="terminalOutput"] key off the
        // tone property, so switching themes only re-polishes this widget
        // instead of recompiling a per-instance style sheet.
        theme::setStyleProperty(m_outputView, "tone",
                                dark ? QStringLiteral("slate") : QStringLiteral("paper"));

        // Re-tint already rendered non-stdout fragments to match the active theme.
        QTextDocument* doc = m_outputView->document();
        if (doc && !doc->isEmpty()) {
            struct FormatSpan {
                int start = 0;
                int length = 0;
                ChunkKind kind = ChunkKind::Stdout;
            };
            QList<FormatSpan> spans;
            for (QTextBlock block = doc->begin(); block.isValid(); block = block.next()) {
                for (auto it = block.begin(); !it.atEnd(); ++it) {
                    const QTextFragment frag = it.fragment();
                    if (!frag.isValid()) {
                        continue;
                    }
                    const QTextCharFormat existingFmt = frag.charFormat();
                    if (!existingFmt.hasProperty(kKindFormatProperty)) {
                        continue;
                    }
                    const auto kind = static_cast<ChunkKind>(existingFmt.intProperty(kKindFormatProperty));
                    if (kind == ChunkKind::Stdout) {
                        continue;
                    }
                    spans.append({frag.position(), frag.length(), kind});
                }
            }
            if (!spans.isEmpty()) {
                QTextCursor editCursor(doc);
                editCursor.beginEditBlock();
                for (const FormatSpan& span : spans) {
                    editCursor.setPosition(span.start);
                    editCursor.setPosition(span.start + span.length, QTextCursor::KeepAnchor);
                    QTextCharFormat updatedFmt;
                    updatedFmt.setForeground(colorForKind(span.kind));
                    editCursor.mergeCharFormat(updatedFmt);
                }
                editCursor.endEditBlock();
            }
        }
    }
}

TerminalTheme TerminalWorkspace::terminalTheme() const {
    return m_theme;
}

void TerminalWorkspace::setTerminalTheme(TerminalTheme theme) {
    if (m_theme == theme) {
        return;
    }
    m_theme = theme;
    applyTheme();
}

QColor TerminalWorkspace::terminalBackgroundColor() const {
    return m_outputView ? m_outputView->palette().color(QPalette::Base) : QColor();
}

int TerminalWorkspace::blockCount() const {
    return m_outputView ? m_outputView->blockCount() : 0;
}

QStringList TerminalWorkspace::commandHistory() const {
    return m_history;
}

QString TerminalWorkspace::currentInputText() const {
    return m_inputBuffer;
}

void TerminalWorkspace::appendOutput(const QString& text, const QString& kind) {
    if (text.isEmpty()) {
        return;
    }
    const QString normalized = normalizeLineEndings(text);
    const ChunkKind chunkKind = parseChunkKind(kind);

    if (!m_pendingChunks.isEmpty() && m_pendingChunks.last().kind == chunkKind) {
        m_pendingChunks.last().text.append(normalized);
    } else {
        m_pendingChunks.append({normalized, chunkKind});
    }
    m_pendingLineCount += normalized.count(QLatin1Char('\n'));

    if (m_flushTimer && !m_flushTimer->isActive()) {
        m_flushTimer->start();
    }
}

void TerminalWorkspace::flushOutputNow() {
    if (m_flushTimer && m_flushTimer->isActive()) {
        m_flushTimer->stop();
    }
    if (!m_outputView || m_pendingChunks.isEmpty()) {
        return;
    }

    QList<PendingChunk> batch = std::move(m_pendingChunks);
    m_pendingChunks.clear();
    int totalLines = m_pendingLineCount;
    m_pendingLineCount = 0;

    // Trim leading lines if a single burst exceeded kMaxOutputBlocks so we never
    // stall the GUI laying out blocks that will immediately be evicted.
    if (totalLines > kMaxOutputBlocks) {
        int toDrop = totalLines - kMaxOutputBlocks;
        while (!batch.isEmpty() && toDrop > 0) {
            PendingChunk& head = batch.first();
            const int chunkLines = head.text.count(QLatin1Char('\n'));
            if (chunkLines <= toDrop) {
                toDrop -= chunkLines;
                batch.removeFirst();
            } else {
                qsizetype pos = -1;
                for (int i = 0; i < toDrop; ++i) {
                    pos = head.text.indexOf(QLatin1Char('\n'), pos + 1);
                    if (pos < 0) {
                        break;
                    }
                }
                if (pos >= 0) {
                    head.text = head.text.mid(pos + 1);
                }
                toDrop = 0;
            }
        }
    }

    if (batch.isEmpty()) {
        return;
    }

    QScrollBar* sb = m_outputView->verticalScrollBar();
    const bool atBottom = !sb || (sb->value() >= sb->maximum() - 4);

    // New console output must appear ABOVE the prompt line, never below it.
    // Drop the trailing prompt block, append the output, then re-render the
    // prompt as the new last line.
    removeInputLine();
    QTextCursor cursor(m_outputView->document());
    cursor.movePosition(QTextCursor::End);
    cursor.beginEditBlock();
    for (const PendingChunk& chunk : batch) {
        if (chunk.text.isEmpty()) {
            continue;
        }
        QTextCharFormat fmt;
        fmt.setProperty(kKindFormatProperty, static_cast<int>(chunk.kind));
        if (chunk.kind != ChunkKind::Stdout) {
            fmt.setForeground(colorForKind(chunk.kind));
        }
        cursor.insertText(chunk.text, fmt);
    }
    cursor.endEditBlock();
    renderInputLine();
    syncConsoleCursor();

    if (atBottom && sb) {
        sb->setValue(sb->maximum());
    }
}

void TerminalWorkspace::submitCommand(const QString& cmd) {
    const QString trimmed = cmd.trimmed();
    if (trimmed.isEmpty()) {
        // An empty Enter only opens a fresh prompt line.
        m_inputBuffer.clear();
        m_inputCursor = 0;
        m_tabPrefix.clear();
        m_tabIndex = -1;
        removeInputLine();
        renderInputLine();
        syncConsoleCursor();
        return;
    }

    if (m_history.isEmpty() || m_history.last() != trimmed) {
        m_history.append(trimmed);
        while (m_history.size() > kMaxHistoryEntries) {
            m_history.removeFirst();
        }
    }
    m_historyIndex = m_history.size();
    m_historyDraft.clear();
    m_inputBuffer.clear();
    m_inputCursor = 0;
    m_tabPrefix.clear();
    m_tabIndex = -1;

    const QString ts = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    const QString host = m_beacon.hostname.isEmpty() ? m_beacon.id : m_beacon.hostname;
    // The prompt line that was being edited becomes the echoed command. No
    // extra blank line is emitted: a real shell overwrites its prompt with the
    // command it received, and the next output starts on the following line.
    removeInputLine();
    renderInputLine();
    syncConsoleCursor();
    appendOutput(QStringLiteral("[%1] %2> %3").arg(ts, host, trimmed), QStringLiteral("command"));

    if (m_api && !m_beacon.id.isEmpty()) {
        const QString defaultShell =
            (!m_beacon.os.isEmpty() && !m_beacon.os.startsWith(QStringLiteral("win"), Qt::CaseInsensitive))
                ? QStringLiteral("/bin/sh")
                : QStringLiteral("cmd.exe");
        const QJsonObject payload{
            {QStringLiteral("command"), trimmed},
            {QStringLiteral("shell"), defaultShell},
        };
        const QString encodedBeaconId = QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id));
        QPointer<TerminalWorkspace> guard(this);
        m_api->postJson(
            QStringLiteral("/agents/%1/command").arg(encodedBeaconId),
            payload,
            [guard](const QByteArray&, int status, const QString& err) {
                if (!guard) {
                    return;
                }
                if (!err.isEmpty() || status < 200 || status >= 300) {
                    const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                    guard->appendOutput(tr("[错误] 命令下发失败: %1").arg(reason), QStringLiteral("error"));
                }
            });
    }
}

void TerminalWorkspace::navigateHistoryUp() {
    if (m_history.isEmpty()) {
        return;
    }
    if (m_historyIndex >= m_history.size()) {
        m_historyDraft = m_inputBuffer;
        m_historyIndex = m_history.size() - 1;
    } else if (m_historyIndex > 0) {
        --m_historyIndex;
    }
    setInputBuffer(m_history.at(m_historyIndex));
}

void TerminalWorkspace::navigateHistoryDown() {
    if (m_history.isEmpty()) {
        return;
    }
    if (m_historyIndex >= m_history.size()) {
        return;
    }
    ++m_historyIndex;
    if (m_historyIndex >= m_history.size()) {
        m_historyIndex = m_history.size();
        setInputBuffer(m_historyDraft);
    } else {
        setInputBuffer(m_history.at(m_historyIndex));
    }
}

void TerminalWorkspace::clearOutput() {
    if (m_flushTimer && m_flushTimer->isActive()) {
        m_flushTimer->stop();
    }
    m_pendingChunks.clear();
    m_pendingLineCount = 0;
    if (m_outputView) {
        m_outputView->clear();
        renderInputLine();
        syncConsoleCursor();
    }
}

void TerminalWorkspace::collectBrowserHistory() {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id));
    QPointer<TerminalWorkspace> guard(this);
    m_api->postJson(
        QStringLiteral("/agents/%1/browser_history").arg(encodedId),
        QJsonObject{{QStringLiteral("browser"), QStringLiteral("all")}},
        [guard](const QByteArray& body, int status, const QString& err) {
            if (!guard) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                guard->appendOutput(tr("[浏览器历史] 下发失败: %1").arg(reason), QStringLiteral("error"));
                return;
            }
            QJsonObject root = QJsonDocument::fromJson(body).object();
            QJsonObject data = root.value(QStringLiteral("data")).toObject();
            if (data.isEmpty()) {
                data = root;
            }
            const QString taskId = data.value(QStringLiteral("task_id")).toVariant().toString();
            const QString taskStatus = data.value(QStringLiteral("status")).toString();
            if (taskStatus == QLatin1String("pending_approval")) {
                guard->appendOutput(tr("[浏览器历史] 已提交审批（任务 #%1）").arg(taskId),
                                    QStringLiteral("success"));
            } else {
                guard->appendOutput(tr("[浏览器历史] 已下发采集任务 #%1，等待目标回传...").arg(taskId),
                                    QStringLiteral("success"));
            }
        });
}

void TerminalWorkspace::collectQQContacts() {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id));
    QPointer<TerminalWorkspace> guard(this);
    m_api->postJson(
        QStringLiteral("/agents/%1/qq_contacts").arg(encodedId),
        QJsonObject{{QStringLiteral("filter"), QStringLiteral("contacts")}},
        [guard](const QByteArray& body, int status, const QString& err) {
            if (!guard) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                guard->appendOutput(tr("[QQ 联系人] 下发失败: %1").arg(reason), QStringLiteral("error"));
                return;
            }
            QJsonObject root = QJsonDocument::fromJson(body).object();
            QJsonObject data = root.value(QStringLiteral("data")).toObject();
            if (data.isEmpty()) {
                data = root;
            }
            const QString taskId = data.value(QStringLiteral("task_id")).toVariant().toString();
            const QString taskStatus = data.value(QStringLiteral("status")).toString();
            if (taskStatus == QLatin1String("pending_approval")) {
                guard->appendOutput(tr("[QQ 联系人] 已提交审批（任务 #%1）").arg(taskId),
                                    QStringLiteral("success"));
            } else {
                guard->appendOutput(tr("[QQ 联系人] 已下发采集任务 #%1，等待目标回传...").arg(taskId),
                                    QStringLiteral("success"));
            }
        });
}

void TerminalWorkspace::collectWechatContacts() {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id));
    QPointer<TerminalWorkspace> guard(this);
    m_api->postJson(
        QStringLiteral("/agents/%1/wechat_history").arg(encodedId),
        QJsonObject{{QStringLiteral("filter"), QStringLiteral("contacts")}},
        [guard](const QByteArray& body, int status, const QString& err) {
            if (!guard) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                const QString reason = err.isEmpty() ? tr("HTTP %1").arg(status) : err;
                guard->appendOutput(tr("[微信联系人] 下发失败: %1").arg(reason), QStringLiteral("error"));
                return;
            }
            QJsonObject root = QJsonDocument::fromJson(body).object();
            QJsonObject data = root.value(QStringLiteral("data")).toObject();
            if (data.isEmpty()) {
                data = root;
            }
            const QString taskId = data.value(QStringLiteral("task_id")).toVariant().toString();
            const QString taskStatus = data.value(QStringLiteral("status")).toString();
            if (taskStatus == QLatin1String("pending_approval")) {
                guard->appendOutput(tr("[微信联系人] 已提交审批（任务 #%1）").arg(taskId),
                                    QStringLiteral("success"));
            } else {
                guard->appendOutput(tr("[微信联系人] 已下发采集任务 #%1，等待目标回传...").arg(taskId),
                                    QStringLiteral("success"));
            }
        });
}

void TerminalWorkspace::analyzeLastOutputWithAi() {
    if (!m_api) {
        return;
    }
    if (m_lastCompletedTaskId.isEmpty()) {
        appendOutput(tr("[AI 分析] 当前终端尚无已完成任务的输出可供分析。"), QStringLiteral("muted"));
        return;
    }
    bool okNum = false;
    const qint64 numericTaskId = m_lastCompletedTaskId.toLongLong(&okNum);
    if (!okNum || numericTaskId <= 0) {
        appendOutput(tr("[AI 分析] 任务 ID (%1) 无法提交分析。").arg(m_lastCompletedTaskId), QStringLiteral("muted"));
        return;
    }
    appendOutput(tr("[AI 分析] 正在分析任务 #%1 的输出…").arg(numericTaskId), QStringLiteral("muted"));
    QPointer<TerminalWorkspace> guard(this);
    m_api->postJson(
        QStringLiteral("/api/ai/analyze-result"),
        QJsonObject{{QStringLiteral("task_id"), numericTaskId}},
        [guard, numericTaskId](const QByteArray& body, int status, const QString& err) {
            if (!guard) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                QString reason = err;
                if (reason.isEmpty()) {
                    const QJsonObject errObj = QJsonDocument::fromJson(body).object();
                    reason = errObj.value(QStringLiteral("error")).toString();
                    if (reason.isEmpty()) reason = tr("HTTP %1").arg(status);
                }
                guard->appendOutput(tr("[AI 分析] 任务 #%1 分析失败: %2").arg(numericTaskId).arg(reason),
                                    QStringLiteral("error"));
                return;
            }
            const QJsonObject root = QJsonDocument::fromJson(body).object();
            const QJsonObject data = root.value(QStringLiteral("data")).isObject()
                ? root.value(QStringLiteral("data")).toObject()
                : root;
            const QJsonObject analysis = data.value(QStringLiteral("analysis")).isObject()
                ? data.value(QStringLiteral("analysis")).toObject()
                : data;

            const QString summary = analysis.value(QStringLiteral("summary")).toString().trimmed();
            guard->appendOutput(
                summary.isEmpty()
                    ? tr("[AI 分析 · 任务 #%1] 未返回摘要。").arg(numericTaskId)
                    : tr("[AI 分析 · 任务 #%1] %2").arg(numericTaskId).arg(summary),
                QStringLiteral("success"));

            const QJsonArray highlights = analysis.value(QStringLiteral("highlights")).toArray();
            for (const QJsonValue& v : highlights) {
                if (!v.isObject()) continue;
                const QJsonObject h = v.toObject();
                const QString sev = h.value(QStringLiteral("severity")).toString(QStringLiteral("info")).toUpper();
                const QString kind = h.value(QStringLiteral("kind")).toString(QStringLiteral("other"));
                const QString text = h.value(QStringLiteral("text")).toString();
                guard->appendOutput(
                    QStringLiteral("  · [%1/%2] %3").arg(sev, kind, text),
                    sev == QLatin1String("HIGH") ? QStringLiteral("error") : QStringLiteral("stdout"));
            }

            const QJsonArray nextSteps = analysis.value(QStringLiteral("next_steps")).toArray();
            for (const QJsonValue& v : nextSteps) {
                const QString step = v.toString().trimmed();
                if (!step.isEmpty()) {
                    guard->appendOutput(tr("  → 下一步: %1").arg(step), QStringLiteral("muted"));
                }
            }
        });
}

bool TerminalWorkspace::exportLogToFile(const QString& filePath, QString* errorOut) {
    if (filePath.isEmpty()) {
        if (errorOut) {
            *errorOut = tr("文件路径为空");
        }
        return false;
    }
    flushOutputNow();
    QFile file(filePath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        if (errorOut) {
            *errorOut = file.errorString();
        }
        return false;
    }
    const QByteArray utf8 = m_outputView ? m_outputView->toPlainText().toUtf8() : QByteArray();
    if (file.write(utf8) != utf8.size() || !file.flush()) {
        if (errorOut) {
            *errorOut = file.errorString();
        }
        return false;
    }
    return true;
}

void TerminalWorkspace::exportLog() {
    const QString host = m_beacon.hostname.isEmpty() ? m_beacon.id : m_beacon.hostname;
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    const QString suggestedName = QStringLiteral("zshell-%1-%2.log").arg(host, stamp);

    const QString path = QFileDialog::getSaveFileName(
        this,
        tr("导出终端日志"),
        suggestedName,
        tr("日志文件 (*.log *.txt);;所有文件 (*)"));
    if (path.isEmpty()) {
        return;
    }

    QString err;
    if (!exportLogToFile(path, &err)) {
        QMessageBox::warning(this, tr("导出失败"), tr("无法保存终端日志: %1").arg(err));
        return;
    }
    appendOutput(tr("[系统] 日志已导出至 %1").arg(path), QStringLiteral("muted"));
}

void TerminalWorkspace::toggleSearchBar() {
    if (!m_searchBar || !m_searchToggleBtn) {
        return;
    }
    const bool showBar = m_searchBar->isHidden();
    m_searchBar->setVisible(showBar);
    m_searchToggleBtn->setChecked(showBar);
    if (showBar && m_searchEdit) {
        m_searchEdit->setFocus();
        m_searchEdit->selectAll();
    } else if (m_outputView) {
        m_outputView->setFocus();
    }
}

void TerminalWorkspace::findNext() {
    findText(false);
}

void TerminalWorkspace::findPrevious() {
    findText(true);
}

void TerminalWorkspace::findText(bool backward) {
    if (!m_outputView || !m_searchEdit) {
        return;
    }
    const QString needle = m_searchEdit->text();
    if (needle.isEmpty()) {
        if (m_searchStatusLabel) {
            m_searchStatusLabel->clear();
        }
        return;
    }

    QTextDocument::FindFlags flags;
    if (backward) {
        flags |= QTextDocument::FindBackward;
    }

    bool found = m_outputView->find(needle, flags);
    if (!found) {
        QTextCursor wrapCursor = m_outputView->textCursor();
        wrapCursor.movePosition(backward ? QTextCursor::End : QTextCursor::Start);
        m_outputView->setTextCursor(wrapCursor);
        found = m_outputView->find(needle, flags);
    }

    if (m_searchStatusLabel) {
        m_searchStatusLabel->setText(found ? QString() : tr("未找到匹配"));
    }
}

// ── Inline console editing ────────────────────────────────────────────────
//
// The prompt and the text being typed are part of the console document's last
// block. Nothing below the terminal is used for input.

void TerminalWorkspace::removeInputLine() {
    if (!m_outputView) {
        return;
    }
    QTextDocument* doc = m_outputView->document();
    // The prompt line is always the last block. Clear only that block's text
    // (leaving the empty final block), so preceding output is never touched.
    QTextCursor cursor(doc->lastBlock());
    cursor.movePosition(QTextCursor::StartOfBlock);
    cursor.movePosition(QTextCursor::EndOfBlock, QTextCursor::KeepAnchor);
    cursor.removeSelectedText();
}

void TerminalWorkspace::renderInputLine() {
    if (!m_outputView) {
        return;
    }
    QTextDocument* doc = m_outputView->document();
    QTextCursor cursor(doc);
    cursor.movePosition(QTextCursor::End);

    // Output without a trailing newline leaves text in the final block: the
    // prompt starts on its own fresh line below it.
    if (!doc->lastBlock().text().isEmpty()) {
        cursor.insertBlock();
    }

    QTextCharFormat promptFmt;
    promptFmt.setForeground(m_theme == TerminalTheme::DarkSlate
                                ? QColor(QStringLiteral("#60A5FA"))
                                : theme::Tokens::accent);
    promptFmt.setFontWeight(QFont::DemiBold);
    promptFmt.setProperty(kKindFormatProperty, static_cast<int>(ChunkKind::Command));
    cursor.insertText(m_promptText, promptFmt);

    QTextCharFormat inputFmt;
    inputFmt.setFontWeight(QFont::Normal);
    cursor.insertText(m_inputBuffer, inputFmt);
}

void TerminalWorkspace::syncConsoleCursor() {
    if (!m_outputView) {
        return;
    }
    QTextDocument* doc = m_outputView->document();
    QTextBlock last = doc->lastBlock();
    const int cursorPos = last.position() + m_promptText.size() + qBound(0, m_inputCursor, static_cast<int>(m_inputBuffer.size()));
    QTextCursor c = m_outputView->textCursor();
    c.setPosition(qBound(0, cursorPos, doc->characterCount() - 1));
    m_outputView->setTextCursor(c);
    m_outputView->ensureCursorVisible();
}

void TerminalWorkspace::setInputBuffer(const QString& text) {
    m_inputBuffer = text;
    m_inputCursor = static_cast<int>(text.size());
    m_tabPrefix.clear();
    m_tabIndex = -1;
    removeInputLine();
    renderInputLine();
    syncConsoleCursor();
}

void TerminalWorkspace::insertInputText(const QString& text) {
    if (text.isEmpty()) {
        return;
    }
    QString cleaned = text;
    cleaned.remove(QLatin1Char('\r'));
    cleaned.replace(QLatin1Char('\n'), QLatin1Char(' '));
    m_tabPrefix.clear();
    m_tabIndex = -1;
    const int pos = qBound(0, m_inputCursor, static_cast<int>(m_inputBuffer.size()));
    m_inputBuffer.insert(pos, cleaned);
    m_inputCursor = pos + static_cast<int>(cleaned.size());
    removeInputLine();
    renderInputLine();
    syncConsoleCursor();
}

void TerminalWorkspace::handleInlineTab(bool backward) {
    // Completion applies to the command word (first token); arguments already
    // typed after it are kept.
    const QString trimmedStart = m_inputBuffer.trimmed();
    if (trimmedStart.isEmpty()) {
        return;
    }
    const qsizetype sp = trimmedStart.indexOf(QLatin1Char(' '));
    const QString word = sp >= 0 ? trimmedStart.left(sp) : trimmedStart;
    const QString args = sp >= 0 ? trimmedStart.mid(sp) : QString();
    const int lead = static_cast<int>(m_inputBuffer.indexOf(trimmedStart.at(0)));

    auto candidatesFor = [](const QString& prefix) {
        QStringList out;
        for (const QString& cmd : builtinCommands()) {
            if (cmd.startsWith(prefix, Qt::CaseInsensitive)) {
                out.append(cmd);
            }
        }
        return out;
    };

    // Repeated Tab cycles through the matches for the originally typed prefix;
    // as soon as the command word is edited by hand, completion starts over.
    QString prefix = word;
    int index = 0;
    if (m_tabIndex >= 0 && !m_tabPrefix.isEmpty()) {
        const QStringList prior = candidatesFor(m_tabPrefix);
        if (m_tabIndex < prior.size() && word == prior.at(m_tabIndex)) {
            prefix = m_tabPrefix;
            index = (m_tabIndex + (backward ? static_cast<int>(prior.size()) - 1 : 1)) % static_cast<int>(prior.size());
        }
    }
    const QStringList candidates = candidatesFor(prefix);
    if (candidates.isEmpty()) {
        m_tabIndex = -1;
        return;
    }
    m_tabPrefix = prefix;
    m_tabIndex = index;
    const QString chosen = candidates.at(index);
    m_inputBuffer = QString(lead, QLatin1Char(' ')) + chosen + args;
    m_inputCursor = static_cast<int>(lead + chosen.size());
    removeInputLine();
    renderInputLine();
    syncConsoleCursor();
}

bool TerminalWorkspace::handleConsoleKeyPress(QKeyEvent* event) {
    if (!event || !m_outputView) {
        return false;
    }
    const int key = event->key();
    const Qt::KeyboardModifiers mods = event->modifiers();
    const bool ctrl = mods.testFlag(Qt::ControlModifier);
    const bool alt = mods.testFlag(Qt::AltModifier);
    const bool shift = mods.testFlag(Qt::ShiftModifier);
    const bool plain = !ctrl && !alt;

    // Clipboard: Ctrl+C copies the selected output (or cancels the current
    // input when nothing is selected), Ctrl+V pastes into the prompt line,
    // Ctrl+X cuts the selected input text. Ctrl+A selects the whole output for
    // copying, as in a native console.
    if (ctrl && key == Qt::Key_C) {
        QTextCursor sel = m_outputView ? m_outputView->textCursor() : QTextCursor();
        if (sel.hasSelection()) {
            if (QClipboard* cb = QGuiApplication::clipboard()) {
                cb->setText(sel.selectedText());
            }
        } else {
            m_inputBuffer.clear();
            m_inputCursor = 0;
            removeInputLine();
            renderInputLine();
            syncConsoleCursor();
        }
        return true;
    }
    if (ctrl && key == Qt::Key_V) {
        if (QClipboard* cb = QGuiApplication::clipboard()) {
            insertInputText(cb->text());
        }
        return true;
    }
    if (ctrl && key == Qt::Key_X) {
        const int pos = qBound(0, m_inputCursor, static_cast<int>(m_inputBuffer.size()));
        // Cut the selection in the prompt line, if any.
        QTextCursor sel = m_outputView->textCursor();
        const int promptStart = m_outputView->document()->lastBlock().position() + static_cast<int>(m_promptText.size());
        if (sel.hasSelection()) {
            const int a = qMax(promptStart, qMin(sel.selectionStart(), sel.selectionEnd()));
            const int b = qMax(promptStart, qMax(sel.selectionStart(), sel.selectionEnd()));
            const int start = a - promptStart;
            const int end = b - promptStart;
            if (end > start && start >= 0 && end <= static_cast<int>(m_inputBuffer.size())) {
                if (QClipboard* cb = QGuiApplication::clipboard()) {
                    cb->setText(m_inputBuffer.mid(start, end - start));
                }
                m_inputBuffer.remove(start, end - start);
                m_inputCursor = qMin(pos, start);
                removeInputLine();
                renderInputLine();
                syncConsoleCursor();
                return true;
            }
        }
        if (pos > 0 && pos <= static_cast<int>(m_inputBuffer.size())) {
            if (QClipboard* cb = QGuiApplication::clipboard()) {
                cb->setText(m_inputBuffer.left(pos));
            }
            m_inputBuffer.remove(0, pos);
            m_inputCursor = 0;
            removeInputLine();
            renderInputLine();
            syncConsoleCursor();
        }
        return true;
    }
    if (ctrl && key == Qt::Key_A) {
        QTextCursor c(m_outputView->document());
        c.select(QTextCursor::Document);
        m_outputView->setTextCursor(c);
        return true;
    }
    if (ctrl && key == Qt::Key_U) {
        m_inputBuffer.clear();
        m_inputCursor = 0;
        removeInputLine();
        renderInputLine();
        syncConsoleCursor();
        return true;
    }
    if (ctrl && key == Qt::Key_K) {
        const int pos = qBound(0, m_inputCursor, static_cast<int>(m_inputBuffer.size()));
        m_inputBuffer.truncate(pos);
        removeInputLine();
        renderInputLine();
        syncConsoleCursor();
        return true;
    }
    // Other Ctrl/Alt chords stay with the standard shortcuts (Ctrl+F search,
    // Ctrl+C/Q copy/quit at application level where applicable).
    if (ctrl && key != Qt::Key_Backspace && key != Qt::Key_Delete && key != Qt::Key_Left && key != Qt::Key_Right &&
        key != Qt::Key_Home && key != Qt::Key_End) {
        return false;
    }
    if (alt) {
        return false;
    }

    if (key == Qt::Key_Return || key == Qt::Key_Enter) {
        if (!plain) {
            return false;
        }
        submitCommand(m_inputBuffer);
        return true;
    }
    if (key == Qt::Key_Tab || key == Qt::Key_Backtab) {
        if (shift || key == Qt::Key_Backtab) {
            handleInlineTab(true);
        } else if (mods == Qt::NoModifier) {
            handleInlineTab(false);
        } else {
            return false;
        }
        return true;
    }
    if (key == Qt::Key_Backspace) {
        const int pos = qBound(0, m_inputCursor, static_cast<int>(m_inputBuffer.size()));
        if (pos > 0) {
            m_inputBuffer.remove(pos - 1, 1);
            m_inputCursor = pos - 1;
            m_tabPrefix.clear();
            m_tabIndex = -1;
            removeInputLine();
            renderInputLine();
            syncConsoleCursor();
        }
        return true;
    }
    if (key == Qt::Key_Delete) {
        const int pos = qBound(0, m_inputCursor, static_cast<int>(m_inputBuffer.size()));
        if (pos < static_cast<int>(m_inputBuffer.size())) {
            m_inputBuffer.remove(pos, 1);
            m_tabPrefix.clear();
            m_tabIndex = -1;
            removeInputLine();
            renderInputLine();
            syncConsoleCursor();
        }
        return true;
    }
    if (key == Qt::Key_Left) {
        m_inputCursor = qMax(0, m_inputCursor - 1);
        syncConsoleCursor();
        return true;
    }
    if (key == Qt::Key_Right) {
        m_inputCursor = qMin(static_cast<int>(m_inputBuffer.size()), m_inputCursor + 1);
        syncConsoleCursor();
        return true;
    }
    if (key == Qt::Key_Home) {
        m_inputCursor = 0;
        syncConsoleCursor();
        return true;
    }
    if (key == Qt::Key_End) {
        m_inputCursor = static_cast<int>(m_inputBuffer.size());
        syncConsoleCursor();
        return true;
    }
    if (key == Qt::Key_Up) {
        navigateHistoryUp();
        return true;
    }
    if (key == Qt::Key_Down) {
        navigateHistoryDown();
        return true;
    }
    if (key == Qt::Key_Escape) {
        // Restore the output surface's normal copy selection cursor.
        QTextCursor c(m_outputView->document());
        c.clearSelection();
        m_outputView->setTextCursor(c);
        return true;
    }
    if (key == Qt::Key_PageUp || key == Qt::Key_PageDown) {
        return false; // let QPlainTextEdit scroll the scrollback
    }

    // Printable text (including IME-composed text via insertInputText).
    const QString typed = event->text();
    if (!typed.isEmpty()) {
        bool printable = true;
        for (const QChar ch : typed) {
            if (ch.category() == QChar::Other_Control) {
                printable = false;
                break;
            }
        }
        if (printable) {
            m_tabPrefix.clear();
            m_tabIndex = -1;
            const int pos = qBound(0, m_inputCursor, static_cast<int>(m_inputBuffer.size()));
            m_inputBuffer.insert(pos, typed);
            m_inputCursor = pos + static_cast<int>(typed.size());
            removeInputLine();
            renderInputLine();
            syncConsoleCursor();
            return true;
        }
    }
    return false;
}

bool TerminalWorkspace::eventFilter(QObject* watched, QEvent* event) {
    QWidget* outputViewport = (m_outputView && m_outputView->viewport()) ? m_outputView->viewport() : nullptr;
    if (watched == m_outputView && event->type() == QEvent::KeyPress) {
        // All typing happens directly in the console surface: no separate
        // bottom input widget receives focus or keyboard events.
        return handleConsoleKeyPress(static_cast<QKeyEvent*>(event));
    }
    if (watched == m_outputView && event->type() == QEvent::InputMethod) {
        auto* ime = static_cast<QInputMethodEvent*>(event);
        if (!ime->commitString().isEmpty()) {
            insertInputText(ime->commitString());
        }
        return true;
    }
    if (outputViewport && watched == outputViewport && event->type() == QEvent::MouseButtonPress) {
        // Click inside the console to type there; drag-selection of scrollback
        // still works for copying.
        if (m_outputView) {
            m_outputView->setFocus(Qt::MouseFocusReason);
        }
        return false;
    }
    if (watched == m_outputView && event->type() == QEvent::FocusIn) {
        syncConsoleCursor();
        return false;
    }
    if (watched == m_searchEdit && event->type() == QEvent::KeyPress) {
        auto* ke = static_cast<QKeyEvent*>(event);
        if (ke->key() == Qt::Key_Escape) {
            m_searchBar->hide();
            m_searchToggleBtn->setChecked(false);
            if (m_outputView) {
                m_outputView->setFocus();
            }
            return true;
        }
        if ((ke->key() == Qt::Key_Return || ke->key() == Qt::Key_Enter) &&
            (ke->modifiers() & Qt::ShiftModifier)) {
            findPrevious();
            return true;
        }
    }
    return QWidget::eventFilter(watched, event);
}

void TerminalWorkspace::onTaskUpdated(const core::Task& task) {
    if (task.beaconId != m_beacon.id) {
        return;
    }

    if (m_lastTaskOutput.size() > kMaxTrackedTasks) {
        m_lastTaskOutput.clear();
        m_lastTaskStatus.clear();
        m_streamedTaskIds.clear();
    }

    const bool hasId = !task.id.isEmpty();
    const bool isError = isErrorTaskStatus(task.status);
    if (hasId && (isCompletedTaskStatus(task.status) || isError)) {
        m_lastCompletedTaskId = task.id;
    }
    const QString kind = isError ? QStringLiteral("error") : QStringLiteral("stdout");

    if (!task.output.isEmpty()) {
        if (hasId) {
            const QString prevOutput = m_lastTaskOutput.value(task.id);
            if (task.output != prevOutput) {
                if (!prevOutput.isEmpty() && task.output.startsWith(prevOutput)) {
                    QString delta = task.output.mid(prevOutput.size());
                    if (!prevOutput.endsWith(QLatin1Char('\n')) &&
                        !prevOutput.endsWith(QLatin1Char('\r'))) {
                        if (delta.startsWith(QStringLiteral("\r\n"))) {
                            delta.remove(0, 2);
                        } else if (delta.startsWith(QLatin1Char('\n')) ||
                                   delta.startsWith(QLatin1Char('\r'))) {
                            delta.remove(0, 1);
                        }
                    }
                    if (!delta.isEmpty()) {
                        appendOutput(delta, kind);
                    }
                } else {
                    appendOutput(task.output, kind);
                }
                m_lastTaskOutput.insert(task.id, task.output);
            }
        } else {
            appendOutput(task.output, kind);
        }
    }

    const QString prevStatus = hasId ? m_lastTaskStatus.value(task.id) : QString();
    if (!task.status.isEmpty() && (!hasId || task.status != prevStatus)) {
        if (hasId) {
            m_lastTaskStatus.insert(task.id, task.status);
        }
        if (isError) {
            const QString label = hasId ? task.id : QStringLiteral("-");
            appendOutput(tr("[任务 #%1] 状态: %2").arg(label, task.status), QStringLiteral("error"));
        } else if (isCompletedTaskStatus(task.status) && task.output.isEmpty() &&
                   !(hasId && m_streamedTaskIds.contains(task.id))) {
            const QString label = hasId ? task.id : QStringLiteral("-");
            appendOutput(tr("[任务 #%1] 已完成").arg(label), QStringLiteral("success"));
        }
    }
}

void TerminalWorkspace::onBeaconOutputChunk(const QString& beaconId,
                                            const QString& taskId,
                                            const QString& chunk,
                                            const QString& streamKind) {
    if (beaconId != m_beacon.id || chunk.isEmpty()) {
        return;
    }
    if (!taskId.isEmpty()) {
        if (m_streamedTaskIds.size() > kMaxTrackedTasks) {
            m_streamedTaskIds.clear();
        }
        m_streamedTaskIds.insert(taskId);
    }
    appendOutput(chunk, streamKind.isEmpty() ? QStringLiteral("stdout") : streamKind);
}

void TerminalWorkspace::onBeaconUpserted(const core::Beacon& beacon) {
    if (beacon.id == m_beacon.id) {
        m_beacon = beacon;
        updateBeaconBadge();
    }
}

} // namespace zshell::ui
