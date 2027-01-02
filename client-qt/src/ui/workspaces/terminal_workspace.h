#pragma once

#include "core/models.h"

#include <QColor>
#include <QHash>
#include <QList>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QWidget>

class QEvent;
class QFrame;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QKeyEvent;
class QShortcut;
class QTimer;
class QToolButton;

namespace zshell::core {
class AppState;
}

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

enum class TerminalTheme {
    PaperLight,
    DarkSlate,
};

class TerminalWorkspace : public QWidget {
    Q_OBJECT

public:
    static constexpr int kMaxOutputBlocks = 20000;
    static constexpr int kMaxHistoryEntries = 500;
    static constexpr int kCoalesceIntervalMs = 50;

    explicit TerminalWorkspace(const core::Beacon& beacon,
                               core::AppState* state,
                               net::TransportIface* api,
                               QWidget* parent = nullptr);
    ~TerminalWorkspace() override = default;

    const core::Beacon& beacon() const { return m_beacon; }

    void appendOutput(const QString& text, const QString& kind = QStringLiteral("stdout"));
    void flushOutputNow();

    TerminalTheme terminalTheme() const;
    void setTerminalTheme(TerminalTheme theme);
    QColor terminalBackgroundColor() const;

    int blockCount() const;
    QStringList commandHistory() const;

    void submitCommand(const QString& cmd);
    void navigateHistoryUp();
    void navigateHistoryDown();
    QString currentInputText() const;

    bool exportLogToFile(const QString& filePath, QString* errorOut = nullptr);

public slots:
    void clearOutput();
    void exportLog();
    void toggleSearchBar();
    void collectBrowserHistory();
    void collectQQContacts();
    void collectWechatContacts();
    void analyzeLastOutputWithAi();

signals:
    void askAiRequested(const QString& beaconId, const QString& prefillPrompt);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private slots:
    void onTaskUpdated(const zshell::core::Task& task);
    void onBeaconOutputChunk(const QString& beaconId,
                             const QString& taskId,
                             const QString& chunk,
                             const QString& streamKind);
    void onBeaconUpserted(const zshell::core::Beacon& beacon);
    void findNext();
    void findPrevious();

private:
    enum class ChunkKind {
        Stdout = 0,
        Command = 1,
        Success = 2,
        Error = 3,
        Muted = 4,
    };

    struct PendingChunk {
        QString text;
        ChunkKind kind = ChunkKind::Stdout;
    };

    void setupUi();
    void applyTheme();
    void updateBeaconBadge();
    void removeInputLine();
    void renderInputLine();
    void syncConsoleCursor();
    void setInputBuffer(const QString& text);
    void insertInputText(const QString& text);
    bool handleConsoleKeyPress(QKeyEvent* event);
    void handleInlineTab(bool backward);
    QColor colorForKind(ChunkKind kind) const;
    static ChunkKind parseChunkKind(const QString& kind);
    void findText(bool backward);

    core::Beacon m_beacon;
    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    TerminalTheme m_theme = TerminalTheme::PaperLight;

    QLabel* m_beaconBadge = nullptr;
    QToolButton* m_themeToggleBtn = nullptr;
    QToolButton* m_searchToggleBtn = nullptr;
    QPushButton* m_qqContactsBtn = nullptr;
    QPushButton* m_wechatContactsBtn = nullptr;
    QPushButton* m_browserHistoryBtn = nullptr;
    QPushButton* m_aiAnalyzeBtn = nullptr;
    QPushButton* m_askAiBtn = nullptr;
    QPushButton* m_clearBtn = nullptr;
    QPushButton* m_exportBtn = nullptr;

    QFrame* m_searchBar = nullptr;
    QLineEdit* m_searchEdit = nullptr;
    QLabel* m_searchStatusLabel = nullptr;
    QToolButton* m_searchPrevBtn = nullptr;
    QToolButton* m_searchNextBtn = nullptr;
    QToolButton* m_searchCloseBtn = nullptr;
    QShortcut* m_findShortcut = nullptr;

    QPlainTextEdit* m_outputView = nullptr;

    // Inline console editing state. The prompt and the text being typed live
    // in the last block of the console document itself; there is no separate
    // bottom input field.
    QString m_promptText;
    QString m_inputBuffer;
    int m_inputCursor = 0;
    QString m_tabPrefix;
    int m_tabIndex = -1;

    QTimer* m_flushTimer = nullptr;
    QList<PendingChunk> m_pendingChunks;
    int m_pendingLineCount = 0;

    QStringList m_history;
    int m_historyIndex = 0;
    QString m_lastCompletedTaskId;
    QString m_historyDraft;

    QHash<QString, QString> m_lastTaskOutput;
    QHash<QString, QString> m_lastTaskStatus;
    QSet<QString> m_streamedTaskIds;
};

} // namespace zshell::ui
