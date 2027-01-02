#include <QtTest/QtTest>

#include <QApplication>
#include <QCoreApplication>
#include <QDockWidget>
#include <QElapsedTimer>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSettings>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QToolButton>
#include <QUrl>
#include <memory>

#include "core/app_state.h"
#include "core/models.h"
#include "net/transport_iface.h"
#include "ui/main_window.h"
#include "ui/theme/light_palette.h"
#include "ui/views/sessions_view.h"
#include "ui/workspaces/terminal_workspace.h"
#include "ui/workspaces/workspace_window.h"

namespace {

struct RecordedPost {
    QString path;
    QJsonValue body;
};

class RecordingTransport : public zshell::net::TransportIface {
    Q_OBJECT
public:
    explicit RecordingTransport(QObject* parent = nullptr) : TransportIface(parent) {}

    void setBaseUrl(const QUrl& url) override { m_baseUrl = url; }
    QUrl baseUrl() const override { return m_baseUrl; }

    void login(const QString&, const QString&, zshell::net::ApiCallback) override {}
    void get(const QString&, zshell::net::ApiCallback cb) override {
        if (cb) {
            cb(QByteArrayLiteral("[]"), 200, {});
        }
    }
    void postJson(const QString& path, const QJsonValue& body, zshell::net::ApiCallback cb) override {
        posts.append({path, body});
        if (cb) {
            if (postResponses.contains(path)) {
                cb(postResponses.value(path), nextPostStatus, nextPostError);
            } else {
                cb(QByteArrayLiteral("{\"task_id\":\"t-1\"}"), nextPostStatus, nextPostError);
            }
        }
    }
    void putJson(const QString&, const QJsonValue&, zshell::net::ApiCallback) override {}
    void deleteReq(const QString&, zshell::net::ApiCallback) override {}
    void postRaw(const QString&, const QByteArray&, const QString&, zshell::net::ApiCallback) override {}

    int nextPostStatus = 200;
    QString nextPostError;
    QHash<QString, QByteArray> postResponses;
    QList<RecordedPost> posts;

private:
    QUrl m_baseUrl;
};

zshell::core::Beacon makeBeacon(const QString& id,
                                   const QString& hostname = QStringLiteral("WIN-DC01"),
                                   const QString& username = QStringLiteral("CORP\\ops"),
                                   const QString& ip = QStringLiteral("10.10.0.10")) {
    zshell::core::Beacon b;
    b.id = id;
    b.hostname = hostname;
    b.internalIp = ip;
    b.username = username;
    b.os = QStringLiteral("windows");
    b.arch = QStringLiteral("amd64");
    b.integrity = QStringLiteral("high");
    b.status = QStringLiteral("online");
    return b;
}

} // namespace

class TerminalWorkspaceTest : public QObject {
    Q_OBJECT

private:
    std::unique_ptr<QTemporaryDir> m_settingsDir;

private slots:
    void initTestCase() {
        QStandardPaths::setTestModeEnabled(true);
        m_settingsDir = std::make_unique<QTemporaryDir>(
            QCoreApplication::applicationDirPath() + QStringLiteral("/terminal-ws-settings-XXXXXX"));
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

    void burstOutputIsCoalescedAndBounded() {
        zshell::core::AppState state;
        RecordingTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-burst"));

        zshell::ui::TerminalWorkspace term(beacon, &state, &transport);

        QElapsedTimer timer;
        timer.start();
        for (int i = 0; i < 25000; ++i) {
            term.appendOutput(QStringLiteral("burst-line-%1").arg(i), QStringLiteral("stdout"));
        }
        // Output should be queued for coalescing rather than synchronously formatted 25k times.
        QCOMPARE(term.blockCount(), 1);

        term.flushOutputNow();
        const qint64 elapsedMs = timer.elapsed();

        QVERIFY2(term.blockCount() <= 20000,
                 qPrintable(QStringLiteral("Expected blockCount <= 20000, got %1").arg(term.blockCount())));
        QVERIFY2(term.blockCount() >= 19000,
                 qPrintable(QStringLiteral("Expected bounded ring buffer near 20000, got %1").arg(term.blockCount())));
        QVERIFY2(elapsedMs < 2000,
                 qPrintable(QStringLiteral("Burst flush took too long: %1 ms").arg(elapsedMs)));

        auto* edit = term.findChild<QPlainTextEdit*>(QStringLiteral("terminalOutputView"));
        QVERIFY(edit != nullptr);
        QVERIFY(edit->toPlainText().contains(QStringLiteral("burst-line-24999")));
        QVERIFY(!edit->toPlainText().contains(QStringLiteral("burst-line-0\n")));

        // Verify 50ms coalescing timer auto-flushes without manual flushOutputNow().
        term.appendOutput(QStringLiteral("auto-flushed-line"), QStringLiteral("success"));
        QTRY_VERIFY_WITH_TIMEOUT(edit->toPlainText().contains(QStringLiteral("auto-flushed-line")), 500);
    }

    void historyNavigationAndThemeToggle() {
        zshell::core::AppState state;
        RecordingTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-hist"));

        zshell::ui::TerminalWorkspace term(beacon, &state, &transport);

        QCOMPARE(term.terminalTheme(), zshell::ui::TerminalTheme::PaperLight);
        QCOMPARE(term.terminalBackgroundColor(), QColor(QStringLiteral("#FAFAFA")));

        term.submitCommand(QStringLiteral("whoami"));
        term.submitCommand(QStringLiteral("ls"));
        term.submitCommand(QStringLiteral("ls")); // adjacent duplicate must be deduplicated

        QCOMPARE(term.commandHistory(), QStringList({QStringLiteral("whoami"), QStringLiteral("ls")}));
        QCOMPARE(transport.posts.size(), 3);
        QCOMPARE(transport.posts.at(0).path, QStringLiteral("/agents/b-hist/command"));
        QCOMPARE(transport.posts.at(0).body.toObject().value(QStringLiteral("command")).toString(),
                 QStringLiteral("whoami"));
        QCOMPARE(transport.posts.at(1).body.toObject().value(QStringLiteral("command")).toString(),
                 QStringLiteral("ls"));

        QVERIFY(term.currentInputText().isEmpty());
        term.navigateHistoryUp();
        QCOMPARE(term.currentInputText(), QStringLiteral("ls"));
        term.navigateHistoryUp();
        QCOMPARE(term.currentInputText(), QStringLiteral("whoami"));
        term.navigateHistoryDown();
        QCOMPARE(term.currentInputText(), QStringLiteral("ls"));
        term.navigateHistoryDown();
        QVERIFY(term.currentInputText().isEmpty());

        auto* themeBtn = term.findChild<QToolButton*>(QStringLiteral("terminalThemeToggleBtn"));
        QVERIFY(themeBtn != nullptr);
        themeBtn->click();

        QCOMPARE(term.terminalTheme(), zshell::ui::TerminalTheme::DarkSlate);
        QCOMPARE(term.terminalBackgroundColor(), QColor(QStringLiteral("#1E2430")));

        themeBtn->click();
        QCOMPARE(term.terminalTheme(), zshell::ui::TerminalTheme::PaperLight);
        QCOMPARE(term.terminalBackgroundColor(), QColor(QStringLiteral("#FAFAFA")));
    }

    void qqContactsButtonDispatchesTaskAndReportsInOutput() {
        zshell::core::AppState state;
        RecordingTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-qq"));
        zshell::ui::TerminalWorkspace term(beacon, &state, &transport);

        auto* btn = term.findChild<QPushButton*>(QStringLiteral("terminalQQContactsBtn"));
        QVERIFY(btn != nullptr);
        btn->click();

        QCOMPARE(transport.posts.size(), 1);
        QCOMPARE(transport.posts.last().path, QStringLiteral("/agents/b-qq/qq_contacts"));
        QCOMPARE(transport.posts.last().body.toObject().value(QStringLiteral("filter")).toString(),
                 QStringLiteral("contacts"));
        term.flushOutputNow();
        auto* edit = term.findChild<QPlainTextEdit*>(QStringLiteral("terminalOutputView"));
        QVERIFY(edit != nullptr);
        QVERIFY2(edit->toPlainText().contains(QStringLiteral("已下发采集任务")),
                 qPrintable(edit->toPlainText()));
    }

    void wechatContactsButtonDispatchesTaskAndReportsInOutput() {
        zshell::core::AppState state;
        RecordingTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-wx"));
        zshell::ui::TerminalWorkspace term(beacon, &state, &transport);

        auto* btn = term.findChild<QPushButton*>(QStringLiteral("terminalWechatContactsBtn"));
        QVERIFY(btn != nullptr);
        btn->click();

        QCOMPARE(transport.posts.size(), 1);
        QCOMPARE(transport.posts.last().path, QStringLiteral("/agents/b-wx/wechat_history"));
        QCOMPARE(transport.posts.last().body.toObject().value(QStringLiteral("filter")).toString(),
                 QStringLiteral("contacts"));
        term.flushOutputNow();
        auto* edit = term.findChild<QPlainTextEdit*>(QStringLiteral("terminalOutputView"));
        QVERIFY(edit != nullptr);
        QVERIFY2(edit->toPlainText().contains(QStringLiteral("已下发采集任务")),
                 qPrintable(edit->toPlainText()));
    }

    void browserHistoryButtonDispatchesTaskAndReportsInOutput() {
        zshell::core::AppState state;
        RecordingTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-hist"));
        zshell::ui::TerminalWorkspace term(beacon, &state, &transport);

        auto* btn = term.findChild<QPushButton*>(QStringLiteral("terminalBrowserHistoryBtn"));
        QVERIFY(btn != nullptr);
        btn->click();

        QCOMPARE(transport.posts.size(), 1);
        QCOMPARE(transport.posts.last().path, QStringLiteral("/agents/b-hist/browser_history"));
        QCOMPARE(transport.posts.last().body.toObject().value(QStringLiteral("browser")).toString(),
                 QStringLiteral("all"));
        term.flushOutputNow();
        auto* edit = term.findChild<QPlainTextEdit*>(QStringLiteral("terminalOutputView"));
        QVERIFY(edit != nullptr);
        QVERIFY2(edit->toPlainText().contains(QStringLiteral("已下发采集任务")),
                 qPrintable(edit->toPlainText()));
    }

    void taskUpdatedForMatchingBeaconStreamsOutput() {
        zshell::core::AppState state;
        RecordingTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-target"));

        zshell::ui::TerminalWorkspace term(beacon, &state, &transport);

        zshell::core::Task otherTask;
        otherTask.id = QStringLiteral("t-other");
        otherTask.beaconId = QStringLiteral("b-other");
        otherTask.command = QStringLiteral("hostname");
        otherTask.status = QStringLiteral("completed");
        otherTask.output = QStringLiteral("FOREIGN-BEACON-SECRET");
        emit state.taskUpdated(otherTask);

        zshell::core::Task matchingTask;
        matchingTask.id = QStringLiteral("t-match");
        matchingTask.beaconId = QStringLiteral("b-target");
        matchingTask.command = QStringLiteral("whoami");
        matchingTask.status = QStringLiteral("running");
        matchingTask.output = QStringLiteral("CORP\\ops");
        emit state.taskUpdated(matchingTask);

        // Incremental update appends only the delta without duplicating earlier chunk.
        matchingTask.status = QStringLiteral("completed");
        matchingTask.output = QStringLiteral("CORP\\ops\nNT AUTHORITY\\INTERACTIVE");
        emit state.taskUpdated(matchingTask);

        term.flushOutputNow();

        auto* edit = term.findChild<QPlainTextEdit*>(QStringLiteral("terminalOutputView"));
        QVERIFY(edit != nullptr);
        const QString text = edit->toPlainText();
        QVERIFY(text.contains(QStringLiteral("CORP\\ops")));
        QVERIFY(text.contains(QStringLiteral("NT AUTHORITY\\INTERACTIVE")));
        QVERIFY(!text.contains(QStringLiteral("CORP\\ops\n\nNT AUTHORITY\\INTERACTIVE")));
        QCOMPARE(text.count(QStringLiteral("CORP\\ops")), 1);
        QVERIFY(!text.contains(QStringLiteral("FOREIGN-BEACON-SECRET")));
    }

    void mainWindowOpensTerminalWorkspaceForBeacon() {
        zshell::core::AppState state;
        RecordingTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-mw-term"), QStringLiteral("APP-09"));
        state.setBeacons({beacon});

        zshell::ui::MainWindow win(&state, &transport);
        win.sessionsView()->selectBeaconById(QStringLiteral("b-mw-term"));
        QVERIFY(win.findChild<QDockWidget*>(QStringLiteral("inspectorDrawer")) == nullptr);

        win.openBeaconWorkspace(QStringLiteral("terminal"), beacon);
        QVERIFY(win.hasWorkspaceWindow(QStringLiteral("terminal:b-mw-term")));
        QVERIFY(win.findChild<QDockWidget*>(QStringLiteral("workspaceDock")) == nullptr);
        auto* window = win.workspaceWindow(QStringLiteral("terminal:b-mw-term"));
        QVERIFY(window != nullptr);
        QVERIFY(window->isWindow());
        QVERIFY(window->isVisible());
        QCOMPARE(window->parentWidget(), nullptr);
        auto* ws = qobject_cast<zshell::ui::TerminalWorkspace*>(window->content());
        QVERIFY(ws != nullptr);
        QCOMPARE(ws->beacon().id, QStringLiteral("b-mw-term"));
        auto* title = window->findChild<QLabel*>(QStringLiteral("workspaceTitleLabel"));
        auto* subtitle = window->findChild<QLabel*>(QStringLiteral("workspaceSubtitleLabel"));
        auto* statusPill = window->findChild<QLabel*>(QStringLiteral("workspaceStatusPill"));
        QVERIFY(title && subtitle && statusPill);
        QVERIFY(title->text().contains(QStringLiteral("APP-09")));
        QVERIFY(subtitle->text().contains(QStringLiteral("CORP\\ops")));
        QVERIFY(subtitle->text().contains(QStringLiteral("10.10.0.10")));
        QCOMPARE(statusPill->text(), QStringLiteral("在线"));
        QCOMPARE(statusPill->property("tone").toString(), QStringLiteral("online"));

        // Re-opening focuses the existing independent window rather than
        // creating a duplicate.
        win.openBeaconWorkspace(QStringLiteral("terminal"), beacon);
        QCOMPARE(win.workspaceWindowCount(), 1);
        QCOMPARE(win.workspaceWindow(QStringLiteral("terminal:b-mw-term")), window);
    }

    void searchClearAndExportLogWork() {
        zshell::core::AppState state;
        RecordingTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-io"));

        zshell::ui::TerminalWorkspace term(beacon, &state, &transport);
        term.appendOutput(QStringLiteral("alpha line"), QStringLiteral("stdout"));
        term.appendOutput(QStringLiteral("needle match here"), QStringLiteral("success"));
        term.flushOutputNow();

        term.toggleSearchBar();
        auto* searchBar = term.findChild<QWidget*>(QStringLiteral("terminalSearchBar"));
        auto* searchEdit = term.findChild<QLineEdit*>(QStringLiteral("terminalSearchEdit"));
        auto* nextBtn = term.findChild<QToolButton*>(QStringLiteral("terminalSearchNextBtn"));
        QVERIFY(searchBar && searchEdit && nextBtn);
        QVERIFY(!searchBar->isHidden());

        searchEdit->setText(QStringLiteral("needle"));
        nextBtn->click();
        auto* edit = term.findChild<QPlainTextEdit*>(QStringLiteral("terminalOutputView"));
        QVERIFY(edit != nullptr);
        QCOMPARE(edit->textCursor().selectedText(), QStringLiteral("needle"));

        const QString logPath = m_settingsDir->filePath(QStringLiteral("exported.log"));
        QString err;
        QVERIFY2(term.exportLogToFile(logPath, &err), qPrintable(err));
        QFile f(logPath);
        QVERIFY(f.open(QIODevice::ReadOnly | QIODevice::Text));
        const QString saved = QString::fromUtf8(f.readAll());
        QVERIFY(saved.contains(QStringLiteral("alpha line")));
        QVERIFY(saved.contains(QStringLiteral("needle match here")));

        auto* clearBtn = term.findChild<QPushButton*>(QStringLiteral("terminalClearBtn"));
        QVERIFY(clearBtn != nullptr);
        clearBtn->click();
        // "Clear" wipes scrollback; only the fresh console prompt line remains.
        QCOMPARE(edit->toPlainText(), QStringLiteral("WIN-DC01> "));
    }

    void tabKeyCompletesBuiltinCommandsAndThemeRetintsMultiColorSpans() {
        zshell::core::AppState state;
        RecordingTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-tab"));

        zshell::ui::TerminalWorkspace term(beacon, &state, &transport);
        term.appendOutput(QStringLiteral("prompt line"), QStringLiteral("command"));
        term.appendOutput(QStringLiteral("ok line"), QStringLiteral("success"));
        term.appendOutput(QStringLiteral("err line"), QStringLiteral("error"));
        term.appendOutput(QStringLiteral("muted line"), QStringLiteral("muted"));
        term.flushOutputNow();

        // Multi-span theme toggle must re-tint without iterator invalidation.
        term.setTerminalTheme(zshell::ui::TerminalTheme::DarkSlate);
        QCOMPARE(term.terminalBackgroundColor(), QColor(QStringLiteral("#1E2430")));
        term.setTerminalTheme(zshell::ui::TerminalTheme::PaperLight);
        QCOMPARE(term.terminalBackgroundColor(), QColor(QStringLiteral("#FAFAFA")));

        // The console surface itself receives typing: there is no separate
        // bottom input line widget.
        QVERIFY(term.findChild<QLineEdit*>(QStringLiteral("terminalInputEdit")) == nullptr);
        auto* input = term.findChild<QPlainTextEdit*>(QStringLiteral("terminalOutputView"));
        QVERIFY(input != nullptr);
        input->setFocus();

        // Unique prefix completes immediately on Tab.
        QTest::keyClicks(input, QStringLiteral("wh"));
        QVERIFY(input->toPlainText().endsWith(QStringLiteral("WIN-DC01> wh")));
        QTest::keyClick(input, Qt::Key_Tab);
        QCOMPARE(term.currentInputText(), QStringLiteral("whoami"));
        QVERIFY(input->toPlainText().endsWith(QStringLiteral("WIN-DC01> whoami")));

        // Ctrl+U clears the prompt line; an ambiguous prefix cycles through
        // matching built-ins in place with repeated Tab (no popup).
        QTest::keyClick(input, Qt::Key_U, Qt::ControlModifier);
        QVERIFY(term.currentInputText().isEmpty());
        QTest::keyClicks(input, QStringLiteral("p"));
        QTest::keyClick(input, Qt::Key_Tab);
        QCOMPARE(term.currentInputText(), QStringLiteral("ps"));
        QTest::keyClick(input, Qt::Key_Tab);
        QCOMPARE(term.currentInputText(), QStringLiteral("pwd"));
        QVERIFY(input->toPlainText().endsWith(QStringLiteral("WIN-DC01> pwd")));
    }

    void streamedTaskOutputAndShellOutputFramesRenderOver4KB() {
        zshell::core::AppState state;
        RecordingTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-stream"));

        zshell::ui::TerminalWorkspace term(beacon, &state, &transport);

        // Build > 4 KB shell result split across multiple task_output frames, matching server_ws.go.
        QString chunk1;
        for (int i = 0; i < 120; ++i) {
            chunk1 += QStringLiteral("stream-line-%1-0123456789abcdef\n").arg(i);
        }
        QString chunk2;
        for (int i = 120; i < 240; ++i) {
            chunk2 += QStringLiteral("stream-line-%1-0123456789abcdef\n").arg(i);
        }
        QVERIFY(chunk1.size() + chunk2.size() > 4096);

        // Foreign beacon's task_output must be ignored.
        state.handleWsFrame(QStringLiteral("task_output"), QJsonObject{
            {QStringLiteral("agent_id"), QStringLiteral("b-other")},
            {QStringLiteral("task_id"), 99},
            {QStringLiteral("chunk"), QStringLiteral("FOREIGN-STREAM-DATA\n")},
            {QStringLiteral("done"), true},
            {QStringLiteral("seq"), 0},
        });

        state.handleWsFrame(QStringLiteral("task_output"), QJsonObject{
            {QStringLiteral("agent_id"), QStringLiteral("b-stream")},
            {QStringLiteral("task_id"), 42},
            {QStringLiteral("chunk"), chunk1},
            {QStringLiteral("done"), false},
            {QStringLiteral("seq"), 0},
        });
        state.handleWsFrame(QStringLiteral("task_output"), QJsonObject{
            {QStringLiteral("agent_id"), QStringLiteral("b-stream")},
            {QStringLiteral("task_id"), 42},
            {QStringLiteral("chunk"), chunk2},
            {QStringLiteral("done"), true},
            {QStringLiteral("seq"), 1},
        });
        // Trailing task_update carries status=completed, result_complete=false, and no result field.
        state.handleWsFrame(QStringLiteral("task_update"), QJsonObject{
            {QStringLiteral("agent_id"), QStringLiteral("b-stream")},
            {QStringLiteral("task_id"), 42},
            {QStringLiteral("task_type"), QStringLiteral("shell")},
            {QStringLiteral("status"), QStringLiteral("completed")},
            {QStringLiteral("command"), QStringLiteral("dir /s")},
            {QStringLiteral("result_complete"), false},
        });

        // Unsolicited base64-encoded shell_output frame for the same beacon.
        const QByteArray shellText("interactive-shell-line\n");
        state.handleWsFrame(QStringLiteral("shell_output"), QJsonObject{
            {QStringLiteral("agent_id"), QStringLiteral("b-stream")},
            {QStringLiteral("shell_id"), QStringLiteral("sh_7")},
            {QStringLiteral("data"), QString::fromLatin1(shellText.toBase64())},
            {QStringLiteral("encoding"), QStringLiteral("base64")},
        });

        term.flushOutputNow();

        auto* edit = term.findChild<QPlainTextEdit*>(QStringLiteral("terminalOutputView"));
        QVERIFY(edit != nullptr);
        const QString rendered = edit->toPlainText();
        QVERIFY(rendered.contains(QStringLiteral("stream-line-0-0123456789abcdef")));
        QVERIFY(rendered.contains(QStringLiteral("stream-line-239-0123456789abcdef")));
        QVERIFY(rendered.contains(QStringLiteral("interactive-shell-line")));
        QVERIFY(!rendered.contains(QStringLiteral("FOREIGN-STREAM-DATA")));
        QVERIFY(!rendered.contains(QStringLiteral("[任务 #42] 已完成")));
    }

    void typingHappensDirectlyInsideConsoleSurfaceWithoutInputWidget() {
        zshell::core::AppState state;
        RecordingTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-inline"));

        zshell::ui::TerminalWorkspace term(beacon, &state, &transport);
        term.resize(900, 500);
        term.show();
        QVERIFY(QTest::qWaitForWindowExposed(&term));

        auto* output = term.findChild<QPlainTextEdit*>(QStringLiteral("terminalOutputView"));
        QVERIFY(output != nullptr);
        QVERIFY(output->isReadOnly());

        // No separate input field / docked bar / send button exists anywhere.
        QVERIFY(term.findChild<QLineEdit*>(QStringLiteral("terminalInputEdit")) == nullptr);
        QVERIFY(term.findChild<QWidget*>(QStringLiteral("terminalInputFrame")) == nullptr);
        QVERIFY(term.findChild<QPushButton*>(QStringLiteral("terminalSendBtn")) == nullptr);
        QCOMPARE(term.focusProxy(), static_cast<QWidget*>(output));

        // The caret lives on the last line of the console document, right in
        // the surface itself.
        QVERIFY(output->toPlainText().endsWith(QStringLiteral("WIN-DC01> ")));
        output->setFocus();
        QVERIFY(output->hasFocus());

        // Typing + Enter directly in the console sends the command, like a
        // shell. Text is edited only at the trailing prompt line.
        QTest::keyClicks(output, QStringLiteral("whoami"));
        QCOMPARE(term.currentInputText(), QStringLiteral("whoami"));
        QCOMPARE(output->toPlainText(), QStringLiteral("WIN-DC01> whoami"));
        QTest::keyClick(output, Qt::Key_Return);
        QCOMPARE(transport.posts.size(), 1);
        QCOMPARE(transport.posts.at(0).body.toObject().value(QStringLiteral("command")).toString(),
                 QStringLiteral("whoami"));
        QVERIFY(term.currentInputText().isEmpty());
        term.flushOutputNow();
        QString text = output->toPlainText();
        QVERIFY(text.contains(QStringLiteral("WIN-DC01> whoami")));
        QVERIFY(text.endsWith(QStringLiteral("WIN-DC01> ")));

        // Output appended later is inserted above the prompt line; the prompt
        // always remains the last line of the console.
        for (int i = 0; i < 80; ++i) {
            term.appendOutput(QStringLiteral("line-%1").arg(i), QStringLiteral("stdout"));
        }
        term.flushOutputNow();
        text = output->toPlainText();
        QVERIFY(text.endsWith(QStringLiteral("line-79\nWIN-DC01> ")));
        QCOMPARE(text.count(QStringLiteral("WIN-DC01> ")), 2); // the submitted echo + live prompt

        // Editing keys operate on the prompt line in place.
        QTest::keyClicks(output, QStringLiteral("abc"));
        QTest::keyClick(output, Qt::Key_Left);
        QTest::keyClicks(output, QStringLiteral("X"));
        QCOMPARE(term.currentInputText(), QStringLiteral("abXc"));
        QTest::keyClick(output, Qt::Key_Backspace);
        QCOMPARE(term.currentInputText(), QStringLiteral("abc"));
        QTest::keyClick(output, Qt::Key_Home);
        QTest::keyClicks(output, QStringLiteral("Z"));
        QCOMPARE(term.currentInputText(), QStringLiteral("Zabc"));
        // Caret sits after "Z"; Delete removes the character to its right.
        QTest::keyClick(output, Qt::Key_Delete);
        QCOMPARE(term.currentInputText(), QStringLiteral("Zbc"));
        QVERIFY(output->toPlainText().endsWith(QStringLiteral("WIN-DC01> Zbc")));
    }

    void aiAnalyzeLastOutputAndAskAiSignalWorkWithinMinWidth() {
        zshell::core::AppState state;
        RecordingTransport transport;
        transport.postResponses.insert(
            QStringLiteral("/api/ai/analyze-result"),
            QByteArrayLiteral("{\"success\":true,\"data\":{\"analysis\":{"
                              "\"summary\":\"Host has Windows Defender active.\","
                              "\"highlights\":[{\"kind\":\"av\",\"severity\":\"high\",\"text\":\"MsMpEng.exe running\"}],"
                              "\"next_steps\":[\"Use quiet recon tools\"]}}}"));
        const auto beacon = makeBeacon(QStringLiteral("b-ai-term"));
        zshell::ui::TerminalWorkspace term(beacon, &state, &transport);

        // Toolbar must keep TerminalWorkspace compact (<= 760px) and free of inline styles.
        QVERIFY2(term.minimumSizeHint().width() <= 760,
                 qPrintable(QStringLiteral("TerminalWorkspace min width too large: %1").arg(term.minimumSizeHint().width())));
        for (QWidget* w : term.findChildren<QWidget*>()) {
            QVERIFY2(w->styleSheet().isEmpty(), qPrintable(QStringLiteral("Inline stylesheet on: ") + w->objectName()));
        }

        auto* analyzeBtn = term.findChild<QPushButton*>(QStringLiteral("terminalAiAnalyzeBtn"));
        auto* askAiBtn = term.findChild<QPushButton*>(QStringLiteral("terminalAskAiBtn"));
        auto* output = term.findChild<QPlainTextEdit*>(QStringLiteral("terminalOutputView"));
        QVERIFY(analyzeBtn && askAiBtn && output);

        // Emit a completed task for this beacon so m_lastCompletedTaskId is recorded.
        state.handleWsFrame(QStringLiteral("task_update"), QJsonObject{
            {QStringLiteral("agent_id"), QStringLiteral("b-ai-term")},
            {QStringLiteral("task_id"), 77},
            {QStringLiteral("task_type"), QStringLiteral("shell")},
            {QStringLiteral("status"), QStringLiteral("completed")},
            {QStringLiteral("result"), QStringLiteral("MsMpEng.exe 1234")},
        });
        term.flushOutputNow();

        transport.posts.clear();
        analyzeBtn->click();
        term.flushOutputNow();

        bool sawAnalyze = false;
        for (const auto& p : transport.posts) {
            if (p.path == QLatin1String("/api/ai/analyze-result")) {
                QCOMPARE(p.body.toObject().value(QStringLiteral("task_id")).toInt(), 77);
                sawAnalyze = true;
            }
        }
        QVERIFY(sawAnalyze);
        const QString text = output->toPlainText();
        QVERIFY(text.contains(QStringLiteral("AI 分析")));
        QVERIFY(text.contains(QStringLiteral("Windows Defender active")));
        QVERIFY(text.contains(QStringLiteral("MsMpEng.exe running")));

        QSignalSpy askSpy(&term, &zshell::ui::TerminalWorkspace::askAiRequested);
        askAiBtn->click();
        QCOMPARE(askSpy.count(), 1);
        QCOMPARE(askSpy.at(0).at(0).toString(), QStringLiteral("b-ai-term"));
    }
};

QTEST_MAIN(TerminalWorkspaceTest)
#include "test_terminal_workspace.moc"
