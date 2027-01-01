#include "ui/workspaces/remote_desktop_workspace.h"

#include "core/app_state.h"
#include "net/live_desktop_client.h"
#include "net/transport_iface.h"
#include "ui/theme/theme_tokens.h"
#include "ui/workspaces/screen_canvas_widget.h"

#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDateTime>
#include <QFileDialog>
#include <QFrame>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSplitter>
#include <QTabWidget>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>
#include <algorithm>

namespace zshell::ui {
namespace {

QString formatHttpError(int status, const QString& err) {
    if (!err.isEmpty()) {
        return err;
    }
    return QObject::tr("HTTP %1").arg(status);
}

QJsonObject unwrapDataObject(const QByteArray& body) {
    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(body, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        return {};
    }
    const QJsonObject root = doc.object();
    if (root.value(QStringLiteral("data")).isObject()) {
        return root.value(QStringLiteral("data")).toObject();
    }
    return root;
}

QByteArray decodeImageField(const QString& rawValue) {
    QString raw = rawValue.trimmed();
    if (raw.isEmpty()) {
        return {};
    }
    const qsizetype marker = raw.indexOf(QStringLiteral("base64,"));
    if (marker >= 0) {
        raw = raw.mid(marker + 7);
    }
    return QByteArray::fromBase64(raw.toLatin1());
}

QString qtButtonToString(int button) {
    if (button == static_cast<int>(Qt::RightButton)) {
        return QStringLiteral("right");
    }
    if (button == static_cast<int>(Qt::MiddleButton)) {
        return QStringLiteral("middle");
    }
    return QStringLiteral("left");
}

QString qtButtonToClickType(int button) {
    if (button == static_cast<int>(Qt::RightButton)) {
        return QStringLiteral("click_right");
    }
    if (button == static_cast<int>(Qt::MiddleButton)) {
        return QStringLiteral("click_middle");
    }
    return QStringLiteral("click");
}

QJsonArray qtModifiersToArray(int modifiers) {
    QJsonArray mods;
    if (modifiers & Qt::ControlModifier) {
        mods.append(QStringLiteral("ctrl"));
    }
    if (modifiers & Qt::AltModifier) {
        mods.append(QStringLiteral("alt"));
    }
    if (modifiers & Qt::ShiftModifier) {
        mods.append(QStringLiteral("shift"));
    }
    if (modifiers & Qt::MetaModifier) {
        mods.append(QStringLiteral("meta"));
    }
    return mods;
}

} // namespace

RemoteDesktopWorkspace::RemoteDesktopWorkspace(const core::Beacon& beacon,
                                               core::AppState* state,
                                               net::TransportIface* api,
                                               QWidget* parent)
    : QWidget(parent),
      m_beacon(beacon),
      m_state(state),
      m_api(api),
      m_liveClient(new net::LiveDesktopClient(api, beacon.id, this)),
      m_pollTimer(new QTimer(this)) {
    setProperty("surface", QStringLiteral("canvas"));
    setMinimumHeight(280);

    setupUi();

    connect(m_liveClient, &net::LiveDesktopClient::tileFrameReceived,
            this, &RemoteDesktopWorkspace::onLiveTileFrame);
    connect(m_liveClient, &net::LiveDesktopClient::statusChanged,
            this, &RemoteDesktopWorkspace::onLiveStatusChanged);
    connect(m_liveClient, &net::LiveDesktopClient::sessionFailed,
            this, &RemoteDesktopWorkspace::onLiveSessionFailed);
    connect(m_liveClient, &net::LiveDesktopClient::sessionEnded,
            this, &RemoteDesktopWorkspace::onLiveSessionEnded);
    connect(m_liveClient, &net::LiveDesktopClient::inputError,
            this, &RemoteDesktopWorkspace::onLiveInputProblem);
    connect(m_liveClient, &net::LiveDesktopClient::inputRejected,
            this, &RemoteDesktopWorkspace::onLiveInputProblem);
    connect(m_liveClient, &net::LiveDesktopClient::controlChanged,
            this, &RemoteDesktopWorkspace::onLiveControlChanged);
    connect(m_liveClient, &net::LiveDesktopClient::clipboardReceived,
            this, &RemoteDesktopWorkspace::onClipboardReceived);
    connect(m_liveClient, &net::LiveDesktopClient::clipboardHistoryReceived,
            this, &RemoteDesktopWorkspace::onClipboardHistoryReceived);
    connect(m_liveClient, &net::LiveDesktopClient::clipboardError,
            this, &RemoteDesktopWorkspace::onClipboardError);
    connect(m_liveClient, &net::LiveDesktopClient::stopped, this, [this]() {
        m_pendingLiveStart = false;
        m_liveActive = false;
        resetClipboardPanel();
        syncLiveButton(false);
        updateToolbarState();
    });

    m_pollTimer->setInterval(1000);
    connect(m_pollTimer, &QTimer::timeout, this, &RemoteDesktopWorkspace::fetchLatestScreenshot);

    if (m_state) {
        connect(m_state, &core::AppState::screenFrameReceived,
                this, &RemoteDesktopWorkspace::onScreenFrameReceived);
        connect(m_state, &core::AppState::screenStreamError,
                this, &RemoteDesktopWorkspace::onScreenStreamError);
        connect(m_state, &core::AppState::taskUpdated,
                this, &RemoteDesktopWorkspace::onTaskUpdated);
    }

    updateToolbarState();
    if (m_api && !m_beacon.id.isEmpty()) {
        fetchLatestScreenshot();
    }
}

RemoteDesktopWorkspace::~RemoteDesktopWorkspace() {
    if (m_pollTimer) {
        m_pollTimer->stop();
    }
    if (m_chatPollTimer) {
        m_chatPollTimer->stop();
    }
    if (m_liveClient && (m_liveActive || m_pendingLiveStart || m_liveClient->isActive())) {
        // Tell the server (and agent) to release the live session instead of
        // waiting for its idle timeout. Detach this workspace first: the
        // destructor is already running and must not receive status signals.
        QObject::disconnect(m_liveClient, nullptr, this, nullptr);
        m_liveClient->stop();
    }
}

void RemoteDesktopWorkspace::setupUi() {
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(16, 12, 16, 14);
    rootLayout->setSpacing(10);

    auto* toolbar = new QFrame(this);
    toolbar->setObjectName(QStringLiteral("screenToolbarCard"));
    toolbar->setProperty("panel", QStringLiteral("surface"));
    auto* tbWrap = new QVBoxLayout(toolbar);
    tbWrap->setContentsMargins(12, 8, 12, 8);
    tbWrap->setSpacing(6);

    auto* tbRow1 = new QHBoxLayout();
    tbRow1->setContentsMargins(0, 0, 0, 0);
    tbRow1->setSpacing(8);

    m_startBtn = new QPushButton(tr("开始监控"), toolbar);
    m_startBtn->setObjectName(QStringLiteral("screenStartBtn"));
    m_startBtn->setProperty("variant", QStringLiteral("primary"));
    m_startBtn->setFixedHeight(30);
    connect(m_startBtn, &QPushButton::clicked, this, &RemoteDesktopWorkspace::startMonitoring);
    tbRow1->addWidget(m_startBtn);

    m_stopBtn = new QPushButton(tr("停止监控"), toolbar);
    m_stopBtn->setObjectName(QStringLiteral("screenStopBtn"));
    m_stopBtn->setFixedHeight(30);
    connect(m_stopBtn, &QPushButton::clicked, this, &RemoteDesktopWorkspace::stopMonitoring);
    tbRow1->addWidget(m_stopBtn);

    // Native live desktop: change-only 64 px tiles over the operator signaling
    // socket. No QtWebEngine / QtMultimedia modules and no ffmpeg on the target
    // are needed, so this is the default real-time path on the stock Qt build.
    m_liveBtn = new QToolButton(toolbar);
    m_liveBtn->setObjectName(QStringLiteral("screenLiveBtn"));
    m_liveBtn->setProperty("chip", true);
    m_liveBtn->setText(tr("实时桌面"));
    m_liveBtn->setCheckable(true);
    m_liveBtn->setFixedHeight(30);
    m_liveBtn->setToolTip(tr("实时桌面（变块流，无需 ffmpeg / WebEngine）：点击开始或停止"));
    connect(m_liveBtn, &QToolButton::toggled, this, &RemoteDesktopWorkspace::onLiveToggled);
    tbRow1->addWidget(m_liveBtn);

    m_liveStatusLabel = new QLabel(tr("实时：空闲"), toolbar);
    m_liveStatusLabel->setObjectName(QStringLiteral("screenLiveStatus"));
    m_liveStatusLabel->setProperty("role", QStringLiteral("secondary"));
    tbRow1->addWidget(m_liveStatusLabel);

    m_inputToggleBtn = new QToolButton(toolbar);
    m_inputToggleBtn->setObjectName(QStringLiteral("screenInputToggleBtn"));
    m_inputToggleBtn->setProperty("chip", true);
    m_inputToggleBtn->setText(tr("键鼠控制"));
    m_inputToggleBtn->setCheckable(true);
    m_inputToggleBtn->setFixedHeight(30);
    connect(m_inputToggleBtn, &QToolButton::toggled, this, &RemoteDesktopWorkspace::onInputToggled);
    tbRow1->addWidget(m_inputToggleBtn);

    tbRow1->addStretch(1);

    m_metaLabel = new QLabel(tr("空闲"), toolbar);
    m_metaLabel->setObjectName(QStringLiteral("screenMetaLabel"));
    m_metaLabel->setProperty("role", QStringLiteral("muted"));
    m_metaLabel->setFont(theme::Tokens::monoFont(8.5));
    tbRow1->addWidget(m_metaLabel);
    tbWrap->addLayout(tbRow1);

    auto* tbDivider = new QFrame(toolbar);
    tbDivider->setFrameShape(QFrame::HLine);
    tbDivider->setProperty("role", QStringLiteral("divider"));
    tbDivider->setFixedHeight(1);
    tbWrap->addWidget(tbDivider);

    auto* tbRow2 = new QHBoxLayout();
    tbRow2->setContentsMargins(0, 0, 0, 0);
    tbRow2->setSpacing(8);

    m_snapshotBtn = new QPushButton(tr("单次截屏"), toolbar);
    m_snapshotBtn->setObjectName(QStringLiteral("screenSnapshotBtn"));
    m_snapshotBtn->setFixedHeight(28);
    connect(m_snapshotBtn, &QPushButton::clicked, this, &RemoteDesktopWorkspace::requestSingleScreenshot);
    tbRow2->addWidget(m_snapshotBtn);

    auto* intervalLbl = new QLabel(tr("频率"), toolbar);
    intervalLbl->setProperty("role", QStringLiteral("muted"));
    tbRow2->addWidget(intervalLbl);

    m_intervalCombo = new QComboBox(toolbar);
    m_intervalCombo->setObjectName(QStringLiteral("screenIntervalCombo"));
    m_intervalCombo->setFixedHeight(28);
    m_intervalCombo->setMinimumWidth(88);
    m_intervalCombo->addItem(tr("1 秒/帧"), QStringLiteral("1"));
    m_intervalCombo->addItem(tr("2 秒/帧"), QStringLiteral("2"));
    m_intervalCombo->addItem(tr("5 秒/帧"), QStringLiteral("5"));
    m_intervalCombo->addItem(tr("10 秒/帧"), QStringLiteral("10"));
    m_intervalCombo->setCurrentIndex(1);
    tbRow2->addWidget(m_intervalCombo);

    auto* qualityLbl = new QLabel(tr("画质"), toolbar);
    qualityLbl->setProperty("role", QStringLiteral("muted"));
    tbRow2->addWidget(qualityLbl);

    m_qualityCombo = new QComboBox(toolbar);
    m_qualityCombo->setObjectName(QStringLiteral("screenQualityCombo"));
    m_qualityCombo->setFixedHeight(28);
    m_qualityCombo->setMinimumWidth(96);
    m_qualityCombo->addItem(tr("低 (low)"), QStringLiteral("low"));
    m_qualityCombo->addItem(tr("中 (medium)"), QStringLiteral("medium"));
    m_qualityCombo->addItem(tr("高 (high)"), QStringLiteral("high"));
    m_qualityCombo->setCurrentIndex(1);
    tbRow2->addWidget(m_qualityCombo);

    m_saveBtn = new QPushButton(tr("保存截屏"), toolbar);
    m_saveBtn->setObjectName(QStringLiteral("screenSaveBtn"));
    m_saveBtn->setFixedHeight(28);
    connect(m_saveBtn, &QPushButton::clicked, this, &RemoteDesktopWorkspace::saveScreenshot);
    tbRow2->addWidget(m_saveBtn);

    // Server-side screen recording (POST /agents/:id/screen_record). Recording
    // is independent of the snapshot polling loop: start/stop only dispatch the
    // screen_record_start / screen_record_stop tasks.
    m_recordStartBtn = new QPushButton(tr("开始录屏"), toolbar);
    m_recordStartBtn->setObjectName(QStringLiteral("screenRecordStartBtn"));
    m_recordStartBtn->setFixedHeight(28);
    connect(m_recordStartBtn, &QPushButton::clicked, this, &RemoteDesktopWorkspace::startScreenRecording);
    tbRow2->addWidget(m_recordStartBtn);

    m_recordStopBtn = new QPushButton(tr("停止录屏"), toolbar);
    m_recordStopBtn->setObjectName(QStringLiteral("screenRecordStopBtn"));
    m_recordStopBtn->setFixedHeight(28);
    m_recordStopBtn->setEnabled(false);
    connect(m_recordStopBtn, &QPushButton::clicked, this, &RemoteDesktopWorkspace::stopScreenRecording);
    tbRow2->addWidget(m_recordStopBtn);

    m_recordStatusLabel = new QLabel(tr("未录制"), toolbar);
    m_recordStatusLabel->setObjectName(QStringLiteral("screenRecordStatus"));
    m_recordStatusLabel->setProperty("role", QStringLiteral("muted"));
    tbRow2->addWidget(m_recordStatusLabel);

    tbRow2->addStretch(1);
    tbWrap->addLayout(tbRow2);

    rootLayout->addWidget(toolbar);

    m_errorBanner = new QFrame(this);
    m_errorBanner->setObjectName(QStringLiteral("screenErrorBanner"));
    m_errorBanner->setProperty("role", QStringLiteral("errorBanner"));
    auto* errLayout = new QHBoxLayout(m_errorBanner);
    errLayout->setContentsMargins(12, 8, 10, 8);
    errLayout->setSpacing(8);
    m_errorLabel = new QLabel(m_errorBanner);
    m_errorLabel->setObjectName(QStringLiteral("screenErrorLabel"));
    m_errorLabel->setProperty("role", QStringLiteral("error"));
    m_errorLabel->setWordWrap(true);
    errLayout->addWidget(m_errorLabel, 1);
    auto* errCloseBtn = new QToolButton(m_errorBanner);
    errCloseBtn->setText(tr("关闭"));
    errCloseBtn->setProperty("role", QStringLiteral("errorLink"));
    connect(errCloseBtn, &QToolButton::clicked, this, &RemoteDesktopWorkspace::clearErrorBanner);
    errLayout->addWidget(errCloseBtn);
    m_errorBanner->hide();
    rootLayout->addWidget(m_errorBanner);

    auto* bodySplitter = new QSplitter(Qt::Vertical, this);
    bodySplitter->setObjectName(QStringLiteral("screenBodySplitter"));
    bodySplitter->setChildrenCollapsible(false);

    m_canvas = new ScreenCanvasWidget(bodySplitter);
    m_canvas->setObjectName(QStringLiteral("screenCanvas"));
    m_canvas->setMinimumHeight(220);
    connect(m_canvas, &ScreenCanvasWidget::remoteMouseEvent,
            this, &RemoteDesktopWorkspace::onRemoteMouseEvent);
    connect(m_canvas, &ScreenCanvasWidget::remoteKeyEvent,
            this, &RemoteDesktopWorkspace::onRemoteKeyEvent);
    connect(m_canvas, &ScreenCanvasWidget::frameUpdated,
            this, &RemoteDesktopWorkspace::onCanvasFrameUpdated);
    bodySplitter->addWidget(m_canvas);

    auto* toolsTabs = new QTabWidget(bodySplitter);
    toolsTabs->setObjectName(QStringLiteral("screenToolsTabs"));
    toolsTabs->setProperty("compact", true);
    toolsTabs->setDocumentMode(true);
    toolsTabs->setMinimumHeight(130);

    // Live clipboard over the same operator signaling socket as the tile
    // stream. The agent watches its clipboard (clipboard_watch), the server
    // validates/rate-limits/audits clipboard_set and history, and nothing here
    // creates HTTP tasks. Available while a live session is active.
    auto* clipPanel = new QFrame(toolsTabs);
    clipPanel->setObjectName(QStringLiteral("screenClipboardPanel"));
    clipPanel->setProperty("panel", QStringLiteral("surface"));
    auto* clipLayout = new QVBoxLayout(clipPanel);
    clipLayout->setContentsMargins(12, 10, 12, 10);
    clipLayout->setSpacing(8);

    auto* clipTop = new QHBoxLayout();
    clipTop->setSpacing(8);
    auto* clipLbl = new QLabel(tr("实时剪贴板"), clipPanel);
    clipLbl->setProperty("role", QStringLiteral("secondary"));
    clipTop->addWidget(clipLbl);

    m_clipboardSyncBtn = new QToolButton(clipPanel);
    m_clipboardSyncBtn->setObjectName(QStringLiteral("screenClipboardSyncBtn"));
    m_clipboardSyncBtn->setProperty("chip", true);
    m_clipboardSyncBtn->setText(tr("实时同步：开"));
    m_clipboardSyncBtn->setCheckable(true);
    m_clipboardSyncBtn->setChecked(true);
    m_clipboardSyncBtn->setFixedHeight(28);
    m_clipboardSyncBtn->setToolTip(tr("实时桌面连接期间，目标机剪贴板变化会推送到这里（clipboard_watch）"));
    connect(m_clipboardSyncBtn, &QToolButton::toggled, this,
            &RemoteDesktopWorkspace::onClipboardSyncToggled);
    clipTop->addWidget(m_clipboardSyncBtn);

    m_clipboardSendBtn = new QPushButton(tr("发送到目标"), clipPanel);
    m_clipboardSendBtn->setObjectName(QStringLiteral("screenClipboardSendBtn"));
    m_clipboardSendBtn->setFixedHeight(28);
    m_clipboardSendBtn->setToolTip(tr("把下方文本写入目标机剪贴板（clipboard_set，需要控制权）"));
    connect(m_clipboardSendBtn, &QPushButton::clicked, this,
            &RemoteDesktopWorkspace::pushClipboardToTarget);
    clipTop->addWidget(m_clipboardSendBtn);

    m_clipboardGetBtn = new QPushButton(tr("读取目标"), clipPanel);
    m_clipboardGetBtn->setObjectName(QStringLiteral("screenClipboardGetBtn"));
    m_clipboardGetBtn->setFixedHeight(28);
    m_clipboardGetBtn->setToolTip(tr("请求目标机当前剪贴板（clipboard_get）"));
    connect(m_clipboardGetBtn, &QPushButton::clicked, this,
            &RemoteDesktopWorkspace::pullClipboardFromTarget);
    clipTop->addWidget(m_clipboardGetBtn);

    m_clipboardLocalPasteBtn = new QPushButton(tr("粘贴本机"), clipPanel);
    m_clipboardLocalPasteBtn->setObjectName(QStringLiteral("screenClipboardPasteBtn"));
    m_clipboardLocalPasteBtn->setFixedHeight(28);
    m_clipboardLocalPasteBtn->setToolTip(tr("把操作员本机剪贴板内容填入编辑框"));
    connect(m_clipboardLocalPasteBtn, &QPushButton::clicked, this,
            &RemoteDesktopWorkspace::pasteLocalClipboardIntoEditor);
    clipTop->addWidget(m_clipboardLocalPasteBtn);

    m_clipboardLocalCopyBtn = new QPushButton(tr("复制目标内容到本机"), clipPanel);
    m_clipboardLocalCopyBtn->setObjectName(QStringLiteral("screenClipboardCopyBtn"));
    m_clipboardLocalCopyBtn->setFixedHeight(28);
    m_clipboardLocalCopyBtn->setToolTip(tr("把最近一次收到的目标机剪贴板文本写入操作员本机剪贴板"));
    connect(m_clipboardLocalCopyBtn, &QPushButton::clicked, this,
            &RemoteDesktopWorkspace::copyTargetClipboardToLocal);
    clipTop->addWidget(m_clipboardLocalCopyBtn);

    clipTop->addStretch(1);
    m_clipboardStatusLabel = new QLabel(tr("未同步"), clipPanel);
    m_clipboardStatusLabel->setObjectName(QStringLiteral("screenClipboardStatus"));
    m_clipboardStatusLabel->setProperty("role", QStringLiteral("secondary"));
    clipTop->addWidget(m_clipboardStatusLabel);
    clipLayout->addLayout(clipTop);

    auto* clipBottom = new QHBoxLayout();
    clipBottom->setSpacing(8);
    m_clipboardEdit = new QPlainTextEdit(clipPanel);
    m_clipboardEdit->setObjectName(QStringLiteral("screenClipboardEdit"));
    m_clipboardEdit->setFont(theme::Tokens::monoFont(8.5));
    m_clipboardEdit->setMinimumHeight(56);
    m_clipboardEdit->setPlaceholderText(tr("目标剪贴板文本（≤64 KiB）；可粘贴本机内容后点「发送到目标」"));
    clipBottom->addWidget(m_clipboardEdit, 1);

    auto* clipHistoryCol = new QVBoxLayout();
    clipHistoryCol->setSpacing(6);
    m_clipboardHistoryBtn = new QPushButton(tr("历史"), clipPanel);
    m_clipboardHistoryBtn->setObjectName(QStringLiteral("screenClipboardHistoryBtn"));
    m_clipboardHistoryBtn->setFixedHeight(26);
    m_clipboardHistoryBtn->setToolTip(tr("请求目标机保留的最近 20 条剪贴板预览（clipboard_history）"));
    connect(m_clipboardHistoryBtn, &QPushButton::clicked, this,
            &RemoteDesktopWorkspace::requestClipboardHistory);
    clipHistoryCol->addWidget(m_clipboardHistoryBtn);
    m_clipboardHistoryCombo = new QComboBox(clipPanel);
    m_clipboardHistoryCombo->setObjectName(QStringLiteral("screenClipboardHistoryCombo"));
    m_clipboardHistoryCombo->setFixedHeight(28);
    m_clipboardHistoryCombo->setMinimumWidth(180);
    m_clipboardHistoryCombo->setPlaceholderText(tr("选择历史条目载入编辑框"));
    connect(m_clipboardHistoryCombo, QOverload<int>::of(&QComboBox::activated), this,
            &RemoteDesktopWorkspace::onClipboardHistoryActivated);
    clipHistoryCol->addWidget(m_clipboardHistoryCombo);
    clipHistoryCol->addStretch(1);
    clipBottom->addLayout(clipHistoryCol);
    clipLayout->addLayout(clipBottom, 1);
    toolsTabs->addTab(clipPanel, tr("实时剪贴板"));

    // Remote chat session panel (POST /agents/:id/remote_chat op=open|send|close).
    // The agent creates a topmost window on the target; each op returns a task
    // id that is polled via GET /agents/:id/tasks/:taskId and its output is
    // appended to the read-only transcript below.
    auto* chatPanel = new QFrame(toolsTabs);
    chatPanel->setObjectName(QStringLiteral("screenChatPanel"));
    chatPanel->setProperty("panel", QStringLiteral("surface"));
    auto* chatLayout = new QVBoxLayout(chatPanel);
    chatLayout->setContentsMargins(12, 10, 12, 10);
    chatLayout->setSpacing(8);

    auto* chatTop = new QHBoxLayout();
    chatTop->setSpacing(8);
    auto* chatLbl = new QLabel(tr("远程交谈"), chatPanel);
    chatLbl->setProperty("role", QStringLiteral("secondary"));
    chatTop->addWidget(chatLbl);

    m_chatLockCheck = new QCheckBox(tr("锁屏模式"), chatPanel);
    m_chatLockCheck->setObjectName(QStringLiteral("screenChatLockCheck"));
    m_chatLockCheck->setToolTip(tr("全屏置顶窗口（不是系统锁屏，Alt+F4 仍可关闭）"));
    chatTop->addWidget(m_chatLockCheck);

    m_chatOpenBtn = new QPushButton(tr("打开交谈窗口"), chatPanel);
    m_chatOpenBtn->setObjectName(QStringLiteral("screenChatOpenBtn"));
    m_chatOpenBtn->setFixedHeight(28);
    connect(m_chatOpenBtn, &QPushButton::clicked, this, &RemoteDesktopWorkspace::openRemoteChat);
    chatTop->addWidget(m_chatOpenBtn);

    m_chatSessionEdit = new QLineEdit(chatPanel);
    m_chatSessionEdit->setObjectName(QStringLiteral("screenChatSessionEdit"));
    m_chatSessionEdit->setPlaceholderText(tr("会话 ID（chat-…，open 后自动填入）"));
    m_chatSessionEdit->setFixedHeight(28);
    m_chatSessionEdit->setMinimumWidth(180);
    chatTop->addWidget(m_chatSessionEdit, 1);

    m_chatStatusLabel = new QLabel(tr("未打开"), chatPanel);
    m_chatStatusLabel->setObjectName(QStringLiteral("screenChatStatus"));
    m_chatStatusLabel->setProperty("role", QStringLiteral("secondary"));
    chatTop->addWidget(m_chatStatusLabel);
    chatLayout->addLayout(chatTop);

    m_chatTranscriptEdit = new QPlainTextEdit(chatPanel);
    m_chatTranscriptEdit->setObjectName(QStringLiteral("screenChatTranscript"));
    m_chatTranscriptEdit->setReadOnly(true);
    m_chatTranscriptEdit->setMaximumBlockCount(2000);
    m_chatTranscriptEdit->setFont(theme::Tokens::monoFont(8.5));
    m_chatTranscriptEdit->setMinimumHeight(56);
    m_chatTranscriptEdit->setPlaceholderText(tr("会话记录（只读）：打开/发送/关闭的任务输出会追加在这里"));
    chatLayout->addWidget(m_chatTranscriptEdit, 1);

    auto* chatBottom = new QHBoxLayout();
    chatBottom->setSpacing(8);
    m_chatInputEdit = new QLineEdit(chatPanel);
    m_chatInputEdit->setObjectName(QStringLiteral("screenChatInputEdit"));
    m_chatInputEdit->setPlaceholderText(tr("发送到目标窗口的文字（≤1024 字节，可含 |）"));
    m_chatInputEdit->setFixedHeight(28);
    chatBottom->addWidget(m_chatInputEdit, 1);

    m_chatSendBtn = new QPushButton(tr("发送"), chatPanel);
    m_chatSendBtn->setObjectName(QStringLiteral("screenChatSendBtn"));
    m_chatSendBtn->setFixedHeight(28);
    m_chatSendBtn->setEnabled(false);
    connect(m_chatSendBtn, &QPushButton::clicked, this, &RemoteDesktopWorkspace::sendRemoteChat);
    chatBottom->addWidget(m_chatSendBtn);

    m_chatCloseBtn = new QPushButton(tr("关闭交谈"), chatPanel);
    m_chatCloseBtn->setObjectName(QStringLiteral("screenChatCloseBtn"));
    m_chatCloseBtn->setFixedHeight(28);
    m_chatCloseBtn->setEnabled(false);
    connect(m_chatCloseBtn, &QPushButton::clicked, this, &RemoteDesktopWorkspace::closeRemoteChat);
    chatBottom->addWidget(m_chatCloseBtn);
    chatLayout->addLayout(chatBottom);
    toolsTabs->addTab(chatPanel, tr("远程交谈"));

    // One-way operator notice composer (remote_message). It is independent of
    // the screen polling path: sending a notice never starts or stops capture.
    auto* msgPanel = new QFrame(toolsTabs);
    msgPanel->setObjectName(QStringLiteral("screenMessagePanel"));
    msgPanel->setProperty("panel", QStringLiteral("surface"));
    auto* msgLayout = new QVBoxLayout(msgPanel);
    msgLayout->setContentsMargins(12, 10, 12, 10);
    msgLayout->setSpacing(8);

    auto* msgTop = new QHBoxLayout();
    msgTop->setSpacing(8);
    auto* msgTitleLbl = new QLabel(tr("标题"), msgPanel);
    msgTitleLbl->setProperty("role", QStringLiteral("secondary"));
    msgTop->addWidget(msgTitleLbl);

    m_msgTitleEdit = new QLineEdit(msgPanel);
    m_msgTitleEdit->setObjectName(QStringLiteral("screenMessageTitleEdit"));
    m_msgTitleEdit->setPlaceholderText(tr("标题（可选，如 IT 通知）"));
    m_msgTitleEdit->setFixedHeight(28);
    msgTop->addWidget(m_msgTitleEdit, 1);

    m_msgSendBtn = new QPushButton(tr("发送消息"), msgPanel);
    m_msgSendBtn->setObjectName(QStringLiteral("screenMessageSendBtn"));
    m_msgSendBtn->setFixedHeight(28);
    connect(m_msgSendBtn, &QPushButton::clicked, this, &RemoteDesktopWorkspace::sendRemoteMessage);
    msgTop->addWidget(m_msgSendBtn);

    m_msgStatusLabel = new QLabel(tr("未发送"), msgPanel);
    m_msgStatusLabel->setObjectName(QStringLiteral("screenMessageStatus"));
    m_msgStatusLabel->setProperty("role", QStringLiteral("secondary"));
    msgTop->addWidget(m_msgStatusLabel);
    msgLayout->addLayout(msgTop);

    m_msgTextEdit = new QPlainTextEdit(msgPanel);
    m_msgTextEdit->setObjectName(QStringLiteral("screenMessageTextEdit"));
    m_msgTextEdit->setPlaceholderText(tr("单向通知正文（≤1024 字节）..."));
    m_msgTextEdit->setMinimumHeight(56);
    msgLayout->addWidget(m_msgTextEdit, 1);
    toolsTabs->addTab(msgPanel, tr("单向消息"));

    // Hidden desktop session row (CreateDesktopW on Windows via
    // POST /agents/:id/hidden_desktop). Separate from the snapshot canvas:
    // starting/stopping a hidden desktop never touches the poll loop.
    auto* hiddenPanel = new QFrame(toolsTabs);
    hiddenPanel->setObjectName(QStringLiteral("screenHiddenDesktopPanel"));
    hiddenPanel->setProperty("panel", QStringLiteral("surface"));
    auto* hiddenLayout = new QVBoxLayout(hiddenPanel);
    hiddenLayout->setContentsMargins(12, 10, 12, 10);
    hiddenLayout->setSpacing(8);

    auto* hiddenRow1 = new QHBoxLayout();
    hiddenRow1->setSpacing(8);
    auto* hiddenLbl = new QLabel(tr("程序"), hiddenPanel);
    hiddenLbl->setProperty("role", QStringLiteral("secondary"));
    hiddenRow1->addWidget(hiddenLbl);

    m_hiddenProgramEdit = new QLineEdit(hiddenPanel);
    m_hiddenProgramEdit->setObjectName(QStringLiteral("screenHiddenProgramEdit"));
    m_hiddenProgramEdit->setPlaceholderText(tr("程序（留空默认 explorer.exe）"));
    m_hiddenProgramEdit->setFixedHeight(28);
    hiddenRow1->addWidget(m_hiddenProgramEdit, 1);

    auto* hiddenArgsLbl = new QLabel(tr("参数"), hiddenPanel);
    hiddenArgsLbl->setProperty("role", QStringLiteral("secondary"));
    hiddenRow1->addWidget(hiddenArgsLbl);

    m_hiddenArgsEdit = new QLineEdit(hiddenPanel);
    m_hiddenArgsEdit->setObjectName(QStringLiteral("screenHiddenArgsEdit"));
    m_hiddenArgsEdit->setPlaceholderText(tr("参数（可选，不经 shell）"));
    m_hiddenArgsEdit->setFixedHeight(28);
    hiddenRow1->addWidget(m_hiddenArgsEdit, 1);
    hiddenLayout->addLayout(hiddenRow1);

    auto* hiddenRow2 = new QHBoxLayout();
    hiddenRow2->setSpacing(8);
    auto* hiddenIdLbl = new QLabel(tr("桌面 ID"), hiddenPanel);
    hiddenIdLbl->setProperty("role", QStringLiteral("secondary"));
    hiddenRow2->addWidget(hiddenIdLbl);

    m_hiddenDesktopIdEdit = new QLineEdit(hiddenPanel);
    m_hiddenDesktopIdEdit->setObjectName(QStringLiteral("screenHiddenDesktopIdEdit"));
    m_hiddenDesktopIdEdit->setPlaceholderText(tr("停止时可选，hd-N"));
    m_hiddenDesktopIdEdit->setFixedHeight(28);
    m_hiddenDesktopIdEdit->setMaximumWidth(220);
    hiddenRow2->addWidget(m_hiddenDesktopIdEdit);

    m_hiddenStartBtn = new QPushButton(tr("启动隐藏桌面"), hiddenPanel);
    m_hiddenStartBtn->setObjectName(QStringLiteral("screenHiddenStartBtn"));
    m_hiddenStartBtn->setFixedHeight(28);
    connect(m_hiddenStartBtn, &QPushButton::clicked, this, &RemoteDesktopWorkspace::startHiddenDesktop);
    hiddenRow2->addWidget(m_hiddenStartBtn);

    m_hiddenStopBtn = new QPushButton(tr("停止隐藏桌面"), hiddenPanel);
    m_hiddenStopBtn->setObjectName(QStringLiteral("screenHiddenStopBtn"));
    m_hiddenStopBtn->setFixedHeight(28);
    m_hiddenStopBtn->setEnabled(false);
    connect(m_hiddenStopBtn, &QPushButton::clicked, this, &RemoteDesktopWorkspace::stopHiddenDesktop);
    hiddenRow2->addWidget(m_hiddenStopBtn);

    hiddenRow2->addStretch(1);

    m_hiddenStatusLabel = new QLabel(tr("未启动"), hiddenPanel);
    m_hiddenStatusLabel->setObjectName(QStringLiteral("screenHiddenStatus"));
    m_hiddenStatusLabel->setProperty("role", QStringLiteral("secondary"));
    hiddenRow2->addWidget(m_hiddenStatusLabel);
    hiddenLayout->addLayout(hiddenRow2);
    hiddenLayout->addStretch(1);
    toolsTabs->addTab(hiddenPanel, tr("隐藏桌面"));

    bodySplitter->addWidget(toolsTabs);
    bodySplitter->setStretchFactor(0, 4);
    bodySplitter->setStretchFactor(1, 1);
    bodySplitter->setSizes({440, 165});
    rootLayout->addWidget(bodySplitter, 1);

    m_chatPollTimer = new QTimer(this);
    m_chatPollTimer->setInterval(700);
    connect(m_chatPollTimer, &QTimer::timeout, this, &RemoteDesktopWorkspace::pollChatTask);
}

namespace {

// hiddenProgramOk mirrors the server-side p2HiddenProgramOK: a single path or
// bare name, <=1024 bytes, no quotes/shell metacharacters.
bool hiddenProgramOk(const QString& program) {
    if (program.toUtf8().size() > 1024) {
        return false;
    }
    const QString forbidden = QStringLiteral("\x00\r\n\"'|&;<>%^`");
    for (const QChar& r : program) {
        if (forbidden.contains(r)) {
            return false;
        }
    }
    return true;
}

bool hiddenDesktopIdOk(const QString& id) {
    if (!id.startsWith(QStringLiteral("hd-")) || id.size() < 4 || id.size() > 24) {
        return false;
    }
    for (qsizetype i = 3; i < id.size(); ++i) {
        const QChar r = id.at(i);
        if (r < QLatin1Char('0') || r > QLatin1Char('9')) {
            return false;
        }
    }
    return true;
}

// chatSessionIdOk mirrors the server-side p2SessionIDOK(id, "chat-", 40):
// prefix "chat-" followed by 1..36 alphanumeric/hyphen/underscore characters.
bool chatSessionIdOk(const QString& id) {
    if (!id.startsWith(QStringLiteral("chat-")) || id.size() < 6 || id.size() > 40) {
        return false;
    }
    for (qsizetype i = 5; i < id.size(); ++i) {
        const QChar r = id.at(i);
        const bool ok = (r >= QLatin1Char('a') && r <= QLatin1Char('z')) ||
                        (r >= QLatin1Char('A') && r <= QLatin1Char('Z')) ||
                        (r >= QLatin1Char('0') && r <= QLatin1Char('9')) ||
                        r == QLatin1Char('-') || r == QLatin1Char('_');
        if (!ok) {
            return false;
        }
    }
    return true;
}

QString extractTaskId(const QJsonObject& obj) {
    const QJsonValue v = obj.value(QStringLiteral("task_id"));
    if (v.isString()) return v.toString();
    if (v.isDouble()) return QString::number(v.toInteger());
    return {};
}

// chatOpenSessionId pulls `id=chat-…` out of the agent's remote_chat_open output:
// "chat opened: id=chat-0123456789abcdef\nwindow=...".
QString chatOpenSessionId(const QString& output) {
    const int at = output.indexOf(QStringLiteral("id="));
    if (at < 0) return {};
    const QString tail = output.mid(at + 3);
    int end = 0;
    while (end < tail.size()) {
        const QChar c = tail.at(end);
        if (c.isLetterOrNumber() || c == QLatin1Char('-') || c == QLatin1Char('_')) {
            ++end;
        } else {
            break;
        }
    }
    const QString id = tail.left(end);
    return chatSessionIdOk(id) ? id : QString{};
}

} // namespace

void RemoteDesktopWorkspace::sendRemoteMessage() {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    const QString text = m_msgTextEdit ? m_msgTextEdit->toPlainText().trimmed() : QString{};
    const QString title = m_msgTitleEdit ? m_msgTitleEdit->text().trimmed() : QString{};
    if (text.isEmpty()) {
        showErrorBanner(tr("消息正文不能为空"));
        if (m_msgStatusLabel) m_msgStatusLabel->setText(tr("消息正文为空"));
        return;
    }
    if (text.toUtf8().size() > 1024 || text.contains(QChar(0)) || title.contains(QChar(0))) {
        showErrorBanner(tr("消息正文过长或包含非法字符（最多 1024 字节）"));
        if (m_msgStatusLabel) m_msgStatusLabel->setText(tr("消息正文超限"));
        return;
    }
    // The agent truncates the title to 128 bytes; refuse up front instead of
    // silently shipping a clipped notice.
    if (title.toUtf8().size() > 128) {
        showErrorBanner(tr("消息标题过长（最多 128 字节）"));
        if (m_msgStatusLabel) m_msgStatusLabel->setText(tr("消息标题超限"));
        return;
    }
    clearErrorBanner();
    QJsonObject payload{
        {QStringLiteral("text"), text},
    };
    if (!title.isEmpty()) {
        payload.insert(QStringLiteral("title"), title);
    }
    if (m_msgSendBtn) m_msgSendBtn->setEnabled(false);
    if (m_msgStatusLabel) m_msgStatusLabel->setText(tr("发送中..."));

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/remote_message")),
                    payload,
                    [self](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (self->m_msgSendBtn) self->m_msgSendBtn->setEnabled(true);
                        if (!err.isEmpty() || status >= 400) {
                            const QString detail = formatHttpError(status, err);
                            if (self->m_msgStatusLabel) self->m_msgStatusLabel->setText(tr("发送失败：%1").arg(detail));
                            self->showErrorBanner(tr("发送消息失败: %1").arg(detail));
                            return;
                        }
                        if (self->m_msgStatusLabel) self->m_msgStatusLabel->setText(tr("已提交消息"));
                        if (self->m_msgTextEdit) self->m_msgTextEdit->clear();
                    });
}

QString RemoteDesktopWorkspace::agentPath(const QString& suffix) const {
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id));
    return QStringLiteral("/agents/%1%2").arg(encodedId, suffix);
}

QString RemoteDesktopWorkspace::recordStatusText() const {
    return m_recordStatusLabel ? m_recordStatusLabel->text() : QString{};
}

void RemoteDesktopWorkspace::setRecordStatus(const QString& text) {
    if (m_recordStatusLabel) m_recordStatusLabel->setText(text);
}

void RemoteDesktopWorkspace::startScreenRecording() {
    if (!m_api || m_beacon.id.isEmpty() || m_recording || m_recordInFlight) {
        return;
    }
    clearErrorBanner();
    // Field defaults mirror the server-side bounds in handleP2ScreenRecord:
    // display 0..8 (0 = whole virtual desktop), fps 1..30 (default 15),
    // max_seconds 1..3600 (default 600), format must be mp4.
    const QJsonObject payload{
        {QStringLiteral("op"), QStringLiteral("start")},
        {QStringLiteral("display"), 0},
        {QStringLiteral("fps"), 15},
        {QStringLiteral("max_seconds"), 600},
        {QStringLiteral("format"), QStringLiteral("mp4")},
    };
    m_recordInFlight = true;
    if (m_recordStartBtn) m_recordStartBtn->setEnabled(false);
    if (m_recordStopBtn) m_recordStopBtn->setEnabled(false);
    setRecordStatus(tr("正在开始录屏..."));

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/screen_record")),
                    payload,
                    [self](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        self->m_recordInFlight = false;
                        if (!err.isEmpty() || status >= 400) {
                            const QString detail = formatHttpError(status, err);
                            if (self->m_recordStartBtn) self->m_recordStartBtn->setEnabled(true);
                            if (self->m_recordStopBtn) self->m_recordStopBtn->setEnabled(false);
                            self->setRecordStatus(tr("开始录屏失败：%1").arg(detail));
                            self->showErrorBanner(tr("开始录屏失败: %1").arg(detail));
                            return;
                        }
                        self->m_recording = true;
                        if (self->m_recordStartBtn) self->m_recordStartBtn->setEnabled(false);
                        if (self->m_recordStopBtn) self->m_recordStopBtn->setEnabled(true);
                        self->setRecordStatus(tr("录制中（任务已提交）"));
                    });
}

void RemoteDesktopWorkspace::stopScreenRecording() {
    if (!m_api || m_beacon.id.isEmpty() || !m_recording || m_recordInFlight) {
        return;
    }
    clearErrorBanner();
    const QJsonObject payload{
        {QStringLiteral("op"), QStringLiteral("stop")},
    };
    m_recordInFlight = true;
    if (m_recordStopBtn) m_recordStopBtn->setEnabled(false);
    setRecordStatus(tr("正在停止录屏..."));

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/screen_record")),
                    payload,
                    [self](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        self->m_recordInFlight = false;
                        if (!err.isEmpty() || status >= 400) {
                            const QString detail = formatHttpError(status, err);
                            // The recording is still running on the agent: keep
                            // the stop button live so the operator can retry.
                            if (self->m_recordStopBtn) self->m_recordStopBtn->setEnabled(true);
                            self->setRecordStatus(tr("停止录屏失败：%1").arg(detail));
                            self->showErrorBanner(tr("停止录屏失败: %1").arg(detail));
                            return;
                        }
                        self->m_recording = false;
                        if (self->m_recordStartBtn) self->m_recordStartBtn->setEnabled(true);
                        if (self->m_recordStopBtn) self->m_recordStopBtn->setEnabled(false);
                        self->setRecordStatus(tr("已停止（等待 MP4 尾写入）"));
                    });
}

QString RemoteDesktopWorkspace::hiddenDesktopStatusText() const {
    return m_hiddenStatusLabel ? m_hiddenStatusLabel->text() : QString{};
}

void RemoteDesktopWorkspace::setHiddenDesktopStatus(const QString& text) {
    if (m_hiddenStatusLabel) m_hiddenStatusLabel->setText(text);
}

void RemoteDesktopWorkspace::startHiddenDesktop() {
    if (!m_api || m_beacon.id.isEmpty() || m_hiddenActive || m_hiddenInFlight) {
        return;
    }
    clearErrorBanner();
    const QString program = m_hiddenProgramEdit ? m_hiddenProgramEdit->text().trimmed() : QString{};
    const QString args = m_hiddenArgsEdit ? m_hiddenArgsEdit->text() : QString{};
    if (!hiddenProgramOk(program)) {
        showErrorBanner(tr("程序名含非法字符或超过 1024 字节"));
        setHiddenDesktopStatus(tr("程序无效"));
        return;
    }
    if (args.toUtf8().size() > 4096 || args.contains(QLatin1Char('\n')) ||
        args.contains(QLatin1Char('\r')) || args.contains(QChar(0))) {
        showErrorBanner(tr("参数含非法控制字符或超过 4096 字节"));
        setHiddenDesktopStatus(tr("参数无效"));
        return;
    }
    const QJsonObject payload{
        {QStringLiteral("op"), QStringLiteral("start")},
        {QStringLiteral("program"), program.isEmpty() ? QStringLiteral("explorer.exe") : program},
        {QStringLiteral("args"), args},
    };
    m_hiddenInFlight = true;
    if (m_hiddenStartBtn) m_hiddenStartBtn->setEnabled(false);
    setHiddenDesktopStatus(tr("正在启动隐藏桌面..."));

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/hidden_desktop")),
                    payload,
                    [self](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        self->m_hiddenInFlight = false;
                        if (!err.isEmpty() || status >= 400) {
                            const QString detail = formatHttpError(status, err);
                            if (self->m_hiddenStartBtn) self->m_hiddenStartBtn->setEnabled(true);
                            self->setHiddenDesktopStatus(tr("启动隐藏桌面失败：%1").arg(detail));
                            self->showErrorBanner(tr("启动隐藏桌面失败: %1").arg(detail));
                            return;
                        }
                        self->m_hiddenActive = true;
                        if (self->m_hiddenStartBtn) self->m_hiddenStartBtn->setEnabled(false);
                        if (self->m_hiddenStopBtn) self->m_hiddenStopBtn->setEnabled(true);
                        self->setHiddenDesktopStatus(tr("隐藏桌面已启动（任务已提交）"));
                     });
}

void RemoteDesktopWorkspace::stopHiddenDesktop() {
    if (!m_api || m_beacon.id.isEmpty() || !m_hiddenActive || m_hiddenInFlight) {
        return;
    }
    clearErrorBanner();
    const QString id = m_hiddenDesktopIdEdit ? m_hiddenDesktopIdEdit->text().trimmed() : QString{};
    if (!id.isEmpty() && !hiddenDesktopIdOk(id)) {
        showErrorBanner(tr("桌面 ID 必须形如 hd-1"));
        setHiddenDesktopStatus(tr("桌面 ID 无效"));
        return;
    }
    QJsonObject payload{
        {QStringLiteral("op"), QStringLiteral("stop")},
    };
    if (!id.isEmpty()) {
        payload.insert(QStringLiteral("desktop_id"), id);
    }
    m_hiddenInFlight = true;
    if (m_hiddenStopBtn) m_hiddenStopBtn->setEnabled(false);
    setHiddenDesktopStatus(tr("正在停止隐藏桌面..."));

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/hidden_desktop")),
                    payload,
                    [self](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        self->m_hiddenInFlight = false;
                        if (!err.isEmpty() || status >= 400) {
                            const QString detail = formatHttpError(status, err);
                            // The hidden desktop may still be running: keep the
                            // session active so the operator can retry.
                            if (self->m_hiddenStopBtn) self->m_hiddenStopBtn->setEnabled(true);
                            self->setHiddenDesktopStatus(tr("停止隐藏桌面失败：%1").arg(detail));
                            self->showErrorBanner(tr("停止隐藏桌面失败: %1").arg(detail));
                            return;
                        }
                        self->m_hiddenActive = false;
                        if (self->m_hiddenStartBtn) self->m_hiddenStartBtn->setEnabled(true);
                        if (self->m_hiddenStopBtn) self->m_hiddenStopBtn->setEnabled(false);
                        self->setHiddenDesktopStatus(tr("已停止隐藏桌面"));
                    });
}

// ---- Remote chat session --------------------------------------------------

QString RemoteDesktopWorkspace::chatTranscript() const {
    return m_chatTranscriptEdit ? m_chatTranscriptEdit->toPlainText() : QString{};
}

QString RemoteDesktopWorkspace::chatStatusText() const {
    return m_chatStatusLabel ? m_chatStatusLabel->text() : QString{};
}

void RemoteDesktopWorkspace::setChatStatus(const QString& text) {
    if (m_chatStatusLabel) m_chatStatusLabel->setText(text);
}

void RemoteDesktopWorkspace::appendChatTranscript(const QString& line) {
    if (!m_chatTranscriptEdit || line.trimmed().isEmpty()) {
        return;
    }
    m_chatTranscriptEdit->appendPlainText(line);
}

void RemoteDesktopWorkspace::updateChatControls() {
    const bool pending = !m_chatPendingTaskId.isEmpty() || !m_chatPendingOp.isEmpty();
    if (m_chatOpenBtn) m_chatOpenBtn->setEnabled(!pending && !m_chatActive);
    if (m_chatSendBtn) m_chatSendBtn->setEnabled(!pending && m_chatActive);
    if (m_chatCloseBtn) m_chatCloseBtn->setEnabled(!pending && m_chatActive);
    if (m_chatLockCheck) m_chatLockCheck->setEnabled(!pending && !m_chatActive);
    if (m_chatSessionEdit) m_chatSessionEdit->setEnabled(!pending && !m_chatActive);
}

void RemoteDesktopWorkspace::openRemoteChat() {
    if (!m_api || m_beacon.id.isEmpty() || m_chatActive ||
        !m_chatPendingTaskId.isEmpty() || !m_chatPendingOp.isEmpty()) {
        return;
    }
    clearErrorBanner();
    const QJsonObject payload{
        {QStringLiteral("op"), QStringLiteral("open")},
        {QStringLiteral("lock"), m_chatLockCheck && m_chatLockCheck->isChecked()},
    };
    m_chatPendingOp = QStringLiteral("open");
    m_chatPendingText.clear();
    if (m_chatSessionEdit) m_chatSessionEdit->setEnabled(false);
    if (m_chatOpenBtn) m_chatOpenBtn->setEnabled(false);
    if (m_chatSendBtn) m_chatSendBtn->setEnabled(false);
    if (m_chatCloseBtn) m_chatCloseBtn->setEnabled(false);
    setChatStatus(tr("正在打开交谈窗口..."));

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/remote_chat")),
                    payload,
                    [self](const QByteArray& body, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            const QString detail = formatHttpError(status, err);
                            self->m_chatPendingOp.clear();
                            self->setChatStatus(tr("打开交谈窗口失败：%1").arg(detail));
                            self->showErrorBanner(tr("打开交谈窗口失败: %1").arg(detail));
                            self->updateChatControls();
                            return;
                        }
                        const QString taskId = extractTaskId(unwrapDataObject(body));
                        if (taskId.isEmpty()) {
                            self->m_chatPendingOp.clear();
                            self->setChatStatus(tr("打开交谈窗口：响应中没有 task_id"));
                            self->updateChatControls();
                            return;
                        }
                        self->m_chatPendingTaskId = taskId;
                        self->setChatStatus(tr("等待目标机打开窗口（任务 %1）...").arg(taskId));
                        self->updateChatControls();
                        self->m_chatPollTimer->start();
                    });
}

void RemoteDesktopWorkspace::sendRemoteChat() {
    if (!m_api || !m_chatActive || !m_chatPendingTaskId.isEmpty() || !m_chatPendingOp.isEmpty()) {
        return;
    }
    const QString sessionId = m_chatSessionEdit ? m_chatSessionEdit->text().trimmed() : QString{};
    if (!chatSessionIdOk(sessionId)) {
        showErrorBanner(tr("会话 ID 无效：必须是 remote_chat_open 返回的 chat-… id"));
        setChatStatus(tr("会话 ID 无效"));
        return;
    }
    const QString text = m_chatInputEdit ? m_chatInputEdit->text().trimmed() : QString{};
    if (text.isEmpty()) {
        showErrorBanner(tr("交谈内容不能为空"));
        setChatStatus(tr("交谈内容为空"));
        return;
    }
    if (text.toUtf8().size() > 1024 || text.contains(QChar(0))) {
        showErrorBanner(tr("交谈内容过长（最多 1024 字节）或含非法字符"));
        setChatStatus(tr("交谈内容超限"));
        return;
    }
    clearErrorBanner();
    const QJsonObject payload{
        {QStringLiteral("op"), QStringLiteral("send")},
        {QStringLiteral("session_id"), sessionId},
        {QStringLiteral("text"), text},
    };
    m_chatPendingOp = QStringLiteral("send");
    m_chatPendingText = text;
    setChatStatus(tr("正在发送交谈消息..."));
    updateChatControls();

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/remote_chat")),
                    payload,
                    [self](const QByteArray& body, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            const QString detail = formatHttpError(status, err);
                            self->m_chatPendingOp.clear();
                            self->m_chatPendingText.clear();
                            self->setChatStatus(tr("发送交谈消息失败：%1").arg(detail));
                            self->showErrorBanner(tr("发送交谈消息失败: %1").arg(detail));
                            self->updateChatControls();
                            return;
                        }
                        const QString taskId = extractTaskId(unwrapDataObject(body));
                        if (taskId.isEmpty()) {
                            self->m_chatPendingOp.clear();
                            self->m_chatPendingText.clear();
                            self->setChatStatus(tr("发送交谈消息：响应中没有 task_id"));
                            self->updateChatControls();
                            return;
                        }
                        self->m_chatPendingTaskId = taskId;
                        self->setChatStatus(tr("等待目标机送达消息（任务 %1）...").arg(taskId));
                        self->updateChatControls();
                        self->m_chatPollTimer->start();
                    });
}

void RemoteDesktopWorkspace::closeRemoteChat() {
    if (!m_api || !m_chatActive || !m_chatPendingTaskId.isEmpty() || !m_chatPendingOp.isEmpty()) {
        return;
    }
    const QString sessionId = m_chatSessionEdit ? m_chatSessionEdit->text().trimmed() : QString{};
    if (!chatSessionIdOk(sessionId)) {
        showErrorBanner(tr("会话 ID 无效：必须是 remote_chat_open 返回的 chat-… id"));
        setChatStatus(tr("会话 ID 无效"));
        return;
    }
    clearErrorBanner();
    const QJsonObject payload{
        {QStringLiteral("op"), QStringLiteral("close")},
        {QStringLiteral("session_id"), sessionId},
    };
    m_chatPendingOp = QStringLiteral("close");
    m_chatPendingText.clear();
    setChatStatus(tr("正在关闭交谈窗口..."));
    updateChatControls();

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/remote_chat")),
                    payload,
                    [self](const QByteArray& body, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            const QString detail = formatHttpError(status, err);
                            self->m_chatPendingOp.clear();
                            self->setChatStatus(tr("关闭交谈窗口失败：%1").arg(detail));
                            self->showErrorBanner(tr("关闭交谈窗口失败: %1").arg(detail));
                            self->updateChatControls();
                            return;
                        }
                        const QString taskId = extractTaskId(unwrapDataObject(body));
                        if (taskId.isEmpty()) {
                            self->m_chatPendingOp.clear();
                            self->setChatStatus(tr("关闭交谈窗口：响应中没有 task_id"));
                            self->updateChatControls();
                            return;
                        }
                        self->m_chatPendingTaskId = taskId;
                        self->setChatStatus(tr("等待目标机关闭窗口（任务 %1）...").arg(taskId));
                        self->updateChatControls();
                        self->m_chatPollTimer->start();
                    });
}

void RemoteDesktopWorkspace::pollChatTask() {
    if (!m_api || m_chatPendingTaskId.isEmpty()) {
        if (m_chatPollTimer) m_chatPollTimer->stop();
        m_chatPollInFlight = false;
        return;
    }
    if (m_chatPollInFlight) {
        return;
    }
    m_chatPollInFlight = true;
    const QString taskId = m_chatPendingTaskId;
    const QString op = m_chatPendingOp;
    const QString pendingText = m_chatPendingText;
    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->get(agentPath(QStringLiteral("/tasks/%1").arg(QString::fromLatin1(QUrl::toPercentEncoding(taskId)))),
               [self, taskId, op, pendingText](const QByteArray& body, int status, const QString& err) {
                   if (!self) {
                       return;
                   }
                   if (self->m_chatPendingTaskId != taskId) {
                       return;
                   }
                   self->m_chatPollInFlight = false;
                   if (status == 404) {
                       self->m_chatPollTimer->stop();
                       self->m_chatPendingTaskId.clear();
                       self->m_chatPendingOp.clear();
                       self->m_chatPendingText.clear();
                       self->setChatStatus(tr("交谈任务 %1 不存在").arg(taskId));
                       self->updateChatControls();
                       return;
                   }
                   if (!err.isEmpty() || status >= 400) {
                       const QString detail = formatHttpError(status, err);
                       self->setChatStatus(tr("查询交谈任务失败：%1").arg(detail));
                       self->showErrorBanner(tr("查询交谈任务失败: %1").arg(detail));
                       return;
                   }
                   const QJsonObject obj = unwrapDataObject(body);
                   const QString st = obj.value(QStringLiteral("status")).toString().trimmed().toLower();
                   if (st == QLatin1String("completed") || st == QLatin1String("success") ||
                       st == QLatin1String("succeeded")) {
                       self->m_chatPollTimer->stop();
                       const QString output = obj.value(QStringLiteral("result")).toString();
                       if (op == QLatin1String("open")) {
                           const QString sid = chatOpenSessionId(output);
                           self->m_chatPendingTaskId.clear();
                           if (sid.isEmpty()) {
                               self->m_chatPendingOp.clear();
                               self->setChatStatus(tr("打开交谈窗口：任务结果里没有会话 ID"));
                               if (!output.trimmed().isEmpty()) self->appendChatTranscript(output.trimmed());
                               self->updateChatControls();
                               return;
                           }
                           self->m_chatActive = true;
                           self->m_chatSessionId = sid;
                           if (self->m_chatSessionEdit) self->m_chatSessionEdit->setText(sid);
                           if (!output.trimmed().isEmpty()) self->appendChatTranscript(output.trimmed());
                           self->m_chatPendingOp.clear();
                           self->setChatStatus(tr("交谈窗口已打开（%1）").arg(sid));
                           self->updateChatControls();
                       } else if (op == QLatin1String("send")) {
                           self->m_chatPendingTaskId.clear();
                           self->m_chatPendingOp.clear();
                           self->m_chatPendingText.clear();
                           if (!pendingText.isEmpty()) {
                               self->appendChatTranscript(QStringLiteral("[我方] ") + pendingText);
                           }
                           if (!output.trimmed().isEmpty()) self->appendChatTranscript(output.trimmed());
                           if (self->m_chatInputEdit) self->m_chatInputEdit->clear();
                           self->setChatStatus(tr("消息已送达（%1）").arg(taskId));
                           self->updateChatControls();
                       } else if (op == QLatin1String("close")) {
                           self->m_chatPendingTaskId.clear();
                           self->m_chatPendingOp.clear();
                           self->m_chatActive = false;
                           if (!output.trimmed().isEmpty()) self->appendChatTranscript(output.trimmed());
                           self->setChatStatus(tr("交谈窗口已关闭"));
                           self->updateChatControls();
                       }
                   } else if (st == QLatin1String("failed") || st == QLatin1String("error") ||
                              st == QLatin1String("cancelled") || st == QLatin1String("canceled") ||
                              st == QLatin1String("timeout") || st == QLatin1String("rejected")) {
                       self->m_chatPollTimer->stop();
                       self->m_chatPendingTaskId.clear();
                       const QString taskErr = obj.value(QStringLiteral("error")).toString();
                       self->m_chatPendingOp.clear();
                       self->m_chatPendingText.clear();
                       self->setChatStatus(tr("交谈任务失败：%1")
                                               .arg(taskErr.isEmpty() ? tr("目标机返回错误") : taskErr));
                       self->showErrorBanner(taskErr.isEmpty() ? tr("交谈任务失败") : taskErr);
                       if (!taskErr.trimmed().isEmpty()) {
                           self->appendChatTranscript(QStringLiteral("[失败] ") + taskErr.trimmed());
                       }
                       self->updateChatControls();
                   }
                   // pending/running: keep polling on the timer.
               });
}

void RemoteDesktopWorkspace::startMonitoring() {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();

    const QString interval = m_intervalCombo ? m_intervalCombo->currentData().toString() : QStringLiteral("2");
    const QString quality = m_qualityCombo ? m_qualityCombo->currentData().toString() : QStringLiteral("medium");
    const QJsonObject payload{
        {QStringLiteral("interval"), interval.isEmpty() ? QStringLiteral("2") : interval},
        {QStringLiteral("quality"), quality.isEmpty() ? QStringLiteral("medium") : quality},
    };

    const int intervalSec = std::max(1, interval.toInt());
    const uint64_t gen = ++m_monitorGen;
    m_pollInFlight = false;
    m_pollTimer->setInterval(std::clamp(intervalSec * 500, 500, 2000));
    m_monitoring = true;
    updateToolbarState();
    m_pollTimer->start();

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/screen/start")),
                    payload,
                    [self, gen](const QByteArray&, int status, const QString& err) {
                        if (!self || gen != self->m_monitorGen) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            self->m_monitoring = false;
                            self->m_pollTimer->stop();
                            self->updateToolbarState();
                            self->showErrorBanner(tr("启动屏幕监控失败: %1").arg(formatHttpError(status, err)));
                            return;
                        }
                        if (self->m_monitoring && !self->m_liveActive) {
                            self->fetchLatestScreenshot();
                        }
                    });
    fetchLatestScreenshot();
}

void RemoteDesktopWorkspace::stopMonitoring() {
    ++m_monitorGen;
    m_pollInFlight = false;
    m_monitoring = false;
    if (m_pollTimer) {
        m_pollTimer->stop();
    }
    if (m_inputToggleBtn && m_inputToggleBtn->isChecked()) {
        m_inputToggleBtn->setChecked(false);
    }
    updateToolbarState();

    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/screen/stop")),
                    QJsonObject{},
                    [self](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            self->showErrorBanner(tr("停止屏幕监控失败: %1").arg(formatHttpError(status, err)));
                        }
                    });
}

void RemoteDesktopWorkspace::requestSingleScreenshot() {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    clearErrorBanner();

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->postJson(agentPath(QStringLiteral("/screenshot")),
                    QJsonObject{},
                    [self](const QByteArray&, int status, const QString& err) {
                        if (!self) {
                            return;
                        }
                        if (!err.isEmpty() || status >= 400) {
                            self->showErrorBanner(tr("请求截屏失败: %1").arg(formatHttpError(status, err)));
                            return;
                        }
                        self->fetchLatestScreenshot();
                    });
}

void RemoteDesktopWorkspace::fetchLatestScreenshot() {
    if (!m_api || m_beacon.id.isEmpty() || m_pollInFlight || m_liveActive) {
        return;
    }
    m_pollInFlight = true;
    const uint64_t gen = m_monitorGen;

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->get(agentPath(QStringLiteral("/screenshot?format=json")),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || gen != self->m_monitorGen) {
                       return;
                   }
                   self->m_pollInFlight = false;
                   if (self->m_liveActive) {
                       return;
                   }
                   if (status == 404) {
                       return;
                   }
                   if (!err.isEmpty() || status >= 400) {
                       self->showErrorBanner(tr("获取屏幕画面失败: %1").arg(formatHttpError(status, err)));
                       return;
                   }

                   const QJsonObject obj = unwrapDataObject(body);
                   const QString captureId = obj.value(QStringLiteral("capture_id")).toString();
                   if (!captureId.isEmpty() && captureId == self->m_lastCaptureId) {
                       return;
                   }

                   QString imgStr = obj.value(QStringLiteral("image")).toString();
                   if (imgStr.isEmpty()) {
                       imgStr = obj.value(QStringLiteral("data")).toString();
                   }
                   const QByteArray bytes = decodeImageField(imgStr);
                   if (!bytes.isEmpty()) {
                       if (!captureId.isEmpty()) {
                           self->m_lastCaptureId = captureId;
                       }
                       self->m_canvas->submitJpegFrame(bytes);
                   }
               });
}

bool RemoteDesktopWorkspace::saveScreenshotToFile(const QString& filePath, QString* errorOut) const {
    if (!m_canvas || m_canvas->currentFrame().isNull()) {
        if (errorOut) {
            *errorOut = tr("当前没有可保存的屏幕画面。");
        }
        return false;
    }
    if (filePath.isEmpty()) {
        if (errorOut) {
            *errorOut = tr("保存路径为空。");
        }
        return false;
    }
    if (!m_canvas->currentFrame().save(filePath)) {
        if (errorOut) {
            *errorOut = tr("写入图片文件失败: %1").arg(filePath);
        }
        return false;
    }
    return true;
}

void RemoteDesktopWorkspace::saveScreenshot() {
    if (!m_canvas || m_canvas->currentFrame().isNull()) {
        showErrorBanner(tr("当前没有可保存的屏幕画面。"));
        return;
    }
    const QString host = m_beacon.hostname.isEmpty() ? m_beacon.id : m_beacon.hostname;
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    const QString defaultName = QStringLiteral("%1-%2.png").arg(host, stamp);
    QPointer<RemoteDesktopWorkspace> self(this);
    const QString path = QFileDialog::getSaveFileName(
        this,
        tr("保存截屏"),
        defaultName,
        tr("PNG 图像 (*.png);;JPEG 图像 (*.jpg *.jpeg)"));
    if (!self || path.isEmpty()) {
        return;
    }
    QString err;
    if (!self->saveScreenshotToFile(path, &err)) {
        self->showErrorBanner(err);
    }
}

void RemoteDesktopWorkspace::onInputToggled(bool checked) {
    if (m_canvas) {
        m_canvas->setInteractiveInputEnabled(checked);
    }
    if (!checked && m_api && !m_beacon.id.isEmpty()) {
        sendRemoteInput(QJsonObject{
            {QStringLiteral("type"), QStringLiteral("input_release")},
            {QStringLiteral("x"), 0},
            {QStringLiteral("y"), 0},
        });
    }
    updateToolbarState();
}

void RemoteDesktopWorkspace::onRemoteMouseEvent(const QString& action, int x, int y, int button) {
    QJsonObject payload{
        {QStringLiteral("x"), x},
        {QStringLiteral("y"), y},
    };

    if (action == QLatin1String("move")) {
        payload.insert(QStringLiteral("type"), QStringLiteral("move"));
    } else if (action == QLatin1String("mouse_down") || action == QLatin1String("mouse_up")) {
        payload.insert(QStringLiteral("type"), action);
        payload.insert(QStringLiteral("button"), qtButtonToString(button));
    } else if (action == QLatin1String("dblclick")) {
        payload.insert(QStringLiteral("type"), qtButtonToClickType(button));
        payload.insert(QStringLiteral("count"), 2);
    } else if (action == QLatin1String("wheel")) {
        payload.insert(QStringLiteral("type"), QStringLiteral("wheel"));
        payload.insert(QStringLiteral("delta"), button == 0 ? 1 : button);
    } else {
        payload.insert(QStringLiteral("type"), qtButtonToClickType(button));
        payload.insert(QStringLiteral("count"), 1);
    }

    sendRemoteInput(payload);
}

void RemoteDesktopWorkspace::onRemoteKeyEvent(const QString& action, const QString& key, int modifiers) {
    if (key.isEmpty()) {
        return;
    }
    QJsonObject payload{
        {QStringLiteral("type"), action},
        {QStringLiteral("x"), 0},
        {QStringLiteral("y"), 0},
        {QStringLiteral("key"), key},
    };
    const QJsonArray mods = qtModifiersToArray(modifiers);
    if (!mods.isEmpty()) {
        payload.insert(QStringLiteral("mods"), mods);
    }
    sendRemoteInput(payload);
}

void RemoteDesktopWorkspace::sendRemoteInput(const QJsonObject& payload) {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    // While a live tile session is up, input travels as signaling `input`
    // events on the same socket: the server still validates, rate-limits,
    // checks the control lease and relays them to the agent, but no task row
    // is created per pointer sample.
    if (m_liveActive && m_liveClient) {
        if (m_liveClient->sendInput(payload)) {
            return;
        }
        showErrorBanner(tr("实时桌面未连接：输入未发送"));
        return;
    }
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id));
    const QString path = QStringLiteral("/api/agents/%1/input").arg(encodedId);

    QPointer<RemoteDesktopWorkspace> self(this);
    m_api->postJson(path, payload, [self](const QByteArray&, int status, const QString& err) {
        if (!self) {
            return;
        }
        if (status == 429) {
            return;
        }
        if (!err.isEmpty() || status >= 400) {
            self->showErrorBanner(tr("发送键鼠输入失败: %1").arg(formatHttpError(status, err)));
        }
    });
}

void RemoteDesktopWorkspace::onScreenFrameReceived(const QString& beaconId,
                                                   const QByteArray& imageBytes,
                                                   const QString& rect) {
    Q_UNUSED(rect);
    if (beaconId != m_beacon.id || m_liveActive || imageBytes.isEmpty() || !m_canvas) {
        return;
    }
    m_canvas->submitJpegFrame(imageBytes);
}

void RemoteDesktopWorkspace::onScreenStreamError(const QString& beaconId, const QString& errorMessage) {
    if (beaconId != m_beacon.id) {
        return;
    }
    ++m_monitorGen;
    m_pollInFlight = false;
    m_monitoring = false;
    if (m_pollTimer) {
        m_pollTimer->stop();
    }
    updateToolbarState();
    showErrorBanner(errorMessage.isEmpty() ? tr("远程屏幕流异常中断") : errorMessage);
}

void RemoteDesktopWorkspace::onTaskUpdated(const core::Task& task) {
    if (task.beaconId != m_beacon.id) {
        return;
    }
    if (task.type == QLatin1String("screenshot") || task.type == QLatin1String("screenshot_window")) {
        const QString lower = task.status.trimmed().toLower();
        if (lower == QLatin1String("completed") ||
            lower == QLatin1String("success") ||
            lower == QLatin1String("succeeded")) {
            fetchLatestScreenshot();
        } else if (lower == QLatin1String("failed") || lower == QLatin1String("error")) {
            showErrorBanner(task.output.isEmpty() ? tr("截屏任务失败") : task.output);
        }
    }
}

// ---- Native live desktop (change-only tile stream) ------------------------

QString RemoteDesktopWorkspace::liveStatusText() const {
    return m_liveStatusLabel ? m_liveStatusLabel->text() : QString{};
}

void RemoteDesktopWorkspace::setLiveStatus(const QString& text) {
    if (m_liveStatusLabel) {
        m_liveStatusLabel->setText(text);
    }
}

void RemoteDesktopWorkspace::syncLiveButton(bool checked) {
    if (!m_liveBtn) {
        return;
    }
    if (m_liveBtn->isChecked() != checked) {
        const QSignalBlocker blocker(m_liveBtn);
        m_liveBtn->setChecked(checked);
    }
    m_liveBtn->setText(checked ? tr("停止实时") : tr("实时桌面"));
}

void RemoteDesktopWorkspace::onLiveToggled(bool checked) {
    if (checked) {
        if (m_pendingLiveStart || m_liveActive) {
            return;
        }
        // Live tile mode owns the capture: stop the JPEG poll first and
        // invalidate any in-flight screenshot GET so it cannot overwrite tiles.
        if (m_monitoring) {
            stopMonitoring();
        } else {
            ++m_monitorGen;
            m_pollInFlight = false;
        }
        m_pendingLiveStart = true;
        clearErrorBanner();
        setLiveStatus(tr("实时：连接中…"));
        /* start() synchronously sets m_liveActive when it moves into the
         * waiting state, or reports failure asynchronously. Refresh the
         * snapshot buttons once the state settles. */
        m_liveClient->start(QStringLiteral("720p"), 0, false, QStringLiteral("screen"),
                            QStringLiteral("mic"), 0, QStringLiteral("standard"), 0);
        m_liveActive = m_liveClient->isActive() || m_liveClient->isSimulatedTransport();
        updateToolbarState();
    } else {
        if (!m_pendingLiveStart && !m_liveActive && !m_liveClient->isActive()) {
            syncLiveButton(false);
            return;
        }
        if (m_inputToggleBtn && m_inputToggleBtn->isChecked()) {
            m_inputToggleBtn->setChecked(false);
        }
        m_liveClient->stop();
    }
}

void RemoteDesktopWorkspace::startLiveDesktop() {
    if (m_liveBtn) {
        m_liveBtn->setChecked(true);
    } else {
        onLiveToggled(true);
    }
}

void RemoteDesktopWorkspace::stopLiveDesktop() {
    if (m_liveBtn) {
        m_liveBtn->setChecked(false);
    } else {
        onLiveToggled(false);
    }
}

void RemoteDesktopWorkspace::onLiveStatusChanged(const QString& status) {
    if (status == QLatin1String("connected")) {
        m_pendingLiveStart = false;
        m_liveActive = true;
        syncLiveButton(true);
        updateToolbarState();
        setLiveStatus(tr("实时：已连接（变块流）"));
        // Bring the agent's clipboard watcher in line with the panel toggle.
        // The agent pushes changes on its own once connected; this makes sure
        // a toggle turned off earlier is honoured on the new session too.
        if (m_liveClient && m_liveClient->isSocketOpen()) {
            m_liveClient->sendClipboardWatch(m_clipboardSyncEnabled);
            if (m_clipboardSyncEnabled) {
                setClipboardStatus(tr("等待目标剪贴板…"));
            }
        }
    } else if (status == QLatin1String("waiting")) {
        m_liveActive = true;
        updateToolbarState();
        setLiveStatus(tr("实时：等待信令…"));
    } else if (status == QLatin1String("error")) {
        /* sessionFailed (emitted alongside) carries the message and performs
         * the cleanup; a status flip alone must not hide the error banner. */
        setLiveStatus(tr("实时：失败"));
    } else if (status == QLatin1String("idle")) {
        if (m_liveActive || m_pendingLiveStart) {
            /* stop() moved us back to idle without going through the stopped
             * signal yet; the stopped handler finishes the cleanup. */
            setLiveStatus(tr("实时：正在停止…"));
        }
    }
}

void RemoteDesktopWorkspace::onLiveTileFrame(const QJsonObject& signal) {
    const auto frame = net::parseTileSignal(signal);
    if (!frame.has_value() || !m_canvas) {
        return;
    }
    // A delta can only be painted over a full frame of the same size; the
    // first frame an agent sends is always a full one.
    if (m_canvas->applyTileSignal(signal)) {
        const int tiles = m_canvas->lastTilePaintCount();
        setLiveStatus(tr("实时：已连接 · %1x%2 · %3 块%4")
                          .arg(frame->width)
                          .arg(frame->height)
                          .arg(tiles)
                          .arg(frame->full ? tr("（全帧）") : QString{}));
    }
}

void RemoteDesktopWorkspace::onLiveSessionFailed(const QString& message) {
    m_pendingLiveStart = false;
    m_liveActive = false;
    resetClipboardPanel();
    syncLiveButton(false);
    updateToolbarState();
    setLiveStatus(tr("实时：失败"));
    showErrorBanner(message);
}

void RemoteDesktopWorkspace::onLiveSessionEnded(const QString& reason) {
    m_pendingLiveStart = false;
    m_liveActive = false;
    resetClipboardPanel();
    syncLiveButton(false);
    updateToolbarState();
    setLiveStatus(tr("实时：已结束"));
    if (!reason.isEmpty()) {
        showErrorBanner(reason);
    }
}

void RemoteDesktopWorkspace::onLiveInputProblem(const QString& reason) {
    if (!reason.isEmpty() && m_liveStatusLabel) {
        m_liveStatusLabel->setToolTip(reason);
    }
}

void RemoteDesktopWorkspace::onLiveControlChanged(const QString& holder, bool you) {
    m_controlHolder = you ? QString() : holder;
    if (!you && !holder.isEmpty() && m_liveStatusLabel) {
        m_liveStatusLabel->setToolTip(tr("控制权由 %1 持有").arg(holder));
    } else if (you && m_liveStatusLabel) {
        m_liveStatusLabel->setToolTip(tr("你当前持有控制权"));
    }
}

// ---- Live clipboard (same operator signaling socket) -----------------------

QString RemoteDesktopWorkspace::clipboardStatusText() const {
    return m_clipboardStatusLabel ? m_clipboardStatusLabel->text() : QString{};
}

int RemoteDesktopWorkspace::clipboardHistoryCount() const {
    return m_clipboardHistory.size();
}

void RemoteDesktopWorkspace::setClipboardStatus(const QString& text) {
    if (m_clipboardStatusLabel) {
        m_clipboardStatusLabel->setText(text);
    }
}

void RemoteDesktopWorkspace::resetClipboardPanel() {
    m_lastClipboardText.clear();
    m_lastClipboardSource.clear();
    m_clipboardHistory = QJsonArray{};
    if (m_clipboardEdit) {
        m_clipboardEdit->clear();
    }
    if (m_clipboardHistoryCombo) {
        const QSignalBlocker blocker(m_clipboardHistoryCombo);
        m_clipboardHistoryCombo->clear();
        m_clipboardHistoryCombo->setCurrentIndex(-1);
    }
    setClipboardStatus(tr("未同步"));
    updateClipboardControls();
}

void RemoteDesktopWorkspace::updateClipboardControls() {
    const bool online = m_liveActive && m_liveClient && m_liveClient->isSocketOpen();
    if (m_clipboardSyncBtn) {
        m_clipboardSyncBtn->setEnabled(online);
    }
    if (m_clipboardSendBtn) {
        m_clipboardSendBtn->setEnabled(online);
    }
    if (m_clipboardGetBtn) {
        m_clipboardGetBtn->setEnabled(online);
    }
    if (m_clipboardHistoryBtn) {
        m_clipboardHistoryBtn->setEnabled(online);
    }
    if (m_clipboardHistoryCombo) {
        m_clipboardHistoryCombo->setEnabled(online && !m_clipboardHistory.isEmpty());
    }
    if (m_clipboardLocalCopyBtn) {
        m_clipboardLocalCopyBtn->setEnabled(!m_lastClipboardText.isEmpty());
    }
    // Pasting the operator's own clipboard into the editor only needs the
    // local desktop; it works even before a live session starts.
    if (m_clipboardLocalPasteBtn) {
        m_clipboardLocalPasteBtn->setEnabled(true);
    }
}

void RemoteDesktopWorkspace::onClipboardSyncToggled(bool checked) {
    m_clipboardSyncEnabled = checked;
    if (m_clipboardSyncBtn) {
        m_clipboardSyncBtn->setText(checked ? tr("实时同步：开") : tr("实时同步：关"));
    }
    const bool online = m_liveActive && m_liveClient && m_liveClient->isSocketOpen();
    if (!online) {
        return;
    }
    if (m_liveClient->sendClipboardWatch(checked)) {
        if (checked) {
            setClipboardStatus(tr("已开启实时同步（等待目标剪贴板）"));
        } else {
            setClipboardStatus(tr("实时同步已关闭（仍可手动读取 / 发送）"));
        }
    } else {
        setClipboardStatus(tr("未连接，同步开关未发送"));
    }
}

void RemoteDesktopWorkspace::pushClipboardToTarget() {
    if (!m_liveClient || !m_liveActive || !m_liveClient->isSocketOpen()) {
        setClipboardStatus(tr("未连接：剪贴板未发送"));
        showErrorBanner(tr("实时桌面未连接：剪贴板未发送"));
        return;
    }
    if (!m_clipboardEdit) {
        return;
    }
    // The server drops NUL and invalid UTF-8 before checking its 64 KiB bound;
    // mirror the NUL stripping here so the local size check matches the wire.
    QString text = m_clipboardEdit->toPlainText();
    text.remove(QChar(0));
    if (text.isEmpty()) {
        setClipboardStatus(tr("剪贴板内容为空"));
        return;
    }
    const int bytes = text.toUtf8().size();
    if (bytes > 64 * 1024) {
        setClipboardStatus(tr("剪贴板文本超限"));
        showErrorBanner(tr("剪贴板文本超过 65536 字节，未发送"));
        return;
    }
    clearErrorBanner();
    if (m_liveClient->sendClipboardSet(text)) {
        setClipboardStatus(tr("已发送到目标（%1 字节），等待写入确认…").arg(bytes));
    } else {
        setClipboardStatus(tr("未连接：剪贴板未发送"));
        showErrorBanner(tr("实时桌面未连接：剪贴板未发送"));
    }
}

void RemoteDesktopWorkspace::pullClipboardFromTarget() {
    if (!m_liveClient || !m_liveActive || !m_liveClient->isSocketOpen()) {
        setClipboardStatus(tr("未连接：未读取"));
        showErrorBanner(tr("实时桌面未连接：无法读取目标剪贴板"));
        return;
    }
    clearErrorBanner();
    if (m_liveClient->sendClipboardGet()) {
        setClipboardStatus(tr("已请求目标剪贴板…"));
    } else {
        setClipboardStatus(tr("未连接：未读取"));
    }
}

void RemoteDesktopWorkspace::requestClipboardHistory() {
    if (!m_liveClient || !m_liveActive || !m_liveClient->isSocketOpen()) {
        setClipboardStatus(tr("未连接：未读取历史"));
        showErrorBanner(tr("实时桌面未连接：无法读取剪贴板历史"));
        return;
    }
    clearErrorBanner();
    if (m_liveClient->requestClipboardHistory(20)) {
        setClipboardStatus(tr("正在读取目标剪贴板历史…"));
    } else {
        setClipboardStatus(tr("未连接：未读取历史"));
    }
}

void RemoteDesktopWorkspace::onClipboardHistoryActivated(int comboIndex) {
    if (comboIndex < 0 || !m_clipboardHistoryCombo) {
        return;
    }
    const int index = m_clipboardHistoryCombo->itemData(comboIndex).toInt();
    if (!m_liveClient || !m_liveActive || !m_liveClient->isSocketOpen()) {
        setClipboardStatus(tr("未连接：无法载入历史条目"));
        return;
    }
    clearErrorBanner();
    if (m_liveClient->requestClipboardHistoryGet(index)) {
        setClipboardStatus(tr("正在载入历史条目 #%1…").arg(index));
    }
}

void RemoteDesktopWorkspace::onClipboardHistoryReceived(const QJsonArray& items, int total) {
    m_clipboardHistory = items;
    if (m_clipboardHistoryCombo) {
        const QSignalBlocker blocker(m_clipboardHistoryCombo);
        m_clipboardHistoryCombo->clear();
        for (const QJsonValue& v : items) {
            if (!v.isObject()) {
                continue;
            }
            const QJsonObject item = v.toObject();
            const int index = item.value(QStringLiteral("index")).toInt(-1);
            if (index < 0) {
                continue;
            }
            const QString preview = item.value(QStringLiteral("preview")).toString();
            const int bytes = item.value(QStringLiteral("bytes")).toInt(0);
            const QString label = tr("#%1 · %2 字节 · %3").arg(index).arg(bytes).arg(preview);
            m_clipboardHistoryCombo->addItem(label, index);
        }
        m_clipboardHistoryCombo->setCurrentIndex(-1);
    }
    if (items.isEmpty()) {
        setClipboardStatus(tr("目标剪贴板历史为空"));
    } else {
        setClipboardStatus(tr("目标剪贴板历史：%1 条（共 %2 条）").arg(items.size()).arg(total));
    }
    updateClipboardControls();
}

void RemoteDesktopWorkspace::onClipboardReceived(const QString& text,
                                                 const QString& source,
                                                 bool truncated) {
    const QString previous = m_lastClipboardText;
    m_lastClipboardText = text;
    m_lastClipboardSource = source;
    if (m_clipboardEdit) {
        const QString current = m_clipboardEdit->toPlainText();
        // Automatic agent updates must not clobber a draft the operator is
        // editing and has not sent yet. Explicit loads (history entry chosen
        // by the operator, confirmation of their own send) still replace it.
        const bool explicitLoad = source == QLatin1String("operator") || source == QLatin1String("history");
        const bool untouched = current.isEmpty() || current == previous;
        if (current != text && (explicitLoad || untouched)) {
            m_clipboardEdit->setPlainText(text);
        }
    }
    const int bytes = text.toUtf8().size();
    if (source == QLatin1String("operator")) {
        setClipboardStatus(tr("目标剪贴板已更新（%1 字节）").arg(bytes));
    } else if (source == QLatin1String("history")) {
        setClipboardStatus(tr("已载入历史条目（%1 字节）").arg(bytes));
    } else if (source == QLatin1String("agent")) {
        setClipboardStatus(truncated ? tr("目标剪贴板已变化（%1 字节，已截断）").arg(bytes)
                                     : tr("目标剪贴板已变化（%1 字节）").arg(bytes));
    } else {
        setClipboardStatus(tr("已同步目标剪贴板（%1 字节）").arg(bytes));
    }
    updateClipboardControls();
}

void RemoteDesktopWorkspace::onClipboardError(const QString& reason) {
    const QString detail = reason.isEmpty() ? tr("未知错误") : reason;
    setClipboardStatus(tr("剪贴板失败：%1").arg(detail));
    showErrorBanner(tr("剪贴板操作失败: %1").arg(detail));
}

void RemoteDesktopWorkspace::pasteLocalClipboardIntoEditor() {
    if (!m_clipboardEdit) {
        return;
    }
    QClipboard* cb = QGuiApplication::clipboard();
    if (!cb) {
        setClipboardStatus(tr("本机剪贴板不可用"));
        showErrorBanner(tr("本机剪贴板不可用"));
        return;
    }
    const QString local = cb->text();
    if (local.isEmpty()) {
        setClipboardStatus(tr("本机剪贴板为空"));
        return;
    }
    QString text = local;
    text.remove(QChar(0));
    if (text.toUtf8().size() > 64 * 1024) {
        setClipboardStatus(tr("本机剪贴板超过 65536 字节"));
        showErrorBanner(tr("本机剪贴板文本超过 65536 字节，未载入编辑框"));
        return;
    }
    clearErrorBanner();
    m_clipboardEdit->setPlainText(text);
    setClipboardStatus(tr("已粘贴本机剪贴板到编辑框（%1 字节）").arg(text.toUtf8().size()));
}

void RemoteDesktopWorkspace::copyTargetClipboardToLocal() {
    if (m_lastClipboardText.isEmpty()) {
        setClipboardStatus(tr("没有可复制的目标剪贴板内容"));
        return;
    }
    QClipboard* cb = QGuiApplication::clipboard();
    if (!cb) {
        setClipboardStatus(tr("本机剪贴板不可用"));
        showErrorBanner(tr("本机剪贴板不可用"));
        return;
    }
    cb->setText(m_lastClipboardText);
    setClipboardStatus(tr("已复制目标内容到本机剪贴板（%1 字节）")
                           .arg(m_lastClipboardText.toUtf8().size()));
}

void RemoteDesktopWorkspace::onCanvasFrameUpdated(const QSize& remoteSize,
                                                  int decodedCount,
                                                  int droppedCount) {
    m_lastRemoteSize = remoteSize;
    m_decodedCount = decodedCount;
    m_droppedCount = droppedCount;
    updateToolbarState();
}

void RemoteDesktopWorkspace::updateToolbarState() {
    if (m_startBtn) {
        m_startBtn->setEnabled(!m_monitoring && !m_liveActive);
    }
    if (m_stopBtn) {
        m_stopBtn->setEnabled(m_monitoring);
    }
    if (m_liveBtn) {
        m_liveBtn->setEnabled(true);
    }
    updateClipboardControls();
    if (m_saveBtn) {
        m_saveBtn->setEnabled(m_canvas && !m_canvas->currentFrame().isNull());
    }
    if (m_metaLabel) {
        const QString modeText = m_monitoring
            ? (m_inputToggleBtn && m_inputToggleBtn->isChecked() ? tr("监控+控制中") : tr("监控中"))
            : tr("空闲");
        if (m_lastRemoteSize.isValid() && !m_lastRemoteSize.isEmpty()) {
            m_metaLabel->setText(tr("%1 · %2x%3 · 已解码 %4 / 丢弃 %5")
                                     .arg(modeText)
                                     .arg(m_lastRemoteSize.width())
                                     .arg(m_lastRemoteSize.height())
                                     .arg(m_decodedCount)
                                     .arg(m_droppedCount));
        } else {
            m_metaLabel->setText(modeText);
        }
    }
}

void RemoteDesktopWorkspace::showErrorBanner(const QString& message) {
    if (m_errorLabel && m_errorBanner) {
        m_errorLabel->setText(message);
        m_errorBanner->show();
    }
}

void RemoteDesktopWorkspace::clearErrorBanner() {
    if (m_errorBanner) {
        m_errorBanner->hide();
    }
    if (m_errorLabel) {
        m_errorLabel->clear();
    }
}

} // namespace zshell::ui
