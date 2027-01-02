#include "ui/views/ai_console_view.h"

#include "core/app_state.h"
#include "net/transport_iface.h"
#include "ui/theme/page_header.h"
#include "ui/theme/style_property.h"
#include "ui/theme/svg_icon_provider.h"
#include "ui/theme/theme_tokens.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QNetworkReply>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollBar>
#include <QSet>
#include <QSplitter>
#include <QTextBrowser>
#include <QToolButton>
#include <QUrl>
#include <QUuid>
#include <QVBoxLayout>

namespace zshell::ui {
namespace {

// Maps the Go AI tool policy risk vocabulary (read, low_risk_write, write,
// destructive, sensitive) and the advisory low/medium/high scale onto the
// four tones the theme's riskPill selector styles.
QString normalizedRiskTone(const QString& risk) {
    const QString r = risk.trimmed().toLower();
    if (r == QLatin1String("read") || r == QLatin1String("low") || r == QLatin1String("low_risk_write")) {
        return QStringLiteral("low");
    }
    if (r == QLatin1String("high") || r == QLatin1String("destructive") || r == QLatin1String("sensitive")) {
        return QStringLiteral("high");
    }
    return QStringLiteral("write");
}

QJsonObject unwrapDataObject(const QByteArray& body, bool* ok = nullptr) {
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

QString jsonIdToString(const QJsonValue& val) {
    if (val.isString()) return val.toString();
    if (val.isDouble()) return QString::number(val.toInteger());
    return {};
}

QString extractErrorMessage(const QByteArray& body, int status, const QString& netErr) {
    if (!netErr.isEmpty()) {
        return netErr;
    }
    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
    if (pe.error == QJsonParseError::NoError && doc.isObject()) {
        const QString err = doc.object().value(QStringLiteral("error")).toString();
        if (!err.isEmpty()) return err;
        const QString msg = doc.object().value(QStringLiteral("message")).toString();
        if (!msg.isEmpty()) return msg;
    }
    return QStringLiteral("HTTP %1").arg(status);
}

QString escapeMarkdownHeading(QString text) {
    return text.replace(QLatin1String("\r\n"), QLatin1String("\n"));
}

QString formatBlockquoteLines(const QString& text) {
    const QString normalized = escapeMarkdownHeading(text).trimmed();
    if (normalized.isEmpty()) {
        return {};
    }
    const QStringList lines = normalized.split(QLatin1Char('\n'));
    QStringList quoted;
    quoted.reserve(lines.size());
    for (const QString& line : lines) {
        quoted.append(QStringLiteral("> ") + line);
    }
    return quoted.join(QLatin1Char('\n'));
}

QString summarizeToolResultText(const QString& raw, int maxChars = 280) {
    QString trimmed = raw.trimmed();
    if (trimmed.isEmpty()) {
        return {};
    }
    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(trimmed.toUtf8(), &pe);
    if (pe.error == QJsonParseError::NoError && doc.isObject()) {
        const QJsonObject obj = doc.object();
        QStringList parts;
        const QString status = obj.value(QStringLiteral("status")).toString();
        const QString taskId = jsonIdToString(obj.value(QStringLiteral("task_id")));
        const QString err = obj.value(QStringLiteral("error")).toString();
        const QString msg = obj.value(QStringLiteral("message")).toString();
        if (!status.isEmpty()) parts.append(QStringLiteral("status=%1").arg(status));
        if (!taskId.isEmpty()) parts.append(QStringLiteral("task=#%1").arg(taskId));
        if (!err.isEmpty()) parts.append(QStringLiteral("error=%1").arg(err));
        if (!msg.isEmpty()) parts.append(msg);
        if (obj.contains(QStringLiteral("result")) && obj.value(QStringLiteral("result")).isString()) {
            const QString nested = obj.value(QStringLiteral("result")).toString().trimmed();
            if (!nested.isEmpty()) {
                parts.append(nested.left(180));
            }
        }
        if (!parts.isEmpty()) {
            trimmed = parts.join(QStringLiteral(" · "));
        } else {
            trimmed = QString::fromUtf8(doc.toJson(QJsonDocument::Compact));
        }
    }
    trimmed.replace(QLatin1Char('\r'), QLatin1Char(' '));
    trimmed.replace(QLatin1Char('\n'), QLatin1Char(' '));
    if (trimmed.size() > maxChars) {
        return trimmed.left(maxChars) + QStringLiteral("…");
    }
    return trimmed;
}

} // namespace

AiConsoleView::AiConsoleView(core::AppState* state,
                             net::TransportIface* api,
                             QWidget* parent)
    : QWidget(parent),
      m_state(state),
      m_api(api) {
    setProperty("surface", QStringLiteral("canvas"));
    setupUi();

    if (m_state) {
        connect(m_state, &core::AppState::beaconsReset, this, &AiConsoleView::refreshBeaconContextList);
        connect(m_state, &core::AppState::beaconUpserted, this, &AiConsoleView::refreshBeaconContextList);
        connect(m_state, &core::AppState::beaconRemoved, this, &AiConsoleView::refreshBeaconContextList);
        connect(m_state, &core::AppState::taskUpdated, this, &AiConsoleView::onTrackedTaskUpdated);
        refreshBeaconContextList();
    }
}

AiConsoleView::~AiConsoleView() {
    cleanupActiveReply();
}

void AiConsoleView::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(16, 14, 16, 14);
    root->setSpacing(10);

    root->addWidget(new PageHeader(
        QStringLiteral("AI · CONSOLE"),
        tr("AI 控制台"),
        tr("与 AI 助手协作分析战况、审批工具调用并查看实时回复"),
        this));

    // Error banner
    m_errorBanner = new QFrame(this);
    m_errorBanner->setObjectName(QStringLiteral("aiErrorBanner"));
    m_errorBanner->setProperty("role", QStringLiteral("errorBanner"));
    auto* errLayout = new QHBoxLayout(m_errorBanner);
    errLayout->setContentsMargins(12, 8, 10, 8);
    errLayout->setSpacing(8);
    m_errorLabel = new QLabel(m_errorBanner);
    m_errorLabel->setObjectName(QStringLiteral("aiErrorLabel"));
    m_errorLabel->setProperty("role", QStringLiteral("error"));
    m_errorLabel->setWordWrap(true);
    errLayout->addWidget(m_errorLabel, 1);
    auto* errClose = new QToolButton(m_errorBanner);
    errClose->setText(tr("关闭"));
    errClose->setProperty("role", QStringLiteral("errorLink"));
    connect(errClose, &QToolButton::clicked, this, &AiConsoleView::clearErrorBanner);
    errLayout->addWidget(errClose);
    m_errorBanner->hide();
    root->addWidget(m_errorBanner);

    // Main split body: Resizable left session pane + Center conversation & composer
    auto* bodySplitter = new QSplitter(Qt::Horizontal, this);
    bodySplitter->setObjectName(QStringLiteral("aiBodySplitter"));
    bodySplitter->setChildrenCollapsible(false);

    auto* sidebarCard = new QFrame(bodySplitter);
    sidebarCard->setObjectName(QStringLiteral("aiSessionSidebar"));
    sidebarCard->setMinimumWidth(190);
    sidebarCard->setMaximumWidth(340);
    sidebarCard->setProperty("panel", QStringLiteral("surface"));
    auto* sidebarLayout = new QVBoxLayout(sidebarCard);
    sidebarLayout->setContentsMargins(12, 12, 12, 12);
    sidebarLayout->setSpacing(8);

    auto* sidebarHeader = new QLabel(tr("对话会话"), sidebarCard);
    QFont headerFont = theme::Tokens::uiFont(10.5);
    headerFont.setWeight(QFont::DemiBold);
    sidebarHeader->setFont(headerFont);
    sidebarLayout->addWidget(sidebarHeader);

    m_newSessionBtn = new QPushButton(tr("新建会话"), sidebarCard);
    m_newSessionBtn->setObjectName(QStringLiteral("aiNewSessionBtn"));
    m_newSessionBtn->setFixedHeight(32);
    m_newSessionBtn->setIcon(theme::svgIcon(QStringLiteral("plus"), theme::Tokens::accent, 14));
    connect(m_newSessionBtn, &QPushButton::clicked, this, [this]() {
        createSession();
    });
    sidebarLayout->addWidget(m_newSessionBtn);

    m_sessionFilterEdit = new QLineEdit(sidebarCard);
    m_sessionFilterEdit->setObjectName(QStringLiteral("aiSessionFilterEdit"));
    m_sessionFilterEdit->setPlaceholderText(tr("搜索会话…"));
    m_sessionFilterEdit->setClearButtonEnabled(true);
    connect(m_sessionFilterEdit, &QLineEdit::textChanged, this, [this]() {
        applySessionFilter();
    });
    sidebarLayout->addWidget(m_sessionFilterEdit);

    m_sessionList = new QListWidget(sidebarCard);
    m_sessionList->setObjectName(QStringLiteral("aiSessionList"));
    m_sessionList->setAlternatingRowColors(false);
    connect(m_sessionList, &QListWidget::itemSelectionChanged,
            this, &AiConsoleView::onSessionItemActivated);
    sidebarLayout->addWidget(m_sessionList, 1);

    auto* sessionOpsRow = new QHBoxLayout();
    sessionOpsRow->setSpacing(6);

    m_renameSessionBtn = new QPushButton(tr("重命名"), sidebarCard);
    m_renameSessionBtn->setObjectName(QStringLiteral("aiRenameSessionBtn"));
    m_renameSessionBtn->setProperty("variant", QStringLiteral("chip"));
    m_renameSessionBtn->setEnabled(false);
    connect(m_renameSessionBtn, &QPushButton::clicked, this, [this]() {
        if (m_activeSessionId.isEmpty()) return;
        QString currentTitle;
        for (const auto& s : m_sessions) {
            if (s.id == m_activeSessionId) {
                currentTitle = s.title;
                break;
            }
        }
        bool ok = false;
        const QString next = QInputDialog::getText(
            this, tr("重命名会话"), tr("会话标题:"), QLineEdit::Normal, currentTitle, &ok);
        if (ok && !next.trimmed().isEmpty()) {
            renameSession(m_activeSessionId, next.trimmed());
        }
    });
    sessionOpsRow->addWidget(m_renameSessionBtn, 1);

    m_branchSessionBtn = new QPushButton(tr("分支"), sidebarCard);
    m_branchSessionBtn->setObjectName(QStringLiteral("aiBranchSessionBtn"));
    m_branchSessionBtn->setProperty("variant", QStringLiteral("chip"));
    m_branchSessionBtn->setEnabled(false);
    m_branchSessionBtn->setToolTip(tr("从当前会话最新消息分叉出独立会话"));
    connect(m_branchSessionBtn, &QPushButton::clicked, this, [this]() {
        branchActiveSession();
    });
    sessionOpsRow->addWidget(m_branchSessionBtn, 1);
    sidebarLayout->addLayout(sessionOpsRow);

    m_deleteSessionBtn = new QPushButton(tr("删除会话"), sidebarCard);
    m_deleteSessionBtn->setObjectName(QStringLiteral("aiDeleteSessionBtn"));
    m_deleteSessionBtn->setFixedHeight(30);
    m_deleteSessionBtn->setIcon(theme::svgIcon(QStringLiteral("trash"), theme::Tokens::textSecondary, 14));
    connect(m_deleteSessionBtn, &QPushButton::clicked, this, [this]() {
        if (!m_activeSessionId.isEmpty()) {
            deleteSession(m_activeSessionId);
        }
    });
    sidebarLayout->addWidget(m_deleteSessionBtn);

    bodySplitter->addWidget(sidebarCard);

    // Center column
    auto* centerHost = new QWidget(bodySplitter);
    auto* centerCol = new QVBoxLayout(centerHost);
    centerCol->setContentsMargins(0, 0, 0, 0);
    centerCol->setSpacing(10);

    // Top AI control bar (2 compact rows so narrow viewports <= 900px stay clean)
    auto* controlCard = new QFrame(centerHost);
    controlCard->setObjectName(QStringLiteral("aiControlBar"));
    controlCard->setProperty("panel", QStringLiteral("surface"));
    auto* controlCol = new QVBoxLayout(controlCard);
    controlCol->setContentsMargins(10, 8, 10, 8);
    controlCol->setSpacing(6);

    auto* controlTopRow = new QHBoxLayout();
    controlTopRow->setSpacing(8);

    auto* profileLabel = new QLabel(tr("模型:"), controlCard);
    profileLabel->setProperty("role", QStringLiteral("secondary"));
    controlTopRow->addWidget(profileLabel);

    m_profileCombo = new QComboBox(controlCard);
    m_profileCombo->setObjectName(QStringLiteral("aiProfileCombo"));
    m_profileCombo->setMinimumWidth(130);
    m_profileCombo->setMaximumWidth(220);
    m_profileCombo->addItem(tr("默认配置"), QString());
    controlTopRow->addWidget(m_profileCombo);

    controlTopRow->addStretch(1);

    m_tokenUsageLabel = new QLabel(QStringLiteral("Tokens: 0 / 0"), controlCard);
    m_tokenUsageLabel->setObjectName(QStringLiteral("aiTokenUsageLabel"));
    m_tokenUsageLabel->setProperty("role", QStringLiteral("tokenPill"));
    m_tokenUsageLabel->setFont(theme::Tokens::monoFont(9.0));
    controlTopRow->addWidget(m_tokenUsageLabel);

    m_drawerToggleBtn = new QPushButton(tr("知识库 / 附件"), controlCard);
    m_drawerToggleBtn->setObjectName(QStringLiteral("aiDrawerToggleBtn"));
    m_drawerToggleBtn->setProperty("variant", QStringLiteral("chip"));
    m_drawerToggleBtn->setCheckable(true);
    connect(m_drawerToggleBtn, &QPushButton::toggled, this, &AiConsoleView::setContextDrawerVisible);
    controlTopRow->addWidget(m_drawerToggleBtn);
    controlCol->addLayout(controlTopRow);

    auto* controlModeRow = new QHBoxLayout();
    controlModeRow->setSpacing(12);

    m_lowRiskAutoCheck = new QCheckBox(tr("低危自动"), controlCard);
    m_lowRiskAutoCheck->setObjectName(QStringLiteral("aiLowRiskAutoCheck"));
    m_lowRiskAutoCheck->setToolTip(tr("允许 AI 自动执行低危只读侦察采集（高危命令仍需人工审批）"));
    connect(m_lowRiskAutoCheck, &QCheckBox::toggled, this, &AiConsoleView::onLowRiskAutoToggled);
    controlModeRow->addWidget(m_lowRiskAutoCheck);

    m_disableToolsCheck = new QCheckBox(tr("纯对话"), controlCard);
    m_disableToolsCheck->setObjectName(QStringLiteral("aiDisableToolsCheck"));
    m_disableToolsCheck->setToolTip(tr("本次运行禁用工具调用，仅进行纯文本对话"));
    controlModeRow->addWidget(m_disableToolsCheck);

    m_showReasoningCheck = new QCheckBox(tr("显示推理"), controlCard);
    m_showReasoningCheck->setObjectName(QStringLiteral("aiShowReasoningCheck"));
    m_showReasoningCheck->setChecked(true);
    connect(m_showReasoningCheck, &QCheckBox::toggled, this, [this]() {
        renderConversation();
    });
    controlModeRow->addWidget(m_showReasoningCheck);
    controlModeRow->addStretch(1);
    controlCol->addLayout(controlModeRow);

    centerCol->addWidget(controlCard);

    auto* conversationCard = new QFrame(centerHost);
    conversationCard->setObjectName(QStringLiteral("aiConversationCard"));
    conversationCard->setProperty("panel", QStringLiteral("surface"));
    auto* convLayout = new QVBoxLayout(conversationCard);
    convLayout->setContentsMargins(12, 12, 12, 12);
    convLayout->setSpacing(10);

    m_conversationView = new QTextBrowser(conversationCard);
    m_conversationView->setObjectName(QStringLiteral("aiConversationView"));
    m_conversationView->setProperty("embedded", true);
    m_conversationView->setReadOnly(true);
    m_conversationView->setOpenExternalLinks(false);
    m_conversationView->setFrameShape(QFrame::NoFrame);
    convLayout->addWidget(m_conversationView, 1);

    // Inline Tool Call Approval Card
    m_approvalCard = new QFrame(conversationCard);
    m_approvalCard->setObjectName(QStringLiteral("aiToolApprovalCard"));
    m_approvalCard->setProperty("role", QStringLiteral("approvalCard"));
    auto* approvalLayout = new QVBoxLayout(m_approvalCard);
    approvalLayout->setContentsMargins(12, 10, 12, 10);
    approvalLayout->setSpacing(8);

    auto* approvalHeaderRow = new QHBoxLayout();
    approvalHeaderRow->setSpacing(8);
    auto* approvalTitle = new QLabel(tr("待审批工具调用"), m_approvalCard);
    approvalTitle->setObjectName(QStringLiteral("aiApprovalTitle"));
    QFont approvalTitleFont = theme::Tokens::uiFont(10.0);
    approvalTitleFont.setWeight(QFont::DemiBold);
    approvalTitle->setFont(approvalTitleFont);
    approvalTitle->setProperty("role", QStringLiteral("sectionTitle"));
    approvalHeaderRow->addWidget(approvalTitle);

    m_approvalRiskLabel = new QLabel(m_approvalCard);
    m_approvalRiskLabel->setObjectName(QStringLiteral("aiApprovalRiskLabel"));
    m_approvalRiskLabel->setProperty("role", QStringLiteral("riskPill"));
    approvalHeaderRow->addWidget(m_approvalRiskLabel);

    m_approvalToolLabel = new QLabel(m_approvalCard);
    m_approvalToolLabel->setObjectName(QStringLiteral("aiApprovalToolLabel"));
    QFont approvalToolFont = theme::Tokens::monoFont(10.0);
    approvalToolFont.setWeight(QFont::DemiBold);
    m_approvalToolLabel->setFont(approvalToolFont);
    approvalHeaderRow->addWidget(m_approvalToolLabel);
    approvalHeaderRow->addStretch(1);
    approvalLayout->addLayout(approvalHeaderRow);

    m_approvalPermLabel = new QLabel(m_approvalCard);
    m_approvalPermLabel->setObjectName(QStringLiteral("aiApprovalPermLabel"));
    m_approvalPermLabel->setProperty("role", QStringLiteral("secondary"));
    m_approvalPermLabel->hide();
    approvalLayout->addWidget(m_approvalPermLabel);

    m_approvalArgsView = new QPlainTextEdit(m_approvalCard);
    m_approvalArgsView->setObjectName(QStringLiteral("aiApprovalArgsView"));
    m_approvalArgsView->setReadOnly(true);
    m_approvalArgsView->setFont(theme::Tokens::monoFont(9.5));
    m_approvalArgsView->setMaximumHeight(110);
    approvalLayout->addWidget(m_approvalArgsView);

    auto* approvalBtnRow = new QHBoxLayout();
    approvalBtnRow->setSpacing(8);
    approvalBtnRow->addStretch(1);

    m_rejectToolBtn = new QPushButton(tr("拒绝"), m_approvalCard);
    m_rejectToolBtn->setObjectName(QStringLiteral("aiRejectToolBtn"));
    m_rejectToolBtn->setProperty("variant", QStringLiteral("danger"));
    connect(m_rejectToolBtn, &QPushButton::clicked, this, [this]() {
        approvePendingTool(false);
    });
    approvalBtnRow->addWidget(m_rejectToolBtn);

    m_approveToolBtn = new QPushButton(tr("批准执行"), m_approvalCard);
    m_approveToolBtn->setObjectName(QStringLiteral("aiApproveToolBtn"));
    m_approveToolBtn->setProperty("variant", QStringLiteral("primary"));
    connect(m_approveToolBtn, &QPushButton::clicked, this, [this]() {
        approvePendingTool(true);
    });
    approvalBtnRow->addWidget(m_approveToolBtn);
    approvalLayout->addLayout(approvalBtnRow);

    m_approvalCard->hide();
    convLayout->addWidget(m_approvalCard);

    // Post-approval continuation & async task tracking banner
    m_continueBar = new QFrame(conversationCard);
    m_continueBar->setObjectName(QStringLiteral("aiContinueBanner"));
    m_continueBar->setProperty("role", QStringLiteral("continueBanner"));
    auto* continueLayout = new QHBoxLayout(m_continueBar);
    continueLayout->setContentsMargins(12, 8, 10, 8);
    continueLayout->setSpacing(8);

    m_continueStatusLabel = new QLabel(m_continueBar);
    m_continueStatusLabel->setObjectName(QStringLiteral("aiContinueStatusLabel"));
    m_continueStatusLabel->setWordWrap(true);
    continueLayout->addWidget(m_continueStatusLabel, 1);

    m_continueAskBtn = new QPushButton(tr("让 AI 继续分析"), m_continueBar);
    m_continueAskBtn->setObjectName(QStringLiteral("aiContinueAskBtn"));
    m_continueAskBtn->setProperty("variant", QStringLiteral("primary"));
    connect(m_continueAskBtn, &QPushButton::clicked, this, &AiConsoleView::continueAfterApproval);
    continueLayout->addWidget(m_continueAskBtn);

    m_continueDismissBtn = new QPushButton(tr("关闭"), m_continueBar);
    m_continueDismissBtn->setObjectName(QStringLiteral("aiContinueDismissBtn"));
    m_continueDismissBtn->setProperty("variant", QStringLiteral("chip"));
    connect(m_continueDismissBtn, &QPushButton::clicked, this, &AiConsoleView::clearContinueBanner);
    continueLayout->addWidget(m_continueDismissBtn);

    m_continueBar->hide();
    convLayout->addWidget(m_continueBar);

    centerCol->addWidget(conversationCard, 1);

    // Bottom composer card
    auto* composerCard = new QFrame(centerHost);
    composerCard->setObjectName(QStringLiteral("aiComposerCard"));
    composerCard->setProperty("panel", QStringLiteral("surface"));
    auto* composerLayout = new QVBoxLayout(composerCard);
    composerLayout->setContentsMargins(12, 10, 12, 10);
    composerLayout->setSpacing(8);

    // Tactical quick-action chips
    auto* quickRow = new QHBoxLayout();
    quickRow->setSpacing(6);

    m_quickSituationBtn = new QPushButton(tr("战况总览"), composerCard);
    m_quickSituationBtn->setObjectName(QStringLiteral("aiQuickSituationBtn"));
    m_quickSituationBtn->setProperty("variant", QStringLiteral("chip"));
    connect(m_quickSituationBtn, &QPushButton::clicked, this, [this]() {
        if (!m_promptEdit || m_streaming) return;
        m_promptEdit->setPlainText(tr("请汇总当前所有在线 Beacon、监听器状态、待审批任务及活跃告警，给出最紧急的 3 条下一步建议。"));
        sendPrompt();
    });
    quickRow->addWidget(m_quickSituationBtn);

    m_quickSuggestBtn = new QPushButton(tr("推荐下一步"), composerCard);
    m_quickSuggestBtn->setObjectName(QStringLiteral("aiQuickSuggestBtn"));
    m_quickSuggestBtn->setProperty("variant", QStringLiteral("chip"));
    connect(m_quickSuggestBtn, &QPushButton::clicked, this, [this]() {
        suggestNextStepsForBeacon();
    });
    quickRow->addWidget(m_quickSuggestBtn);

    m_quickPlaybookBtn = new QPushButton(tr("生成剧本"), composerCard);
    m_quickPlaybookBtn->setObjectName(QStringLiteral("aiQuickPlaybookBtn"));
    m_quickPlaybookBtn->setProperty("variant", QStringLiteral("chip"));
    connect(m_quickPlaybookBtn, &QPushButton::clicked, this, [this]() {
        bool ok = false;
        const QString goal = QInputDialog::getText(
            this, tr("生成战术剧本"), tr("描述目标（如：内网域信息低噪声侦察）:"),
            QLineEdit::Normal, {}, &ok);
        if (ok && !goal.trimmed().isEmpty()) {
            generatePlaybook(goal.trimmed());
        }
    });
    quickRow->addWidget(m_quickPlaybookBtn);

    m_savePlaybookBtn = new QPushButton(tr("保存剧本"), composerCard);
    m_savePlaybookBtn->setObjectName(QStringLiteral("aiSavePlaybookBtn"));
    m_savePlaybookBtn->setProperty("variant", QStringLiteral("primary"));
    m_savePlaybookBtn->hide();
    connect(m_savePlaybookBtn, &QPushButton::clicked, this, &AiConsoleView::saveLastPlaybook);
    quickRow->addWidget(m_savePlaybookBtn);

    m_quickNlQueryBtn = new QPushButton(tr("查历史"), composerCard);
    m_quickNlQueryBtn->setObjectName(QStringLiteral("aiQuickNlQueryBtn"));
    m_quickNlQueryBtn->setProperty("variant", QStringLiteral("chip"));
    connect(m_quickNlQueryBtn, &QPushButton::clicked, this, [this]() {
        const QString draft = m_promptEdit ? m_promptEdit->toPlainText().trimmed() : QString();
        if (!draft.isEmpty()) {
            m_promptEdit->clear();
            runNlQuery(draft);
            return;
        }
        bool ok = false;
        const QString q = QInputDialog::getText(
            this, tr("自然语言查历史任务"), tr("输入查询条件（如：最近 7 天失败的 shell 任务）:"),
            QLineEdit::Normal, {}, &ok);
        if (ok && !q.trimmed().isEmpty()) {
            runNlQuery(q.trimmed());
        }
    });
    quickRow->addWidget(m_quickNlQueryBtn);

    quickRow->addStretch(1);
    composerLayout->addLayout(quickRow);

    auto* contextRow = new QHBoxLayout();
    contextRow->setSpacing(8);
    auto* ctxLabel = new QLabel(tr("上下文 Beacon:"), composerCard);
    ctxLabel->setProperty("role", QStringLiteral("secondary"));
    contextRow->addWidget(ctxLabel);

    m_beaconCombo = new QComboBox(composerCard);
    m_beaconCombo->setObjectName(QStringLiteral("aiBeaconCombo"));
    m_beaconCombo->setMinimumWidth(200);
    m_beaconCombo->setMaximumWidth(360);
    m_beaconCombo->addItem(tr("全局上下文 (不绑定 Beacon)"), QString());
    contextRow->addWidget(m_beaconCombo);

    contextRow->addStretch(1);

    m_streamStatusLabel = new QLabel(tr("就绪"), composerCard);
    m_streamStatusLabel->setObjectName(QStringLiteral("aiStreamStatusLabel"));
    m_streamStatusLabel->setProperty("role", QStringLiteral("muted"));
    contextRow->addWidget(m_streamStatusLabel);
    composerLayout->addLayout(contextRow);

    auto* inputRow = new QHBoxLayout();
    inputRow->setSpacing(8);

    m_promptEdit = new QPlainTextEdit(composerCard);
    m_promptEdit->setObjectName(QStringLiteral("aiPromptEdit"));
    m_promptEdit->setPlaceholderText(tr("输入问题或操作意图… (Ctrl+Enter 发送)"));
    m_promptEdit->setMaximumHeight(92);
    m_promptEdit->setMinimumHeight(68);
    m_promptEdit->installEventFilter(this);
    inputRow->addWidget(m_promptEdit, 1);

    auto* btnCol = new QVBoxLayout();
    btnCol->setSpacing(6);

    m_sendBtn = new QPushButton(tr("发送"), composerCard);
    m_sendBtn->setObjectName(QStringLiteral("aiSendBtn"));
    m_sendBtn->setProperty("variant", QStringLiteral("primary"));
    m_sendBtn->setMinimumWidth(92);
    m_sendBtn->setFixedHeight(32);
    connect(m_sendBtn, &QPushButton::clicked, this, &AiConsoleView::sendPrompt);
    btnCol->addWidget(m_sendBtn);

    m_stopBtn = new QPushButton(tr("停止生成"), composerCard);
    m_stopBtn->setObjectName(QStringLiteral("aiStopBtn"));
    m_stopBtn->setMinimumWidth(92);
    m_stopBtn->setFixedHeight(32);
    m_stopBtn->setEnabled(false);
    connect(m_stopBtn, &QPushButton::clicked, this, &AiConsoleView::stopGeneration);
    btnCol->addWidget(m_stopBtn);
    btnCol->addStretch(1);

    inputRow->addLayout(btnCol);
    composerLayout->addLayout(inputRow);

    centerCol->addWidget(composerCard);
    bodySplitter->addWidget(centerHost);

    // Collapsible right drawer: Session Attachments & Knowledge Base (RAG)
    m_contextDrawer = new QFrame(bodySplitter);
    m_contextDrawer->setObjectName(QStringLiteral("aiContextDrawer"));
    m_contextDrawer->setProperty("panel", QStringLiteral("drawer"));
    m_contextDrawer->setMinimumWidth(220);
    m_contextDrawer->setMaximumWidth(340);
    auto* drawerLayout = new QVBoxLayout(m_contextDrawer);
    drawerLayout->setContentsMargins(12, 12, 12, 12);
    drawerLayout->setSpacing(8);

    auto* attHeaderRow = new QHBoxLayout();
    auto* attTitle = new QLabel(tr("会话附件"), m_contextDrawer);
    attTitle->setFont(headerFont);
    attHeaderRow->addWidget(attTitle);
    attHeaderRow->addStretch(1);
    m_uploadAttachmentBtn = new QPushButton(tr("上传"), m_contextDrawer);
    m_uploadAttachmentBtn->setObjectName(QStringLiteral("aiUploadAttachmentBtn"));
    m_uploadAttachmentBtn->setProperty("variant", QStringLiteral("chip"));
    connect(m_uploadAttachmentBtn, &QPushButton::clicked, this, [this]() {
        const QString file = QFileDialog::getOpenFileName(this, tr("选择要上传的附件"));
        if (!file.isEmpty()) {
            uploadAttachmentFile(file);
        }
    });
    attHeaderRow->addWidget(m_uploadAttachmentBtn);
    drawerLayout->addLayout(attHeaderRow);

    m_attachmentsList = new QListWidget(m_contextDrawer);
    m_attachmentsList->setObjectName(QStringLiteral("aiAttachmentsList"));
    connect(m_attachmentsList, &QListWidget::itemChanged, this, [this]() {
        updateDrawerBadgeCount();
    });
    drawerLayout->addWidget(m_attachmentsList, 1);

    auto* attOpsRow = new QHBoxLayout();
    attOpsRow->setSpacing(6);
    m_promoteAttachmentBtn = new QPushButton(tr("晋升至知识库"), m_contextDrawer);
    m_promoteAttachmentBtn->setObjectName(QStringLiteral("aiPromoteAttachmentBtn"));
    m_promoteAttachmentBtn->setProperty("variant", QStringLiteral("chip"));
    connect(m_promoteAttachmentBtn, &QPushButton::clicked, this, [this]() {
        auto* attItem = m_attachmentsList ? m_attachmentsList->currentItem() : nullptr;
        if (!attItem) {
            showErrorBanner(tr("请先选中一个会话附件。"));
            return;
        }
        QString targetCol;
        if (m_collectionsList && m_collectionsList->currentItem()) {
            targetCol = m_collectionsList->currentItem()->data(Qt::UserRole).toString();
        }
        if (targetCol.isEmpty() && !m_collections.isEmpty()) {
            targetCol = m_collections.first().id;
        }
        if (targetCol.isEmpty()) {
            showErrorBanner(tr("请先创建一个知识库集合。"));
            return;
        }
        promoteAttachmentToCollection(attItem->data(Qt::UserRole).toString(), targetCol);
    });
    attOpsRow->addWidget(m_promoteAttachmentBtn, 1);

    m_deleteAttachmentBtn = new QPushButton(tr("删除"), m_contextDrawer);
    m_deleteAttachmentBtn->setObjectName(QStringLiteral("aiDeleteAttachmentBtn"));
    m_deleteAttachmentBtn->setProperty("variant", QStringLiteral("chip"));
    connect(m_deleteAttachmentBtn, &QPushButton::clicked, this, [this]() {
        auto* attItem = m_attachmentsList ? m_attachmentsList->currentItem() : nullptr;
        if (attItem) {
            deleteAttachment(attItem->data(Qt::UserRole).toString());
        }
    });
    attOpsRow->addWidget(m_deleteAttachmentBtn);
    drawerLayout->addLayout(attOpsRow);

    auto* colHeaderRow = new QHBoxLayout();
    auto* colTitle = new QLabel(tr("知识库 RAG"), m_contextDrawer);
    colTitle->setFont(headerFont);
    colHeaderRow->addWidget(colTitle);
    colHeaderRow->addStretch(1);
    m_newCollectionBtn = new QPushButton(tr("+ 新建"), m_contextDrawer);
    m_newCollectionBtn->setObjectName(QStringLiteral("aiNewCollectionBtn"));
    m_newCollectionBtn->setProperty("variant", QStringLiteral("chip"));
    connect(m_newCollectionBtn, &QPushButton::clicked, this, [this]() {
        bool ok = false;
        const QString name = QInputDialog::getText(
            this, tr("新建知识库集合"), tr("集合名称:"), QLineEdit::Normal, {}, &ok);
        if (ok && !name.trimmed().isEmpty()) {
            createKnowledgeCollection(name.trimmed(), false);
        }
    });
    colHeaderRow->addWidget(m_newCollectionBtn);
    drawerLayout->addLayout(colHeaderRow);

    m_collectionsList = new QListWidget(m_contextDrawer);
    m_collectionsList->setObjectName(QStringLiteral("aiCollectionsList"));
    connect(m_collectionsList, &QListWidget::itemChanged, this, [this]() {
        updateDrawerBadgeCount();
    });
    drawerLayout->addWidget(m_collectionsList, 1);

    m_deleteCollectionBtn = new QPushButton(tr("删除选中集合"), m_contextDrawer);
    m_deleteCollectionBtn->setObjectName(QStringLiteral("aiDeleteCollectionBtn"));
    m_deleteCollectionBtn->setProperty("variant", QStringLiteral("chip"));
    connect(m_deleteCollectionBtn, &QPushButton::clicked, this, [this]() {
        auto* colItem = m_collectionsList ? m_collectionsList->currentItem() : nullptr;
        if (colItem) {
            deleteKnowledgeCollection(colItem->data(Qt::UserRole).toString());
        }
    });
    drawerLayout->addWidget(m_deleteCollectionBtn);

    m_contextDrawer->hide();
    bodySplitter->addWidget(m_contextDrawer);
    bodySplitter->setStretchFactor(0, 0);
    bodySplitter->setStretchFactor(1, 1);
    bodySplitter->setStretchFactor(2, 0);
    bodySplitter->setSizes({220, 700, 240});

    root->addWidget(bodySplitter, 1);
    updateSessionActionButtons();
    renderConversation();
}

bool AiConsoleView::eventFilter(QObject* watched, QEvent* event) {
    if (watched == m_promptEdit && event && event->type() == QEvent::KeyPress) {
        auto* keyEvent = static_cast<QKeyEvent*>(event);
        if ((keyEvent->modifiers() & Qt::ControlModifier) &&
            (keyEvent->key() == Qt::Key_Return || keyEvent->key() == Qt::Key_Enter)) {
            sendPrompt();
            return true;
        }
    }
    return QWidget::eventFilter(watched, event);
}

void AiConsoleView::refreshBeaconContextList() {
    if (!m_beaconCombo || !m_state) {
        return;
    }
    const QString prevBeaconId = m_beaconCombo->currentData().toString();
    m_beaconCombo->clear();
    m_beaconCombo->addItem(tr("全局上下文 (不绑定 Beacon)"), QString());

    const auto beacons = m_state->beacons();
    for (const core::Beacon& b : beacons) {
        const QString host = b.hostname.isEmpty() ? b.id : b.hostname;
        const QString label = QStringLiteral("%1 (%2)").arg(host, b.id);
        m_beaconCombo->addItem(label, b.id);
    }

    if (!prevBeaconId.isEmpty()) {
        const int idx = m_beaconCombo->findData(prevBeaconId);
        if (idx >= 0) {
            m_beaconCombo->setCurrentIndex(idx);
        }
    }
}

void AiConsoleView::resetForServerSwitch() {
    ++m_viewGen;
    ++m_sessionGen;
    ++m_sessionsLoadGen;
    ++m_profilesLoadGen;
    cleanupActiveReply();
    m_sseParser.reset();
    m_activeRunId.clear();
    m_activeSessionId.clear();
    m_sessions.clear();
    m_messages.clear();
    m_liveToolSteps.clear();
    m_attachments.clear();
    m_collections.clear();
    m_lastDraftedPlaybook = {};
    m_knowledgeLoaded = false;
    m_streamingAssistant.clear();
    m_streamingReasoning.clear();
    resetTokenUsage();
    clearContinueBanner();
    if (m_savePlaybookBtn) {
        m_savePlaybookBtn->hide();
    }
    if (m_sessionFilterEdit) {
        m_sessionFilterEdit->clear();
    }
    if (m_attachmentsList) {
        m_attachmentsList->clear();
    }
    if (m_collectionsList) {
        m_collectionsList->clear();
    }
    if (m_drawerToggleBtn) {
        m_drawerToggleBtn->setChecked(false);
    }
    if (m_contextDrawer) {
        m_contextDrawer->hide();
    }
    updateDrawerBadgeCount();
    updateSessionActionButtons();
    if (m_profileCombo) {
        m_syncingSessionControls = true;
        m_profileCombo->clear();
        m_profileCombo->addItem(tr("默认配置"), QString());
        m_syncingSessionControls = false;
    }
    if (m_lowRiskAutoCheck) {
        m_syncingSessionControls = true;
        m_lowRiskAutoCheck->setChecked(false);
        m_syncingSessionControls = false;
    }
    if (m_sessionList) {
        m_sessionList->blockSignals(true);
        m_sessionList->clear();
        m_sessionList->blockSignals(false);
    }
    clearPendingApprovals();
    setStreamingState(false);
    clearErrorBanner();
    renderConversation();
}

void AiConsoleView::loadProfiles() {
    if (!m_api || !m_profileCombo) {
        return;
    }
    const quint64 viewGen = m_viewGen;
    const quint64 loadGen = ++m_profilesLoadGen;
    QPointer<AiConsoleView> self(this);
    m_api->get(QStringLiteral("/api/ai/profiles"),
               [self, viewGen, loadGen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != viewGen || self->m_profilesLoadGen != loadGen ||
                       !self->m_profileCombo || !err.isEmpty() || status < 200 || status >= 300) {
                       return;
                   }
                   QJsonParseError pe{};
                   const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
                   if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
                       return;
                   }
                   const QJsonValue data = doc.object().value(QStringLiteral("data"));
                   QJsonArray arr;
                   if (data.isArray()) {
                       arr = data.toArray();
                   } else if (data.isObject()) {
                       arr = data.toObject().value(QStringLiteral("profiles")).toArray();
                   }
                   const QString prevId = self->m_profileCombo->currentData().toString();
                   self->m_syncingSessionControls = true;
                   self->m_profileCombo->clear();
                   self->m_profileCombo->addItem(tr("默认配置"), QString());
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject obj = v.toObject();
                       if (obj.contains(QStringLiteral("enabled")) && !obj.value(QStringLiteral("enabled")).toBool(true)) {
                           continue;
                       }
                       const QString id = jsonIdToString(obj.value(QStringLiteral("id")));
                       if (id.isEmpty()) continue;
                       const QString name = obj.value(QStringLiteral("name")).toString();
                       const QString model = obj.value(QStringLiteral("model")).toString();
                       QString label = name.isEmpty() ? model : (model.isEmpty() ? name : QStringLiteral("%1 (%2)").arg(name, model));
                       if (obj.value(QStringLiteral("is_default")).toBool()) {
                           label += tr(" [默认]");
                       }
                       self->m_profileCombo->addItem(label, id);
                   }
                   if (!prevId.isEmpty()) {
                       const int idx = self->m_profileCombo->findData(prevId);
                       if (idx >= 0) {
                           self->m_profileCombo->setCurrentIndex(idx);
                       }
                   }
                   self->m_syncingSessionControls = false;
                   if (!self->m_activeSessionId.isEmpty()) {
                       self->syncSessionControls(self->m_activeSessionId);
                   }
               });
}

void AiConsoleView::loadSessions() {
    if (!m_api) {
        return;
    }
    const quint64 viewGen = m_viewGen;
    const quint64 loadGen = ++m_sessionsLoadGen;
    QPointer<AiConsoleView> self(this);
    m_api->get(QStringLiteral("/ai/sessions"),
               [self, viewGen, loadGen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != viewGen || self->m_sessionsLoadGen != loadGen) return;
                   if (!err.isEmpty() || status < 200 || status >= 300) {
                       self->showErrorBanner(tr("加载 AI 会话失败: %1")
                                                 .arg(extractErrorMessage(body, status, err)));
                       return;
                   }
                   self->clearErrorBanner();

                   const QJsonObject dataObj = unwrapDataObject(body);
                   QJsonArray arr = dataObj.value(QStringLiteral("sessions")).toArray();
                   if (arr.isEmpty()) {
                       QJsonParseError pe{};
                       const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
                       if (doc.isObject() && doc.object().value(QStringLiteral("data")).isArray()) {
                           arr = doc.object().value(QStringLiteral("data")).toArray();
                       }
                   }

                   self->m_sessions.clear();
                   self->m_sessionList->blockSignals(true);
                   self->m_sessionList->clear();
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       core::AiSession s = core::AiSession::fromJson(v.toObject());
                       if (s.id.isEmpty()) continue;
                       self->m_sessions.append(s);
                       auto* item = new QListWidgetItem(
                           s.title.isEmpty() ? tr("未命名会话") : s.title,
                           self->m_sessionList);
                       item->setData(Qt::UserRole, s.id);
                       if (s.id == self->m_activeSessionId) {
                           self->m_sessionList->setCurrentItem(item);
                       }
                   }
                   self->m_sessionList->blockSignals(false);
                   self->applySessionFilter();
                   self->updateSessionActionButtons();
               });
    refreshPendingIntents();
    loadProfiles();
}

void AiConsoleView::createSession(const QString& title) {
    if (!m_api) {
        return;
    }
    const QString effectiveTitle = title.trimmed().isEmpty() ? QStringLiteral("New Chat") : title.trimmed();
    QJsonObject payload{
        {QStringLiteral("title"), effectiveTitle},
    };
    if (m_beaconCombo) {
        const QString agentId = m_beaconCombo->currentData().toString();
        if (!agentId.isEmpty()) {
            payload.insert(QStringLiteral("context_agent_id"), agentId);
        }
    }
    if (m_profileCombo) {
        const QString pid = m_profileCombo->currentData().toString();
        if (!pid.isEmpty()) {
            bool okNum = false;
            const quint64 numericPid = pid.toULongLong(&okNum);
            if (okNum && numericPid > 0) {
                payload.insert(QStringLiteral("profile_id"), static_cast<qint64>(numericPid));
            }
        }
    }
    if (m_lowRiskAutoCheck && m_lowRiskAutoCheck->isChecked()) {
        payload.insert(QStringLiteral("write_policy"), QStringLiteral("low_risk_auto"));
    }

    const quint64 viewGen = m_viewGen;
    QPointer<AiConsoleView> self(this);
    m_api->postJson(QStringLiteral("/ai/sessions"),
                    payload,
                    [self, viewGen](const QByteArray& body, int status, const QString& err) {
                        if (!self || self->m_viewGen != viewGen) return;
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("创建会话失败: %1")
                                                      .arg(extractErrorMessage(body, status, err)));
                            return;
                        }
                        self->clearErrorBanner();
                        const QJsonObject obj = unwrapDataObject(body);
                        const core::AiSession created = core::AiSession::fromJson(obj);
                        if (created.id.isEmpty()) {
                            return;
                        }
                        self->stopGeneration();
                        ++self->m_sessionGen;
                        self->clearPendingApprovals();
                        self->clearContinueBanner();
                        self->resetTokenUsage();
                        self->m_activeSessionId = created.id;
                        self->m_sessions.prepend(created);
                        self->m_messages.clear();
                        self->m_liveToolSteps.clear();
                        self->m_streamingAssistant.clear();
                        self->m_streamingReasoning.clear();
                        self->renderConversation();

                        self->m_sessionList->blockSignals(true);
                        auto* item = new QListWidgetItem(
                            created.title.isEmpty() ? tr("未命名会话") : created.title);
                        item->setData(Qt::UserRole, created.id);
                        self->m_sessionList->insertItem(0, item);
                        self->m_sessionList->setCurrentItem(item);
                        self->m_sessionList->blockSignals(false);
                        self->applySessionFilter();
                        self->updateSessionActionButtons();
                    });
}

void AiConsoleView::syncSessionControls(const QString& sessionId) {
    m_syncingSessionControls = true;
    for (const core::AiSession& s : m_sessions) {
        if (s.id != sessionId) continue;
        if (m_lowRiskAutoCheck) {
            m_lowRiskAutoCheck->setChecked(s.writePolicy == QLatin1String("low_risk_auto"));
        }
        if (m_profileCombo && !s.profileId.isEmpty()) {
            const int idx = m_profileCombo->findData(s.profileId);
            if (idx >= 0) {
                m_profileCombo->setCurrentIndex(idx);
            }
        }
        if (m_beaconCombo && !s.contextAgentId.isEmpty()) {
            const int idx = m_beaconCombo->findData(s.contextAgentId);
            if (idx >= 0) {
                m_beaconCombo->setCurrentIndex(idx);
            }
        }
        break;
    }
    m_syncingSessionControls = false;
}

void AiConsoleView::onLowRiskAutoToggled(bool checked) {
    if (m_syncingSessionControls || m_activeSessionId.isEmpty() || !m_api) {
        return;
    }
    const QString policy = checked ? QStringLiteral("low_risk_auto") : QStringLiteral("approval");
    for (auto& s : m_sessions) {
        if (s.id == m_activeSessionId) {
            s.writePolicy = policy;
            break;
        }
    }
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_activeSessionId));
    const quint64 viewGen = m_viewGen;
    QPointer<AiConsoleView> self(this);
    m_api->putJson(QStringLiteral("/ai/sessions/%1").arg(encodedId),
                   QJsonObject{{QStringLiteral("write_policy"), policy}},
                   [self, viewGen](const QByteArray& body, int status, const QString& err) {
                       if (!self || self->m_viewGen != viewGen) return;
                       if (!err.isEmpty() || status < 200 || status >= 300) {
                           self->showErrorBanner(tr("更新会话写入策略失败: %1")
                                                     .arg(extractErrorMessage(body, status, err)));
                       }
                   });
}

void AiConsoleView::reconnectActiveRunForSession(const QString& sessionId, quint64 sessionGen) {
    if (!m_api || sessionId.isEmpty()) {
        return;
    }
    const quint64 viewGen = m_viewGen;
    const QString encodedSid = QString::fromLatin1(QUrl::toPercentEncoding(sessionId));
    QPointer<AiConsoleView> self(this);
    m_api->get(QStringLiteral("/api/ai/runs?session_id=%1&status=active").arg(encodedSid),
               [self, sessionId, viewGen, sessionGen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != viewGen || self->m_sessionGen != sessionGen ||
                       self->m_activeSessionId != sessionId || self->m_streaming ||
                       !err.isEmpty() || status < 200 || status >= 300) {
                       return;
                   }
                   QJsonParseError pe{};
                   const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
                   if (pe.error != QJsonParseError::NoError || !doc.isObject()) {
                       return;
                   }
                   const QJsonValue data = doc.object().value(QStringLiteral("data"));
                   QJsonArray arr;
                   if (data.isArray()) {
                       arr = data.toArray();
                   } else if (data.isObject()) {
                       arr = data.toObject().value(QStringLiteral("runs")).toArray();
                   }
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject runObj = v.toObject();
                       const QString runStatus = runObj.value(QStringLiteral("status")).toString().trimmed().toLower();
                       const QString runId = runObj.value(QStringLiteral("id")).toString();
                       if (!runId.isEmpty() &&
                           (runStatus == QLatin1String("running") || runStatus == QLatin1String("queued"))) {
                           self->m_activeRunId = runId;
                           self->setStreamingState(true);
                           self->openRunEventStream(runId);
                           return;
                       }
                   }
               });
}

void AiConsoleView::onSessionItemActivated() {
    auto* item = m_sessionList ? m_sessionList->currentItem() : nullptr;
    if (!item) {
        return;
    }
    const QString sid = item->data(Qt::UserRole).toString();
    if (!sid.isEmpty() && sid != m_activeSessionId) {
        selectSession(sid);
    }
}

void AiConsoleView::selectSession(const QString& sessionId) {
    if (sessionId.isEmpty() || !m_api) {
        return;
    }
    stopGeneration();
    ++m_sessionGen;
    clearPendingApprovals();
    clearContinueBanner();
    resetTokenUsage();
    m_liveToolSteps.clear();
    m_activeSessionId = sessionId;
    syncSessionControls(sessionId);

    const quint64 sessionGen = m_sessionGen;
    QPointer<AiConsoleView> self(this);
    m_api->get(QStringLiteral("/ai/sessions/%1/messages").arg(QString::fromLatin1(QUrl::toPercentEncoding(sessionId))),
               [self, sessionId, sessionGen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_sessionGen != sessionGen || self->m_activeSessionId != sessionId) return;
                   if (!err.isEmpty() || status < 200 || status >= 300) {
                       self->showErrorBanner(tr("加载会话消息失败: %1")
                                                 .arg(extractErrorMessage(body, status, err)));
                       return;
                   }
                   self->clearErrorBanner();
                   const QJsonObject dataObj = unwrapDataObject(body);
                   const QJsonArray arr = dataObj.value(QStringLiteral("messages")).toArray();

                   self->m_messages.clear();
                   self->m_streamingAssistant.clear();
                   self->m_streamingReasoning.clear();
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject msgObj = v.toObject();
                       const QString toolName = msgObj.value(QStringLiteral("tool_name")).toString();
                       if (toolName == QLatin1String("__zshell_trace__")) {
                           continue;
                       }
                       self->m_messages.append(core::AiMessage::fromJson(msgObj));
                   }
                   self->renderConversation();
                   self->updateSessionActionButtons();
               });
    refreshPendingIntents();
    reconnectActiveRunForSession(sessionId, sessionGen);
    updateSessionActionButtons();
    if (m_contextDrawer && !m_contextDrawer->isHidden()) {
        refreshAttachments();
        if (!m_knowledgeLoaded) {
            refreshKnowledgeCollections();
        }
    }
}

void AiConsoleView::deleteSession(const QString& sessionId) {
    if (sessionId.isEmpty() || !m_api) {
        return;
    }
    if (sessionId == m_activeSessionId) {
        stopGeneration();
    }
    const quint64 viewGen = m_viewGen;
    QPointer<AiConsoleView> self(this);
    m_api->deleteReq(QStringLiteral("/ai/sessions/%1").arg(QString::fromLatin1(QUrl::toPercentEncoding(sessionId))),
                     [self, sessionId, viewGen](const QByteArray& body, int status, const QString& err) {
                         if (!self || self->m_viewGen != viewGen) return;
                         if (!err.isEmpty() || status < 200 || status >= 300) {
                             self->showErrorBanner(tr("删除会话失败: %1")
                                                       .arg(extractErrorMessage(body, status, err)));
                             return;
                         }
                         self->clearErrorBanner();
                         for (int i = self->m_sessions.size() - 1; i >= 0; --i) {
                             if (self->m_sessions.at(i).id == sessionId) {
                                 self->m_sessions.removeAt(i);
                             }
                         }
                         if (self->m_sessionList) {
                             self->m_sessionList->blockSignals(true);
                             for (int i = self->m_sessionList->count() - 1; i >= 0; --i) {
                                 auto* item = self->m_sessionList->item(i);
                                 if (item && item->data(Qt::UserRole).toString() == sessionId) {
                                     delete self->m_sessionList->takeItem(i);
                                 }
                             }
                             self->m_sessionList->blockSignals(false);
                         }
                         if (self->m_activeSessionId == sessionId) {
                             ++self->m_sessionGen;
                             self->clearPendingApprovals();
                             self->clearContinueBanner();
                             self->resetTokenUsage();
                             self->m_activeSessionId.clear();
                             self->m_messages.clear();
                             self->m_liveToolSteps.clear();
                             self->m_attachments.clear();
                             self->rebuildAttachmentsList();
                             self->m_streamingAssistant.clear();
                             self->m_streamingReasoning.clear();
                             self->updateSessionActionButtons();
                             self->renderConversation();
                         }
                     });
}

void AiConsoleView::applySessionFilter() {
    if (!m_sessionList) return;
    const QString needle = m_sessionFilterEdit ? m_sessionFilterEdit->text().trimmed() : QString();
    for (int i = 0; i < m_sessionList->count(); ++i) {
        auto* item = m_sessionList->item(i);
        if (!item) continue;
        const bool match = needle.isEmpty() || item->text().contains(needle, Qt::CaseInsensitive);
        item->setHidden(!match);
    }
}

quint64 AiConsoleView::lastPersistedMessageId() const {
    for (int i = m_messages.size() - 1; i >= 0; --i) {
        bool ok = false;
        const quint64 id = m_messages.at(i).id.toULongLong(&ok);
        if (ok && id > 0) {
            return id;
        }
    }
    return 0;
}

void AiConsoleView::updateSessionActionButtons() {
    const bool hasSession = !m_activeSessionId.isEmpty();
    if (m_renameSessionBtn) m_renameSessionBtn->setEnabled(hasSession);
    if (m_deleteSessionBtn) m_deleteSessionBtn->setEnabled(hasSession);
    if (m_branchSessionBtn) m_branchSessionBtn->setEnabled(hasSession && lastPersistedMessageId() > 0);
}

void AiConsoleView::renameSession(const QString& sessionId, const QString& newTitle) {
    const QString trimmed = newTitle.trimmed();
    if (sessionId.isEmpty() || trimmed.isEmpty() || !m_api) {
        return;
    }
    const quint64 viewGen = m_viewGen;
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(sessionId));
    QPointer<AiConsoleView> self(this);
    m_api->putJson(QStringLiteral("/ai/sessions/%1").arg(encodedId),
                   QJsonObject{{QStringLiteral("title"), trimmed}},
                   [self, sessionId, trimmed, viewGen](const QByteArray& body, int status, const QString& err) {
                       if (!self || self->m_viewGen != viewGen) return;
                       if (!err.isEmpty() || status < 200 || status >= 300) {
                           self->showErrorBanner(tr("重命名会话失败: %1")
                                                     .arg(extractErrorMessage(body, status, err)));
                           return;
                       }
                       self->clearErrorBanner();
                       for (auto& s : self->m_sessions) {
                           if (s.id == sessionId) {
                               s.title = trimmed;
                               break;
                           }
                       }
                       if (self->m_sessionList) {
                           for (int i = 0; i < self->m_sessionList->count(); ++i) {
                               auto* item = self->m_sessionList->item(i);
                               if (item && item->data(Qt::UserRole).toString() == sessionId) {
                                   item->setText(trimmed);
                                   break;
                               }
                           }
                           self->applySessionFilter();
                       }
                   });
}

void AiConsoleView::branchActiveSession(const QString& title) {
    if (m_activeSessionId.isEmpty() || !m_api) {
        return;
    }
    const quint64 msgId = lastPersistedMessageId();
    if (msgId == 0) {
        showErrorBanner(tr("当前会话暂无已持久化的消息，无法创建分支。"));
        return;
    }
    QJsonObject payload{{QStringLiteral("message_id"), static_cast<qint64>(msgId)}};
    if (!title.trimmed().isEmpty()) {
        payload.insert(QStringLiteral("title"), title.trimmed());
    }
    const quint64 viewGen = m_viewGen;
    const quint64 sessionGen = m_sessionGen;
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(m_activeSessionId));
    QPointer<AiConsoleView> self(this);
    m_api->postJson(QStringLiteral("/ai/sessions/%1/branch").arg(encodedId),
                    payload,
                    [self, viewGen, sessionGen](const QByteArray& body, int status, const QString& err) {
                        if (!self || self->m_viewGen != viewGen) return;
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            if (self->m_sessionGen == sessionGen) {
                                self->showErrorBanner(tr("创建会话分支失败: %1")
                                                          .arg(extractErrorMessage(body, status, err)));
                            }
                            return;
                        }
                        self->clearErrorBanner();
                        const core::AiSession branched = core::AiSession::fromJson(unwrapDataObject(body));
                        if (branched.id.isEmpty()) {
                            return;
                        }
                        const bool stillOnOriginSession = (self->m_sessionGen == sessionGen);
                        self->m_sessions.prepend(branched);
                        if (self->m_sessionList) {
                            self->m_sessionList->blockSignals(true);
                            auto* item = new QListWidgetItem(
                                branched.title.isEmpty() ? tr("未命名分支") : branched.title);
                            item->setData(Qt::UserRole, branched.id);
                            self->m_sessionList->insertItem(0, item);
                            if (stillOnOriginSession) {
                                self->m_sessionList->setCurrentItem(item);
                            }
                            self->m_sessionList->blockSignals(false);
                            self->applySessionFilter();
                        }
                        if (stillOnOriginSession) {
                            self->selectSession(branched.id);
                        }
                    });
}

void AiConsoleView::setContextDrawerVisible(bool visible) {
    if (m_drawerToggleBtn && m_drawerToggleBtn->isChecked() != visible) {
        m_drawerToggleBtn->blockSignals(true);
        m_drawerToggleBtn->setChecked(visible);
        m_drawerToggleBtn->blockSignals(false);
    }
    if (m_contextDrawer) {
        m_contextDrawer->setVisible(visible);
    }
    if (visible) {
        if (!m_activeSessionId.isEmpty()) {
            refreshAttachments();
        }
        refreshKnowledgeCollections();
    }
}

void AiConsoleView::refreshAttachments() {
    if (!m_api || m_activeSessionId.isEmpty()) {
        m_attachments.clear();
        rebuildAttachmentsList();
        return;
    }
    const quint64 viewGen = m_viewGen;
    const quint64 sessionGen = m_sessionGen;
    const QString sid = m_activeSessionId;
    const QString encodedSid = QString::fromLatin1(QUrl::toPercentEncoding(sid));
    QPointer<AiConsoleView> self(this);
    m_api->get(QStringLiteral("/api/ai/sessions/%1/attachments").arg(encodedSid),
               [self, sid, viewGen, sessionGen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != viewGen || self->m_sessionGen != sessionGen ||
                       self->m_activeSessionId != sid) {
                       return;
                   }
                   if (!err.isEmpty() || status < 200 || status >= 300) {
                       self->showErrorBanner(tr("加载会话附件失败: %1")
                                                 .arg(extractErrorMessage(body, status, err)));
                       return;
                   }
                   QJsonParseError pe{};
                   const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
                   if (pe.error != QJsonParseError::NoError || !doc.isObject()) return;
                   const QJsonValue data = doc.object().value(QStringLiteral("data"));
                   QJsonArray arr;
                   if (data.isArray()) arr = data.toArray();
                   else if (data.isObject()) arr = data.toObject().value(QStringLiteral("attachments")).toArray();

                   self->m_attachments.clear();
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject o = v.toObject();
                       const QString id = jsonIdToString(o.value(QStringLiteral("id")));
                       if (id.isEmpty()) continue;
                       self->m_attachments.append({
                           id,
                           o.value(QStringLiteral("filename")).toString(id),
                           o.value(QStringLiteral("size")).toInteger(0),
                       });
                   }
                   self->rebuildAttachmentsList();
               });
}

void AiConsoleView::refreshKnowledgeCollections() {
    if (!m_api) return;
    const quint64 viewGen = m_viewGen;
    QPointer<AiConsoleView> self(this);
    m_api->get(QStringLiteral("/api/ai/knowledge/collections"),
               [self, viewGen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != viewGen) return;
                   if (!err.isEmpty() || status < 200 || status >= 300) {
                       self->showErrorBanner(tr("加载知识库集合失败: %1")
                                                 .arg(extractErrorMessage(body, status, err)));
                       return;
                   }
                   QJsonParseError pe{};
                   const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
                   if (pe.error != QJsonParseError::NoError || !doc.isObject()) return;
                   const QJsonValue data = doc.object().value(QStringLiteral("data"));
                   QJsonArray arr;
                   if (data.isArray()) arr = data.toArray();
                   else if (data.isObject()) arr = data.toObject().value(QStringLiteral("collections")).toArray();

                   self->m_knowledgeLoaded = true;
                   self->m_collections.clear();
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject o = v.toObject();
                       const QString id = jsonIdToString(o.value(QStringLiteral("id")));
                       if (id.isEmpty()) continue;
                       self->m_collections.append({
                           id,
                           o.value(QStringLiteral("name")).toString(id),
                           o.value(QStringLiteral("shared")).toBool(),
                       });
                   }
                   self->rebuildCollectionsList();
               });
}

void AiConsoleView::uploadAttachmentFile(const QString& filePath) {
    if (!m_api || filePath.trimmed().isEmpty()) return;
    if (m_activeSessionId.isEmpty()) {
        showErrorBanner(tr("请先选择或创建会话，再上传附件。"));
        return;
    }
    QFile file(filePath);
    if (!file.open(QIODevice::ReadOnly)) {
        showErrorBanner(tr("无法读取文件: %1").arg(file.errorString()));
        return;
    }
    constexpr qint64 kMaxAttachmentBytes = 25LL * 1024 * 1024;
    if (file.size() <= 0 || file.size() > kMaxAttachmentBytes) {
        showErrorBanner(tr("附件大小必须在 1 字节至 25 MB 之间。"));
        return;
    }
    const QByteArray bytes = file.readAll();
    const QString baseName = QFileInfo(filePath).fileName().replace(QLatin1Char('"'), QLatin1Char('_'));
    const QByteArray boundary = QByteArrayLiteral("----ZshellAiBoundary") +
                                QUuid::createUuid().toString(QUuid::Id128).toLatin1();
    QByteArray multipart;
    multipart.append("--").append(boundary).append("\r\n");
    multipart.append("Content-Disposition: form-data; name=\"file\"; filename=\"")
        .append(baseName.toUtf8())
        .append("\"\r\n");
    multipart.append("Content-Type: application/octet-stream\r\n\r\n");
    multipart.append(bytes);
    multipart.append("\r\n--").append(boundary).append("--\r\n");

    const QString contentType = QStringLiteral("multipart/form-data; boundary=%1").arg(QString::fromLatin1(boundary));
    const QString sid = m_activeSessionId;
    const QString encodedSid = QString::fromLatin1(QUrl::toPercentEncoding(sid));
    const quint64 viewGen = m_viewGen;
    const quint64 sessionGen = m_sessionGen;
    QPointer<AiConsoleView> self(this);
    m_api->postRaw(QStringLiteral("/api/ai/sessions/%1/attachments").arg(encodedSid),
                   multipart,
                   contentType,
                   [self, sid, viewGen, sessionGen](const QByteArray& body, int status, const QString& err) {
                       if (!self || self->m_viewGen != viewGen || self->m_sessionGen != sessionGen ||
                           self->m_activeSessionId != sid) {
                           return;
                       }
                       if (!err.isEmpty() || status < 200 || status >= 300) {
                           self->showErrorBanner(tr("上传附件失败: %1")
                                                     .arg(extractErrorMessage(body, status, err)));
                           return;
                       }
                       self->clearErrorBanner();
                       QJsonParseError pe{};
                       const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
                       if (pe.error != QJsonParseError::NoError || !doc.isObject()) return;
                       const QJsonValue data = doc.object().value(QStringLiteral("data"));
                       QJsonArray arr;
                       if (data.isArray()) arr = data.toArray();
                       else if (data.isObject()) arr.append(data.toObject());
                       QSet<QString> newlyUploadedIds;
                       for (const QJsonValue& v : arr) {
                           if (!v.isObject()) continue;
                           const QJsonObject o = v.toObject();
                           const QString id = jsonIdToString(o.value(QStringLiteral("id")));
                           if (id.isEmpty()) continue;
                           newlyUploadedIds.insert(id);
                           self->m_attachments.append({
                               id,
                               o.value(QStringLiteral("filename")).toString(id),
                               o.value(QStringLiteral("size")).toInteger(0),
                           });
                       }
                       self->rebuildAttachmentsList(newlyUploadedIds);
                   });
}

void AiConsoleView::deleteAttachment(const QString& attachmentId) {
    if (!m_api || attachmentId.isEmpty()) return;
    const quint64 viewGen = m_viewGen;
    const quint64 sessionGen = m_sessionGen;
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(attachmentId));
    QPointer<AiConsoleView> self(this);
    m_api->deleteReq(QStringLiteral("/api/ai/attachments/%1").arg(encodedId),
                     [self, attachmentId, viewGen, sessionGen](const QByteArray& body, int status, const QString& err) {
                         if (!self || self->m_viewGen != viewGen || self->m_sessionGen != sessionGen) return;
                         if (!err.isEmpty() || status < 200 || status >= 300) {
                             self->showErrorBanner(tr("删除附件失败: %1")
                                                       .arg(extractErrorMessage(body, status, err)));
                             return;
                         }
                         self->clearErrorBanner();
                         for (int i = self->m_attachments.size() - 1; i >= 0; --i) {
                             if (self->m_attachments.at(i).id == attachmentId) {
                                 self->m_attachments.removeAt(i);
                             }
                         }
                         self->rebuildAttachmentsList();
                     });
}

void AiConsoleView::promoteAttachmentToCollection(const QString& attachmentId, const QString& collectionId) {
    if (!m_api || attachmentId.isEmpty() || collectionId.isEmpty()) return;
    const quint64 viewGen = m_viewGen;
    const QString path = QStringLiteral("/api/ai/knowledge/collections/%1/attachments/%2")
                             .arg(QString::fromLatin1(QUrl::toPercentEncoding(collectionId)),
                                  QString::fromLatin1(QUrl::toPercentEncoding(attachmentId)));
    QPointer<AiConsoleView> self(this);
    m_api->postJson(path, QJsonObject{},
                    [self, viewGen](const QByteArray& body, int status, const QString& err) {
                        if (!self || self->m_viewGen != viewGen) return;
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("晋升至知识库失败: %1")
                                                      .arg(extractErrorMessage(body, status, err)));
                            return;
                        }
                        self->clearErrorBanner();
                        if (self->m_streamStatusLabel) {
                            self->m_streamStatusLabel->setText(tr("附件已索引至知识库"));
                        }
                    });
}

void AiConsoleView::createKnowledgeCollection(const QString& name, bool shared) {
    const QString trimmed = name.trimmed();
    if (!m_api || trimmed.isEmpty()) return;
    const quint64 viewGen = m_viewGen;
    QPointer<AiConsoleView> self(this);
    m_api->postJson(QStringLiteral("/api/ai/knowledge/collections"),
                    QJsonObject{{QStringLiteral("name"), trimmed}, {QStringLiteral("shared"), shared}},
                    [self, viewGen](const QByteArray& body, int status, const QString& err) {
                        if (!self || self->m_viewGen != viewGen) return;
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("创建知识库集合失败: %1")
                                                      .arg(extractErrorMessage(body, status, err)));
                            return;
                        }
                        self->clearErrorBanner();
                        const QJsonObject o = unwrapDataObject(body);
                        const QString id = jsonIdToString(o.value(QStringLiteral("id")));
                        if (!id.isEmpty()) {
                            self->m_collections.append({
                                id,
                                o.value(QStringLiteral("name")).toString(id),
                                o.value(QStringLiteral("shared")).toBool(),
                            });
                            self->rebuildCollectionsList();
                        }
                    });
}

void AiConsoleView::deleteKnowledgeCollection(const QString& collectionId) {
    if (!m_api || collectionId.isEmpty()) return;
    const quint64 viewGen = m_viewGen;
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(collectionId));
    QPointer<AiConsoleView> self(this);
    m_api->deleteReq(QStringLiteral("/api/ai/knowledge/collections/%1").arg(encodedId),
                     [self, collectionId, viewGen](const QByteArray& body, int status, const QString& err) {
                         if (!self || self->m_viewGen != viewGen) return;
                         if (!err.isEmpty() || status < 200 || status >= 300) {
                             self->showErrorBanner(tr("删除知识库集合失败: %1")
                                                       .arg(extractErrorMessage(body, status, err)));
                             return;
                         }
                         self->clearErrorBanner();
                         for (int i = self->m_collections.size() - 1; i >= 0; --i) {
                             if (self->m_collections.at(i).id == collectionId) {
                                 self->m_collections.removeAt(i);
                             }
                         }
                         self->rebuildCollectionsList();
                     });
}

void AiConsoleView::rebuildAttachmentsList(const QSet<QString>& autoCheckIds) {
    if (!m_attachmentsList) return;
    const QStringList prevChecked = selectedAttachmentIds();
    const QSet<QString> checkedSet(prevChecked.begin(), prevChecked.end());
    const bool hadItems = m_attachmentsList->count() > 0;
    m_attachmentsList->blockSignals(true);
    m_attachmentsList->clear();
    for (const auto& a : m_attachments) {
        const QString sizeStr = a.size >= 1024
            ? QStringLiteral("%1 KB").arg(qMax<qint64>(1, a.size / 1024))
            : QStringLiteral("%1 B").arg(a.size);
        auto* item = new QListWidgetItem(QStringLiteral("%1 (%2)").arg(a.filename, sizeStr), m_attachmentsList);
        item->setData(Qt::UserRole, a.id);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState((!hadItems || checkedSet.contains(a.id) || autoCheckIds.contains(a.id))
                                ? Qt::Checked
                                : Qt::Unchecked);
    }
    m_attachmentsList->blockSignals(false);
    updateDrawerBadgeCount();
}

void AiConsoleView::rebuildCollectionsList() {
    if (!m_collectionsList) return;
    QSet<QString> checkedSet;
    for (int i = 0; i < m_collectionsList->count(); ++i) {
        auto* item = m_collectionsList->item(i);
        if (item && item->checkState() == Qt::Checked) {
            checkedSet.insert(item->data(Qt::UserRole).toString());
        }
    }
    m_collectionsList->blockSignals(true);
    m_collectionsList->clear();
    for (const auto& c : m_collections) {
        const QString label = c.shared ? tr("%1 [共享]").arg(c.name) : c.name;
        auto* item = new QListWidgetItem(label, m_collectionsList);
        item->setData(Qt::UserRole, c.id);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(checkedSet.contains(c.id) ? Qt::Checked : Qt::Unchecked);
    }
    m_collectionsList->blockSignals(false);
    updateDrawerBadgeCount();
}

QStringList AiConsoleView::selectedAttachmentIds() const {
    QStringList ids;
    if (!m_attachmentsList) return ids;
    for (int i = 0; i < m_attachmentsList->count(); ++i) {
        auto* item = m_attachmentsList->item(i);
        if (item && item->checkState() == Qt::Checked) {
            const QString id = item->data(Qt::UserRole).toString();
            if (!id.isEmpty()) ids.append(id);
        }
    }
    return ids;
}

QList<qint64> AiConsoleView::selectedKnowledgeCollectionIds() const {
    QList<qint64> ids;
    if (!m_collectionsList) return ids;
    for (int i = 0; i < m_collectionsList->count(); ++i) {
        auto* item = m_collectionsList->item(i);
        if (item && item->checkState() == Qt::Checked) {
            bool ok = false;
            const qint64 id = item->data(Qt::UserRole).toString().toLongLong(&ok);
            if (ok && id > 0) ids.append(id);
        }
    }
    return ids;
}

void AiConsoleView::updateDrawerBadgeCount() {
    if (!m_drawerToggleBtn) return;
    const int selected = selectedAttachmentIds().size() + selectedKnowledgeCollectionIds().size();
    m_drawerToggleBtn->setText(selected > 0
                                   ? tr("知识库 / 附件 (%1)").arg(selected)
                                   : tr("知识库 / 附件"));
}

void AiConsoleView::selectBeaconInCombo(const QString& beaconId) {
    if (!m_beaconCombo || beaconId.trimmed().isEmpty()) return;
    int idx = m_beaconCombo->findData(beaconId);
    if (idx < 0) {
        refreshBeaconContextList();
        idx = m_beaconCombo->findData(beaconId);
    }
    if (idx < 0) {
        m_beaconCombo->addItem(beaconId, beaconId);
        idx = m_beaconCombo->count() - 1;
    }
    m_beaconCombo->setCurrentIndex(idx);
}

void AiConsoleView::focusBeaconContext(const QString& beaconId,
                                       const QString& prefillPrompt,
                                       bool autoSend) {
    if (!beaconId.trimmed().isEmpty()) {
        selectBeaconInCombo(beaconId.trimmed());
    }
    if (m_promptEdit && !prefillPrompt.isEmpty()) {
        m_promptEdit->setPlainText(prefillPrompt);
        m_promptEdit->setFocus();
    }
    if (autoSend && !prefillPrompt.trimmed().isEmpty()) {
        sendPrompt();
    }
}

void AiConsoleView::suggestNextStepsForBeacon(const QString& beaconId) {
    if (!m_api) return;
    if (!beaconId.trimmed().isEmpty()) {
        selectBeaconInCombo(beaconId.trimmed());
    }
    const QString targetId = !beaconId.trimmed().isEmpty()
        ? beaconId.trimmed()
        : (m_beaconCombo ? m_beaconCombo->currentData().toString() : QString());
    if (targetId.isEmpty()) {
        showErrorBanner(tr("请先在下方选择一个上下文 Beacon，再获取下一步建议。"));
        return;
    }
    clearErrorBanner();
    if (m_streamStatusLabel) m_streamStatusLabel->setText(tr("生成下一步建议中…"));
    const quint64 viewGen = m_viewGen;
    const quint64 sessionGen = m_sessionGen;
    QPointer<AiConsoleView> self(this);
    m_api->postJson(QStringLiteral("/api/ai/suggest-next-steps"),
                    QJsonObject{{QStringLiteral("agent_id"), targetId}},
                    [self, targetId, viewGen, sessionGen](const QByteArray& body, int status, const QString& err) {
                        if (!self || self->m_viewGen != viewGen || self->m_sessionGen != sessionGen) return;
                        if (self->m_streamStatusLabel && !self->m_streaming) {
                            self->m_streamStatusLabel->setText(tr("就绪"));
                        }
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("获取下一步建议失败: %1")
                                                      .arg(extractErrorMessage(body, status, err)));
                            return;
                        }
                        const QJsonObject data = unwrapDataObject(body);
                        const QString host = data.value(QStringLiteral("hostname")).toString(targetId);
                        const QJsonArray suggestions = data.value(QStringLiteral("suggestions")).toArray();
                        QStringList lines;
                        lines.append(tr("### 下一步战术建议 · %1 (`%2`)").arg(host, targetId));
                        if (suggestions.isEmpty()) {
                            lines.append(tr("暂无推荐操作。"));
                        } else {
                            int idx = 1;
                            for (const QJsonValue& v : suggestions) {
                                if (!v.isObject()) continue;
                                const QJsonObject sg = v.toObject();
                                const QString risk = sg.value(QStringLiteral("risk")).toString(QStringLiteral("medium"));
                                const QString action = sg.value(QStringLiteral("action")).toString();
                                const QString reason = sg.value(QStringLiteral("reason")).toString();
                                const QString hint = sg.value(QStringLiteral("command_hint")).toString();
                                QString line = QStringLiteral("%1. **[%2] %3**").arg(idx++).arg(risk.toUpper(), action);
                                if (!reason.isEmpty()) line += QStringLiteral(" — ") + reason;
                                if (!hint.isEmpty()) line += QStringLiteral("\n   `%1`").arg(hint);
                                lines.append(line);
                            }
                        }
                        core::AiMessage msg;
                        msg.role = QStringLiteral("assistant");
                        msg.content = lines.join(QStringLiteral("\n"));
                        self->m_messages.append(msg);
                        self->renderConversation();
                    });
}

void AiConsoleView::analyzeTaskById(const QString& taskId, const QString& beaconId) {
    if (!m_api || taskId.trimmed().isEmpty()) return;
    if (!beaconId.trimmed().isEmpty()) {
        selectBeaconInCombo(beaconId.trimmed());
    }
    bool okNum = false;
    const qint64 numericTaskId = taskId.trimmed().toLongLong(&okNum);
    if (!okNum || numericTaskId <= 0) {
        showErrorBanner(tr("无效的任务 ID: %1").arg(taskId));
        return;
    }
    clearErrorBanner();
    if (m_streamStatusLabel) m_streamStatusLabel->setText(tr("分析任务 #%1 中…").arg(numericTaskId));
    const quint64 viewGen = m_viewGen;
    const quint64 sessionGen = m_sessionGen;
    QPointer<AiConsoleView> self(this);
    m_api->postJson(QStringLiteral("/api/ai/analyze-result"),
                    QJsonObject{{QStringLiteral("task_id"), numericTaskId}},
                    [self, numericTaskId, viewGen, sessionGen](const QByteArray& body, int status, const QString& err) {
                        if (!self || self->m_viewGen != viewGen || self->m_sessionGen != sessionGen) return;
                        if (self->m_streamStatusLabel && !self->m_streaming) {
                            self->m_streamStatusLabel->setText(tr("就绪"));
                        }
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("AI 分析任务 #%1 失败: %2")
                                                      .arg(numericTaskId)
                                                      .arg(extractErrorMessage(body, status, err)));
                            return;
                        }
                        const QJsonObject data = unwrapDataObject(body);
                        const QJsonObject analysis = data.value(QStringLiteral("analysis")).isObject()
                            ? data.value(QStringLiteral("analysis")).toObject()
                            : data;
                        QStringList lines;
                        lines.append(tr("### 任务 #%1 AI 分析").arg(numericTaskId));
                        const QString summary = analysis.value(QStringLiteral("summary")).toString();
                        if (!summary.isEmpty()) lines.append(summary);
                        const QJsonArray highlights = analysis.value(QStringLiteral("highlights")).toArray();
                        if (!highlights.isEmpty()) {
                            lines.append(tr("**关键发现：**"));
                            for (const QJsonValue& v : highlights) {
                                if (!v.isObject()) continue;
                                const QJsonObject h = v.toObject();
                                lines.append(QStringLiteral("- [%1/%2] %3")
                                                 .arg(h.value(QStringLiteral("severity")).toString(QStringLiteral("info")).toUpper(),
                                                      h.value(QStringLiteral("kind")).toString(QStringLiteral("other")),
                                                      h.value(QStringLiteral("text")).toString()));
                            }
                        }
                        const QJsonArray nextSteps = analysis.value(QStringLiteral("next_steps")).toArray();
                        if (!nextSteps.isEmpty()) {
                            lines.append(tr("**建议下一步：**"));
                            for (const QJsonValue& v : nextSteps) {
                                if (!v.toString().trimmed().isEmpty()) {
                                    lines.append(QStringLiteral("- %1").arg(v.toString().trimmed()));
                                }
                            }
                        }
                        core::AiMessage msg;
                        msg.role = QStringLiteral("assistant");
                        msg.content = lines.join(QStringLiteral("\n"));
                        self->m_messages.append(msg);
                        self->renderConversation();
                    });
}

void AiConsoleView::runNlQuery(const QString& question) {
    const QString q = question.trimmed();
    if (!m_api || q.isEmpty()) return;
    clearErrorBanner();
    if (m_streamStatusLabel) m_streamStatusLabel->setText(tr("检索历史任务中…"));
    const quint64 viewGen = m_viewGen;
    const quint64 sessionGen = m_sessionGen;
    QPointer<AiConsoleView> self(this);
    m_api->postJson(QStringLiteral("/api/ai/nl-query"),
                    QJsonObject{{QStringLiteral("question"), q}},
                    [self, q, viewGen, sessionGen](const QByteArray& body, int status, const QString& err) {
                        if (!self || self->m_viewGen != viewGen || self->m_sessionGen != sessionGen) return;
                        if (self->m_streamStatusLabel && !self->m_streaming) {
                            self->m_streamStatusLabel->setText(tr("就绪"));
                        }
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("历史查询失败: %1")
                                                      .arg(extractErrorMessage(body, status, err)));
                            return;
                        }
                        const QJsonObject data = unwrapDataObject(body);
                        const QJsonArray tasks = data.value(QStringLiteral("tasks")).toArray();
                        QStringList lines;
                        lines.append(tr("### 历史任务查询：%1（匹配 %2 条）").arg(q).arg(tasks.size()));
                        if (tasks.isEmpty()) {
                            lines.append(tr("未找到匹配的历史任务。"));
                        } else {
                            for (const QJsonValue& v : tasks) {
                                if (!v.isObject()) continue;
                                const QJsonObject t = v.toObject();
                                const QString tid = jsonIdToString(t.value(QStringLiteral("id")));
                                const QString aid = t.value(QStringLiteral("agent_id")).toString();
                                const QString type = t.value(QStringLiteral("type")).toString();
                                const QString st = t.value(QStringLiteral("status")).toString();
                                const QString cmd = t.value(QStringLiteral("command")).toString();
                                const QString res = t.value(QStringLiteral("result")).toString();
                                QString line = QStringLiteral("- `#%1` [%2/%3] `%4`").arg(tid, type, st, aid);
                                if (!cmd.isEmpty()) line += QStringLiteral(" `%1`").arg(cmd);
                                if (!res.isEmpty()) line += QStringLiteral(" — %1").arg(res.left(120));
                                lines.append(line);
                            }
                        }
                        core::AiMessage msg;
                        msg.role = QStringLiteral("assistant");
                        msg.content = lines.join(QStringLiteral("\n"));
                        self->m_messages.append(msg);
                        self->renderConversation();
                    });
}

void AiConsoleView::generatePlaybook(const QString& goal) {
    const QString g = goal.trimmed();
    if (!m_api || g.isEmpty()) return;
    clearErrorBanner();
    if (m_streamStatusLabel) m_streamStatusLabel->setText(tr("生成战术剧本中…"));
    QJsonObject payload{{QStringLiteral("goal"), g}};
    if (m_beaconCombo) {
        const QString aid = m_beaconCombo->currentData().toString();
        if (!aid.isEmpty()) payload.insert(QStringLiteral("agent_id"), aid);
    }
    const quint64 viewGen = m_viewGen;
    const quint64 sessionGen = m_sessionGen;
    QPointer<AiConsoleView> self(this);
    m_api->postJson(QStringLiteral("/api/ai/generate-playbook"),
                    payload,
                    [self, viewGen, sessionGen](const QByteArray& body, int status, const QString& err) {
                        if (!self || self->m_viewGen != viewGen || self->m_sessionGen != sessionGen) return;
                        if (self->m_streamStatusLabel && !self->m_streaming) {
                            self->m_streamStatusLabel->setText(tr("就绪"));
                        }
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("生成剧本失败: %1")
                                                      .arg(extractErrorMessage(body, status, err)));
                            return;
                        }
                        const QJsonObject pb = unwrapDataObject(body);
                        self->m_lastDraftedPlaybook = pb;
                        if (self->m_savePlaybookBtn) {
                            self->m_savePlaybookBtn->show();
                        }
                        const QString name = pb.value(QStringLiteral("name")).toString(QStringLiteral("playbook"));
                        const QString desc = pb.value(QStringLiteral("description")).toString();
                        const QJsonArray steps = pb.value(QStringLiteral("steps")).toArray();
                        QStringList lines;
                        lines.append(tr("### 剧本草案：`%1`").arg(name));
                        if (!desc.isEmpty()) lines.append(desc);
                        int idx = 1;
                        for (const QJsonValue& v : steps) {
                            if (!v.isObject()) continue;
                            const QJsonObject st = v.toObject();
                            QString line = QStringLiteral("%1. `%2` (%3)")
                                               .arg(idx++)
                                               .arg(st.value(QStringLiteral("command")).toString(),
                                                    st.value(QStringLiteral("shell")).toString(QStringLiteral("cmd.exe")));
                            const QString why = st.value(QStringLiteral("rationale")).toString();
                            if (!why.isEmpty()) line += QStringLiteral(" — ") + why;
                            lines.append(line);
                        }
                        core::AiMessage msg;
                        msg.role = QStringLiteral("assistant");
                        msg.content = lines.join(QStringLiteral("\n"));
                        self->m_messages.append(msg);
                        self->renderConversation();
                    });
}

void AiConsoleView::saveLastPlaybook() {
    if (!m_api || m_lastDraftedPlaybook.isEmpty()) return;
    const quint64 viewGen = m_viewGen;
    const quint64 sessionGen = m_sessionGen;
    QPointer<AiConsoleView> self(this);
    m_api->postJson(QStringLiteral("/api/ai/save-playbook"),
                    m_lastDraftedPlaybook,
                    [self, viewGen, sessionGen](const QByteArray& body, int status, const QString& err) {
                        if (!self || self->m_viewGen != viewGen) return;
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            if (self->m_sessionGen == sessionGen) {
                                self->showErrorBanner(tr("保存剧本失败: %1")
                                                          .arg(extractErrorMessage(body, status, err)));
                            }
                            return;
                        }
                        self->clearErrorBanner();
                        const QJsonObject saved = unwrapDataObject(body);
                        const QString name = saved.value(QStringLiteral("name")).toString();
                        self->m_lastDraftedPlaybook = {};
                        if (self->m_savePlaybookBtn) self->m_savePlaybookBtn->hide();
                        if (self->m_sessionGen == sessionGen) {
                            core::AiMessage msg;
                            msg.role = QStringLiteral("assistant");
                            msg.content = tr("已将剧本 `%1` 保存为命令宏，可在任务/宏管理中按审批策略执行。").arg(name);
                            self->m_messages.append(msg);
                            self->renderConversation();
                        }
                    });
}

void AiConsoleView::sendPrompt() {
    if (!m_promptEdit || m_streaming) {
        return;
    }
    const QString prompt = m_promptEdit->toPlainText().trimmed();
    if (prompt.isEmpty()) {
        return;
    }

    clearErrorBanner();
    core::AiMessage userMsg;
    userMsg.role = QStringLiteral("user");
    userMsg.content = prompt;
    m_messages.append(userMsg);
    m_promptEdit->clear();
    m_liveToolSteps.clear();
    m_streamingAssistant.clear();
    m_streamingReasoning.clear();
    renderConversation();

    if (!m_api) {
        return;
    }

    setStreamingState(true);
    const quint64 runGen = ++m_sessionGen;
    if (m_activeSessionId.isEmpty()) {
        const QString title = prompt.left(48);
        QJsonObject sessionReq{{QStringLiteral("title"), title}};
        if (m_beaconCombo) {
            const QString agentId = m_beaconCombo->currentData().toString();
            if (!agentId.isEmpty()) {
                sessionReq.insert(QStringLiteral("context_agent_id"), agentId);
            }
        }
        if (m_profileCombo) {
            const QString pid = m_profileCombo->currentData().toString();
            if (!pid.isEmpty()) {
                bool okPid = false;
                const quint64 numericPid = pid.toULongLong(&okPid);
                if (okPid && numericPid > 0) {
                    sessionReq.insert(QStringLiteral("profile_id"), static_cast<qint64>(numericPid));
                }
            }
        }
        if (m_lowRiskAutoCheck && m_lowRiskAutoCheck->isChecked()) {
            sessionReq.insert(QStringLiteral("write_policy"), QStringLiteral("low_risk_auto"));
        }
        QPointer<AiConsoleView> self(this);
        m_api->postJson(QStringLiteral("/ai/sessions"),
                        sessionReq,
                        [self, prompt, runGen](const QByteArray& body, int status, const QString& err) {
                            if (!self || !self->m_streaming || runGen != self->m_sessionGen) return;
                            if (!err.isEmpty() || status < 200 || status >= 300) {
                                self->setStreamingState(false);
                                self->rollbackOptimisticUserMessage(prompt);
                                self->showErrorBanner(tr("创建会话失败: %1")
                                                          .arg(extractErrorMessage(body, status, err)));
                                return;
                            }
                            const core::AiSession created = core::AiSession::fromJson(unwrapDataObject(body));
                            if (created.id.isEmpty()) {
                                self->setStreamingState(false);
                                self->rollbackOptimisticUserMessage(prompt);
                                self->showErrorBanner(tr("创建会话失败：服务端未返回有效会话 ID"));
                                return;
                            }
                            self->m_activeSessionId = created.id;
                            self->m_sessions.prepend(created);
                            if (self->m_sessionList) {
                                self->m_sessionList->blockSignals(true);
                                auto* item = new QListWidgetItem(
                                    created.title.isEmpty() ? tr("未命名会话") : created.title);
                                item->setData(Qt::UserRole, created.id);
                                self->m_sessionList->insertItem(0, item);
                                self->m_sessionList->setCurrentItem(item);
                                self->m_sessionList->blockSignals(false);
                            }
                            self->startRunWithSession(created.id, prompt);
                        });
        return;
    }

    startRunWithSession(m_activeSessionId, prompt);
}

void AiConsoleView::startRunWithSession(const QString& sessionId, const QString& prompt) {
    if (!m_api) {
        setStreamingState(false);
        return;
    }

    const quint64 runGen = m_sessionGen;
    QJsonArray msgArray;
    for (const core::AiMessage& m : m_messages) {
        if (m.role != QLatin1String("user") && m.role != QLatin1String("assistant")) {
            continue;
        }
        msgArray.append(QJsonObject{
            {QStringLiteral("role"), m.role},
            {QStringLiteral("content"), m.content},
        });
    }

    bool okNum = false;
    const quint64 numericSessionId = sessionId.toULongLong(&okNum);
    QJsonObject ctxObj{
        {QStringLiteral("page"), QStringLiteral("ai")},
    };
    if (m_beaconCombo) {
        const QString agentId = m_beaconCombo->currentData().toString();
        if (!agentId.isEmpty()) {
            ctxObj.insert(QStringLiteral("agent_id"), agentId);
        }
    }
    if (m_lowRiskAutoCheck && m_lowRiskAutoCheck->isChecked()) {
        ctxObj.insert(QStringLiteral("allow_low_risk_writes"), true);
    }
    if (m_disableToolsCheck && m_disableToolsCheck->isChecked()) {
        ctxObj.insert(QStringLiteral("disable_tools"), true);
    }

    QJsonObject runBody{
        {QStringLiteral("session_id"), okNum ? QJsonValue(static_cast<qint64>(numericSessionId)) : QJsonValue(sessionId)},
        {QStringLiteral("idempotency_key"), QUuid::createUuid().toString(QUuid::WithoutBraces)},
        {QStringLiteral("messages"), msgArray},
        {QStringLiteral("context"), ctxObj},
    };
    if (m_profileCombo) {
        const QString pid = m_profileCombo->currentData().toString();
        if (!pid.isEmpty()) {
            bool okPid = false;
            const quint64 numericPid = pid.toULongLong(&okPid);
            if (okPid && numericPid > 0) {
                runBody.insert(QStringLiteral("profile_id"), static_cast<qint64>(numericPid));
            }
        }
    }
    const QStringList attIds = selectedAttachmentIds();
    if (!attIds.isEmpty()) {
        QJsonArray attArr;
        for (const QString& aid : attIds) attArr.append(aid);
        runBody.insert(QStringLiteral("attachment_ids"), attArr);
    }
    const QList<qint64> colIds = selectedKnowledgeCollectionIds();
    if (!colIds.isEmpty()) {
        QJsonArray colArr;
        for (qint64 cid : colIds) colArr.append(cid);
        runBody.insert(QStringLiteral("knowledge_collection_ids"), colArr);
    }

    QPointer<AiConsoleView> self(this);
    m_api->postJson(QStringLiteral("/api/ai/runs"),
                    runBody,
                    [self, sessionId, prompt, runGen](const QByteArray& body, int status, const QString& err) {
                        if (!self) return;
                        if (!self->m_streaming || runGen != self->m_sessionGen ||
                            self->m_activeSessionId != sessionId) {
                            return;
                        }
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->setStreamingState(false);
                            self->rollbackOptimisticUserMessage(prompt);
                            self->showErrorBanner(tr("启动 AI 运行失败: %1")
                                                      .arg(extractErrorMessage(body, status, err)));
                            return;
                        }
                        const QJsonObject runObj = unwrapDataObject(body);
                        const QString runId = runObj.value(QStringLiteral("id")).toString();
                        if (runId.isEmpty()) {
                            self->setStreamingState(false);
                            self->rollbackOptimisticUserMessage(prompt);
                            self->showErrorBanner(tr("启动 AI 运行失败：未返回 run ID"));
                            return;
                        }
                        self->m_activeRunId = runId;
                        self->openRunEventStream(runId);
                    });
}

void AiConsoleView::openRunEventStream(const QString& runId) {
    if (!m_api || runId.isEmpty()) {
        setStreamingState(false);
        return;
    }

    cleanupActiveReply();
    m_sseParser.reset();

    const QString encodedRunId = QString::fromLatin1(QUrl::toPercentEncoding(runId));
    QNetworkReply* reply = m_api->getStream(QStringLiteral("/api/ai/runs/%1/events").arg(encodedRunId));
    if (!reply) {
        setStreamingState(false);
        return;
    }
    m_activeReply = reply;

    QPointer<AiConsoleView> self(this);
    connect(reply, &QNetworkReply::readyRead, this, [self, reply]() {
        if (!self || self->m_activeReply != reply) return;
        const QByteArray chunk = reply->readAll();
        const auto events = self->m_sseParser.feed(chunk);
        for (const auto& ev : events) {
            if (!self) return;
            self->handleSseEvent(ev);
        }
    });

    connect(reply, &QNetworkReply::finished, this, [self, reply]() {
        if (!self || self->m_activeReply != reply) {
            reply->deleteLater();
            return;
        }
        const QByteArray tail = reply->readAll();
        if (!tail.isEmpty()) {
            for (const auto& ev : self->m_sseParser.feed(tail)) {
                if (!self) {
                    reply->deleteLater();
                    return;
                }
                self->handleSseEvent(ev);
            }
        }
        for (const auto& ev : self->m_sseParser.finish()) {
            if (!self) {
                reply->deleteLater();
                return;
            }
            self->handleSseEvent(ev);
        }
        if (!self) {
            reply->deleteLater();
            return;
        }

        const auto netErr = reply->error();
        const QString errStr = reply->errorString();
        const int httpStatus = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();

        self->m_activeReply = nullptr;
        reply->deleteLater();

        if (self->m_streaming) {
            if (netErr != QNetworkReply::NoError && netErr != QNetworkReply::OperationCanceledError) {
                self->showErrorBanner(tr("AI 事件流中断: %1 (HTTP %2)").arg(errStr).arg(httpStatus));
            }
            if (!self->m_streamingAssistant.isEmpty() || !self->m_streamingReasoning.isEmpty()) {
                core::AiMessage assistantMsg;
                assistantMsg.role = QStringLiteral("assistant");
                assistantMsg.content = self->m_streamingAssistant;
                assistantMsg.reasoning = self->m_streamingReasoning;
                self->m_messages.append(assistantMsg);
                self->m_streamingAssistant.clear();
                self->m_streamingReasoning.clear();
                self->m_liveToolSteps.clear();
                self->renderConversation();
            } else {
                self->m_liveToolSteps.clear();
            }
            self->setStreamingState(false);
        }
        self->refreshPendingIntents();
    });
}

void AiConsoleView::cleanupActiveReply() {
    if (!m_activeReply) {
        return;
    }
    QNetworkReply* reply = m_activeReply;
    m_activeReply = nullptr;
    disconnect(reply, nullptr, this, nullptr);
    if (reply->isRunning()) {
        reply->abort();
    }
    reply->deleteLater();
}

void AiConsoleView::stopGeneration() {
    const bool wasStreaming = m_streaming || m_activeReply != nullptr;
    if (wasStreaming) {
        ++m_sessionGen;
    }
    cleanupActiveReply();

    if (!m_activeRunId.isEmpty() && m_api) {
        const QString encodedRunId = QString::fromLatin1(QUrl::toPercentEncoding(m_activeRunId));
        const QString cancelPath = QStringLiteral("/api/ai/runs/%1/cancel").arg(encodedRunId);
        m_activeRunId.clear();
        m_api->postJson(cancelPath, QJsonObject{}, [](const QByteArray&, int, const QString&) {});
    } else {
        m_activeRunId.clear();
    }

    if (!m_streamingAssistant.isEmpty() || !m_streamingReasoning.isEmpty()) {
        core::AiMessage partial;
        partial.role = QStringLiteral("assistant");
        partial.content = m_streamingAssistant;
        partial.reasoning = m_streamingReasoning;
        m_messages.append(partial);
        m_streamingAssistant.clear();
        m_streamingReasoning.clear();
        m_liveToolSteps.clear();
        renderConversation();
    } else if (!m_liveToolSteps.isEmpty()) {
        m_liveToolSteps.clear();
        renderConversation();
    }

    if (wasStreaming) {
        setStreamingState(false);
    }
}

void AiConsoleView::refreshPendingIntents() {
    if (!m_api) {
        return;
    }
    const quint64 viewGen = m_viewGen;
    const quint64 sessionGen = m_sessionGen;
    QPointer<AiConsoleView> self(this);
    m_api->get(QStringLiteral("/api/ai/intents?status=pending"),
               [self, viewGen, sessionGen](const QByteArray& body, int status, const QString& err) {
                   if (!self || self->m_viewGen != viewGen || self->m_sessionGen != sessionGen ||
                       !err.isEmpty() || status < 200 || status >= 300) return;
                   QJsonParseError pe{};
                   const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
                   if (pe.error != QJsonParseError::NoError || !doc.isObject()) return;
                   const QJsonValue data = doc.object().value(QStringLiteral("data"));
                   QJsonArray arr;
                   if (data.isArray()) {
                       arr = data.toArray();
                   } else if (data.isObject()) {
                       arr = data.toObject().value(QStringLiteral("intents")).toArray();
                   }
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject obj = v.toObject();
                       const QString sid = jsonIdToString(obj.value(QStringLiteral("session_id")));
                       if (!self->m_activeSessionId.isEmpty() && !sid.isEmpty() && sid != self->m_activeSessionId) {
                           continue;
                       }
                       PendingApproval p;
                       p.approval.callId = obj.value(QStringLiteral("id")).toString();
                       p.approval.sessionId = sid;
                       p.approval.toolName = obj.value(QStringLiteral("tool_name")).toString();
                       p.approval.argumentsJson = formatJsonText(obj.value(QStringLiteral("arguments_summary")).toString());
                       p.approval.status = obj.value(QStringLiteral("status")).toString();
                       p.risk = obj.value(QStringLiteral("risk")).toString(QStringLiteral("write"));
                       p.requiredPermission = obj.value(QStringLiteral("required_permission")).toString();
                       if (!p.approval.callId.isEmpty()) {
                           self->presentToolApproval(p);
                       }
                   }
               });
}

void AiConsoleView::handleSseEvent(const net::SseEvent& ev) {
    const QString eventType = ev.event.trimmed().toLower();

    if (eventType == QLatin1String("ping") ||
        eventType == QLatin1String("run") ||
        eventType == QLatin1String("thinking")) {
        return;
    }

    if (eventType == QLatin1String("usage")) {
        QJsonParseError pe{};
        const QJsonDocument doc = QJsonDocument::fromJson(ev.data.toUtf8(), &pe);
        if (pe.error == QJsonParseError::NoError && doc.isObject()) {
            const QJsonObject obj = doc.object();
            const qint64 inTok = obj.value(QStringLiteral("prompt_tokens")).toInteger(
                obj.value(QStringLiteral("input_tokens")).toInteger(0));
            const qint64 outTok = obj.value(QStringLiteral("completion_tokens")).toInteger(
                obj.value(QStringLiteral("output_tokens")).toInteger(0));
            if (inTok > 0) m_promptTokens += inTok;
            if (outTok > 0) m_completionTokens += outTok;
            updateTokenUsageLabel();
        }
        return;
    }

    if (eventType == QLatin1String("progress")) {
        QJsonParseError pe{};
        const QJsonDocument doc = QJsonDocument::fromJson(ev.data.toUtf8(), &pe);
        if (pe.error == QJsonParseError::NoError && doc.isObject() && m_streamStatusLabel) {
            const QString stage = doc.object().value(QStringLiteral("stage")).toString();
            if (!stage.isEmpty()) {
                m_streamStatusLabel->setText(tr("阶段: %1").arg(stage));
            }
        }
        return;
    }

    if (eventType == QLatin1String("clear")) {
        m_streamingAssistant.clear();
        return;
    }

    if (eventType == QLatin1String("reasoning")) {
        const QString chunk = ev.data.trimmed();
        if (!chunk.isEmpty()) {
            if (m_streamingReasoning.isEmpty() || chunk.startsWith(m_streamingReasoning)) {
                m_streamingReasoning = chunk;
            } else if (!m_streamingReasoning.endsWith(chunk)) {
                m_streamingReasoning += QStringLiteral("\n\n") + chunk;
            }
            if (!m_showReasoningCheck || m_showReasoningCheck->isChecked()) {
                renderConversation();
            }
        }
        return;
    }

    if (eventType == QLatin1String("text") ||
        eventType == QLatin1String("message") ||
        eventType == QLatin1String("delta") ||
        eventType == QLatin1String("text_delta") ||
        eventType == QLatin1String("content_delta")) {
        const QString piece = extractDeltaText(ev.data);
        if (piece.isEmpty()) {
            return;
        }
        // Go ai_stream.go emits cumulative "text" snapshots, whereas incremental streams
        // emit delta pieces. Replace if cumulative extension; append otherwise.
        if ((eventType == QLatin1String("text") || eventType == QLatin1String("message")) &&
            !m_streamingAssistant.isEmpty() &&
            piece.size() > m_streamingAssistant.size() &&
            piece.startsWith(m_streamingAssistant)) {
            m_streamingAssistant = piece;
        } else {
            m_streamingAssistant += piece;
        }
        renderConversation();
        return;
    }

    if (eventType == QLatin1String("tool_approval_required") ||
        eventType == QLatin1String("tool_intent") ||
        eventType == QLatin1String("review")) {
        QJsonParseError pe{};
        const QJsonDocument doc = QJsonDocument::fromJson(ev.data.toUtf8(), &pe);
        if (pe.error == QJsonParseError::NoError && doc.isObject()) {
            const QJsonObject obj = doc.object();
            core::AiToolApproval approval = core::AiToolApproval::fromJson(obj);
            if (approval.callId.isEmpty()) {
                approval.callId = obj.value(QStringLiteral("intent_id")).toString();
            }
            if (approval.callId.isEmpty()) {
                approval.callId = jsonIdToString(obj.value(QStringLiteral("id")));
            }
            if (approval.toolName.isEmpty()) {
                approval.toolName = obj.value(QStringLiteral("tool")).toString();
            }
            if (approval.toolName.isEmpty()) {
                approval.toolName = obj.value(QStringLiteral("name")).toString();
            }
            if (approval.argumentsJson.isEmpty()) {
                const QJsonValue summaryVal = obj.value(QStringLiteral("arguments_summary"));
                if (summaryVal.isObject()) {
                    approval.argumentsJson = QString::fromUtf8(
                        QJsonDocument(summaryVal.toObject()).toJson(QJsonDocument::Indented));
                } else if (summaryVal.isString()) {
                    approval.argumentsJson = summaryVal.toString();
                } else if (obj.contains(QStringLiteral("args"))) {
                    const QJsonValue argsVal = obj.value(QStringLiteral("args"));
                    approval.argumentsJson = argsVal.isObject()
                        ? QString::fromUtf8(QJsonDocument(argsVal.toObject()).toJson(QJsonDocument::Indented))
                        : argsVal.toString();
                }
            }
            approval.argumentsJson = formatJsonText(approval.argumentsJson);

            PendingApproval pending;
            pending.approval = approval;
            pending.risk = obj.value(QStringLiteral("risk")).toString(QStringLiteral("write"));
            pending.requiredPermission = obj.value(QStringLiteral("required_permission")).toString();
            presentToolApproval(pending);
        }
        return;
    }

    if (eventType == QLatin1String("tool_start")) {
        QString toolId;
        QString toolName = ev.data.trimmed();
        QJsonParseError pe{};
        const QJsonDocument doc = QJsonDocument::fromJson(ev.data.toUtf8(), &pe);
        if (pe.error == QJsonParseError::NoError && doc.isObject()) {
            toolId = doc.object().value(QStringLiteral("id")).toString();
            const QString n = doc.object().value(QStringLiteral("name")).toString();
            if (!n.isEmpty()) toolName = n;
        }
        if (toolName.isEmpty()) {
            toolName = tr("工具");
        }
        bool updated = false;
        if (!toolId.isEmpty()) {
            for (auto& step : m_liveToolSteps) {
                if (step.id == toolId) {
                    step.name = toolName;
                    step.status = QStringLiteral("running");
                    updated = true;
                    break;
                }
            }
        }
        if (!updated) {
            m_liveToolSteps.append({toolId, toolName, QStringLiteral("running"), {}});
        }
        if (m_streamStatusLabel) {
            m_streamStatusLabel->setText(tr("调用工具: %1").arg(toolName));
        }
        renderConversation();
        return;
    }

    if (eventType == QLatin1String("tool") || eventType == QLatin1String("tool_result")) {
        QJsonParseError pe{};
        const QJsonDocument doc = QJsonDocument::fromJson(ev.data.toUtf8(), &pe);
        if (pe.error == QJsonParseError::NoError && doc.isObject()) {
            const QJsonObject obj = doc.object();
            const QString toolId = obj.value(QStringLiteral("id")).toString();
            const QString toolName = obj.value(QStringLiteral("name")).toString(tr("工具"));
            QJsonObject resultObj;
            const QJsonValue resVal = obj.value(QStringLiteral("result"));
            if (resVal.isObject()) {
                resultObj = resVal.toObject();
            } else if (resVal.isString()) {
                const QJsonDocument resDoc = QJsonDocument::fromJson(resVal.toString().toUtf8());
                if (resDoc.isObject()) {
                    resultObj = resDoc.object();
                }
            }
            if (resultObj.value(QStringLiteral("status")).toString() == QLatin1String("pending_approval") ||
                !resultObj.value(QStringLiteral("intent_id")).toString().isEmpty()) {
                for (auto& step : m_liveToolSteps) {
                    if ((!toolId.isEmpty() && step.id == toolId) || (toolId.isEmpty() && step.name == toolName && step.status == QLatin1String("running"))) {
                        step.status = QStringLiteral("pending_approval");
                        break;
                    }
                }
                PendingApproval pending;
                pending.approval.callId = resultObj.value(QStringLiteral("intent_id")).toString();
                if (pending.approval.callId.isEmpty()) {
                    pending.approval.callId = toolId;
                }
                pending.approval.toolName = resultObj.value(QStringLiteral("tool")).toString(toolName);
                const QJsonValue argVal = resultObj.value(QStringLiteral("arguments_summary"));
                pending.approval.argumentsJson = formatJsonText(
                    argVal.isObject()
                        ? QString::fromUtf8(QJsonDocument(argVal.toObject()).toJson(QJsonDocument::Indented))
                        : argVal.toString());
                pending.approval.status = QStringLiteral("pending");
                pending.risk = resultObj.value(QStringLiteral("risk")).toString(QStringLiteral("write"));
                pending.requiredPermission = resultObj.value(QStringLiteral("required_permission")).toString();
                presentToolApproval(pending);
                renderConversation();
                return;
            }

            const QString resultText = resVal.isObject()
                ? QString::fromUtf8(QJsonDocument(resVal.toObject()).toJson(QJsonDocument::Compact))
                : (resVal.isString() ? resVal.toString() : ev.data);
            const QString compact = summarizeToolResultText(resultText);
            const bool hasError = resultObj.contains(QStringLiteral("error"));
            for (auto& step : m_liveToolSteps) {
                if ((!toolId.isEmpty() && step.id == toolId) || (toolId.isEmpty() && step.name == toolName && step.status == QLatin1String("running"))) {
                    step.status = hasError ? QStringLiteral("failed") : QStringLiteral("done");
                    step.summary = compact;
                    break;
                }
            }

            core::AiMessage toolMsg;
            toolMsg.role = QStringLiteral("tool");
            toolMsg.toolName = toolName;
            toolMsg.content = compact.isEmpty() ? resultText.left(280) : compact;
            m_messages.append(toolMsg);
            renderConversation();
        } else if (!ev.data.trimmed().isEmpty()) {
            core::AiMessage toolMsg;
            toolMsg.role = QStringLiteral("tool");
            toolMsg.toolName = tr("工具");
            toolMsg.content = ev.data.trimmed().left(280);
            m_messages.append(toolMsg);
            renderConversation();
        }
        return;
    }

    if (eventType == QLatin1String("error")) {
        if (!ev.data.trimmed().isEmpty()) {
            showErrorBanner(tr("AI 错误: %1").arg(ev.data));
        }
        if (!m_streamingAssistant.isEmpty() || !m_streamingReasoning.isEmpty()) {
            core::AiMessage partial;
            partial.role = QStringLiteral("assistant");
            partial.content = m_streamingAssistant;
            partial.reasoning = m_streamingReasoning;
            m_messages.append(partial);
            m_streamingAssistant.clear();
            m_streamingReasoning.clear();
            m_liveToolSteps.clear();
            renderConversation();
        } else {
            m_liveToolSteps.clear();
        }
        setStreamingState(false);
        return;
    }

    if (eventType == QLatin1String("done")) {
        if (!m_streamingAssistant.isEmpty() || !m_streamingReasoning.isEmpty()) {
            core::AiMessage assistantMsg;
            assistantMsg.role = QStringLiteral("assistant");
            assistantMsg.content = m_streamingAssistant;
            assistantMsg.reasoning = m_streamingReasoning;
            m_messages.append(assistantMsg);
            m_streamingAssistant.clear();
            m_streamingReasoning.clear();
        }
        m_liveToolSteps.clear();
        if (!m_hasCurrentApproval && m_approvalQueue.isEmpty()) {
            m_activeRunId.clear();
        }
        setStreamingState(false);
        renderConversation();
    }
}

void AiConsoleView::presentToolApproval(const PendingApproval& pending) {
    if (pending.approval.callId.isEmpty()) {
        return;
    }
    if (m_hasCurrentApproval && m_currentApproval.approval.callId == pending.approval.callId) {
        return;
    }
    for (const auto& queued : m_approvalQueue) {
        if (queued.approval.callId == pending.approval.callId) {
            return;
        }
    }
    if (m_hasCurrentApproval) {
        m_approvalQueue.append(pending);
        return;
    }

    m_currentApproval = pending;
    m_hasCurrentApproval = true;

    m_approvalRiskLabel->setText(pending.risk.isEmpty() ? QStringLiteral("write") : pending.risk);
    theme::setStyleProperty(m_approvalRiskLabel, "tone", normalizedRiskTone(pending.risk));
    m_approvalToolLabel->setText(pending.approval.toolName);
    if (!pending.requiredPermission.isEmpty()) {
        m_approvalPermLabel->setText(tr("所需权限: %1").arg(pending.requiredPermission));
        m_approvalPermLabel->show();
    } else {
        m_approvalPermLabel->hide();
    }
    m_approvalArgsView->setPlainText(pending.approval.argumentsJson);
    m_approveToolBtn->setEnabled(true);
    m_rejectToolBtn->setEnabled(true);
    m_approvalCard->show();
}

void AiConsoleView::showNextPendingApprovalOrHide() {
    m_hasCurrentApproval = false;
    m_currentApproval = {};
    if (!m_approvalQueue.isEmpty()) {
        const PendingApproval next = m_approvalQueue.takeFirst();
        presentToolApproval(next);
        return;
    }
    if (m_approvalCard) {
        m_approvalCard->hide();
    }
    if (!m_streaming) {
        m_activeRunId.clear();
    }
}

void AiConsoleView::clearPendingApprovals() {
    m_hasCurrentApproval = false;
    m_currentApproval = {};
    m_approvalQueue.clear();
    m_approvalInFlight = false;
    if (m_approvalCard) {
        m_approvalCard->hide();
    }
}

void AiConsoleView::rollbackOptimisticUserMessage(const QString& prompt) {
    if (!m_messages.isEmpty() &&
        m_messages.last().role == QLatin1String("user") &&
        m_messages.last().content == prompt) {
        m_messages.removeLast();
        renderConversation();
    }
    if (m_promptEdit && m_promptEdit->toPlainText().trimmed().isEmpty()) {
        m_promptEdit->setPlainText(prompt);
    }
}

bool AiConsoleView::isToolApprovalVisible() const {
    return m_approvalCard && !m_approvalCard->isHidden();
}

void AiConsoleView::approvePendingTool(bool approved) {
    if (!m_hasCurrentApproval || m_approvalInFlight) {
        return;
    }
    const QString callId = m_currentApproval.approval.callId;
    const QString approvedToolName = m_currentApproval.approval.toolName;
    if (callId.isEmpty()) {
        return;
    }

    if (!m_api) {
        showNextPendingApprovalOrHide();
        emit toolApprovalDecided(callId, approved);
        return;
    }

    m_approvalInFlight = true;
    m_approveToolBtn->setEnabled(false);
    m_rejectToolBtn->setEnabled(false);

    const QString encodedCallId = QString::fromLatin1(QUrl::toPercentEncoding(callId));
    const QString path = approved
        ? QStringLiteral("/api/ai/intents/%1/approve").arg(encodedCallId)
        : QStringLiteral("/api/ai/intents/%1/reject").arg(encodedCallId);

    const quint64 viewGen = m_viewGen;
    const quint64 sessionGen = m_sessionGen;
    QPointer<AiConsoleView> self(this);
    m_api->postJson(path,
                    QJsonObject{},
                    [self, callId, approvedToolName, approved, viewGen, sessionGen](const QByteArray& body, int status, const QString& err) {
                        if (!self || self->m_viewGen != viewGen || self->m_sessionGen != sessionGen) return;
                        self->m_approvalInFlight = false;
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->m_approveToolBtn->setEnabled(true);
                            self->m_rejectToolBtn->setEnabled(true);
                            self->showErrorBanner(tr("审批提交失败: %1")
                                                      .arg(extractErrorMessage(body, status, err)));
                            return;
                        }
                        self->clearErrorBanner();
                        const QJsonObject dataObj = unwrapDataObject(body);
                        const QString toolName = dataObj.value(QStringLiteral("tool_name")).toString(
                            approvedToolName.isEmpty() ? tr("工具") : approvedToolName);
                        const QString resultStr = dataObj.value(QStringLiteral("result")).toString();
                        const QString finalStatus = dataObj.value(QStringLiteral("status")).toString();
                        QString taskId = jsonIdToString(dataObj.value(QStringLiteral("task_id")));
                        QString taskStatus;
                        if (!resultStr.isEmpty()) {
                            QJsonParseError rpe{};
                            const QJsonDocument rdoc = QJsonDocument::fromJson(resultStr.toUtf8(), &rpe);
                            if (rpe.error == QJsonParseError::NoError && rdoc.isObject()) {
                                const QJsonObject robj = rdoc.object();
                                if (taskId.isEmpty()) {
                                    taskId = jsonIdToString(robj.value(QStringLiteral("task_id")));
                                }
                                taskStatus = robj.value(QStringLiteral("status")).toString();
                            }
                        }

                        core::AiMessage outcomeMsg;
                        outcomeMsg.role = QStringLiteral("tool");
                        outcomeMsg.toolName = toolName;
                        if (approved) {
                            const QString summary = summarizeToolResultText(resultStr);
                            outcomeMsg.content = summary.isEmpty()
                                ? tr("[已批准执行 · %1] %2").arg(toolName, finalStatus.isEmpty() ? tr("已提交") : finalStatus)
                                : tr("[已批准执行 · %1] %2").arg(toolName, summary);
                        } else {
                            outcomeMsg.content = tr("[已拒绝执行 · %1]").arg(toolName);
                        }
                        self->m_messages.append(outcomeMsg);
                        self->renderConversation();

                        if (approved && self->m_continueBar && self->m_continueStatusLabel && self->m_continueAskBtn) {
                            self->m_trackedApprovalToolName = toolName;
                            const bool waitingAsync = !taskId.isEmpty() &&
                                (taskStatus.isEmpty() ||
                                 taskStatus == QLatin1String("pending") ||
                                 taskStatus == QLatin1String("running") ||
                                 taskStatus == QLatin1String("sent") ||
                                 taskStatus == QLatin1String("queued"));
                            if (waitingAsync) {
                                self->m_trackedApprovalTaskId = taskId;
                                theme::setStyleProperty(self->m_continueBar, "tone", QStringLiteral("waiting"));
                                self->m_continueStatusLabel->setText(
                                    tr("任务 #%1 (%2) 已下发，等待 Beacon 回传…").arg(taskId, toolName));
                                self->m_continueAskBtn->setText(tr("立即让 AI 跟进"));
                            } else {
                                self->m_trackedApprovalTaskId.clear();
                                theme::setStyleProperty(self->m_continueBar, "tone", QStringLiteral("completed"));
                                self->m_continueStatusLabel->setText(
                                    tr("工具 %1 已执行（%2），可让 AI 基于结果继续分析。")
                                        .arg(toolName, finalStatus.isEmpty() ? tr("完成") : finalStatus));
                                self->m_continueAskBtn->setText(tr("让 AI 继续分析"));
                            }
                            self->m_continueBar->show();
                        }

                        if (self->m_hasCurrentApproval && self->m_currentApproval.approval.callId == callId) {
                            self->showNextPendingApprovalOrHide();
                        }
                        emit self->toolApprovalDecided(callId, approved);
                    });
}

void AiConsoleView::onTrackedTaskUpdated(const core::Task& task) {
    if (m_trackedApprovalTaskId.isEmpty() || task.id != m_trackedApprovalTaskId ||
        !m_continueBar || !m_continueStatusLabel || !m_continueAskBtn) {
        return;
    }
    const QString st = task.status.trimmed().toLower();
    if (st == QLatin1String("completed") || st == QLatin1String("failed")) {
        theme::setStyleProperty(m_continueBar, "tone", QStringLiteral("completed"));
        const QString outcomeLabel = (st == QLatin1String("completed")) ? tr("完成") : tr("失败");
        m_continueStatusLabel->setText(
            tr("任务 #%1 (%2) 已%3，可让 AI 分析执行结果。")
                .arg(task.id, m_trackedApprovalToolName.isEmpty() ? task.type : m_trackedApprovalToolName, outcomeLabel));
        m_continueAskBtn->setText(tr("让 AI 分析执行结果"));
        m_continueBar->show();
    }
}

void AiConsoleView::continueAfterApproval() {
    if (m_streaming || !m_promptEdit) {
        return;
    }
    const QString toolName = m_trackedApprovalToolName.isEmpty() ? tr("工具") : m_trackedApprovalToolName;
    const QString taskId = m_trackedApprovalTaskId;
    clearContinueBanner();
    const QString prompt = taskId.isEmpty()
        ? tr("请分析刚批准执行的 %1 结果，并给出下一步建议。").arg(toolName)
        : tr("请查看并分析刚批准执行的 %1（任务 #%2）结果，并给出下一步建议。").arg(toolName, taskId);
    m_promptEdit->setPlainText(prompt);
    sendPrompt();
}

void AiConsoleView::clearContinueBanner() {
    m_trackedApprovalTaskId.clear();
    m_trackedApprovalToolName.clear();
    if (m_continueBar) {
        m_continueBar->hide();
    }
}

void AiConsoleView::updateTokenUsageLabel() {
    if (!m_tokenUsageLabel) {
        return;
    }
    m_tokenUsageLabel->setText(QStringLiteral("Tokens: %1 / %2").arg(m_promptTokens).arg(m_completionTokens));
}

void AiConsoleView::resetTokenUsage() {
    m_promptTokens = 0;
    m_completionTokens = 0;
    updateTokenUsageLabel();
}

QString AiConsoleView::renderedConversationText() const {
    return m_conversationView ? m_conversationView->toPlainText() : QString();
}

void AiConsoleView::renderConversation() {
    if (!m_conversationView) {
        return;
    }

    const bool showReasoning = !m_showReasoningCheck || m_showReasoningCheck->isChecked();
    QStringList blocks;
    for (const core::AiMessage& m : m_messages) {
        if (m.role == QLatin1String("user")) {
            blocks.append(QStringLiteral("**%1**\n\n%2")
                              .arg(tr("操作员"), escapeMarkdownHeading(m.content)));
        } else if (m.role == QLatin1String("tool")) {
            const QString summary = summarizeToolResultText(m.content);
            const QString display = summary.isEmpty() ? escapeMarkdownHeading(m.content) : summary;
            if (!m.toolName.isEmpty() && !display.contains(m.toolName)) {
                blocks.append(QStringLiteral("> **%1 · `%2`**: %3")
                                  .arg(tr("工具"), m.toolName, display));
            } else {
                blocks.append(QStringLiteral("> **%1**: %2")
                                  .arg(tr("工具结果"), display));
            }
        } else {
            QString turnBlock = QStringLiteral("**Zshell AI**");
            if (showReasoning && !m.reasoning.trimmed().isEmpty()) {
                turnBlock += QStringLiteral("\n\n*%1*\n\n%2")
                                 .arg(tr("推理过程"), formatBlockquoteLines(m.reasoning));
            }
            if (!m.content.isEmpty()) {
                turnBlock += QStringLiteral("\n\n%1").arg(escapeMarkdownHeading(m.content));
            }
            blocks.append(turnBlock);
        }
    }

    if (!m_liveToolSteps.isEmpty()) {
        QStringList stepLines;
        stepLines.append(QStringLiteral("**%1**").arg(tr("工具执行进度")));
        for (const LiveToolStep& step : m_liveToolSteps) {
            QString tag = tr("执行中…");
            if (step.status == QLatin1String("done")) tag = tr("已完成");
            else if (step.status == QLatin1String("failed")) tag = tr("失败");
            else if (step.status == QLatin1String("pending_approval")) tag = tr("待审批");
            QString line = QStringLiteral("- `%1` · %2").arg(step.name, tag);
            if (!step.summary.isEmpty()) {
                line += QStringLiteral(" — ") + step.summary;
            }
            stepLines.append(line);
        }
        blocks.append(stepLines.join(QLatin1Char('\n')));
    }

    if (showReasoning && !m_streamingReasoning.trimmed().isEmpty() && m_streaming) {
        blocks.append(QStringLiteral("*%1*\n\n%2")
                          .arg(tr("推理中…"), formatBlockquoteLines(m_streamingReasoning)));
    }
    if (!m_streamingAssistant.isEmpty()) {
        blocks.append(QStringLiteral("**Zshell AI**\n\n%1")
                          .arg(escapeMarkdownHeading(m_streamingAssistant)));
    }

    if (blocks.isEmpty()) {
        m_conversationView->setMarkdown(
            tr("### Zshell AI 控制台\n\n选择上下文 Beacon 或直接输入指令开始协作分析。"));
    } else {
        m_conversationView->setMarkdown(blocks.join(QStringLiteral("\n\n---\n\n")));
    }

    if (auto* bar = m_conversationView->verticalScrollBar()) {
        bar->setValue(bar->maximum());
    }
}

void AiConsoleView::setStreamingState(bool streaming) {
    m_streaming = streaming;
    if (m_sendBtn) m_sendBtn->setEnabled(!streaming);
    if (m_stopBtn) m_stopBtn->setEnabled(streaming);
    if (m_streamStatusLabel) {
        m_streamStatusLabel->setText(streaming ? tr("流式生成中…") : tr("就绪"));
    }
}

void AiConsoleView::showErrorBanner(const QString& message) {
    if (!m_errorBanner || !m_errorLabel) return;
    m_errorLabel->setText(message);
    m_errorBanner->show();
}

void AiConsoleView::clearErrorBanner() {
    if (m_errorBanner) m_errorBanner->hide();
}

QString AiConsoleView::extractDeltaText(const QString& rawData) {
    const QString trimmed = rawData.trimmed();
    if (trimmed.startsWith(QLatin1Char('{'))) {
        QJsonParseError pe{};
        const QJsonDocument doc = QJsonDocument::fromJson(trimmed.toUtf8(), &pe);
        if (pe.error == QJsonParseError::NoError && doc.isObject()) {
            const QJsonObject obj = doc.object();
            for (const char* key : {"delta", "text", "content"}) {
                const QJsonValue val = obj.value(QLatin1String(key));
                if (val.isString()) {
                    return val.toString();
                }
            }
        }
    }
    return rawData;
}

QString AiConsoleView::formatJsonText(const QString& raw) {
    const QString trimmed = raw.trimmed();
    if (trimmed.isEmpty()) {
        return {};
    }
    QJsonParseError pe{};
    const QJsonDocument doc = QJsonDocument::fromJson(trimmed.toUtf8(), &pe);
    if (pe.error == QJsonParseError::NoError && (doc.isObject() || doc.isArray())) {
        return QString::fromUtf8(doc.toJson(QJsonDocument::Indented)).trimmed();
    }
    return raw;
}

} // namespace zshell::ui
