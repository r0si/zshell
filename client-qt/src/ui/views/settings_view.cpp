#include "ui/views/settings_view.h"

#include "core/app_state.h"
#include "net/server_launcher.h"
#include "net/transport_iface.h"
#include "ui/theme/page_header.h"
#include "ui/theme/svg_icon_provider.h"
#include "ui/theme/theme_tokens.h"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QSettings>
#include <QSpinBox>
#include <QTableWidget>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

namespace zshell::ui {
namespace {

constexpr const char kSettingsOrg[] = "Zshell";
constexpr const char kSettingsApp[] = "ZshellQt";
constexpr const char kProfilesKey[] = "ConnectionProfiles/list";

QJsonObject unwrapSettingsObject(const QByteArray& body, bool* ok = nullptr) {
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

QString extractSettingsError(const QByteArray& body, int status, const QString& netErr) {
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

QFrame* makeCardFrame(const QString& objectName, QWidget* parent) {
    auto* card = new QFrame(parent);
    card->setObjectName(objectName);
    card->setProperty("panel", QStringLiteral("surface"));
    return card;
}

QLabel* makeSectionTitle(const QString& text, QWidget* parent) {
    auto* lbl = new QLabel(text, parent);
    QFont f = theme::Tokens::uiFont(11.0);
    f.setWeight(QFont::DemiBold);
    lbl->setFont(f);
    return lbl;
}

void styleFormLabels(QFormLayout* form) {
    if (!form) {
        return;
    }
    form->setLabelAlignment(Qt::AlignRight | Qt::AlignVCenter);
    form->setFormAlignment(Qt::AlignLeft | Qt::AlignTop);
    form->setFieldGrowthPolicy(QFormLayout::ExpandingFieldsGrow);
    form->setHorizontalSpacing(14);
    form->setVerticalSpacing(10);
    for (int row = 0; row < form->rowCount(); ++row) {
        if (QLayoutItem* item = form->itemAt(row, QFormLayout::LabelRole)) {
            if (auto* label = qobject_cast<QLabel*>(item->widget())) {
                label->setProperty("role", QStringLiteral("secondary"));
                label->setMinimumWidth(132);
                label->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
            }
        }
    }
}

QString jsonValueId(const QJsonValue& v) {
    if (v.isString()) return v.toString();
    if (v.isDouble()) return QString::number(v.toInteger());
    return {};
}

class AiProfileEditorDialog : public QDialog {
public:
    explicit AiProfileEditorDialog(QWidget* parent = nullptr) : QDialog(parent) {
        setWindowTitle(tr("AI 模型 Profile"));
        setMinimumWidth(460);
        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(16, 16, 16, 16);
        root->setSpacing(12);

        auto* form = new QFormLayout();
        m_nameEdit = new QLineEdit(this);
        m_nameEdit->setPlaceholderText(tr("例如：DeepSeek Reasoner"));
        form->addRow(tr("Profile 名称:"), m_nameEdit);

        m_providerCombo = new QComboBox(this);
        m_providerCombo->addItems({
            QStringLiteral("deepseek"),
            QStringLiteral("openai"),
            QStringLiteral("anthropic"),
            QStringLiteral("qianwen"),
            QStringLiteral("zhipu"),
            QStringLiteral("longcat"),
            QStringLiteral("commandcode"),
            QStringLiteral("ollama"),
            QStringLiteral("custom"),
        });
        form->addRow(tr("提供方:"), m_providerCombo);

        m_modelEdit = new QLineEdit(this);
        m_modelEdit->setFont(theme::Tokens::monoFont());
        m_modelEdit->setPlaceholderText(tr("例如：deepseek-reasoner / gpt-4o"));
        form->addRow(tr("模型名称:"), m_modelEdit);

        m_endpointEdit = new QLineEdit(this);
        m_endpointEdit->setFont(theme::Tokens::monoFont());
        m_endpointEdit->setPlaceholderText(tr("留空使用提供方默认地址"));
        form->addRow(tr("Endpoint:"), m_endpointEdit);

        m_apiKeyEdit = new QLineEdit(this);
        m_apiKeyEdit->setEchoMode(QLineEdit::Password);
        m_apiKeyEdit->setPlaceholderText(tr("新建必填；编辑留空保持原密钥"));
        form->addRow(tr("API Key:"), m_apiKeyEdit);

        m_reasoningCheck = new QCheckBox(tr("支持推理链 (Reasoning)"), this);
        form->addRow(tr("推理能力:"), m_reasoningCheck);

        m_toolsCheck = new QCheckBox(tr("支持工具调用 (Tools)"), this);
        m_toolsCheck->setChecked(true);
        form->addRow(tr("工具调用:"), m_toolsCheck);

        m_enabledCheck = new QCheckBox(tr("启用此 Profile"), this);
        m_enabledCheck->setChecked(true);
        form->addRow(tr("状态:"), m_enabledCheck);

        m_defaultCheck = new QCheckBox(tr("设为默认 Profile"), this);
        form->addRow(tr("默认:"), m_defaultCheck);

        root->addLayout(form);

        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
        connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        root->addWidget(buttons);
    }

    void setInitialValues(const QString& name,
                          const QString& provider,
                          const QString& model,
                          const QString& endpoint,
                          bool reasoning,
                          bool tools,
                          bool enabled,
                          bool isDefault) {
        m_nameEdit->setText(name);
        if (!provider.isEmpty()) m_providerCombo->setCurrentText(provider);
        m_modelEdit->setText(model);
        m_endpointEdit->setText(endpoint);
        m_reasoningCheck->setChecked(reasoning);
        m_toolsCheck->setChecked(tools);
        m_enabledCheck->setChecked(enabled);
        m_defaultCheck->setChecked(isDefault);
    }

    QJsonObject toPayload() const {
        QJsonObject obj{
            {QStringLiteral("name"), m_nameEdit->text().trimmed()},
            {QStringLiteral("provider"), m_providerCombo->currentText().trimmed()},
            {QStringLiteral("model"), m_modelEdit->text().trimmed()},
            {QStringLiteral("endpoint"), m_endpointEdit->text().trimmed()},
            {QStringLiteral("supports_reasoning"), m_reasoningCheck->isChecked()},
            {QStringLiteral("supports_tools"), m_toolsCheck->isChecked()},
            {QStringLiteral("enabled"), m_enabledCheck->isChecked()},
            {QStringLiteral("is_default"), m_defaultCheck->isChecked()},
        };
        const QString key = m_apiKeyEdit->text().trimmed();
        if (!key.isEmpty()) {
            obj.insert(QStringLiteral("api_key"), key);
        }
        return obj;
    }

private:
    QLineEdit* m_nameEdit = nullptr;
    QComboBox* m_providerCombo = nullptr;
    QLineEdit* m_modelEdit = nullptr;
    QLineEdit* m_endpointEdit = nullptr;
    QLineEdit* m_apiKeyEdit = nullptr;
    QCheckBox* m_reasoningCheck = nullptr;
    QCheckBox* m_toolsCheck = nullptr;
    QCheckBox* m_enabledCheck = nullptr;
    QCheckBox* m_defaultCheck = nullptr;
};

} // namespace

SettingsView::SettingsView(core::AppState* state,
                           net::TransportIface* api,
                           QWidget* parent)
    : QWidget(parent),
      m_state(state),
      m_api(api) {
    setProperty("surface", QStringLiteral("canvas"));
    setupUi();

    if (m_state) {
        connect(m_state, &core::AppState::connectionMetaChanged,
                this, &SettingsView::refreshConnectionSummary);
    }
    refreshConnectionSummary();
}

void SettingsView::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(16, 14, 16, 14);
    root->setSpacing(10);

    auto* pageHeader = new PageHeader(
        QStringLiteral("SYSTEM · SETTINGS"),
        tr("系统设置"),
        tr("Teamserver 配置、Agent 默认参数与 AI 接入设置"),
        this);
    m_statusLabel = new QLabel(pageHeader);
    m_statusLabel->setObjectName(QStringLiteral("settingsStatusLabel"));
    m_statusLabel->setProperty("role", QStringLiteral("success"));
    m_statusLabel->hide();
    pageHeader->addAction(m_statusLabel);

    auto* refreshBtn = new QPushButton(tr("刷新设置"), pageHeader);
    refreshBtn->setObjectName(QStringLiteral("settingsRefreshBtn"));
    refreshBtn->setIcon(theme::svgIcon(QStringLiteral("refresh"), theme::Tokens::textSecondary, 14));
    refreshBtn->setIconSize(QSize(14, 14));
    connect(refreshBtn, &QPushButton::clicked, this, &SettingsView::refreshSettings);
    pageHeader->addAction(refreshBtn);
    root->addWidget(pageHeader);

    // Error banner
    m_errorBanner = new QFrame(this);
    m_errorBanner->setObjectName(QStringLiteral("settingsErrorBanner"));
    m_errorBanner->setProperty("role", QStringLiteral("errorBanner"));
    auto* errLayout = new QHBoxLayout(m_errorBanner);
    errLayout->setContentsMargins(12, 8, 10, 8);
    errLayout->setSpacing(8);
    m_errorLabel = new QLabel(m_errorBanner);
    m_errorLabel->setObjectName(QStringLiteral("settingsErrorLabel"));
    m_errorLabel->setProperty("role", QStringLiteral("error"));
    m_errorLabel->setWordWrap(true);
    errLayout->addWidget(m_errorLabel, 1);
    auto* errClose = new QToolButton(m_errorBanner);
    errClose->setText(tr("关闭"));
    errClose->setProperty("role", QStringLiteral("errorLink"));
    connect(errClose, &QToolButton::clicked, this, &SettingsView::clearErrorBanner);
    errLayout->addWidget(errClose);
    m_errorBanner->hide();
    root->addWidget(m_errorBanner);

    auto* scrollArea = new QScrollArea(this);
    scrollArea->setWidgetResizable(true);
    scrollArea->setFrameShape(QFrame::NoFrame);

    auto* content = new QWidget(scrollArea);
    content->setProperty("surface", QStringLiteral("canvas"));
    auto* contentOuter = new QHBoxLayout(content);
    contentOuter->setContentsMargins(0, 0, 4, 8);
    contentOuter->setSpacing(0);

    auto* columnHost = new QWidget(content);
    columnHost->setObjectName(QStringLiteral("settingsColumnHost"));
    columnHost->setMaximumWidth(920);
    auto* cardsLayout = new QVBoxLayout(columnHost);
    cardsLayout->setContentsMargins(0, 0, 0, 0);
    cardsLayout->setSpacing(14);

    // Card 1: Connection Profile & Local Managed Mode Summary
    auto* connCard = makeCardFrame(QStringLiteral("settingsConnectionCard"), columnHost);
    auto* connLayout = new QVBoxLayout(connCard);
    connLayout->setContentsMargins(18, 16, 18, 16);
    connLayout->setSpacing(10);
    connLayout->addWidget(makeSectionTitle(tr("连接配置摘要与本机受管目录"), connCard));

    auto* connForm = new QFormLayout();
    m_connUrlLabel = new QLabel(connCard);
    m_connUrlLabel->setFont(theme::Tokens::monoFont());
    connForm->addRow(tr("Teamserver 地址:"), m_connUrlLabel);

    m_connUserLabel = new QLabel(connCard);
    connForm->addRow(tr("当前操作员:"), m_connUserLabel);

    m_connWsLabel = new QLabel(connCard);
    connForm->addRow(tr("实时通道状态:"), m_connWsLabel);

    m_savedProfilesLabel = new QLabel(connCard);
    connForm->addRow(tr("已保存连接配置:"), m_savedProfilesLabel);

    m_localDataDirEdit = new QLineEdit(connCard);
    m_localDataDirEdit->setObjectName(QStringLiteral("settingsLocalDataDirEdit"));
    m_localDataDirEdit->setReadOnly(true);
    m_localDataDirEdit->setFont(theme::Tokens::monoFont());
    m_localDataDirEdit->setText(net::ServerLauncher::defaultDataDir());
    connForm->addRow(tr("本机受管数据目录:"), m_localDataDirEdit);

    connLayout->addLayout(connForm);
    styleFormLabels(connForm);
    cardsLayout->addWidget(connCard);

    // Card 2: Teamserver Server Config
    auto* serverCard = makeCardFrame(QStringLiteral("settingsServerCard"), columnHost);
    auto* serverLayout = new QVBoxLayout(serverCard);
    serverLayout->setContentsMargins(18, 16, 18, 16);
    serverLayout->setSpacing(12);
    serverLayout->addWidget(makeSectionTitle(tr("Teamserver 服务端设置 (/settings/server)"), serverCard));

    auto* serverForm = new QFormLayout();

    m_serverAddrEdit = new QLineEdit(serverCard);
    m_serverAddrEdit->setReadOnly(true);
    m_serverAddrEdit->setFont(theme::Tokens::monoFont());
    m_serverAddrEdit->setMaximumWidth(360);
    serverForm->addRow(tr("监听地址:"), m_serverAddrEdit);

    m_tlsBadgeLabel = new QLabel(tr("未知"), serverCard);
    serverForm->addRow(tr("TLS 状态:"), m_tlsBadgeLabel);

    m_logLevelCombo = new QComboBox(serverCard);
    m_logLevelCombo->setObjectName(QStringLiteral("settingsLogLevelCombo"));
    m_logLevelCombo->addItems({QStringLiteral("debug"), QStringLiteral("info"), QStringLiteral("warn"), QStringLiteral("error")});
    m_logLevelCombo->setCurrentText(QStringLiteral("info"));
    m_logLevelCombo->setMaximumWidth(220);
    serverForm->addRow(tr("日志级别:"), m_logLevelCombo);

    m_tcpEnabledCheck = new QCheckBox(tr("启用 TCP 传输通道"), serverCard);
    serverForm->addRow(tr("TCP 传输:"), m_tcpEnabledCheck);

    m_tcpAddrEdit = new QLineEdit(serverCard);
    m_tcpAddrEdit->setFont(theme::Tokens::monoFont());
    m_tcpAddrEdit->setPlaceholderText(QStringLiteral("0.0.0.0:4444"));
    m_tcpAddrEdit->setMaximumWidth(360);
    serverForm->addRow(tr("TCP 监听地址:"), m_tcpAddrEdit);

    m_offlineThresholdSpin = new QSpinBox(serverCard);
    m_offlineThresholdSpin->setRange(5, 3600);
    m_offlineThresholdSpin->setValue(60);
    m_offlineThresholdSpin->setSuffix(tr(" 秒"));
    m_offlineThresholdSpin->setMaximumWidth(220);
    serverForm->addRow(tr("离线判定阈值:"), m_offlineThresholdSpin);

    m_sessionMaxAgeSpin = new QSpinBox(serverCard);
    m_sessionMaxAgeSpin->setRange(1, 720);
    m_sessionMaxAgeSpin->setValue(24);
    m_sessionMaxAgeSpin->setSuffix(tr(" 小时"));
    m_sessionMaxAgeSpin->setMaximumWidth(220);
    serverForm->addRow(tr("会话有效期:"), m_sessionMaxAgeSpin);

    m_cleanupRetentionSpin = new QSpinBox(serverCard);
    m_cleanupRetentionSpin->setRange(1, 365);
    m_cleanupRetentionSpin->setValue(30);
    m_cleanupRetentionSpin->setSuffix(tr(" 天"));
    m_cleanupRetentionSpin->setMaximumWidth(220);
    serverForm->addRow(tr("历史保留天数:"), m_cleanupRetentionSpin);

    serverLayout->addLayout(serverForm);
    styleFormLabels(serverForm);

    auto* serverBtnRow = new QHBoxLayout();
    serverBtnRow->setSpacing(8);
    m_saveServerBtn = new QPushButton(tr("保存服务器设置"), serverCard);
    m_saveServerBtn->setObjectName(QStringLiteral("settingsSaveServerBtn"));
    m_saveServerBtn->setProperty("variant", QStringLiteral("primary"));
    connect(m_saveServerBtn, &QPushButton::clicked, this, &SettingsView::saveServerConfig);
    serverBtnRow->addWidget(m_saveServerBtn);

    m_reloadConfigBtn = new QPushButton(tr("热重载配置"), serverCard);
    m_reloadConfigBtn->setObjectName(QStringLiteral("settingsReloadConfigBtn"));
    connect(m_reloadConfigBtn, &QPushButton::clicked, this, &SettingsView::reloadServerConfig);
    serverBtnRow->addWidget(m_reloadConfigBtn);
    serverBtnRow->addStretch(1);
    serverLayout->addLayout(serverBtnRow);

    cardsLayout->addWidget(serverCard);

    // Card 3: Default Agent Config
    auto* agentCard = makeCardFrame(QStringLiteral("settingsAgentCard"), columnHost);
    auto* agentLayout = new QVBoxLayout(agentCard);
    agentLayout->setContentsMargins(18, 16, 18, 16);
    agentLayout->setSpacing(12);
    agentLayout->addWidget(makeSectionTitle(tr("默认 Beacon 参数 (/settings/agent)"), agentCard));

    auto* agentForm = new QFormLayout();

    m_agentIntervalSpin = new QSpinBox(agentCard);
    m_agentIntervalSpin->setRange(0, 3600);
    m_agentIntervalSpin->setValue(5);
    m_agentIntervalSpin->setSuffix(tr(" 秒"));
    m_agentIntervalSpin->setMaximumWidth(220);
    agentForm->addRow(tr("默认心跳间隔:"), m_agentIntervalSpin);

    m_agentJitterSpin = new QSpinBox(agentCard);
    m_agentJitterSpin->setRange(0, 100);
    m_agentJitterSpin->setValue(10);
    m_agentJitterSpin->setSuffix(QStringLiteral(" %"));
    m_agentJitterSpin->setMaximumWidth(220);
    agentForm->addRow(tr("默认 Jitter:"), m_agentJitterSpin);

    m_agentSkipTlsCheck = new QCheckBox(tr("默认跳过 TLS 证书校验"), agentCard);
    agentForm->addRow(tr("TLS 校验:"), m_agentSkipTlsCheck);

    m_agentUaEdit = new QLineEdit(agentCard);
    m_agentUaEdit->setFont(theme::Tokens::monoFont());
    agentForm->addRow(tr("默认 User-Agent:"), m_agentUaEdit);

    agentLayout->addLayout(agentForm);
    styleFormLabels(agentForm);

    auto* agentBtnRow = new QHBoxLayout();
    m_saveAgentBtn = new QPushButton(tr("保存 Agent 默认设置"), agentCard);
    m_saveAgentBtn->setObjectName(QStringLiteral("settingsSaveAgentBtn"));
    m_saveAgentBtn->setProperty("variant", QStringLiteral("primary"));
    connect(m_saveAgentBtn, &QPushButton::clicked, this, &SettingsView::saveAgentConfig);
    agentBtnRow->addWidget(m_saveAgentBtn);
    agentBtnRow->addStretch(1);
    agentLayout->addLayout(agentBtnRow);

    cardsLayout->addWidget(agentCard);

    // Card 4: AI Provider Config
    auto* aiCard = makeCardFrame(QStringLiteral("settingsAiCard"), columnHost);
    auto* aiLayout = new QVBoxLayout(aiCard);
    aiLayout->setContentsMargins(18, 16, 18, 16);
    aiLayout->setSpacing(12);
    aiLayout->addWidget(makeSectionTitle(tr("AI 引擎配置 (/ai/config)"), aiCard));

    auto* aiForm = new QFormLayout();

    m_aiEnabledCheck = new QCheckBox(tr("启用 AI 助手"), aiCard);
    aiForm->addRow(tr("功能开关:"), m_aiEnabledCheck);

    m_aiProviderCombo = new QComboBox(aiCard);
    m_aiProviderCombo->setObjectName(QStringLiteral("settingsAiProviderCombo"));
    m_aiProviderCombo->addItems({
        QStringLiteral("deepseek"),
        QStringLiteral("openai"),
        QStringLiteral("anthropic"),
        QStringLiteral("qianwen"),
        QStringLiteral("zhipu"),
        QStringLiteral("longcat"),
        QStringLiteral("custom"),
    });
    m_aiProviderCombo->setMaximumWidth(240);
    aiForm->addRow(tr("模型提供方:"), m_aiProviderCombo);

    m_aiModelEdit = new QLineEdit(aiCard);
    m_aiModelEdit->setFont(theme::Tokens::monoFont());
    m_aiModelEdit->setMaximumWidth(360);
    aiForm->addRow(tr("模型名称:"), m_aiModelEdit);

    m_aiEndpointEdit = new QLineEdit(aiCard);
    m_aiEndpointEdit->setFont(theme::Tokens::monoFont());
    aiForm->addRow(tr("API Endpoint:"), m_aiEndpointEdit);

    m_aiApiKeyEdit = new QLineEdit(aiCard);
    m_aiApiKeyEdit->setEchoMode(QLineEdit::Password);
    m_aiApiKeyEdit->setPlaceholderText(tr("输入新 API Key (留空保持不变)"));
    aiForm->addRow(tr("API Key:"), m_aiApiKeyEdit);

    m_aiAllowExecuteCheck = new QCheckBox(tr("允许 AI 执行非高危命令 (需后端策略允许)"), aiCard);
    aiForm->addRow(tr("执行权限:"), m_aiAllowExecuteCheck);

    m_aiSystemPromptEdit = new QPlainTextEdit(aiCard);
    m_aiSystemPromptEdit->setObjectName(QStringLiteral("settingsAiSystemPromptEdit"));
    m_aiSystemPromptEdit->setPlaceholderText(tr("自定义 System Prompt（留空则使用内置红队运营提示词）"));
    m_aiSystemPromptEdit->setMaximumHeight(76);
    m_aiSystemPromptEdit->setMinimumHeight(60);
    aiForm->addRow(tr("System Prompt:"), m_aiSystemPromptEdit);

    m_aiNotesEdit = new QPlainTextEdit(aiCard);
    m_aiNotesEdit->setObjectName(QStringLiteral("settingsAiNotesEdit"));
    m_aiNotesEdit->setPlaceholderText(tr("行动备忘：授权范围、目标环境注意事项等"));
    m_aiNotesEdit->setMaximumHeight(70);
    m_aiNotesEdit->setMinimumHeight(54);
    aiForm->addRow(tr("行动备忘:"), m_aiNotesEdit);

    m_aiAutoSummarizeCheck = new QCheckBox(tr("新 Beacon 上线自动生成只读简报"), aiCard);
    m_aiAutoSummarizeCheck->setObjectName(QStringLiteral("settingsAiAutoSummarizeCheck"));
    aiForm->addRow(tr("Autopilot 上线:"), m_aiAutoSummarizeCheck);

    m_aiAutoTriageCheck = new QCheckBox(tr("告警触发自动 AI 分诊"), aiCard);
    m_aiAutoTriageCheck->setObjectName(QStringLiteral("settingsAiAutoTriageCheck"));
    aiForm->addRow(tr("Autopilot 告警:"), m_aiAutoTriageCheck);

    m_aiAutoCooldownSpin = new QSpinBox(aiCard);
    m_aiAutoCooldownSpin->setObjectName(QStringLiteral("settingsAiAutoCooldownSpin"));
    m_aiAutoCooldownSpin->setRange(0, 86400);
    m_aiAutoCooldownSpin->setValue(300);
    m_aiAutoCooldownSpin->setSuffix(tr(" 秒"));
    m_aiAutoCooldownSpin->setMaximumWidth(220);
    aiForm->addRow(tr("自动运行冷却:"), m_aiAutoCooldownSpin);

    m_aiAutoDailyLimitSpin = new QSpinBox(aiCard);
    m_aiAutoDailyLimitSpin->setObjectName(QStringLiteral("settingsAiAutoDailyLimitSpin"));
    m_aiAutoDailyLimitSpin->setRange(0, 10000);
    m_aiAutoDailyLimitSpin->setValue(100);
    m_aiAutoDailyLimitSpin->setSuffix(tr(" 次/天"));
    m_aiAutoDailyLimitSpin->setMaximumWidth(220);
    aiForm->addRow(tr("每日自动上限:"), m_aiAutoDailyLimitSpin);

    aiLayout->addLayout(aiForm);
    styleFormLabels(aiForm);

    auto* aiBtnRow = new QHBoxLayout();
    m_saveAiBtn = new QPushButton(tr("保存 AI 配置"), aiCard);
    m_saveAiBtn->setObjectName(QStringLiteral("settingsSaveAiBtn"));
    m_saveAiBtn->setProperty("variant", QStringLiteral("primary"));
    connect(m_saveAiBtn, &QPushButton::clicked, this, &SettingsView::saveAiConfig);
    aiBtnRow->addWidget(m_saveAiBtn);
    aiBtnRow->addStretch(1);
    aiLayout->addLayout(aiBtnRow);

    cardsLayout->addWidget(aiCard);

    // Card 5: AI Multi-Profile Management (/api/ai/profiles)
    auto* profilesCard = makeCardFrame(QStringLiteral("settingsAiProfilesCard"), columnHost);
    auto* profilesLayout = new QVBoxLayout(profilesCard);
    profilesLayout->setContentsMargins(18, 16, 18, 16);
    profilesLayout->setSpacing(10);
    profilesLayout->addWidget(makeSectionTitle(tr("多模型 Profile 管理 (/api/ai/profiles)"), profilesCard));

    m_aiProfilesTable = new QTableWidget(0, 6, profilesCard);
    m_aiProfilesTable->setObjectName(QStringLiteral("settingsAiProfilesTable"));
    m_aiProfilesTable->setHorizontalHeaderLabels({
        tr("名称"), tr("提供方"), tr("模型"), tr("能力"), tr("健康状态 / 延迟"), tr("默认")
    });
    m_aiProfilesTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_aiProfilesTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_aiProfilesTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_aiProfilesTable->verticalHeader()->setVisible(false);
    m_aiProfilesTable->horizontalHeader()->setStretchLastSection(true);
    m_aiProfilesTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_aiProfilesTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    m_aiProfilesTable->setMinimumHeight(140);
    profilesLayout->addWidget(m_aiProfilesTable);

    auto* profileBtnRow = new QHBoxLayout();
    profileBtnRow->setSpacing(8);

    m_newProfileBtn = new QPushButton(tr("新建 Profile"), profilesCard);
    m_newProfileBtn->setObjectName(QStringLiteral("settingsAiProfileNewBtn"));
    m_newProfileBtn->setProperty("variant", QStringLiteral("primary"));
    connect(m_newProfileBtn, &QPushButton::clicked, this, &SettingsView::openNewProfileDialog);
    profileBtnRow->addWidget(m_newProfileBtn);

    m_editProfileBtn = new QPushButton(tr("编辑"), profilesCard);
    m_editProfileBtn->setObjectName(QStringLiteral("settingsAiProfileEditBtn"));
    connect(m_editProfileBtn, &QPushButton::clicked, this, &SettingsView::openEditProfileDialog);
    profileBtnRow->addWidget(m_editProfileBtn);

    m_defaultProfileBtn = new QPushButton(tr("设为默认"), profilesCard);
    m_defaultProfileBtn->setObjectName(QStringLiteral("settingsAiProfileDefaultBtn"));
    connect(m_defaultProfileBtn, &QPushButton::clicked, this, [this]() {
        const QString id = selectedProfileId();
        if (!id.isEmpty()) setDefaultAiProfile(id);
    });
    profileBtnRow->addWidget(m_defaultProfileBtn);

    m_testProfileBtn = new QPushButton(tr("测试连通性"), profilesCard);
    m_testProfileBtn->setObjectName(QStringLiteral("settingsAiProfileTestBtn"));
    connect(m_testProfileBtn, &QPushButton::clicked, this, [this]() {
        const QString id = selectedProfileId();
        if (!id.isEmpty()) testAiProfile(id);
    });
    profileBtnRow->addWidget(m_testProfileBtn);

    profileBtnRow->addStretch(1);

    m_deleteProfileBtn = new QPushButton(tr("删除"), profilesCard);
    m_deleteProfileBtn->setObjectName(QStringLiteral("settingsAiProfileDeleteBtn"));
    m_deleteProfileBtn->setProperty("variant", QStringLiteral("danger"));
    connect(m_deleteProfileBtn, &QPushButton::clicked, this, [this]() {
        const QString id = selectedProfileId();
        if (!id.isEmpty()) deleteAiProfile(id);
    });
    profileBtnRow->addWidget(m_deleteProfileBtn);

    profilesLayout->addLayout(profileBtnRow);
    cardsLayout->addWidget(profilesCard);
    cardsLayout->addStretch(1);

    contentOuter->addWidget(columnHost, 1);
    contentOuter->addStretch(0);

    scrollArea->setWidget(content);
    root->addWidget(scrollArea, 1);
}

void SettingsView::refreshConnectionSummary() {
    QString url;
    bool wsOnline = false;
    int latency = -1;

    if (m_state) {
        url = m_state->serverUrl();
        wsOnline = m_state->wsConnected();
        latency = m_state->wsLatencyMs();
    }
    if (url.isEmpty() && m_api) {
        url = m_api->baseUrl().toString();
    }

    m_connUrlLabel->setText(url.isEmpty() ? tr("未连接") : url);
    if (m_connUserLabel->text().isEmpty()) {
        m_connUserLabel->setText(tr("-"));
    }
    if (wsOnline) {
        m_connWsLabel->setText(latency >= 0 ? tr("在线 (%1 ms)").arg(latency) : tr("在线"));
    } else {
        m_connWsLabel->setText(tr("离线"));
    }

    QSettings settings(QSettings::defaultFormat(), QSettings::UserScope,
                       QString::fromLatin1(kSettingsOrg), QString::fromLatin1(kSettingsApp));
    const QByteArray raw = settings.value(QString::fromLatin1(kProfilesKey)).toByteArray();
    int profileCount = 0;
    if (!raw.isEmpty()) {
        const QJsonDocument doc = QJsonDocument::fromJson(raw);
        if (doc.isArray()) {
            profileCount = doc.array().size();
        }
    }
    m_savedProfilesLabel->setText(tr("%1 个远程连接配置").arg(profileCount));
    const QString savedLocalDataDir =
        settings.value(QStringLiteral("LocalServer/dataDir")).toString().trimmed();
    m_localDataDirEdit->setText(
        savedLocalDataDir.isEmpty() ? net::ServerLauncher::defaultDataDir() : savedLocalDataDir);
}

void SettingsView::resetForServerSwitch() {
    ++m_refreshGeneration;
    clearErrorBanner();
    if (m_statusLabel) {
        m_statusLabel->clear();
        m_statusLabel->hide();
    }
    if (m_connUserLabel) m_connUserLabel->setText(tr("-"));
    if (m_serverAddrEdit) m_serverAddrEdit->clear();
    if (m_tlsBadgeLabel) m_tlsBadgeLabel->setText(tr("未知"));
    if (m_logLevelCombo) m_logLevelCombo->setCurrentText(QStringLiteral("info"));
    if (m_tcpEnabledCheck) m_tcpEnabledCheck->setChecked(false);
    if (m_tcpAddrEdit) m_tcpAddrEdit->clear();
    if (m_offlineThresholdSpin) m_offlineThresholdSpin->setValue(60);
    if (m_sessionMaxAgeSpin) m_sessionMaxAgeSpin->setValue(24);
    if (m_cleanupRetentionSpin) m_cleanupRetentionSpin->setValue(30);
    if (m_agentIntervalSpin) m_agentIntervalSpin->setValue(5);
    if (m_agentJitterSpin) m_agentJitterSpin->setValue(10);
    if (m_agentSkipTlsCheck) m_agentSkipTlsCheck->setChecked(false);
    if (m_agentUaEdit) m_agentUaEdit->clear();
    if (m_aiEnabledCheck) m_aiEnabledCheck->setChecked(false);
    if (m_aiProviderCombo) m_aiProviderCombo->setCurrentIndex(0);
    if (m_aiModelEdit) m_aiModelEdit->clear();
    if (m_aiEndpointEdit) m_aiEndpointEdit->clear();
    if (m_aiApiKeyEdit) {
        m_aiApiKeyEdit->clear();
        m_aiApiKeyEdit->setPlaceholderText(tr("输入新 API Key (留空保持不变)"));
    }
    if (m_aiAllowExecuteCheck) m_aiAllowExecuteCheck->setChecked(false);
    if (m_aiSystemPromptEdit) m_aiSystemPromptEdit->clear();
    if (m_aiNotesEdit) m_aiNotesEdit->clear();
    if (m_aiAutoSummarizeCheck) m_aiAutoSummarizeCheck->setChecked(false);
    if (m_aiAutoTriageCheck) m_aiAutoTriageCheck->setChecked(false);
    if (m_aiAutoCooldownSpin) m_aiAutoCooldownSpin->setValue(300);
    if (m_aiAutoDailyLimitSpin) m_aiAutoDailyLimitSpin->setValue(100);
    m_aiProfiles.clear();
    rebuildAiProfilesTable();
    if (m_saveServerBtn) m_saveServerBtn->setEnabled(true);
    if (m_saveAgentBtn) m_saveAgentBtn->setEnabled(true);
    if (m_saveAiBtn) m_saveAiBtn->setEnabled(true);
    if (m_reloadConfigBtn) m_reloadConfigBtn->setEnabled(true);
    refreshConnectionSummary();
}

void SettingsView::refreshSettings() {
    refreshConnectionSummary();
    if (!m_api) {
        return;
    }

    const uint64_t gen = ++m_refreshGeneration;
    QPointer<SettingsView> self(this);
    m_api->get(QStringLiteral("/settings"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || gen != self->m_refreshGeneration) return;
                   if (!err.isEmpty() || status < 200 || status >= 300) {
                       self->showErrorBanner(tr("加载系统设置失败: %1")
                                                 .arg(extractSettingsError(body, status, err)));
                       return;
                   }
                   self->clearErrorBanner();
                   const QJsonObject obj = unwrapSettingsObject(body);
                   const QString currentUser = obj.value(QStringLiteral("current_username")).toString();
                   if (!currentUser.isEmpty()) {
                       self->m_connUserLabel->setText(currentUser);
                   }
                   self->m_serverAddrEdit->setText(obj.value(QStringLiteral("server_address")).toString());
                   const bool tlsEnabled = obj.value(QStringLiteral("tls_enabled")).toBool();
                   self->m_tlsBadgeLabel->setText(tlsEnabled ? tr("已启用") : tr("未启用"));

                   const QString logLevel = obj.value(QStringLiteral("log_level")).toString();
                   if (!logLevel.isEmpty()) {
                       self->m_logLevelCombo->setCurrentText(logLevel);
                   }
                   self->m_tcpEnabledCheck->setChecked(obj.value(QStringLiteral("tcp_enabled")).toBool());
                   self->m_tcpAddrEdit->setText(obj.value(QStringLiteral("tcp_addr")).toString());
                   if (obj.contains(QStringLiteral("offline_threshold"))) {
                       self->m_offlineThresholdSpin->setValue(obj.value(QStringLiteral("offline_threshold")).toInt(60));
                   }
                   if (obj.contains(QStringLiteral("session_max_age"))) {
                       self->m_sessionMaxAgeSpin->setValue(obj.value(QStringLiteral("session_max_age")).toInt(24));
                   }
                   if (obj.contains(QStringLiteral("cleanup_retention"))) {
                       self->m_cleanupRetentionSpin->setValue(obj.value(QStringLiteral("cleanup_retention")).toInt(30));
                   }

                   if (obj.contains(QStringLiteral("default_interval"))) {
                       self->m_agentIntervalSpin->setValue(obj.value(QStringLiteral("default_interval")).toInt(5));
                   }
                   if (obj.contains(QStringLiteral("default_jitter"))) {
                       self->m_agentJitterSpin->setValue(obj.value(QStringLiteral("default_jitter")).toInt(10));
                   }
                   self->m_agentSkipTlsCheck->setChecked(obj.value(QStringLiteral("default_skip_tls")).toBool());
                   self->m_agentUaEdit->setText(obj.value(QStringLiteral("default_ua")).toString());
               });

    m_api->get(QStringLiteral("/ai"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || gen != self->m_refreshGeneration || !err.isEmpty() || status < 200 || status >= 300) return;
                   const QJsonObject root = unwrapSettingsObject(body);
                   QJsonObject cfg = root.value(QStringLiteral("ai_config")).toObject();
                   if (cfg.isEmpty()) {
                       cfg = root.value(QStringLiteral("AIConfig")).toObject();
                   }
                   if (cfg.isEmpty()) {
                       return;
                   }
                   self->m_aiEnabledCheck->setChecked(cfg.value(QStringLiteral("enabled")).toBool());
                   const QString prov = cfg.value(QStringLiteral("provider")).toString();
                   if (!prov.isEmpty()) {
                       self->m_aiProviderCombo->setCurrentText(prov);
                   }
                   self->m_aiModelEdit->setText(cfg.value(QStringLiteral("model")).toString());
                   self->m_aiEndpointEdit->setText(cfg.value(QStringLiteral("endpoint")).toString());
                   self->m_aiAllowExecuteCheck->setChecked(cfg.value(QStringLiteral("allow_execute")).toBool());
                   if (self->m_aiSystemPromptEdit) {
                       self->m_aiSystemPromptEdit->setPlainText(cfg.value(QStringLiteral("system_prompt")).toString());
                   }
                   if (self->m_aiNotesEdit) {
                       self->m_aiNotesEdit->setPlainText(cfg.value(QStringLiteral("engagement_notes")).toString());
                   }
                   if (self->m_aiAutoSummarizeCheck) {
                       self->m_aiAutoSummarizeCheck->setChecked(cfg.value(QStringLiteral("auto_summarize_on_connect")).toBool());
                   }
                   if (self->m_aiAutoTriageCheck) {
                       self->m_aiAutoTriageCheck->setChecked(cfg.value(QStringLiteral("auto_triage_alerts")).toBool());
                   }
                   if (self->m_aiAutoCooldownSpin && cfg.contains(QStringLiteral("auto_run_cooldown_seconds"))) {
                       self->m_aiAutoCooldownSpin->setValue(cfg.value(QStringLiteral("auto_run_cooldown_seconds")).toInt(300));
                   }
                   if (self->m_aiAutoDailyLimitSpin && cfg.contains(QStringLiteral("auto_run_daily_limit"))) {
                       self->m_aiAutoDailyLimitSpin->setValue(cfg.value(QStringLiteral("auto_run_daily_limit")).toInt(100));
                   }
                   const bool hasKey = cfg.value(QStringLiteral("has_api_key")).toBool();
                   self->m_aiApiKeyEdit->setPlaceholderText(
                       hasKey ? tr("已配置 API Key (留空保持不变)") : tr("输入 API Key"));
               });

    refreshAiProfiles();
}

void SettingsView::refreshAiProfiles() {
    if (!m_api) return;
    const uint64_t gen = m_refreshGeneration;
    QPointer<SettingsView> self(this);
    m_api->get(QStringLiteral("/api/ai/profiles"),
               [self, gen](const QByteArray& body, int status, const QString& err) {
                   if (!self || gen != self->m_refreshGeneration) return;
                   if (!err.isEmpty() || status < 200 || status >= 300) {
                       return; // Graceful degradation on 403/404 or older servers.
                   }
                   QJsonParseError pe{};
                   const QJsonDocument doc = QJsonDocument::fromJson(body, &pe);
                   if (pe.error != QJsonParseError::NoError || !doc.isObject()) return;
                   const QJsonValue data = doc.object().value(QStringLiteral("data"));
                   QJsonArray arr;
                   if (data.isArray()) arr = data.toArray();
                   else if (data.isObject()) arr = data.toObject().value(QStringLiteral("profiles")).toArray();

                   self->m_aiProfiles.clear();
                   for (const QJsonValue& v : arr) {
                       if (!v.isObject()) continue;
                       const QJsonObject o = v.toObject();
                       AiProfileRow row;
                       row.id = jsonValueId(o.value(QStringLiteral("id")));
                       if (row.id.isEmpty()) continue;
                       row.name = o.value(QStringLiteral("name")).toString();
                       row.provider = o.value(QStringLiteral("provider")).toString();
                       row.model = o.value(QStringLiteral("model")).toString();
                       row.endpoint = o.value(QStringLiteral("endpoint")).toString();
                       row.supportsReasoning = o.value(QStringLiteral("supports_reasoning")).toBool();
                       row.supportsTools = o.value(QStringLiteral("supports_tools")).toBool(true);
                       row.enabled = o.value(QStringLiteral("enabled")).toBool(true);
                       row.isDefault = o.value(QStringLiteral("is_default")).toBool();
                       row.lastHealthStatus = o.value(QStringLiteral("last_health_status")).toString();
                       row.lastHealthError = o.value(QStringLiteral("last_health_error")).toString();
                       row.lastHealthLatencyMs = o.value(QStringLiteral("last_health_latency")).toInteger(0);
                       self->m_aiProfiles.append(row);
                   }
                   self->rebuildAiProfilesTable();
               });
}

void SettingsView::rebuildAiProfilesTable() {
    if (!m_aiProfilesTable) return;
    m_aiProfilesTable->setRowCount(m_aiProfiles.size());
    for (int i = 0; i < m_aiProfiles.size(); ++i) {
        const AiProfileRow& p = m_aiProfiles.at(i);
        QStringList caps;
        if (p.supportsTools) caps.append(QStringLiteral("Tools"));
        if (p.supportsReasoning) caps.append(QStringLiteral("Reasoning"));
        if (!p.enabled) caps.append(tr("已禁用"));

        QString health = p.lastHealthStatus.isEmpty() ? tr("未检测") : p.lastHealthStatus;
        if (p.lastHealthLatencyMs > 0) {
            health += QStringLiteral(" · %1 ms").arg(p.lastHealthLatencyMs);
        }
        if (!p.lastHealthError.isEmpty() && p.lastHealthStatus == QLatin1String("unhealthy")) {
            health += QStringLiteral(" (%1)").arg(p.lastHealthError.left(48));
        }

        auto* nameItem = new QTableWidgetItem(p.name);
        nameItem->setData(Qt::UserRole, p.id);
        m_aiProfilesTable->setItem(i, 0, nameItem);
        m_aiProfilesTable->setItem(i, 1, new QTableWidgetItem(p.provider));
        m_aiProfilesTable->setItem(i, 2, new QTableWidgetItem(p.model));
        m_aiProfilesTable->setItem(i, 3, new QTableWidgetItem(caps.join(QStringLiteral(" / "))));
        m_aiProfilesTable->setItem(i, 4, new QTableWidgetItem(health));
        m_aiProfilesTable->setItem(i, 5, new QTableWidgetItem(p.isDefault ? tr("默认") : QStringLiteral("-")));
    }
}

QString SettingsView::selectedProfileId() const {
    if (!m_aiProfilesTable) return {};
    const int row = m_aiProfilesTable->currentRow();
    if (row < 0 || row >= m_aiProfilesTable->rowCount()) return {};
    auto* item = m_aiProfilesTable->item(row, 0);
    return item ? item->data(Qt::UserRole).toString() : QString();
}

const SettingsView::AiProfileRow* SettingsView::findProfileById(const QString& profileId) const {
    for (const auto& p : m_aiProfiles) {
        if (p.id == profileId) return &p;
    }
    return nullptr;
}

void SettingsView::openNewProfileDialog() {
    AiProfileEditorDialog dlg(this);
    if (dlg.exec() == QDialog::Accepted) {
        createAiProfile(dlg.toPayload());
    }
}

void SettingsView::openEditProfileDialog() {
    const QString id = selectedProfileId();
    const AiProfileRow* row = findProfileById(id);
    if (!row) return;
    AiProfileEditorDialog dlg(this);
    dlg.setInitialValues(row->name, row->provider, row->model, row->endpoint,
                         row->supportsReasoning, row->supportsTools, row->enabled, row->isDefault);
    if (dlg.exec() == QDialog::Accepted) {
        updateAiProfile(id, dlg.toPayload());
    }
}

void SettingsView::createAiProfile(const QJsonObject& payload) {
    if (!m_api) return;
    const uint64_t gen = m_refreshGeneration;
    QPointer<SettingsView> self(this);
    m_api->postJson(QStringLiteral("/api/ai/profiles"), payload,
                    [self, gen](const QByteArray& body, int status, const QString& err) {
                        if (!self || gen != self->m_refreshGeneration) return;
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("创建 AI Profile 失败: %1")
                                                      .arg(extractSettingsError(body, status, err)));
                            return;
                        }
                        self->clearErrorBanner();
                        self->showStatusFeedback(tr("AI Profile 已创建"));
                        self->refreshAiProfiles();
                    });
}

void SettingsView::updateAiProfile(const QString& profileId, const QJsonObject& payload) {
    if (!m_api || profileId.isEmpty()) return;
    const uint64_t gen = m_refreshGeneration;
    const QString encoded = QString::fromLatin1(QUrl::toPercentEncoding(profileId));
    QPointer<SettingsView> self(this);
    m_api->putJson(QStringLiteral("/api/ai/profiles/%1").arg(encoded), payload,
                   [self, gen](const QByteArray& body, int status, const QString& err) {
                       if (!self || gen != self->m_refreshGeneration) return;
                       if (!err.isEmpty() || status < 200 || status >= 300) {
                           self->showErrorBanner(tr("更新 AI Profile 失败: %1")
                                                     .arg(extractSettingsError(body, status, err)));
                           return;
                       }
                       self->clearErrorBanner();
                       self->showStatusFeedback(tr("AI Profile 已更新"));
                       self->refreshAiProfiles();
                   });
}

void SettingsView::setDefaultAiProfile(const QString& profileId) {
    const AiProfileRow* row = findProfileById(profileId);
    if (!row) return;
    QJsonObject payload{
        {QStringLiteral("name"), row->name},
        {QStringLiteral("provider"), row->provider},
        {QStringLiteral("model"), row->model},
        {QStringLiteral("endpoint"), row->endpoint},
        {QStringLiteral("supports_reasoning"), row->supportsReasoning},
        {QStringLiteral("supports_tools"), row->supportsTools},
        {QStringLiteral("enabled"), row->enabled},
        {QStringLiteral("is_default"), true},
    };
    updateAiProfile(profileId, payload);
}

void SettingsView::testAiProfile(const QString& profileId) {
    if (!m_api || profileId.isEmpty()) return;
    const uint64_t gen = m_refreshGeneration;
    const QString encoded = QString::fromLatin1(QUrl::toPercentEncoding(profileId));
    QPointer<SettingsView> self(this);
    m_api->postJson(QStringLiteral("/api/ai/profiles/%1/test").arg(encoded), QJsonObject{},
                    [self, profileId, gen](const QByteArray& body, int status, const QString& err) {
                        if (!self || gen != self->m_refreshGeneration) return;
                        const QJsonObject data = unwrapSettingsObject(body);
                        const QString healthStatus = data.value(QStringLiteral("status")).toString(
                            (err.isEmpty() && status >= 200 && status < 300)
                                ? QStringLiteral("healthy")
                                : QStringLiteral("unhealthy"));
                        const qint64 latency = data.value(QStringLiteral("latency_ms")).toInteger(0);
                        const QString healthErr = data.value(QStringLiteral("error")).toString(
                            extractSettingsError(body, status, err));

                        for (auto& p : self->m_aiProfiles) {
                            if (p.id == profileId) {
                                p.lastHealthStatus = healthStatus;
                                p.lastHealthLatencyMs = latency;
                                p.lastHealthError = (healthStatus == QLatin1String("healthy")) ? QString() : healthErr;
                                break;
                            }
                        }
                        self->rebuildAiProfilesTable();
                        if (healthStatus == QLatin1String("healthy")) {
                            self->clearErrorBanner();
                            self->showStatusFeedback(tr("Profile 连通性测试通过 (%1 ms)").arg(latency));
                        } else {
                            self->showErrorBanner(tr("Profile 连通性测试失败: %1").arg(healthErr));
                        }
                    });
}

void SettingsView::deleteAiProfile(const QString& profileId) {
    if (!m_api || profileId.isEmpty()) return;
    const uint64_t gen = m_refreshGeneration;
    const QString encoded = QString::fromLatin1(QUrl::toPercentEncoding(profileId));
    QPointer<SettingsView> self(this);
    m_api->deleteReq(QStringLiteral("/api/ai/profiles/%1").arg(encoded),
                     [self, profileId, gen](const QByteArray& body, int status, const QString& err) {
                         if (!self || gen != self->m_refreshGeneration) return;
                         if (!err.isEmpty() || status < 200 || status >= 300) {
                             self->showErrorBanner(tr("删除 AI Profile 失败: %1")
                                                       .arg(extractSettingsError(body, status, err)));
                             return;
                         }
                         self->clearErrorBanner();
                         for (int i = self->m_aiProfiles.size() - 1; i >= 0; --i) {
                             if (self->m_aiProfiles.at(i).id == profileId) {
                                 self->m_aiProfiles.removeAt(i);
                             }
                         }
                         self->rebuildAiProfilesTable();
                         self->showStatusFeedback(tr("AI Profile 已删除"));
                     });
}

void SettingsView::saveServerConfig() {
    if (!m_api || (m_saveServerBtn && !m_saveServerBtn->isEnabled())) return;
    const QJsonObject payload{
        {QStringLiteral("log_level"), m_logLevelCombo->currentText()},
        {QStringLiteral("tcp_enabled"), m_tcpEnabledCheck->isChecked()},
        {QStringLiteral("tcp_addr"), m_tcpAddrEdit->text().trimmed()},
        {QStringLiteral("offline_threshold"), m_offlineThresholdSpin->value()},
        {QStringLiteral("session_max_age"), m_sessionMaxAgeSpin->value()},
        {QStringLiteral("cleanup_retention"), m_cleanupRetentionSpin->value()},
    };

    if (m_saveServerBtn) m_saveServerBtn->setEnabled(false);
    const uint64_t gen = m_refreshGeneration;
    QPointer<SettingsView> self(this);
    m_api->postJson(QStringLiteral("/settings/server"),
                    payload,
                    [self, gen](const QByteArray& body, int status, const QString& err) {
                        if (!self || gen != self->m_refreshGeneration) return;
                        if (self->m_saveServerBtn) self->m_saveServerBtn->setEnabled(true);
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("保存服务器设置失败: %1")
                                                      .arg(extractSettingsError(body, status, err)));
                            return;
                        }
                        self->clearErrorBanner();
                        self->showStatusFeedback(tr("服务器设置已保存"));
                    });
}

void SettingsView::saveAgentConfig() {
    if (!m_api || (m_saveAgentBtn && !m_saveAgentBtn->isEnabled())) return;
    const QJsonObject payload{
        {QStringLiteral("interval"), m_agentIntervalSpin->value()},
        {QStringLiteral("jitter"), m_agentJitterSpin->value()},
        {QStringLiteral("skip_tls"), m_agentSkipTlsCheck->isChecked()},
        {QStringLiteral("user_agent"), m_agentUaEdit->text().trimmed()},
    };

    if (m_saveAgentBtn) m_saveAgentBtn->setEnabled(false);
    const uint64_t gen = m_refreshGeneration;
    QPointer<SettingsView> self(this);
    m_api->postJson(QStringLiteral("/settings/agent"),
                    payload,
                    [self, gen](const QByteArray& body, int status, const QString& err) {
                        if (!self || gen != self->m_refreshGeneration) return;
                        if (self->m_saveAgentBtn) self->m_saveAgentBtn->setEnabled(true);
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("保存 Agent 设置失败: %1")
                                                      .arg(extractSettingsError(body, status, err)));
                            return;
                        }
                        self->clearErrorBanner();
                        self->showStatusFeedback(tr("Agent 默认设置已保存"));
                    });
}

void SettingsView::saveAiConfig() {
    if (!m_api || (m_saveAiBtn && !m_saveAiBtn->isEnabled())) return;
    const QJsonObject payload{
        {QStringLiteral("enabled"), m_aiEnabledCheck->isChecked()},
        {QStringLiteral("provider"), m_aiProviderCombo->currentText()},
        {QStringLiteral("model"), m_aiModelEdit->text().trimmed()},
        {QStringLiteral("endpoint"), m_aiEndpointEdit->text().trimmed()},
        {QStringLiteral("api_key"), m_aiApiKeyEdit->text().trimmed()},
        {QStringLiteral("system_prompt"), m_aiSystemPromptEdit ? m_aiSystemPromptEdit->toPlainText() : QString()},
        {QStringLiteral("engagement_notes"), m_aiNotesEdit ? m_aiNotesEdit->toPlainText() : QString()},
        {QStringLiteral("allow_execute"), m_aiAllowExecuteCheck->isChecked()},
        {QStringLiteral("auto_summarize_on_connect"), m_aiAutoSummarizeCheck && m_aiAutoSummarizeCheck->isChecked()},
        {QStringLiteral("auto_triage_alerts"), m_aiAutoTriageCheck && m_aiAutoTriageCheck->isChecked()},
        {QStringLiteral("auto_run_cooldown_seconds"), m_aiAutoCooldownSpin ? m_aiAutoCooldownSpin->value() : 300},
        {QStringLiteral("auto_run_daily_limit"), m_aiAutoDailyLimitSpin ? m_aiAutoDailyLimitSpin->value() : 100},
    };

    const bool submittedApiKey = !m_aiApiKeyEdit->text().trimmed().isEmpty();
    if (m_saveAiBtn) m_saveAiBtn->setEnabled(false);
    const uint64_t gen = m_refreshGeneration;
    QPointer<SettingsView> self(this);
    m_api->postJson(QStringLiteral("/ai/config"),
                    payload,
                    [self, gen, submittedApiKey](const QByteArray& body, int status, const QString& err) {
                        if (!self || gen != self->m_refreshGeneration) return;
                        if (self->m_saveAiBtn) self->m_saveAiBtn->setEnabled(true);
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("保存 AI 配置失败: %1")
                                                      .arg(extractSettingsError(body, status, err)));
                            return;
                        }
                        self->clearErrorBanner();
                        self->m_aiApiKeyEdit->clear();
                        if (submittedApiKey) {
                            self->m_aiApiKeyEdit->setPlaceholderText(tr("已配置 API Key (留空保持不变)"));
                        }
                        self->showStatusFeedback(tr("AI 配置已保存"));
                    });
}

void SettingsView::reloadServerConfig() {
    if (!m_api || (m_reloadConfigBtn && !m_reloadConfigBtn->isEnabled())) return;
    if (m_reloadConfigBtn) m_reloadConfigBtn->setEnabled(false);
    const uint64_t gen = m_refreshGeneration;
    QPointer<SettingsView> self(this);
    m_api->postJson(QStringLiteral("/config/reload"),
                    QJsonObject{},
                    [self, gen](const QByteArray& body, int status, const QString& err) {
                        if (!self || gen != self->m_refreshGeneration) return;
                        if (self->m_reloadConfigBtn) self->m_reloadConfigBtn->setEnabled(true);
                        if (!err.isEmpty() || status < 200 || status >= 300) {
                            self->showErrorBanner(tr("重载配置失败: %1")
                                                      .arg(extractSettingsError(body, status, err)));
                            return;
                        }
                        self->clearErrorBanner();
                        self->showStatusFeedback(tr("Teamserver 配置已热重载"));
                        self->refreshSettings();
                    });
}

void SettingsView::showErrorBanner(const QString& message) {
    if (!m_errorBanner || !m_errorLabel) return;
    m_errorLabel->setText(message);
    m_errorBanner->show();
}

void SettingsView::clearErrorBanner() {
    if (m_errorBanner) m_errorBanner->hide();
}

void SettingsView::showStatusFeedback(const QString& message) {
    if (!m_statusLabel) return;
    m_statusLabel->setText(message);
    m_statusLabel->show();
}

QString jsonValueId(const QJsonValue& v) {
    if (v.isString()) return v.toString();
    if (v.isDouble()) return QString::number(v.toInteger());
    return {};
}

class AiProfileEditorDialog : public QDialog {
public:
    explicit AiProfileEditorDialog(QWidget* parent = nullptr) : QDialog(parent) {
        setWindowTitle(tr("AI 模型 Profile"));
        setMinimumWidth(460);
        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(16, 16, 16, 16);
        root->setSpacing(12);

        auto* form = new QFormLayout();
        m_nameEdit = new QLineEdit(this);
        m_nameEdit->setPlaceholderText(tr("例如：DeepSeek Reasoner"));
        form->addRow(tr("Profile 名称:"), m_nameEdit);

        m_providerCombo = new QComboBox(this);
        m_providerCombo->addItems({
            QStringLiteral("deepseek"),
            QStringLiteral("openai"),
            QStringLiteral("anthropic"),
            QStringLiteral("qianwen"),
            QStringLiteral("zhipu"),
            QStringLiteral("longcat"),
            QStringLiteral("commandcode"),
            QStringLiteral("ollama"),
            QStringLiteral("custom"),
        });
        form->addRow(tr("提供方:"), m_providerCombo);

        m_modelEdit = new QLineEdit(this);
        m_modelEdit->setFont(theme::Tokens::monoFont());
        m_modelEdit->setPlaceholderText(tr("例如：deepseek-reasoner / gpt-4o"));
        form->addRow(tr("模型名称:"), m_modelEdit);

        m_endpointEdit = new QLineEdit(this);
        m_endpointEdit->setFont(theme::Tokens::monoFont());
        m_endpointEdit->setPlaceholderText(tr("留空使用提供方默认地址"));
        form->addRow(tr("Endpoint:"), m_endpointEdit);

        m_apiKeyEdit = new QLineEdit(this);
        m_apiKeyEdit->setEchoMode(QLineEdit::Password);
        m_apiKeyEdit->setPlaceholderText(tr("新建必填；编辑留空保持原密钥"));
        form->addRow(tr("API Key:"), m_apiKeyEdit);

        m_reasoningCheck = new QCheckBox(tr("支持推理链 (Reasoning)"), this);
        form->addRow(tr("推理能力:"), m_reasoningCheck);

        m_toolsCheck = new QCheckBox(tr("支持工具调用 (Tools)"), this);
        m_toolsCheck->setChecked(true);
        form->addRow(tr("工具调用:"), m_toolsCheck);

        m_enabledCheck = new QCheckBox(tr("启用此 Profile"), this);
        m_enabledCheck->setChecked(true);
        form->addRow(tr("状态:"), m_enabledCheck);

        m_defaultCheck = new QCheckBox(tr("设为默认 Profile"), this);
        form->addRow(tr("默认:"), m_defaultCheck);

        root->addLayout(form);

        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
        connect(buttons, &QDialogButtonBox::accepted, this, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        root->addWidget(buttons);
    }

    void setInitialValues(const QString& name,
                          const QString& provider,
                          const QString& model,
                          const QString& endpoint,
                          bool reasoning,
                          bool tools,
                          bool enabled,
                          bool isDefault) {
        m_nameEdit->setText(name);
        if (!provider.isEmpty()) m_providerCombo->setCurrentText(provider);
        m_modelEdit->setText(model);
        m_endpointEdit->setText(endpoint);
        m_reasoningCheck->setChecked(reasoning);
        m_toolsCheck->setChecked(tools);
        m_enabledCheck->setChecked(enabled);
        m_defaultCheck->setChecked(isDefault);
    }

    QJsonObject toPayload() const {
        QJsonObject obj{
            {QStringLiteral("name"), m_nameEdit->text().trimmed()},
            {QStringLiteral("provider"), m_providerCombo->currentText().trimmed()},
            {QStringLiteral("model"), m_modelEdit->text().trimmed()},
            {QStringLiteral("endpoint"), m_endpointEdit->text().trimmed()},
            {QStringLiteral("supports_reasoning"), m_reasoningCheck->isChecked()},
            {QStringLiteral("supports_tools"), m_toolsCheck->isChecked()},
            {QStringLiteral("enabled"), m_enabledCheck->isChecked()},
            {QStringLiteral("is_default"), m_defaultCheck->isChecked()},
        };
        const QString key = m_apiKeyEdit->text().trimmed();
        if (!key.isEmpty()) {
            obj.insert(QStringLiteral("api_key"), key);
        }
        return obj;
    }

private:
    QLineEdit* m_nameEdit = nullptr;
    QComboBox* m_providerCombo = nullptr;
    QLineEdit* m_modelEdit = nullptr;
    QLineEdit* m_endpointEdit = nullptr;
    QLineEdit* m_apiKeyEdit = nullptr;
    QCheckBox* m_reasoningCheck = nullptr;
    QCheckBox* m_toolsCheck = nullptr;
    QCheckBox* m_enabledCheck = nullptr;
    QCheckBox* m_defaultCheck = nullptr;
};

} // namespace zshell::ui
