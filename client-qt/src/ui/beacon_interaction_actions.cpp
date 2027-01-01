#include "ui/beacon_interaction_actions.h"

#include "net/transport_iface.h"
#include "ui/theme/svg_icon_provider.h"
#include "ui/theme/theme_tokens.h"

#include <QAction>
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSpinBox>
#include <QUrl>
#include <QVBoxLayout>

namespace zshell::ui {
namespace {

struct PostSpec {
    QString path;
    QJsonObject payload;
    QString label;
};

QString formatHttpError(int status, const QString& err) {
    if (!err.isEmpty()) {
        return err;
    }
    return QObject::tr("HTTP %1").arg(status);
}

QWidget* addDialogButtons(QDialog& dlg, const QString& okText) {
    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dlg);
    buttons->button(QDialogButtonBox::Ok)->setText(okText);
    buttons->button(QDialogButtonBox::Cancel)->setText(QObject::tr("取消"));
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    if (auto* layout = qobject_cast<QFormLayout*>(dlg.layout())) {
        layout->addRow(buttons);
    } else if (auto* vlayout = qobject_cast<QVBoxLayout*>(dlg.layout())) {
        vlayout->addWidget(buttons);
    }
    return buttons;
}

// Mirrors p2SessionIDOK on the server: "<prefix><body>", total <= maxLen,
// body restricted to [A-Za-z0-9_-].
bool sessionIdOk(const QString& id, const QString& prefix, int maxLen) {
    if (!id.startsWith(prefix) || id.size() <= prefix.size() || id.size() > maxLen) {
        return false;
    }
    for (qsizetype i = prefix.size(); i < id.size(); ++i) {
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

bool browserProxyOk(const QString& proxy) {
    if (proxy.isEmpty()) {
        return true;
    }
    if (proxy.toUtf8().size() > 512) {
        return false;
    }
    const QString forbidden = QStringLiteral(" \t\r\n\x00\"'`|");
    for (const QChar& r : proxy) {
        if (forbidden.contains(r)) {
            return false;
        }
    }
    QString hostPort = proxy;
    const qsizetype scheme = proxy.indexOf(QStringLiteral("://"));
    if (scheme >= 0) {
        hostPort = proxy.mid(scheme + 3);
    }
    if (hostPort.contains(QLatin1Char('/'))) {
        return false;
    }
    const qsizetype colon = hostPort.lastIndexOf(QLatin1Char(':'));
    if (colon <= 0 || colon + 1 >= hostPort.size() || hostPort.count(QLatin1Char(':')) != 1) {
        return false;
    }
    bool portOk = false;
    const int port = hostPort.mid(colon + 1).toInt(&portOk);
    return portOk && port >= 1 && port <= 65535;
}

QString encodedAgentPath(const QString& beaconId, const QString& suffix) {
    const QString encodedId = QString::fromLatin1(QUrl::toPercentEncoding(beaconId));
    return QStringLiteral("/agents/%1%2").arg(encodedId, suffix);
}

void postSelected(QWidget* dialogParent,
                  net::TransportIface* api,
                  const core::Beacon& beacon,
                  const PostSpec& spec,
                  const InteractionNotice& onSuccess,
                  const InteractionNotice& onError) {
    if (!api || beacon.id.isEmpty()) {
        return;
    }
    QPointer<QObject> apiGuard(api);
    const bool hasParent = (dialogParent != nullptr);
    QPointer<QWidget> parentGuard(dialogParent);
    const QString label = spec.label;
    api->postJson(encodedAgentPath(beacon.id, spec.path),
                  spec.payload,
                  [apiGuard, hasParent, parentGuard, label, onSuccess, onError](const QByteArray& body, int status, const QString& err) {
                      if (!apiGuard || (hasParent && !parentGuard)) {
                          return;
                      }
                      if (!err.isEmpty() || status < 200 || status >= 300) {
                          if (onError) {
                              onError(QObject::tr("%1 失败: %2").arg(label, formatHttpError(status, err)));
                          }
                          return;
                      }
                      qint64 taskId = -1;
                      const QJsonDocument doc = QJsonDocument::fromJson(body);
                      if (doc.isObject()) {
                          QJsonObject root = doc.object();
                          if (root.value(QStringLiteral("data")).isObject()) {
                              root = root.value(QStringLiteral("data")).toObject();
                          }
                          if (root.value(QStringLiteral("task_id")).isDouble()) {
                              taskId = root.value(QStringLiteral("task_id")).toInteger(-1);
                          }
                      }
                      if (onSuccess) {
                          onSuccess(taskId >= 0 ? QObject::tr("已下发 %1 (task #%2)").arg(label).arg(taskId)
                                                : QObject::tr("已下发 %1").arg(label));
                      }
                  });
}

// ── small input dialogs ───────────────────────────────────────────────────

struct ChatSendInput {
    QString session;
    QString text;
};

bool promptChatOpen(QWidget* parent, const core::Beacon& beacon, bool* lockOut) {
    QDialog dlg(parent);
    dlg.setWindowTitle(QObject::tr("远程交谈 · %1").arg(beacon.hostname.isEmpty() ? beacon.id : beacon.hostname));
    dlg.setMinimumWidth(360);
    auto* form = new QFormLayout(&dlg);
    form->setSpacing(10);
    auto* lock = new QCheckBox(QObject::tr("全屏置顶弹窗 (lock=true)"), &dlg);
    lock->setObjectName(QStringLiteral("interactionChatLockCheck"));
    form->addRow(QObject::tr("模式"), lock);
    addDialogButtons(dlg, QObject::tr("打开交谈窗口"));
    if (dlg.exec() != QDialog::Accepted) {
        return false;
    }
    *lockOut = lock->isChecked();
    return true;
}

bool promptChatSend(QWidget* parent, const core::Beacon& beacon, ChatSendInput* out) {
    QDialog dlg(parent);
    dlg.setWindowTitle(QObject::tr("发送交谈消息 · %1").arg(beacon.hostname.isEmpty() ? beacon.id : beacon.hostname));
    dlg.setMinimumWidth(420);
    auto* form = new QFormLayout(&dlg);
    form->setSpacing(10);
    auto* session = new QLineEdit(&dlg);
    session->setObjectName(QStringLiteral("interactionChatSessionEdit"));
    session->setPlaceholderText(QStringLiteral("chat-0123456789abcdef"));
    form->addRow(QObject::tr("会话"), session);
    auto* text = new QLineEdit(&dlg);
    text->setObjectName(QStringLiteral("interactionChatTextEdit"));
    text->setPlaceholderText(QObject::tr("发给对方的消息（最多 1024 字节）"));
    form->addRow(QObject::tr("消息"), text);
    addDialogButtons(dlg, QObject::tr("发送"));
    if (dlg.exec() != QDialog::Accepted) {
        return false;
    }
    out->session = session->text().trimmed();
    out->text = text->text();
    return true;
}

bool promptChatClose(QWidget* parent, const core::Beacon& beacon, QString* sessionOut) {
    QDialog dlg(parent);
    dlg.setWindowTitle(QObject::tr("关闭交谈窗口 · %1").arg(beacon.hostname.isEmpty() ? beacon.id : beacon.hostname));
    dlg.setMinimumWidth(420);
    auto* form = new QFormLayout(&dlg);
    form->setSpacing(10);
    auto* session = new QLineEdit(&dlg);
    session->setObjectName(QStringLiteral("interactionChatSessionEdit"));
    session->setPlaceholderText(QStringLiteral("chat-0123456789abcdef"));
    form->addRow(QObject::tr("会话"), session);
    addDialogButtons(dlg, QObject::tr("关闭并取回记录"));
    if (dlg.exec() != QDialog::Accepted) {
        return false;
    }
    *sessionOut = session->text().trimmed();
    return true;
}

bool promptRecordStart(QWidget* parent, const core::Beacon& beacon, QJsonObject* payloadOut) {
    QDialog dlg(parent);
    dlg.setWindowTitle(QObject::tr("屏幕录制 · %1").arg(beacon.hostname.isEmpty() ? beacon.id : beacon.hostname));
    dlg.setMinimumWidth(360);
    auto* form = new QFormLayout(&dlg);
    form->setSpacing(10);
    auto* display = new QSpinBox(&dlg);
    display->setObjectName(QStringLiteral("interactionRecordDisplaySpin"));
    display->setRange(0, 8);
    display->setValue(0);
    display->setToolTip(QObject::tr("0 = 整个虚拟桌面"));
    form->addRow(QObject::tr("显示器"), display);
    auto* fps = new QSpinBox(&dlg);
    fps->setObjectName(QStringLiteral("interactionRecordFpsSpin"));
    fps->setRange(1, 30);
    fps->setValue(15);
    form->addRow(QObject::tr("帧率 (fps)"), fps);
    auto* maxSeconds = new QSpinBox(&dlg);
    maxSeconds->setObjectName(QStringLiteral("interactionRecordMaxSecondsSpin"));
    maxSeconds->setRange(1, 3600);
    maxSeconds->setValue(600);
    maxSeconds->setSuffix(QObject::tr(" 秒"));
    form->addRow(QObject::tr("最长时长"), maxSeconds);
    addDialogButtons(dlg, QObject::tr("开始录制"));
    if (dlg.exec() != QDialog::Accepted) {
        return false;
    }
    payloadOut->insert(QStringLiteral("op"), QStringLiteral("start"));
    if (display->value() > 0) {
        payloadOut->insert(QStringLiteral("display"), display->value());
    }
    payloadOut->insert(QStringLiteral("fps"), fps->value());
    payloadOut->insert(QStringLiteral("max_seconds"), maxSeconds->value());
    payloadOut->insert(QStringLiteral("format"), QStringLiteral("mp4"));
    return true;
}

bool promptHiddenDesktopStart(QWidget* parent, const core::Beacon& beacon, QJsonObject* payloadOut) {
    QDialog dlg(parent);
    dlg.setWindowTitle(QObject::tr("启动隐藏桌面 · %1").arg(beacon.hostname.isEmpty() ? beacon.id : beacon.hostname));
    dlg.setMinimumWidth(440);
    auto* form = new QFormLayout(&dlg);
    form->setSpacing(10);
    auto* program = new QLineEdit(&dlg);
    program->setObjectName(QStringLiteral("interactionHiddenProgramEdit"));
    program->setPlaceholderText(QObject::tr("可执行文件，留空默认 explorer.exe"));
    form->addRow(QObject::tr("程序"), program);
    auto* args = new QLineEdit(&dlg);
    args->setObjectName(QStringLiteral("interactionHiddenArgsEdit"));
    args->setPlaceholderText(QObject::tr("可选参数（不经 shell）"));
    form->addRow(QObject::tr("参数"), args);
    addDialogButtons(dlg, QObject::tr("启动"));
    if (dlg.exec() != QDialog::Accepted) {
        return false;
    }
    const QString prog = program->text().trimmed();
    if (!hiddenProgramOk(prog)) {
        QMessageBox::warning(parent, QObject::tr("参数无效"),
                             QObject::tr("程序名含非法字符或超过 1024 字节。"));
        return false;
    }
    const QString a = args->text();
    if (a.toUtf8().size() > 4096 || a.contains(QLatin1Char('\n')) || a.contains(QLatin1Char('\r')) ||
        a.contains(QChar(0))) {
        QMessageBox::warning(parent, QObject::tr("参数无效"),
                             QObject::tr("参数含非法控制字符或超过 4096 字节。"));
        return false;
    }
    payloadOut->insert(QStringLiteral("op"), QStringLiteral("start"));
    payloadOut->insert(QStringLiteral("program"), prog);
    payloadOut->insert(QStringLiteral("args"), a);
    return true;
}

bool promptHiddenDesktopStop(QWidget* parent, const core::Beacon& beacon, QJsonObject* payloadOut) {
    QDialog dlg(parent);
    dlg.setWindowTitle(QObject::tr("停止隐藏桌面 · %1").arg(beacon.hostname.isEmpty() ? beacon.id : beacon.hostname));
    dlg.setMinimumWidth(420);
    auto* form = new QFormLayout(&dlg);
    form->setSpacing(10);
    auto* desktopId = new QLineEdit(&dlg);
    desktopId->setObjectName(QStringLiteral("interactionHiddenDesktopIdEdit"));
    desktopId->setPlaceholderText(QObject::tr("留空 = 当前活动的隐藏桌面（或填 hd-N）"));
    form->addRow(QObject::tr("桌面 ID"), desktopId);
    addDialogButtons(dlg, QObject::tr("停止并释放"));
    if (dlg.exec() != QDialog::Accepted) {
        return false;
    }
    const QString id = desktopId->text().trimmed();
    if (!id.isEmpty() && !hiddenDesktopIdOk(id)) {
        QMessageBox::warning(parent, QObject::tr("参数无效"),
                             QObject::tr("桌面 ID 必须形如 hd-1。"));
        return false;
    }
    payloadOut->insert(QStringLiteral("op"), QStringLiteral("stop"));
    if (!id.isEmpty()) {
        payloadOut->insert(QStringLiteral("desktop_id"), id);
    }
    return true;
}

bool promptBrowserStart(QWidget* parent, const core::Beacon& beacon, QJsonObject* payloadOut) {
    QDialog dlg(parent);
    dlg.setWindowTitle(QObject::tr("启动浏览器自动化 · %1").arg(beacon.hostname.isEmpty() ? beacon.id : beacon.hostname));
    dlg.setMinimumWidth(460);
    auto* form = new QFormLayout(&dlg);
    form->setSpacing(10);
    auto* executable = new QLineEdit(&dlg);
    executable->setObjectName(QStringLiteral("interactionBrowserExecutableEdit"));
    executable->setPlaceholderText(QObject::tr("chrome.exe / msedge.exe / 路径，留空自动探测"));
    form->addRow(QObject::tr("浏览器"), executable);
    auto* headless = new QCheckBox(QObject::tr("无头模式 (--headless=new)"), &dlg);
    headless->setObjectName(QStringLiteral("interactionBrowserHeadlessCheck"));
    form->addRow(QObject::tr("显示"), headless);
    auto* proxy = new QLineEdit(&dlg);
    proxy->setObjectName(QStringLiteral("interactionBrowserProxyEdit"));
    proxy->setPlaceholderText(QObject::tr("可选代理 host:port"));
    form->addRow(QObject::tr("代理"), proxy);
    addDialogButtons(dlg, QObject::tr("启动浏览器会话"));
    if (dlg.exec() != QDialog::Accepted) {
        return false;
    }
    const QString exe = executable->text().trimmed();
    if (exe.toUtf8().size() > 1024) {
        QMessageBox::warning(parent, QObject::tr("参数无效"), QObject::tr("浏览器路径过长。"));
        return false;
    }
    const QString forbidden = QStringLiteral("\x00\r\n\"'|&;<>");
    for (const QChar& r : exe) {
        if (forbidden.contains(r)) {
            QMessageBox::warning(parent, QObject::tr("参数无效"),
                                 QObject::tr("浏览器路径含非法字符。"));
            return false;
        }
    }
    const QString px = proxy->text().trimmed();
    if (!browserProxyOk(px)) {
        QMessageBox::warning(parent, QObject::tr("参数无效"),
                             QObject::tr("代理必须是 host:port（端口 1-65535）。"));
        return false;
    }
    payloadOut->insert(QStringLiteral("op"), QStringLiteral("start"));
    payloadOut->insert(QStringLiteral("executable"), exe);
    payloadOut->insert(QStringLiteral("headless"), headless->isChecked());
    if (!px.isEmpty()) {
        payloadOut->insert(QStringLiteral("proxy"), px);
    }
    return true;
}

struct BrowserCmdInput {
    QString session;
    QString method;
    QJsonObject params;
    bool hasParams = false;
};

bool promptBrowserCmd(QWidget* parent, const core::Beacon& beacon, BrowserCmdInput* out) {
    QDialog dlg(parent);
    dlg.setWindowTitle(QObject::tr("执行 CDP 命令 · %1").arg(beacon.hostname.isEmpty() ? beacon.id : beacon.hostname));
    dlg.setMinimumWidth(520);
    auto* form = new QFormLayout(&dlg);
    form->setSpacing(10);
    auto* session = new QLineEdit(&dlg);
    session->setObjectName(QStringLiteral("interactionBrowserSessionEdit"));
    session->setPlaceholderText(QStringLiteral("br-0123456789abcdef"));
    form->addRow(QObject::tr("会话"), session);
    auto* method = new QComboBox(&dlg);
    method->setObjectName(QStringLiteral("interactionBrowserMethodCombo"));
    method->addItems(browserAutomationMethods());
    method->setCurrentText(QStringLiteral("Page.navigate"));
    form->addRow(QObject::tr("CDP 方法"), method);
    auto* params = new QPlainTextEdit(&dlg);
    params->setObjectName(QStringLiteral("interactionBrowserParamsEdit"));
    params->setPlaceholderText(QStringLiteral("{\"url\":\"https://example.com/\"}"));
    params->setFixedHeight(84);
    form->addRow(QObject::tr("参数 (JSON 对象，可留空)"), params);
    addDialogButtons(dlg, QObject::tr("执行"));
    if (dlg.exec() != QDialog::Accepted) {
        return false;
    }
    out->session = session->text().trimmed();
    out->method = method->currentText();
    const QString raw = params->toPlainText().trimmed();
    out->hasParams = false;
    if (!raw.isEmpty()) {
        QJsonParseError perr{};
        const QJsonDocument doc = QJsonDocument::fromJson(raw.toUtf8(), &perr);
        if (perr.error != QJsonParseError::NoError || !doc.isObject()) {
            QMessageBox::warning(parent, QObject::tr("参数无效"),
                                 QObject::tr("params 必须是 JSON 对象：%1").arg(perr.errorString()));
            return false;
        }
        if (doc.toJson(QJsonDocument::Compact).size() > 64 * 1024) {
            QMessageBox::warning(parent, QObject::tr("参数无效"),
                                 QObject::tr("params 超过 64 KiB。"));
            return false;
        }
        out->params = doc.object();
        out->hasParams = true;
    }
    return true;
}

bool promptBrowserStop(QWidget* parent, const core::Beacon& beacon, QString* sessionOut) {
    QDialog dlg(parent);
    dlg.setWindowTitle(QObject::tr("停止浏览器自动化 · %1").arg(beacon.hostname.isEmpty() ? beacon.id : beacon.hostname));
    dlg.setMinimumWidth(420);
    auto* form = new QFormLayout(&dlg);
    form->setSpacing(10);
    auto* session = new QLineEdit(&dlg);
    session->setObjectName(QStringLiteral("interactionBrowserSessionEdit"));
    session->setPlaceholderText(QStringLiteral("br-0123456789abcdef"));
    form->addRow(QObject::tr("会话"), session);
    addDialogButtons(dlg, QObject::tr("停止并清理 Profile"));
    if (dlg.exec() != QDialog::Accepted) {
        return false;
    }
    *sessionOut = session->text().trimmed();
    return true;
}

} // namespace

QStringList browserAutomationMethods() {
    return {
        QStringLiteral("Browser.getVersion"),
        QStringLiteral("Page.enable"),
        QStringLiteral("Page.navigate"),
        QStringLiteral("Page.reload"),
        QStringLiteral("Page.captureScreenshot"),
        QStringLiteral("Page.printToPDF"),
        QStringLiteral("Page.getNavigationHistory"),
        QStringLiteral("Runtime.enable"),
        QStringLiteral("Runtime.evaluate"),
        QStringLiteral("Input.dispatchKeyEvent"),
        QStringLiteral("Input.dispatchMouseEvent"),
        QStringLiteral("Input.insertText"),
        QStringLiteral("Network.enable"),
        QStringLiteral("Network.getCookies"),
        QStringLiteral("Network.getAllCookies"),
        QStringLiteral("Network.clearBrowserCache"),
        QStringLiteral("DOM.getDocument"),
        QStringLiteral("DOM.querySelector"),
        QStringLiteral("DOM.getOuterHTML"),
        QStringLiteral("DOM.getBoxModel"),
        QStringLiteral("Emulation.setDeviceMetricsOverride"),
        QStringLiteral("Emulation.clearDeviceMetricsOverride"),
        QStringLiteral("Target.getTargets"),
        QStringLiteral("Target.activateTarget"),
    };
}

InteractionMenuActions addInteractionActions(QMenu& menu) {
    InteractionMenuActions out;
    // The interaction actions sit directly on the right-click menu under a
    // section header, so the operator does not have to open a workspace or
    // drill through submenus first. Contacts remain grouped in one submenu.
    menu.addSection(QObject::tr("互动与媒体"));

    out.chatOpen = menu.addAction(theme::svgIcon(QStringLiteral("terminal"), theme::Tokens::textSecondary, 15),
                                  QObject::tr("打开远程交谈窗口…"));
    out.chatOpen->setObjectName(QStringLiteral("interactionActChatOpen"));
    out.chatSend = menu.addAction(QObject::tr("发送交谈消息…"));
    out.chatSend->setObjectName(QStringLiteral("interactionActChatSend"));
    out.chatClose = menu.addAction(QObject::tr("关闭交谈窗口并取回记录…"));
    out.chatClose->setObjectName(QStringLiteral("interactionActChatClose"));

    menu.addSeparator();
    out.recordStart = menu.addAction(theme::svgIcon(QStringLiteral("screen"), theme::Tokens::textSecondary, 15),
                                     QObject::tr("开始屏幕录制…"));
    out.recordStart->setObjectName(QStringLiteral("interactionActRecordStart"));
    out.recordStop = menu.addAction(QObject::tr("停止屏幕录制"));
    out.recordStop->setObjectName(QStringLiteral("interactionActRecordStop"));

    menu.addSeparator();
    out.hiddenDesktopStart = menu.addAction(QObject::tr("启动隐藏桌面…"));
    out.hiddenDesktopStart->setObjectName(QStringLiteral("interactionActHiddenStart"));
    out.hiddenDesktopStop = menu.addAction(QObject::tr("停止隐藏桌面…"));
    out.hiddenDesktopStop->setObjectName(QStringLiteral("interactionActHiddenStop"));

    menu.addSeparator();
    out.browserStart = menu.addAction(QObject::tr("启动浏览器自动化…"));
    out.browserStart->setObjectName(QStringLiteral("interactionActBrowserStart"));
    out.browserCmd = menu.addAction(QObject::tr("执行 CDP 命令…"));
    out.browserCmd->setObjectName(QStringLiteral("interactionActBrowserCmd"));
    out.browserStop = menu.addAction(QObject::tr("停止浏览器自动化并清理 Profile…"));
    out.browserStop->setObjectName(QStringLiteral("interactionActBrowserStop"));
    out.browserHistory = menu.addAction(theme::svgIcon(QStringLiteral("events"), theme::Tokens::textSecondary, 15),
                                        QObject::tr("获取浏览器历史"));
    out.browserHistory->setObjectName(QStringLiteral("interactionActBrowserHistory"));
    out.browserHistory->setToolTip(QObject::tr("下发 browser_history 任务（browser=all），读取目标本机 Chromium/Firefox/Safari 浏览历史"));
    out.cameraCapture = menu.addAction(theme::svgIcon(QStringLiteral("screen"), theme::Tokens::textSecondary, 15),
                                       QObject::tr("摄像头拍照…"));
    out.cameraCapture->setObjectName(QStringLiteral("interactionActCamera"));
    out.cameraCapture->setToolTip(QObject::tr("打开摄像头工作区：枚举目标机摄像头、拍照并预览/保存 JPEG"));
    out.microphoneCapture = menu.addAction(theme::svgIcon(QStringLiteral("events"), theme::Tokens::textSecondary, 15),
                                           QObject::tr("麦克风录音…"));
    out.microphoneCapture->setObjectName(QStringLiteral("interactionActMicrophone"));
    out.microphoneCapture->setToolTip(QObject::tr("打开麦克风工作区：选择目标机麦克风、按 1–60 秒录音并保存/播放 WAV"));

    // Keep the top-level menu compact: contact collectors live in one
    // submenu instead of adding more leaves to the beacon context menu.
    QMenu* contactsMenu = menu.addMenu(theme::svgIcon(QStringLiteral("profile"), theme::Tokens::textSecondary, 15),
                                       QObject::tr("联系人采集"));
    contactsMenu->setObjectName(QStringLiteral("interactionMenuContacts"));
    out.qqContacts = contactsMenu->addAction(QObject::tr("获取 QQ 联系人"));
    out.qqContacts->setObjectName(QStringLiteral("interactionActQQContacts"));
    out.qqContacts->setToolTip(QObject::tr("下发 qq_contacts 任务，读取目标本机已登录 QQ 的好友与群列表"));
    out.wechatContacts = contactsMenu->addAction(QObject::tr("获取微信联系人"));
    out.wechatContacts->setObjectName(QStringLiteral("interactionActWechatContacts"));
    out.wechatContacts->setToolTip(QObject::tr("下发 wechat_history 任务（filter=contacts），读取目标本机微信联系人"));

    return out;
}

bool runInteractionMenuAction(QAction* chosen,
                              const InteractionMenuActions& actions,
                              QWidget* dialogParent,
                              net::TransportIface* api,
                              const core::Beacon& beacon,
                              const InteractionNotice& onSuccess,
                              const InteractionNotice& onError,
                              const std::function<void(const QString&)>& onWorkspaceRequested) {
    if (!chosen) {
        return false;
    }
    // Each branch fills `spec`; the single POST happens once at the end so a
    // cancelled dialog or a validation failure never queues anything.
    PostSpec spec;

    if (chosen == actions.chatOpen) {
        bool lock = false;
        if (!promptChatOpen(dialogParent, beacon, &lock)) {
            return true;
        }
        spec.path = QStringLiteral("/remote_chat");
        spec.payload = QJsonObject{{QStringLiteral("op"), QStringLiteral("open")}, {QStringLiteral("lock"), lock}};
        spec.label = QObject::tr("打开交谈窗口");
    } else if (chosen == actions.chatSend) {
        ChatSendInput in;
        if (!promptChatSend(dialogParent, beacon, &in)) {
            return true;
        }
        if (!sessionIdOk(in.session, QStringLiteral("chat-"), 40)) {
            const QString msg = QObject::tr("会话 ID 无效：必须是 remote_chat_open 返回的 chat-… id。");
            if (onError) onError(msg);
            return true;
        }
        if (in.text.trimmed().isEmpty()) {
            if (onError) onError(QObject::tr("消息内容不能为空。"));
            return true;
        }
        const QByteArray utf8 = in.text.toUtf8();
        if (utf8.size() > 1024 || in.text.contains(QChar(0))) {
            if (onError) onError(QObject::tr("消息过长（最多 1024 字节）。"));
            return true;
        }
        spec.path = QStringLiteral("/remote_chat");
        spec.payload = QJsonObject{{QStringLiteral("op"), QStringLiteral("send")},
                                   {QStringLiteral("session_id"), in.session},
                                   {QStringLiteral("text"), in.text}};
        spec.label = QObject::tr("发送交谈消息");
    } else if (chosen == actions.chatClose) {
        QString session;
        if (!promptChatClose(dialogParent, beacon, &session)) {
            return true;
        }
        if (!sessionIdOk(session, QStringLiteral("chat-"), 40)) {
            if (onError) onError(QObject::tr("会话 ID 无效：必须是 remote_chat_open 返回的 chat-… id。"));
            return true;
        }
        spec.path = QStringLiteral("/remote_chat");
        spec.payload = QJsonObject{{QStringLiteral("op"), QStringLiteral("close")},
                                   {QStringLiteral("session_id"), session}};
        spec.label = QObject::tr("关闭交谈窗口");
    } else if (chosen == actions.recordStart) {
        QJsonObject payload;
        if (!promptRecordStart(dialogParent, beacon, &payload)) {
            return true;
        }
        spec.path = QStringLiteral("/screen_record");
        spec.payload = payload;
        spec.label = QObject::tr("开始屏幕录制");
    } else if (chosen == actions.recordStop) {
        spec.path = QStringLiteral("/screen_record");
        spec.payload = QJsonObject{{QStringLiteral("op"), QStringLiteral("stop")}};
        spec.label = QObject::tr("停止屏幕录制");
    } else if (chosen == actions.hiddenDesktopStart) {
        QJsonObject payload;
        if (!promptHiddenDesktopStart(dialogParent, beacon, &payload)) {
            return true;
        }
        spec.path = QStringLiteral("/hidden_desktop");
        spec.payload = payload;
        spec.label = QObject::tr("启动隐藏桌面");
    } else if (chosen == actions.hiddenDesktopStop) {
        QJsonObject payload;
        if (!promptHiddenDesktopStop(dialogParent, beacon, &payload)) {
            return true;
        }
        spec.path = QStringLiteral("/hidden_desktop");
        spec.payload = payload;
        spec.label = QObject::tr("停止隐藏桌面");
    } else if (chosen == actions.browserStart) {
        QJsonObject payload;
        if (!promptBrowserStart(dialogParent, beacon, &payload)) {
            return true;
        }
        spec.path = QStringLiteral("/browser_automation");
        spec.payload = payload;
        spec.label = QObject::tr("启动浏览器自动化");
    } else if (chosen == actions.browserCmd) {
        BrowserCmdInput in;
        if (!promptBrowserCmd(dialogParent, beacon, &in)) {
            return true;
        }
        if (!sessionIdOk(in.session, QStringLiteral("br-"), 40)) {
            if (onError) onError(QObject::tr("会话 ID 无效：必须是 browser_automation_start 返回的 br-… id。"));
            return true;
        }
        if (!browserAutomationMethods().contains(in.method)) {
            if (onError) onError(QObject::tr("CDP 方法不在白名单内。"));
            return true;
        }
        QJsonObject payload{{QStringLiteral("op"), QStringLiteral("cmd")},
                            {QStringLiteral("session_id"), in.session},
                            {QStringLiteral("method"), in.method}};
        if (in.hasParams) {
            payload.insert(QStringLiteral("params"), in.params);
        }
        spec.path = QStringLiteral("/browser_automation");
        spec.payload = payload;
        spec.label = QObject::tr("执行 CDP 命令");
    } else if (chosen == actions.browserStop) {
        QString session;
        if (!promptBrowserStop(dialogParent, beacon, &session)) {
            return true;
        }
        if (!sessionIdOk(session, QStringLiteral("br-"), 40)) {
            if (onError) onError(QObject::tr("会话 ID 无效：必须是 browser_automation_start 返回的 br-… id。"));
            return true;
        }
        spec.path = QStringLiteral("/browser_automation");
        spec.payload = QJsonObject{{QStringLiteral("op"), QStringLiteral("stop")},
                                   {QStringLiteral("session_id"), session}};
        spec.label = QObject::tr("停止浏览器自动化");
    } else if (chosen == actions.browserHistory) {
        spec.path = QStringLiteral("/browser_history");
        spec.payload = QJsonObject{{QStringLiteral("browser"), QStringLiteral("all")}};
        spec.label = QObject::tr("获取浏览器历史");
    } else if (chosen == actions.cameraCapture) {
        if (onWorkspaceRequested) {
            onWorkspaceRequested(QStringLiteral("camera"));
        }
        return true;
    } else if (chosen == actions.microphoneCapture) {
        if (onWorkspaceRequested) {
            onWorkspaceRequested(QStringLiteral("microphone"));
        }
        return true;
    } else if (chosen == actions.qqContacts) {
        spec.path = QStringLiteral("/qq_contacts");
        spec.payload = QJsonObject{{QStringLiteral("filter"), QStringLiteral("contacts")}};
        spec.label = QObject::tr("获取 QQ 联系人");
    } else if (chosen == actions.wechatContacts) {
        spec.path = QStringLiteral("/wechat_history");
        spec.payload = QJsonObject{{QStringLiteral("filter"), QStringLiteral("contacts")}};
        spec.label = QObject::tr("获取微信联系人");
    } else {
        return false;
    }

    postSelected(dialogParent, api, beacon, spec, onSuccess, onError);
    return true;
}

} // namespace zshell::ui
