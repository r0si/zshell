#include "ui/dialogs/listener_dialog.h"

#include "ui/theme/theme_tokens.h"

#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QVBoxLayout>

namespace zshell::ui {

ListenerDialog::ListenerDialog(QWidget* parent)
    : QDialog(parent) {
    setWindowTitle(tr("新建监听器"));
    setModal(true);
    setMinimumWidth(440);
    setupUi();
}

void ListenerDialog::setupUi() {
    auto* root = new QVBoxLayout(this);
    root->setContentsMargins(20, 18, 20, 18);
    root->setSpacing(14);

    auto* form = new QFormLayout();
    form->setContentsMargins(0, 0, 0, 0);
    form->setFieldGrowthPolicy(QFormLayout::ExpandingFieldsGrow);
    form->setLabelAlignment(Qt::AlignRight | Qt::AlignVCenter);
    form->setFormAlignment(Qt::AlignLeft | Qt::AlignTop);
    form->setHorizontalSpacing(12);
    form->setVerticalSpacing(10);

    auto addRow = [this, form](const QString& labelText, QWidget* field) {
        auto* lbl = new QLabel(labelText, this);
        lbl->setProperty("role", QStringLiteral("secondary"));
        lbl->setAlignment(Qt::AlignRight | Qt::AlignVCenter);
        lbl->setMinimumWidth(72);
        form->addRow(lbl, field);
    };

    m_nameEdit = new QLineEdit(this);
    m_nameEdit->setObjectName(QStringLiteral("listenerNameEdit"));
    m_nameEdit->setFixedHeight(30);
    m_nameEdit->setPlaceholderText(tr("例如：https-main"));
    addRow(tr("名称"), m_nameEdit);

    m_protocolCombo = new QComboBox(this);
    m_protocolCombo->setObjectName(QStringLiteral("listenerProtocolCombo"));
    m_protocolCombo->setFixedHeight(30);
    m_protocolCombo->setMaximumWidth(180);
    m_protocolCombo->addItems({
        QStringLiteral("http"),
        QStringLiteral("https"),
        QStringLiteral("tcp"),
        QStringLiteral("tls"),
        QStringLiteral("dns"),
        QStringLiteral("h2c"),
        QStringLiteral("udp"),
        QStringLiteral("quic"),
        QStringLiteral("ssh"),
        QStringLiteral("icmp"),
        QStringLiteral("mqtt"),
    });
    m_protocolCombo->setCurrentText(QStringLiteral("https"));
    addRow(tr("协议"), m_protocolCombo);

    m_hostEdit = new QLineEdit(this);
    m_hostEdit->setObjectName(QStringLiteral("listenerHostEdit"));
    m_hostEdit->setFixedHeight(30);
    m_hostEdit->setText(QStringLiteral("0.0.0.0"));
    m_hostEdit->setFont(theme::Tokens::monoFont(9.5));
    addRow(tr("绑定地址"), m_hostEdit);

    m_portSpin = new QSpinBox(this);
    m_portSpin->setObjectName(QStringLiteral("listenerPortSpin"));
    m_portSpin->setFixedHeight(30);
    m_portSpin->setMaximumWidth(180);
    m_portSpin->setRange(0, 99999);
    m_portSpin->setValue(443);
    m_portSpin->setFont(theme::Tokens::monoFont(9.5));
    addRow(tr("端口"), m_portSpin);

    root->addLayout(form);

    m_errorLabel = new QLabel(this);
    m_errorLabel->setObjectName(QStringLiteral("listenerErrorLabel"));
    m_errorLabel->setProperty("role", QStringLiteral("alertBanner"));
    m_errorLabel->setWordWrap(true);
    m_errorLabel->hide();
    root->addWidget(m_errorLabel);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this);
    QPushButton* okBtn = buttons->button(QDialogButtonBox::Ok);
    okBtn->setText(tr("创建"));
    okBtn->setProperty("variant", QStringLiteral("primary"));
    okBtn->setFixedHeight(30);
    QPushButton* cancelBtn = buttons->button(QDialogButtonBox::Cancel);
    cancelBtn->setText(tr("取消"));
    cancelBtn->setFixedHeight(30);
    connect(buttons, &QDialogButtonBox::accepted, this, &ListenerDialog::accept);
    connect(buttons, &QDialogButtonBox::rejected, this, &ListenerDialog::reject);
    root->addWidget(buttons);

    connect(m_protocolCombo, &QComboBox::currentTextChanged, this, [this](const QString& proto) {
        if (proto == QLatin1String("http")) m_portSpin->setValue(8000);
        else if (proto == QLatin1String("https")) m_portSpin->setValue(443);
        else if (proto == QLatin1String("dns")) m_portSpin->setValue(53);
        else if (proto == QLatin1String("tcp")) m_portSpin->setValue(4444);
        else if (proto == QLatin1String("tls")) m_portSpin->setValue(4443);
        else if (proto == QLatin1String("h2c")) m_portSpin->setValue(8080);
        else if (proto == QLatin1String("quic")) m_portSpin->setValue(4433);
        else if (proto == QLatin1String("ssh")) m_portSpin->setValue(2222);
        else if (proto == QLatin1String("mqtt")) m_portSpin->setValue(1883);
        else if (proto == QLatin1String("udp")) m_portSpin->setValue(5353);
        else if (proto == QLatin1String("icmp")) m_portSpin->setValue(0);
    });
}

bool ListenerDialog::validateListenerInput(const QString& name,
                                           const QString& host,
                                           int port,
                                           QString* errorOut) {
    if (name.trimmed().isEmpty()) {
        if (errorOut) *errorOut = tr("监听器名称不能为空");
        return false;
    }
    if (host.trimmed().isEmpty()) {
        if (errorOut) *errorOut = tr("绑定地址不能为空");
        return false;
    }
    if (port < 1 || port > 65535) {
        if (errorOut) *errorOut = tr("端口必须在 1 到 65535 之间");
        return false;
    }
    if (errorOut) errorOut->clear();
    return true;
}

QString ListenerDialog::listenerName() const {
    return m_nameEdit->text().trimmed();
}

QString ListenerDialog::protocol() const {
    return m_protocolCombo->currentText().trimmed().toLower();
}

QString ListenerDialog::host() const {
    return m_hostEdit->text().trimmed();
}

int ListenerDialog::port() const {
    return m_portSpin->value();
}

QJsonObject ListenerDialog::requestPayload() const {
    const QString proto = protocol();
    QJsonObject obj{
        {QStringLiteral("name"), listenerName()},
        {QStringLiteral("scheme"), proto},
        {QStringLiteral("protocol"), proto},
        {QStringLiteral("host"), host()},
        {QStringLiteral("port"), port()},
    };
    return obj;
}

void ListenerDialog::accept() {
    const QString proto = protocol();
    QString err;
    if (proto == QLatin1String("icmp")) {
        if (listenerName().isEmpty()) {
            m_errorLabel->setText(tr("监听器名称不能为空"));
            m_errorLabel->show();
            return;
        }
        if (host().isEmpty()) {
            m_errorLabel->setText(tr("绑定地址不能为空"));
            m_errorLabel->show();
            return;
        }
        m_errorLabel->hide();
        QDialog::accept();
        return;
    }
    if (!validateListenerInput(listenerName(), host(), port(), &err)) {
        m_errorLabel->setText(err);
        m_errorLabel->show();
        return;
    }
    m_errorLabel->hide();
    QDialog::accept();
}

} // namespace zshell::ui
