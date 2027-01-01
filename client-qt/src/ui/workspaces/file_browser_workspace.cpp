#include "ui/workspaces/file_browser_workspace.h"

#include "core/app_state.h"
#include "models/file_tree_model.h"
#include "net/transport_iface.h"
#include "ui/theme/svg_icon_provider.h"
#include "ui/theme/theme_tokens.h"

#include <QAbstractItemView>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QNetworkReply>
#include <QPlainTextEdit>
#include <QPointer>
#include <QProgressBar>
#include <QPushButton>
#include <QRegularExpression>
#include <QTimer>
#include <QToolButton>
#include <QTreeView>
#include <QUrl>
#include <QUrlQuery>
#include <QVBoxLayout>

#include <optional>

namespace zshell::ui {
namespace {

QByteArray encodeFormUrlParams(const QList<QPair<QString, QString>>& fields) {
    QUrlQuery q;
    for (const auto& pair : fields) {
        q.addQueryItem(pair.first, pair.second);
    }
    QByteArray encoded = q.toString(QUrl::FullyEncoded).toUtf8();
    encoded.replace("+", "%2B");
    return encoded;
}

QJsonObject unwrapEnvelopeObject(const QByteArray& body) {
    QJsonParseError err{};
    const QJsonDocument doc = QJsonDocument::fromJson(body, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        return {};
    }
    const QJsonObject root = doc.object();
    const QJsonValue dataVal = root.value(QStringLiteral("data"));
    if (dataVal.isObject()) {
        return dataVal.toObject();
    }
    return root;
}

qint64 readJsonInt64(const QJsonObject& obj, const char* key, qint64 fallback = 0) {
    const QJsonValue v = obj.value(QString::fromLatin1(key));
    if (v.isDouble()) {
        return v.toInteger(fallback);
    }
    if (v.isString()) {
        bool ok = false;
        const qint64 parsed = v.toString().toLongLong(&ok);
        if (ok) {
            return parsed;
        }
    }
    return fallback;
}

bool isErrorStatus(const QString& status) {
    const QString lower = status.trimmed().toLower();
    return lower == QLatin1String("failed") ||
           lower == QLatin1String("error") ||
           lower == QLatin1String("timeout") ||
           lower == QLatin1String("cancelled") ||
           lower == QLatin1String("canceled") ||
           lower == QLatin1String("expired");
}

bool isSuccessStatus(const QString& status) {
    const QString lower = status.trimmed().toLower();
    return lower == QLatin1String("completed") ||
           lower == QLatin1String("success") ||
           lower == QLatin1String("succeeded");
}

QString formatHttpError(int status, const QString& err) {
    if (!err.isEmpty()) {
        return err;
    }
    return QObject::tr("HTTP %1").arg(status);
}

QString decodePossibleBase64Text(const QString& raw) {
    const QString trimmed = raw.trimmed();
    if (trimmed.isEmpty()) {
        return {};
    }
    if (trimmed.contains(QLatin1Char('\t')) || trimmed.contains(QLatin1String("DIR\t")) ||
        trimmed.contains(QLatin1String("FILE\t"))) {
        return raw;
    }
    if (trimmed.size() % 4 == 0) {
        const QByteArray decoded = QByteArray::fromBase64(trimmed.toLatin1());
        if (!decoded.isEmpty()) {
            const QString asUtf8 = QString::fromUtf8(decoded);
            if (asUtf8.contains(QLatin1Char('\t'))) {
                return asUtf8;
            }
        }
    }
    return raw;
}

} // namespace

FileBrowserWorkspace::FileBrowserWorkspace(const core::Beacon& beacon,
                                           core::AppState* state,
                                           net::TransportIface* api,
                                           QWidget* parent)
    : QWidget(parent),
      m_beacon(beacon),
      m_state(state),
      m_api(api) {
    setProperty("surface", QStringLiteral("canvas"));
    setMinimumHeight(260);

    m_currentPath = defaultRootPath();

    m_transferPollTimer = new QTimer(this);
    m_transferPollTimer->setInterval(1200);
    connect(m_transferPollTimer, &QTimer::timeout, this, &FileBrowserWorkspace::onTransferPollTimeout);

    // Directory / file operations are settled from the durable task detail,
    // not from the WebSocket notification (which carries at most a 200-char
    // preview and skips `ls` entirely).
    m_taskPollTimer = new QTimer(this);
    m_taskPollTimer->setInterval(400);
    connect(m_taskPollTimer, &QTimer::timeout, this, &FileBrowserWorkspace::onPendingTaskPollTimeout);

    setupUi();

    if (m_state) {
        connect(m_state, &core::AppState::taskUpdated,
                this, &FileBrowserWorkspace::onTaskUpdated);
    }

    if (m_api && !m_beacon.id.isEmpty()) {
        refreshDrives();
        navigateTo(m_currentPath);
    }
}

FileBrowserWorkspace::~FileBrowserWorkspace() {
    if (m_downloadReply) {
        m_downloadReply->disconnect(this);
        m_downloadReply->abort();
        m_downloadReply->deleteLater();
        m_downloadReply.clear();
    }
    if (m_downloadFile) {
        const QString partialPath = m_downloadFile->fileName();
        m_downloadFile->close();
        m_downloadFile.reset();
        if (!partialPath.isEmpty()) {
            QFile::remove(partialPath);
        }
    }
    if (m_taskPollTimer) {
        m_taskPollTimer->stop();
    }
}

bool FileBrowserWorkspace::isUnixTarget() const {
    const QString os = m_beacon.os.trimmed().toLower();
    return os.contains(QLatin1String("linux")) ||
           os.contains(QLatin1String("darwin")) ||
           os.contains(QLatin1String("mac")) ||
           os.contains(QLatin1String("unix")) ||
           os.contains(QLatin1String("bsd"));
}

QString FileBrowserWorkspace::defaultRootPath() const {
    return isUnixTarget() ? QStringLiteral("/") : QStringLiteral("C:\\");
}

QString FileBrowserWorkspace::joinRemotePath(const QString& base, const QString& name, bool isUnix) {
    const QChar sep = isUnix ? QLatin1Char('/') : QLatin1Char('\\');
    QString cleanBase = base.trimmed();
    QString cleanName = name.trimmed();
    while (cleanName.startsWith(QLatin1Char('/')) || cleanName.startsWith(QLatin1Char('\\'))) {
        cleanName.remove(0, 1);
    }
    if (cleanBase.isEmpty()) {
        return isUnix ? (QStringLiteral("/") + cleanName) : cleanName;
    }
    if (cleanName.isEmpty()) {
        return cleanBase;
    }
    if (cleanBase.endsWith(QLatin1Char('/')) || cleanBase.endsWith(QLatin1Char('\\'))) {
        return cleanBase + cleanName;
    }
    return cleanBase + sep + cleanName;
}

QString FileBrowserWorkspace::parentRemotePath(const QString& path, bool isUnix) {
    QString p = path.trimmed();
    if (p.isEmpty()) {
        return isUnix ? QStringLiteral("/") : QStringLiteral("C:\\");
    }
    if (isUnix) {
        while (p.size() > 1 && p.endsWith(QLatin1Char('/'))) {
            p.chop(1);
        }
        const qsizetype slash = p.lastIndexOf(QLatin1Char('/'));
        if (slash <= 0) {
            return QStringLiteral("/");
        }
        return p.left(slash);
    }

    p.replace(QLatin1Char('/'), QLatin1Char('\\'));
    if (p.size() <= 3 && p.endsWith(QStringLiteral(":\\"))) {
        return p;
    }
    while (p.size() > 3 && p.endsWith(QLatin1Char('\\'))) {
        p.chop(1);
    }
    const qsizetype slash = p.lastIndexOf(QLatin1Char('\\'));
    if (slash < 0) {
        return p;
    }
    if (slash == 2 && p.at(1) == QLatin1Char(':')) {
        return p.left(3);
    }
    return p.left(slash);
}

QList<core::FileEntry> FileBrowserWorkspace::parseLsText(const QString& text, const QString& baseDir, bool isUnix) {
    const QString decoded = decodePossibleBase64Text(text);
    QList<core::FileEntry> entries;

    const QString trimmed = decoded.trimmed();
    if (trimmed.startsWith(QLatin1Char('[')) || trimmed.startsWith(QLatin1Char('{'))) {
        QJsonParseError err{};
        const QJsonDocument doc = QJsonDocument::fromJson(trimmed.toUtf8(), &err);
        if (err.error == QJsonParseError::NoError) {
            QJsonArray arr;
            if (doc.isArray()) {
                arr = doc.array();
            } else if (doc.isObject()) {
                const QJsonObject obj = doc.object();
                for (const char* key : {"files", "entries", "Files", "Entries"}) {
                    const QJsonValue v = obj.value(QString::fromLatin1(key));
                    if (v.isArray()) {
                        arr = v.toArray();
                        break;
                    }
                }
            }
            for (const QJsonValue& v : arr) {
                if (!v.isObject()) {
                    continue;
                }
                core::FileEntry entry = core::FileEntry::fromJson(v.toObject());
                if (entry.path.isEmpty() && !entry.name.isEmpty()) {
                    entry.path = joinRemotePath(baseDir, entry.name, isUnix);
                }
                if (!entry.name.isEmpty()) {
                    entries.append(entry);
                }
            }
            if (!entries.isEmpty()) {
                return entries;
            }
        }
    }

    const QStringList lines = decoded.split(QRegularExpression(QStringLiteral("\\r?\\n")), Qt::SkipEmptyParts);
    for (const QString& rawLine : lines) {
        const QStringList parts = rawLine.split(QLatin1Char('\t'));
        if (parts.size() < 2) {
            continue;
        }
        const QString typ = parts.at(0).trimmed().toUpper();
        if (typ != QLatin1String("DIR") && typ != QLatin1String("FILE")) {
            continue;
        }
        const QString name = parts.at(1);
        if (name.isEmpty() || name == QLatin1String(".") || name == QLatin1String("..")) {
            continue;
        }
        core::FileEntry entry;
        entry.name = name;
        entry.isDir = (typ == QLatin1String("DIR"));
        entry.path = joinRemotePath(baseDir, name, isUnix);
        if (parts.size() >= 3 && !entry.isDir) {
            bool ok = false;
            const qint64 sz = parts.at(2).trimmed().toLongLong(&ok);
            entry.size = ok ? sz : 0;
        }
        if (parts.size() >= 4) {
            entry.modified = parts.at(3).trimmed();
        }
        if (parts.size() >= 5) {
            entry.permissions = parts.at(4).trimmed();
        }
        entries.append(entry);
    }
    return entries;
}

void FileBrowserWorkspace::setupUi() {
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(16, 12, 16, 14);
    rootLayout->setSpacing(10);

    // Navigation & drive toolbar
    auto* navBar = new QFrame(this);
    navBar->setObjectName(QStringLiteral("fileNavBarCard"));
    navBar->setProperty("panel", QStringLiteral("surface"));
    auto* navWrap = new QVBoxLayout(navBar);
    navWrap->setContentsMargins(12, 8, 12, 8);
    navWrap->setSpacing(6);

    auto* navRow1 = new QHBoxLayout();
    navRow1->setContentsMargins(0, 0, 0, 0);
    navRow1->setSpacing(8);

    m_driveCombo = new QComboBox(navBar);
    m_driveCombo->setObjectName(QStringLiteral("fileDriveCombo"));
    m_driveCombo->setFont(theme::Tokens::monoFont(9.0));
    m_driveCombo->setMinimumWidth(84);
    m_driveCombo->setFixedHeight(30);
    m_driveCombo->addItem(defaultRootPath());
    connect(m_driveCombo, &QComboBox::activated, this, [this](int index) {
        if (index < 0) {
            return;
        }
        const QString drive = m_driveCombo->itemData(index).toString();
        const QString target = drive.isEmpty() ? m_driveCombo->itemText(index) : drive;
        if (!target.isEmpty()) {
            navigateTo(target);
        }
    });
    navRow1->addWidget(m_driveCombo);

    m_drivesRefreshBtn = new QToolButton(navBar);
    m_drivesRefreshBtn->setObjectName(QStringLiteral("fileDrivesRefreshBtn"));
    m_drivesRefreshBtn->setText(tr("驱动器"));
    m_drivesRefreshBtn->setToolTip(tr("刷新驱动器 / 挂载点列表"));
    m_drivesRefreshBtn->setFixedHeight(30);
    connect(m_drivesRefreshBtn, &QToolButton::clicked, this, &FileBrowserWorkspace::refreshDrives);
    navRow1->addWidget(m_drivesRefreshBtn);

    m_upBtn = new QPushButton(tr("上级"), navBar);
    m_upBtn->setObjectName(QStringLiteral("fileUpBtn"));
    m_upBtn->setFixedHeight(30);
    connect(m_upBtn, &QPushButton::clicked, this, &FileBrowserWorkspace::navigateUp);
    navRow1->addWidget(m_upBtn);

    m_pathEdit = new QLineEdit(m_currentPath, navBar);
    m_pathEdit->setObjectName(QStringLiteral("filePathEdit"));
    m_pathEdit->setFont(theme::Tokens::monoFont(9.5));
    m_pathEdit->setFixedHeight(30);
    m_pathEdit->setPlaceholderText(tr("输入远程路径..."));
    connect(m_pathEdit, &QLineEdit::returnPressed, this, [this]() {
        navigateTo(m_pathEdit->text());
    });
    navRow1->addWidget(m_pathEdit, 1);

    m_goBtn = new QPushButton(tr("前往"), navBar);
    m_goBtn->setObjectName(QStringLiteral("fileGoBtn"));
    m_goBtn->setProperty("variant", QStringLiteral("primary"));
    m_goBtn->setFixedHeight(30);
    connect(m_goBtn, &QPushButton::clicked, this, [this]() {
        navigateTo(m_pathEdit->text());
    });
    navRow1->addWidget(m_goBtn);
    navWrap->addLayout(navRow1);

    auto* navDivider = new QFrame(navBar);
    navDivider->setFrameShape(QFrame::HLine);
    navDivider->setProperty("role", QStringLiteral("divider"));
    navDivider->setFixedHeight(1);
    navWrap->addWidget(navDivider);

    auto* navRow2 = new QHBoxLayout();
    navRow2->setContentsMargins(0, 0, 0, 0);
    navRow2->setSpacing(8);

    m_refreshBtn = new QPushButton(tr("刷新"), navBar);
    m_refreshBtn->setObjectName(QStringLiteral("fileRefreshBtn"));
    m_refreshBtn->setFixedHeight(28);
    connect(m_refreshBtn, &QPushButton::clicked, this, &FileBrowserWorkspace::refreshDirectory);
    navRow2->addWidget(m_refreshBtn);

    auto* uploadBtn = new QPushButton(tr("上传"), navBar);
    uploadBtn->setObjectName(QStringLiteral("fileUploadBtn"));
    uploadBtn->setFixedHeight(28);
    connect(uploadBtn, &QPushButton::clicked, this, &FileBrowserWorkspace::promptAndUploadToCurrentDir);
    navRow2->addWidget(uploadBtn);

    auto* mkdirBtn = new QPushButton(tr("新建目录"), navBar);
    mkdirBtn->setObjectName(QStringLiteral("fileMkdirBtn"));
    mkdirBtn->setFixedHeight(28);
    connect(mkdirBtn, &QPushButton::clicked, this, &FileBrowserWorkspace::promptAndMkdir);
    navRow2->addWidget(mkdirBtn);

    navRow2->addStretch(1);

    auto* navHint = new QLabel(tr("双击进入目录 · 右键操作文件"), navBar);
    navHint->setProperty("role", QStringLiteral("muted"));
    navRow2->addWidget(navHint);
    navWrap->addLayout(navRow2);

    rootLayout->addWidget(navBar);

    // Dismissible error banner
    m_errorBanner = new QFrame(this);
    m_errorBanner->setObjectName(QStringLiteral("fileErrorBanner"));
    m_errorBanner->setProperty("role", QStringLiteral("errorBanner"));
    auto* errLayout = new QHBoxLayout(m_errorBanner);
    errLayout->setContentsMargins(12, 8, 10, 8);
    errLayout->setSpacing(8);
    m_errorLabel = new QLabel(m_errorBanner);
    m_errorLabel->setObjectName(QStringLiteral("fileErrorLabel"));
    m_errorLabel->setProperty("role", QStringLiteral("error"));
    m_errorLabel->setWordWrap(true);
    errLayout->addWidget(m_errorLabel, 1);
    auto* errCloseBtn = new QToolButton(m_errorBanner);
    errCloseBtn->setText(tr("关闭"));
    errCloseBtn->setProperty("role", QStringLiteral("errorLink"));
    connect(errCloseBtn, &QToolButton::clicked, this, &FileBrowserWorkspace::clearErrorBanner);
    errLayout->addWidget(errCloseBtn);
    m_errorBanner->hide();
    rootLayout->addWidget(m_errorBanner);

    // Inline transfer progress bar
    m_transferBar = new QFrame(this);
    m_transferBar->setObjectName(QStringLiteral("fileTransferBar"));
    m_transferBar->setProperty("panel", QStringLiteral("surface"));
    auto* tfLayout = new QHBoxLayout(m_transferBar);
    tfLayout->setContentsMargins(12, 8, 12, 8);
    tfLayout->setSpacing(8);
    m_transferLabel = new QLabel(m_transferBar);
    m_transferLabel->setObjectName(QStringLiteral("fileTransferLabel"));
    m_transferLabel->setFont(theme::Tokens::monoFont(9.0));
    tfLayout->addWidget(m_transferLabel);
    m_transferProgress = new QProgressBar(m_transferBar);
    m_transferProgress->setObjectName(QStringLiteral("fileTransferProgress"));
    m_transferProgress->setRange(0, 100);
    m_transferProgress->setFixedHeight(16);
    tfLayout->addWidget(m_transferProgress, 1);
    m_transferCancelBtn = new QPushButton(tr("取消传输"), m_transferBar);
    m_transferCancelBtn->setObjectName(QStringLiteral("fileTransferCancelBtn"));
    m_transferCancelBtn->setFixedHeight(28);
    connect(m_transferCancelBtn, &QPushButton::clicked, this, &FileBrowserWorkspace::cancelActiveTransfer);
    tfLayout->addWidget(m_transferCancelBtn);
    m_transferBar->hide();
    rootLayout->addWidget(m_transferBar);

    // Directory listing view
    m_model = new models::FileTreeModel(this);
    m_treeView = new QTreeView(this);
    m_treeView->setObjectName(QStringLiteral("fileTreeView"));
    m_treeView->setModel(m_model);
    m_treeView->setRootIsDecorated(false);
    m_treeView->setUniformRowHeights(true);
    m_treeView->setAlternatingRowColors(true);
    m_treeView->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_treeView->setSelectionMode(QAbstractItemView::SingleSelection);
    m_treeView->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_treeView->setContextMenuPolicy(Qt::CustomContextMenu);
    m_treeView->header()->setStretchLastSection(false);
    m_treeView->header()->setMinimumSectionSize(76);
    m_treeView->header()->setSectionResizeMode(models::FileTreeModel::ColName, QHeaderView::Stretch);
    m_treeView->header()->setSectionResizeMode(models::FileTreeModel::ColSize, QHeaderView::Interactive);
    m_treeView->header()->setSectionResizeMode(models::FileTreeModel::ColModified, QHeaderView::Interactive);
    m_treeView->header()->setSectionResizeMode(models::FileTreeModel::ColPermissions, QHeaderView::Interactive);
    m_treeView->header()->resizeSection(models::FileTreeModel::ColSize, 100);
    m_treeView->header()->resizeSection(models::FileTreeModel::ColModified, 155);
    m_treeView->header()->resizeSection(models::FileTreeModel::ColPermissions, 110);

    connect(m_treeView, &QTreeView::customContextMenuRequested,
            this, &FileBrowserWorkspace::onContextMenuRequested);
    connect(m_treeView, &QTreeView::doubleClicked,
            this, &FileBrowserWorkspace::onEntryDoubleClicked);

    rootLayout->addWidget(m_treeView, 1);
}

void FileBrowserWorkspace::showErrorBanner(const QString& message) {
    if (!m_errorBanner || !m_errorLabel) {
        return;
    }
    m_errorLabel->setText(message);
    m_errorBanner->show();
}

void FileBrowserWorkspace::clearErrorBanner() {
    if (m_errorBanner) {
        m_errorBanner->hide();
    }
    if (m_errorLabel) {
        m_errorLabel->clear();
    }
}

void FileBrowserWorkspace::showTransferBar(const QString& label, qint64 done, qint64 total) {
    if (!m_transferBar || !m_transferLabel || !m_transferProgress) {
        return;
    }
    m_transferLabel->setText(label);
    if (total > 0) {
        const int pct = static_cast<int>(qBound(qint64{0}, (done * 100) / total, qint64{100}));
        m_transferProgress->setRange(0, 100);
        m_transferProgress->setValue(pct);
    } else {
        m_transferProgress->setRange(0, 0);
    }
    m_transferBar->show();
}

void FileBrowserWorkspace::hideTransferBar() {
    if (m_transferBar) {
        m_transferBar->hide();
    }
}

void FileBrowserWorkspace::navigateTo(const QString& path) {
    const QString clean = path.trimmed().isEmpty() ? defaultRootPath() : path.trimmed();
    const quint64 lsGen = ++m_lsGeneration;
    m_currentPath = clean;
    if (m_pathEdit) {
        m_pathEdit->setText(clean);
    }
    clearErrorBanner();

    // Immediately drop superseded directory listing tasks so an in-flight poll
    // for the previous directory cannot overwrite this navigation while the new
    // /files/ls request is still pending.
    m_pendingTasks.removeIf([](const PendingTask& t) { return t.kind == PendingTaskKind::Ls; });

    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }

    QPointer<FileBrowserWorkspace> guard(this);
    m_api->postRaw(
        QStringLiteral("/agents/%1/files/ls").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))),
        encodeFormUrlParams({{QStringLiteral("path"), clean}}),
        QStringLiteral("application/x-www-form-urlencoded"),
        [guard, clean, lsGen](const QByteArray& body, int status, const QString& err) {
            if (!guard) {
                return;
            }
            guard->handleLsResponse(body, status, err, clean, lsGen);
        });
}

void FileBrowserWorkspace::navigateUp() {
    navigateTo(parentRemotePath(m_currentPath, isUnixTarget()));
}

void FileBrowserWorkspace::refreshDirectory() {
    navigateTo(m_currentPath);
}

void FileBrowserWorkspace::refreshDrives() {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    const quint64 drivesGen = ++m_drivesGeneration;
    QPointer<FileBrowserWorkspace> guard(this);
    m_api->postJson(
        QStringLiteral("/agents/%1/drives").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))),
        QJsonObject{},
        [guard, drivesGen](const QByteArray& body, int status, const QString& err) {
            if (!guard) {
                return;
            }
            guard->handleDrivesResponse(body, status, err, drivesGen);
        });
}

void FileBrowserWorkspace::handleLsResponse(const QByteArray& body,
                                            int httpStatus,
                                            const QString& err,
                                            const QString& requestedPath,
                                            quint64 lsGeneration) {
    if (lsGeneration != m_lsGeneration) {
        return;
    }
    if (!err.isEmpty() || httpStatus < 200 || httpStatus >= 300) {
        showErrorBanner(tr("目录列举失败: %1").arg(formatHttpError(httpStatus, err)));
        return;
    }

    const QJsonObject data = unwrapEnvelopeObject(body);
    if (!data.isEmpty()) {
        const qint64 taskId = readJsonInt64(data, "task_id");
        const bool queued = data.value(QStringLiteral("queued")).toBool() ||
                            data.value(QStringLiteral("kind")).toString() == QLatin1String("ls_task");
        if (taskId > 0 && queued) {
            trackPendingTask(PendingTaskKind::Ls, taskId, requestedPath, lsGeneration);
            return;
        }
        for (const char* key : {"files", "entries", "Files", "Entries"}) {
            if (data.value(QString::fromLatin1(key)).isArray()) {
                m_model->setEntries(parseLsText(QString::fromUtf8(QJsonDocument(data).toJson(QJsonDocument::Compact)),
                                                requestedPath,
                                                isUnixTarget()));
                return;
            }
        }
        if (taskId > 0 && data.value(QStringLiteral("result")).toString().isEmpty()) {
            trackPendingTask(PendingTaskKind::Ls, taskId, requestedPath, lsGeneration);
            return;
        }
    }

    m_model->setEntries(parseLsText(QString::fromUtf8(body), requestedPath, isUnixTarget()));
}

void FileBrowserWorkspace::handleDrivesResponse(const QByteArray& body,
                                                int httpStatus,
                                                const QString& err,
                                                quint64 drivesGen) {
    if (drivesGen != m_drivesGeneration) {
        return;
    }
    if (!err.isEmpty() || httpStatus < 200 || httpStatus >= 300) {
        showErrorBanner(tr("获取驱动器失败: %1").arg(formatHttpError(httpStatus, err)));
        return;
    }

    const QJsonObject data = unwrapEnvelopeObject(body);
    const qint64 taskId = readJsonInt64(data, "task_id");
    if (taskId > 0) {
        trackPendingTask(PendingTaskKind::Drives, taskId);
        return;
    }

    if (data.value(QStringLiteral("drives")).isArray()) {
        const QJsonArray arr = data.value(QStringLiteral("drives")).toArray();
        QStringList lines;
        for (const QJsonValue& item : arr) {
            if (item.isString()) {
                lines.append(item.toString());
            } else if (item.isObject()) {
                const QString d = item.toObject().value(QStringLiteral("path")).toString();
                if (!d.isEmpty()) {
                    lines.append(d);
                }
            }
        }
        applyDrivesText(lines.join(QLatin1Char('\n')));
        return;
    }

    applyDrivesText(QString::fromUtf8(body));
}

void FileBrowserWorkspace::applyDrivesText(const QString& text) {
    if (!m_driveCombo) {
        return;
    }
    const QStringList drives = parseDrivesText(text);
    if (drives.isEmpty()) {
        return;
    }
    const QString previous = m_driveCombo->currentText();
    m_driveCombo->clear();
    for (const QString& d : drives) {
        m_driveCombo->addItem(d, d);
    }
    const int idx = m_driveCombo->findText(previous);
    if (idx >= 0) {
        m_driveCombo->setCurrentIndex(idx);
    }
}

// parseDrivesText normalizes the two shapes the agent returns:
//   Windows: PowerShell Format-Table rows  "C:  3  568.8  951.76"
//   Unix:    df -h rows (mount point in the last column) or the fallback
//            "Drive\tType\tFree\tTotal" table of top-level directory names.
// Only real volumes / mount points are returned; table headers, ruler lines
// and numeric columns used to be inserted into the drive selector verbatim.
QStringList FileBrowserWorkspace::parseDrivesText(const QString& text) {
    QStringList drives;
    static const QRegularExpression driveLetter(QStringLiteral("^[A-Za-z]:[\\\\/]?$"));
    static const QRegularExpression separator(QStringLiteral("[\\s\\t]+"));
    const QStringList lines = text.split(QRegularExpression(QStringLiteral("\\r?\\n")), Qt::SkipEmptyParts);
    for (const QString& line : lines) {
        const QString trimmed = line.trimmed();
        if (trimmed.isEmpty() || trimmed.startsWith(QLatin1Char('{')) ||
            trimmed.startsWith(QLatin1String("Drive\t")) ||
            trimmed.startsWith(QLatin1String("DeviceID")) ||
            trimmed.startsWith(QLatin1String("Filesystem")) ||
            trimmed.startsWith(QLatin1String("----"))) {
            continue;
        }
        const QStringList tokens = trimmed.split(separator, Qt::SkipEmptyParts);
        if (tokens.isEmpty()) {
            continue;
        }
        QString candidate;
        if (driveLetter.match(tokens.first()).hasMatch()) {
            candidate = tokens.first().left(2).toUpper() + QStringLiteral("\\");
        } else if (tokens.size() >= 6) {
            // df -h: Filesystem  Size  Used  Avail  Use%  Mounted on
            const QString mount = tokens.last();
            if (mount.startsWith(QLatin1Char('/'))) {
                candidate = mount;
            }
        } else {
            const QString first = tokens.first();
            if (first.startsWith(QLatin1Char('/'))) {
                candidate = first;
            } else if (tokens.size() >= 2 && tokens.at(1) == QLatin1String("DIR")) {
                // Fallback listing from the agent: bare directory names under /.
                candidate = QStringLiteral("/") + first;
            }
        }
        if (!candidate.isEmpty() && !drives.contains(candidate)) {
            drives.append(candidate);
        }
    }
    return drives;
}

void FileBrowserWorkspace::onEntryDoubleClicked(const QModelIndex& index) {
    if (!index.isValid()) {
        return;
    }
    const core::FileEntry* entry = m_model->entryAt(index.row());
    if (!entry) {
        return;
    }
    if (entry->isDir) {
        const QString target = entry->path.isEmpty()
            ? joinRemotePath(m_currentPath, entry->name, isUnixTarget())
            : entry->path;
        navigateTo(target);
    } else {
        readRemoteFile(*entry);
    }
}

void FileBrowserWorkspace::onContextMenuRequested(const QPoint& pos) {
    const QModelIndex idx = m_treeView->indexAt(pos);
    std::optional<core::FileEntry> entryCopy;
    if (idx.isValid()) {
        if (const core::FileEntry* entry = m_model->entryAt(idx.row())) {
            entryCopy = *entry;
        }
    }

    QMenu menu(this);
    QAction* openDirAct = menu.addAction(tr("打开目录"));
    QAction* readAct = menu.addAction(tr("读取内容"));
    QAction* downloadAct = menu.addAction(tr("下载文件"));
    menu.addSeparator();
    QAction* uploadAct = menu.addAction(tr("上传文件到此目录"));
    QAction* mkdirAct = menu.addAction(tr("新建目录"));
    menu.addSeparator();
    QAction* renameAct = menu.addAction(tr("重命名"));
    QAction* deleteAct = menu.addAction(tr("删除"));

    openDirAct->setEnabled(entryCopy.has_value() && entryCopy->isDir);
    readAct->setEnabled(entryCopy.has_value() && !entryCopy->isDir);
    downloadAct->setEnabled(entryCopy.has_value() && !entryCopy->isDir);
    renameAct->setEnabled(entryCopy.has_value());
    deleteAct->setEnabled(entryCopy.has_value());

    QPointer<FileBrowserWorkspace> self(this);
    QAction* chosen = menu.exec(m_treeView->viewport()->mapToGlobal(pos));
    if (!self || !chosen) {
        return;
    }

    if (chosen == openDirAct && entryCopy.has_value() && entryCopy->isDir) {
        const QString target = entryCopy->path.isEmpty()
            ? joinRemotePath(m_currentPath, entryCopy->name, isUnixTarget())
            : entryCopy->path;
        navigateTo(target);
    } else if (chosen == readAct && entryCopy.has_value() && !entryCopy->isDir) {
        readRemoteFile(*entryCopy);
    } else if (chosen == downloadAct && entryCopy.has_value() && !entryCopy->isDir) {
        promptAndDownloadEntry(*entryCopy);
    } else if (chosen == uploadAct) {
        promptAndUploadToCurrentDir();
    } else if (chosen == mkdirAct) {
        promptAndMkdir();
    } else if (chosen == renameAct && entryCopy.has_value()) {
        promptAndRenameEntry(*entryCopy);
    } else if (chosen == deleteAct && entryCopy.has_value()) {
        confirmAndDeleteEntry(*entryCopy);
    }
}

void FileBrowserWorkspace::readRemoteFile(const core::FileEntry& entry) {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    const QString target = entry.path.isEmpty()
        ? joinRemotePath(m_currentPath, entry.name, isUnixTarget())
        : entry.path;

    clearErrorBanner();
    QPointer<FileBrowserWorkspace> guard(this);
    m_api->postRaw(
        QStringLiteral("/agents/%1/files/read").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))),
        encodeFormUrlParams({{QStringLiteral("path"), target}}),
        QStringLiteral("application/x-www-form-urlencoded"),
        [guard, target](const QByteArray& body, int status, const QString& err) {
            if (!guard) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                guard->showErrorBanner(tr("读取文件失败: %1").arg(formatHttpError(status, err)));
                return;
            }
            const QJsonObject data = unwrapEnvelopeObject(body);
            const qint64 taskId = readJsonInt64(data, "task_id");
            if (taskId > 0) {
                guard->trackPendingTask(PendingTaskKind::Read, taskId, target);
                return;
            }
            const QString content = data.contains(QStringLiteral("content"))
                ? data.value(QStringLiteral("content")).toString()
                : QString::fromUtf8(body);
            guard->showFilePreviewDialog(target, content);
        });
}

void FileBrowserWorkspace::showFilePreviewDialog(const QString& filePath, const QString& content) {
    auto* dlg = new QDialog(this);
    dlg->setAttribute(Qt::WA_DeleteOnClose);
    dlg->setWindowTitle(tr("文件内容 · %1").arg(filePath));
    dlg->resize(680, 480);

    auto* layout = new QVBoxLayout(dlg);
    auto* editor = new QPlainTextEdit(dlg);
    editor->setReadOnly(true);
    editor->setFont(theme::Tokens::monoFont(9.5));
    editor->setPlainText(content);
    layout->addWidget(editor, 1);

    auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, dlg);
    connect(buttons, &QDialogButtonBox::rejected, dlg, &QDialog::close);
    layout->addWidget(buttons);
    dlg->show();
}

void FileBrowserWorkspace::promptAndUploadToCurrentDir() {
    const QString localPath = QFileDialog::getOpenFileName(
        this,
        tr("选择要上传的本地文件"),
        QString(),
        tr("所有文件 (*)"));
    if (localPath.isEmpty()) {
        return;
    }
    const QFileInfo fi(localPath);
    const QString remoteDest = joinRemotePath(m_currentPath, fi.fileName(), isUnixTarget());
    uploadFileToPath(localPath, remoteDest);
}

void FileBrowserWorkspace::promptAndDownloadEntry(const core::FileEntry& entry) {
    const QString localDest = QFileDialog::getSaveFileName(
        this,
        tr("保存远程文件"),
        entry.name,
        tr("所有文件 (*)"));
    if (localDest.isEmpty()) {
        return;
    }
    const QString remotePath = entry.path.isEmpty()
        ? joinRemotePath(m_currentPath, entry.name, isUnixTarget())
        : entry.path;
    downloadFileToPath(remotePath, localDest, entry.size);
}

void FileBrowserWorkspace::promptAndMkdir() {
    bool ok = false;
    const QString name = QInputDialog::getText(
        this,
        tr("新建目录"),
        tr("请输入目录名称:"),
        QLineEdit::Normal,
        {},
        &ok);
    const QString trimmed = name.trimmed();
    if (!ok || trimmed.isEmpty() || !m_api || m_beacon.id.isEmpty()) {
        return;
    }
    const QString target = joinRemotePath(m_currentPath, trimmed, isUnixTarget());
    clearErrorBanner();
    QPointer<FileBrowserWorkspace> guard(this);
    m_api->postRaw(
        QStringLiteral("/agents/%1/files/mkdir").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))),
        encodeFormUrlParams({{QStringLiteral("path"), target}}),
        QStringLiteral("application/x-www-form-urlencoded"),
        [guard](const QByteArray& body, int status, const QString& err) {
            if (!guard) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                guard->showErrorBanner(tr("创建目录失败: %1").arg(formatHttpError(status, err)));
                return;
            }
            const qint64 taskId = readJsonInt64(unwrapEnvelopeObject(body), "task_id");
            if (taskId > 0) {
                guard->trackPendingTask(PendingTaskKind::Op, taskId);
            } else {
                guard->refreshDirectory();
            }
        });
}

void FileBrowserWorkspace::promptAndRenameEntry(const core::FileEntry& entry) {
    bool ok = false;
    const QString newName = QInputDialog::getText(
        this,
        tr("重命名"),
        tr("请输入新名称或目标路径:"),
        QLineEdit::Normal,
        entry.name,
        &ok);
    const QString trimmed = newName.trimmed();
    if (!ok || trimmed.isEmpty() || trimmed == entry.name || !m_api || m_beacon.id.isEmpty()) {
        return;
    }
    const QString src = entry.path.isEmpty()
        ? joinRemotePath(m_currentPath, entry.name, isUnixTarget())
        : entry.path;
    const bool hasSep = trimmed.contains(QLatin1Char('/')) || trimmed.contains(QLatin1Char('\\'));
    const QString dst = hasSep ? trimmed : joinRemotePath(m_currentPath, trimmed, isUnixTarget());

    clearErrorBanner();
    QPointer<FileBrowserWorkspace> guard(this);
    m_api->postRaw(
        QStringLiteral("/agents/%1/files/rename").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))),
        encodeFormUrlParams({
            {QStringLiteral("path"), src},
            {QStringLiteral("dest"), dst},
        }),
        QStringLiteral("application/x-www-form-urlencoded"),
        [guard](const QByteArray& body, int status, const QString& err) {
            if (!guard) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                guard->showErrorBanner(tr("重命名失败: %1").arg(formatHttpError(status, err)));
                return;
            }
            const qint64 taskId = readJsonInt64(unwrapEnvelopeObject(body), "task_id");
            if (taskId > 0) {
                guard->trackPendingTask(PendingTaskKind::Op, taskId);
            } else {
                guard->refreshDirectory();
            }
        });
}

void FileBrowserWorkspace::confirmAndDeleteEntry(const core::FileEntry& entry) {
    const QMessageBox::StandardButton ans = QMessageBox::question(
        this,
        tr("确认删除"),
        tr("确定要删除远程路径 \"%1\" 吗？").arg(entry.name),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (ans != QMessageBox::Yes || !m_api || m_beacon.id.isEmpty()) {
        return;
    }
    const QString target = entry.path.isEmpty()
        ? joinRemotePath(m_currentPath, entry.name, isUnixTarget())
        : entry.path;

    clearErrorBanner();
    QPointer<FileBrowserWorkspace> guard(this);
    m_api->postRaw(
        QStringLiteral("/agents/%1/files/delete").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))),
        encodeFormUrlParams({{QStringLiteral("path"), target}}),
        QStringLiteral("application/x-www-form-urlencoded"),
        [guard](const QByteArray& body, int status, const QString& err) {
            if (!guard) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                guard->showErrorBanner(tr("删除失败: %1").arg(formatHttpError(status, err)));
                return;
            }
            const qint64 taskId = readJsonInt64(unwrapEnvelopeObject(body), "task_id");
            if (taskId > 0) {
                guard->trackPendingTask(PendingTaskKind::Op, taskId);
            } else {
                guard->refreshDirectory();
            }
        });
}

void FileBrowserWorkspace::uploadFileToPath(const QString& localPath, const QString& remoteDestPath) {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    if (m_transfer.active) {
        showErrorBanner(tr("当前已有文件传输正在进行，请等待完成或取消后再试"));
        return;
    }

    auto file = std::make_unique<QFile>(localPath);
    if (!file->open(QIODevice::ReadOnly)) {
        showErrorBanner(tr("无法打开本地文件: %1").arg(file->errorString()));
        return;
    }

    const qint64 totalSize = file->size();
    if (totalSize > kMaxTransferBytes) {
        showErrorBanner(tr("文件大小超过 50 MB 上限 (%1)").arg(models::FileTreeModel::formatByteSize(totalSize)));
        return;
    }

    QCryptographicHash hasher(QCryptographicHash::Sha256);
    while (!file->atEnd()) {
        const QByteArray slice = file->read(kChunkSize);
        if (slice.isEmpty() && file->error() != QFileDevice::NoError) {
            showErrorBanner(tr("读取本地文件失败: %1").arg(file->errorString()));
            return;
        }
        if (!slice.isEmpty()) {
            hasher.addData(slice);
        }
    }
    if (!file->seek(0)) {
        showErrorBanner(tr("重置本地文件读取游标失败: %1").arg(file->errorString()));
        return;
    }

    const QString sha256Hex = QString::fromLatin1(hasher.result().toHex());
    const QString fileName = QFileInfo(localPath).fileName();

    clearErrorBanner();
    const quint64 tfGen = ++m_transferGeneration;
    m_uploadFile = std::move(file);
    m_transfer = ActiveTransfer{};
    m_transfer.active = true;
    m_transfer.direction = TransferDirection::Push;
    m_transfer.totalSize = totalSize;
    m_transfer.remotePath = remoteDestPath;
    m_transfer.localPath = localPath;
    m_transfer.filename = fileName;

    showTransferBar(tr("上传 %1 (0 / %2)")
                        .arg(fileName, models::FileTreeModel::formatByteSize(totalSize)),
                    0,
                    totalSize);

    const QJsonObject createPayload{
        {QStringLiteral("direction"), QStringLiteral("push")},
        {QStringLiteral("path"), remoteDestPath},
        {QStringLiteral("total_size"), totalSize},
        {QStringLiteral("sha256"), sha256Hex},
        {QStringLiteral("filename"), fileName},
    };

    QPointer<FileBrowserWorkspace> guard(this);
    m_api->postJson(
        QStringLiteral("/agents/%1/transfers").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))),
        createPayload,
        [guard, tfGen](const QByteArray& body, int status, const QString& err) {
            if (!guard || guard->m_transferGeneration != tfGen || !guard->m_transfer.active ||
                guard->m_transfer.direction != TransferDirection::Push) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                guard->failActiveTransfer(tr("创建上传会话失败: %1").arg(formatHttpError(status, err)));
                return;
            }
            const QJsonObject data = unwrapEnvelopeObject(body);
            const QJsonObject tf = data.value(QStringLiteral("transfer")).isObject()
                ? data.value(QStringLiteral("transfer")).toObject()
                : data;
            const qint64 tid = readJsonInt64(tf, "id");
            if (tid <= 0) {
                guard->failActiveTransfer(tr("服务器未返回有效的传输会话 ID"));
                return;
            }
            guard->m_transfer.transferId = tid;
            guard->m_transfer.offset = readJsonInt64(tf, "committed_offset", 0);
            guard->sendNextUploadChunk();
        });
}

void FileBrowserWorkspace::sendNextUploadChunk() {
    if (!m_transfer.active || m_transfer.direction != TransferDirection::Push ||
        !m_uploadFile || !m_api) {
        return;
    }

    if (!m_uploadFile->seek(m_transfer.offset)) {
        failActiveTransfer(tr("本地文件寻址失败: %1").arg(m_uploadFile->errorString()));
        return;
    }

    const QByteArray chunk = m_uploadFile->read(kChunkSize);
    if (chunk.isEmpty() && m_transfer.totalSize > 0 && m_transfer.offset < m_transfer.totalSize) {
        failActiveTransfer(tr("读取文件分块失败: %1").arg(m_uploadFile->errorString()));
        return;
    }

    const qint64 nextOffset = m_transfer.offset + chunk.size();
    const bool isFinal = (nextOffset >= m_transfer.totalSize);
    m_transfer.sentAtLeastOnce = true;

    showTransferBar(
        tr("上传 %1 (%2 / %3)")
            .arg(m_transfer.filename,
                 models::FileTreeModel::formatByteSize(nextOffset),
                 models::FileTreeModel::formatByteSize(m_transfer.totalSize)),
        nextOffset,
        m_transfer.totalSize);

    const QJsonObject chunkPayload{
        {QStringLiteral("offset"), m_transfer.offset},
        {QStringLiteral("data_base64"), QString::fromLatin1(chunk.toBase64())},
        {QStringLiteral("final"), isFinal},
    };

    const qint64 expectedOffset = nextOffset;
    const quint64 tfGen = m_transferGeneration;
    QPointer<FileBrowserWorkspace> guard(this);
    m_api->putJson(
        QStringLiteral("/agents/%1/transfers/%2/chunk").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))).arg(m_transfer.transferId),
        chunkPayload,
        [guard, expectedOffset, tfGen](const QByteArray& body, int status, const QString& err) {
            if (!guard || guard->m_transferGeneration != tfGen || !guard->m_transfer.active ||
                guard->m_transfer.direction != TransferDirection::Push) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                guard->failActiveTransfer(tr("上传分块失败: %1").arg(formatHttpError(status, err)));
                return;
            }
            const QJsonObject data = unwrapEnvelopeObject(body);
            const QJsonObject tf = data.value(QStringLiteral("transfer")).isObject()
                ? data.value(QStringLiteral("transfer")).toObject()
                : data;
            const QString tfStatus = tf.value(QStringLiteral("status")).toString();
            const qint64 committed = readJsonInt64(tf, "committed_offset", guard->m_transfer.offset);
            const qint64 taskId = readJsonInt64(data, "task_id", 0);

            if (isErrorStatus(tfStatus)) {
                const QString tfErr = tf.value(QStringLiteral("error")).toString();
                guard->failActiveTransfer(tfErr.isEmpty() ? tr("传输失败 (%1)").arg(tfStatus) : tfErr);
                return;
            }

            if (tfStatus == QLatin1String("completed") ||
                (guard->m_transfer.totalSize > 0 &&
                 committed >= expectedOffset &&
                 expectedOffset >= guard->m_transfer.totalSize)) {
                guard->m_transfer.offset = committed;
                guard->completeActiveTransfer(tr("上传完成"));
                return;
            }

            if (guard->m_transfer.totalSize > 0 && committed >= expectedOffset) {
                guard->m_transfer.offset = committed;
                guard->sendNextUploadChunk();
                return;
            }

            if (taskId > 0) {
                guard->m_transfer.waitingTaskId = taskId;
                if (guard->m_transferPollTimer && !guard->m_transferPollTimer->isActive()) {
                    guard->m_transferPollTimer->start();
                }
            } else {
                guard->m_transfer.offset = expectedOffset;
                if (expectedOffset >= guard->m_transfer.totalSize) {
                    guard->completeActiveTransfer(tr("上传完成"));
                } else {
                    guard->sendNextUploadChunk();
                }
            }
        });
}

void FileBrowserWorkspace::downloadFileToPath(const QString& remotePath,
                                              const QString& localDestPath,
                                              qint64 knownSize) {
    if (!m_api || m_beacon.id.isEmpty()) {
        return;
    }
    if (m_transfer.active) {
        showErrorBanner(tr("当前已有文件传输正在进行，请等待完成或取消后再试"));
        return;
    }
    if (knownSize > kMaxTransferBytes) {
        showErrorBanner(tr("文件大小超过 50 MB 上限 (%1)").arg(models::FileTreeModel::formatByteSize(knownSize)));
        return;
    }

    const QString fileName = QFileInfo(localDestPath).fileName();
    clearErrorBanner();
    const quint64 tfGen = ++m_transferGeneration;
    m_transfer = ActiveTransfer{};
    m_transfer.active = true;
    m_transfer.direction = TransferDirection::Pull;
    m_transfer.totalSize = knownSize;
    m_transfer.remotePath = remotePath;
    m_transfer.localPath = localDestPath;
    m_transfer.filename = fileName;

    showTransferBar(tr("准备下载 %1...").arg(fileName), 0, knownSize);

    const QJsonObject createPayload{
        {QStringLiteral("direction"), QStringLiteral("pull")},
        {QStringLiteral("path"), remotePath},
        {QStringLiteral("total_size"), knownSize},
        {QStringLiteral("filename"), fileName},
    };

    QPointer<FileBrowserWorkspace> guard(this);
    m_api->postJson(
        QStringLiteral("/agents/%1/transfers").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))),
        createPayload,
        [guard, tfGen](const QByteArray& body, int status, const QString& err) {
            if (!guard || guard->m_transferGeneration != tfGen || !guard->m_transfer.active ||
                guard->m_transfer.direction != TransferDirection::Pull) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                guard->failActiveTransfer(tr("创建下载会话失败: %1").arg(formatHttpError(status, err)));
                return;
            }
            const QJsonObject data = unwrapEnvelopeObject(body);
            const QJsonObject tf = data.value(QStringLiteral("transfer")).isObject()
                ? data.value(QStringLiteral("transfer")).toObject()
                : data;
            const qint64 tid = readJsonInt64(tf, "id");
            if (tid <= 0) {
                guard->failActiveTransfer(tr("服务器未返回有效的下载会话 ID"));
                return;
            }
            guard->m_transfer.transferId = tid;
            guard->m_transfer.offset = readJsonInt64(tf, "committed_offset", 0);
            guard->requestNextPullChunk();
        });
}

void FileBrowserWorkspace::requestNextPullChunk() {
    if (!m_transfer.active || m_transfer.direction != TransferDirection::Pull || !m_api) {
        return;
    }

    const quint64 tfGen = m_transferGeneration;
    QPointer<FileBrowserWorkspace> guard(this);
    m_api->postJson(
        QStringLiteral("/agents/%1/transfers/%2/resume").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))).arg(m_transfer.transferId),
        QJsonObject{},
        [guard, tfGen](const QByteArray& body, int status, const QString& err) {
            if (!guard || guard->m_transferGeneration != tfGen || !guard->m_transfer.active ||
                guard->m_transfer.direction != TransferDirection::Pull) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                guard->failActiveTransfer(tr("拉取文件分块失败: %1").arg(formatHttpError(status, err)));
                return;
            }
            const QJsonObject data = unwrapEnvelopeObject(body);
            const QJsonObject tf = data.value(QStringLiteral("transfer")).isObject()
                ? data.value(QStringLiteral("transfer")).toObject()
                : data;
            const QString tfStatus = tf.value(QStringLiteral("status")).toString();
            const qint64 committed = readJsonInt64(tf, "committed_offset", guard->m_transfer.offset);
            guard->m_transfer.offset = committed;

            if (tfStatus == QLatin1String("completed")) {
                guard->fetchCompletedPullFile();
                return;
            }
            if (isErrorStatus(tfStatus)) {
                guard->failActiveTransfer(tr("下载失败 (%1)").arg(tfStatus));
                return;
            }

            const qint64 taskId = readJsonInt64(data, "task_id", 0);
            guard->m_transfer.waitingTaskId = taskId;
            if (guard->m_transferPollTimer && !guard->m_transferPollTimer->isActive()) {
                guard->m_transferPollTimer->start();
            }
        });
}

void FileBrowserWorkspace::fetchCompletedPullFile() {
    if (!m_transfer.active || m_transfer.direction != TransferDirection::Pull ||
        !m_api || m_transfer.fetchingFile) {
        return;
    }
    m_transfer.fetchingFile = true;
    if (m_transferPollTimer && m_transferPollTimer->isActive()) {
        m_transferPollTimer->stop();
    }

    const quint64 tfGen = m_transferGeneration;
    const QString filePath =
        QStringLiteral("/agents/%1/transfers/%2/file").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))).arg(m_transfer.transferId);

    if (QNetworkReply* reply = m_api->getStream(filePath)) {
        auto outFile = std::make_unique<QFile>(m_transfer.localPath);
        if (!outFile->open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            const QString errStr = outFile->errorString();
            reply->abort();
            reply->deleteLater();
            failActiveTransfer(tr("保存本地文件失败: %1").arg(errStr));
            return;
        }
        m_downloadFile = std::move(outFile);
        m_downloadReply = reply;

        QPointer<FileBrowserWorkspace> guard(this);
        QPointer<QNetworkReply> replyGuard(reply);
        auto drainAvailableToFile = [guard, replyGuard, tfGen]() -> bool {
            if (!guard || guard->m_transferGeneration != tfGen || !replyGuard || !guard->m_downloadFile) {
                return false;
            }
            const int httpStatus =
                replyGuard->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            if (httpStatus >= 400) {
                return true;
            }
            while (replyGuard->bytesAvailable() > 0) {
                const QByteArray slice = replyGuard->read(kChunkSize);
                if (slice.isEmpty()) {
                    break;
                }
                if (guard->m_downloadFile->write(slice) != slice.size()) {
                    guard->failActiveTransfer(
                        tr("写入本地文件失败: %1").arg(guard->m_downloadFile->errorString()));
                    return false;
                }
            }
            return true;
        };

        connect(reply, &QNetworkReply::readyRead, this, [drainAvailableToFile]() {
            drainAvailableToFile();
        });

        connect(reply, &QNetworkReply::finished, this, [guard, replyGuard, drainAvailableToFile, tfGen]() {
            if (!replyGuard) {
                return;
            }
            const int httpStatus =
                replyGuard->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            const QNetworkReply::NetworkError netErr = replyGuard->error();
            const QString netErrStr = replyGuard->errorString();

            if (!guard || guard->m_transferGeneration != tfGen || !guard->m_transfer.active ||
                guard->m_transfer.direction != TransferDirection::Pull) {
                replyGuard->deleteLater();
                return;
            }

            if (netErr != QNetworkReply::NoError || httpStatus >= 400) {
                const QByteArray errBody = replyGuard->read(8192);
                QString reason = formatHttpError(httpStatus, netErrStr);
                const QJsonObject errObj = unwrapEnvelopeObject(errBody);
                if (!errObj.value(QStringLiteral("error")).toString().isEmpty()) {
                    reason = errObj.value(QStringLiteral("error")).toString();
                }
                guard->m_downloadReply.clear();
                replyGuard->deleteLater();
                guard->failActiveTransfer(tr("下载文件数据失败: %1").arg(reason));
                return;
            }

            if (!drainAvailableToFile()) {
                guard->m_downloadReply.clear();
                replyGuard->deleteLater();
                return;
            }

            if (guard->m_downloadFile) {
                guard->m_downloadFile->flush();
                guard->m_downloadFile->close();
                guard->m_downloadFile.reset();
            }
            guard->m_downloadReply.clear();
            replyGuard->deleteLater();
            guard->completeActiveTransfer(tr("下载完成"));
        });
        return;
    }

    QPointer<FileBrowserWorkspace> guard(this);
    m_api->get(
        filePath,
        [guard, tfGen](const QByteArray& body, int status, const QString& err) {
            if (!guard || guard->m_transferGeneration != tfGen || !guard->m_transfer.active ||
                guard->m_transfer.direction != TransferDirection::Pull) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                guard->failActiveTransfer(tr("下载文件数据失败: %1").arg(formatHttpError(status, err)));
                return;
            }
            QFile out(guard->m_transfer.localPath);
            if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
                guard->failActiveTransfer(tr("保存本地文件失败: %1").arg(out.errorString()));
                return;
            }
            constexpr qint64 kWriteSlice = 256 * 1024;
            qint64 written = 0;
            while (written < body.size()) {
                const qint64 len = qMin(kWriteSlice, static_cast<qint64>(body.size()) - written);
                const qint64 n = out.write(body.constData() + written, len);
                if (n <= 0) {
                    guard->failActiveTransfer(tr("写入本地文件失败: %1").arg(out.errorString()));
                    return;
                }
                written += n;
            }
            out.close();
            guard->completeActiveTransfer(tr("下载完成"));
        });
}

void FileBrowserWorkspace::onTransferPollTimeout() {
    pollActiveTransferStatus();
}

void FileBrowserWorkspace::pollActiveTransferStatus() {
    if (!m_transfer.active || m_transfer.transferId <= 0 || !m_api) {
        if (m_transferPollTimer && m_transferPollTimer->isActive()) {
            m_transferPollTimer->stop();
        }
        return;
    }
    if (m_transfer.pollInFlight) {
        return;
    }
    m_transfer.pollInFlight = true;
    const qint64 tid = m_transfer.transferId;
    const quint64 tfGen = m_transferGeneration;

    QPointer<FileBrowserWorkspace> guard(this);
    m_api->get(
        QStringLiteral("/agents/%1/transfers/%2").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))).arg(tid),
        [guard, tid, tfGen](const QByteArray& body, int status, const QString& err) {
            if (!guard || guard->m_transferGeneration != tfGen || !guard->m_transfer.active || guard->m_transfer.transferId != tid) {
                return;
            }
            guard->m_transfer.pollInFlight = false;
            if (!err.isEmpty() || status < 200 || status >= 300) {
                return;
            }
            const QJsonObject data = unwrapEnvelopeObject(body);
            const QJsonObject tf = data.value(QStringLiteral("transfer")).isObject()
                ? data.value(QStringLiteral("transfer")).toObject()
                : data;
            const QString tfStatus = tf.value(QStringLiteral("status")).toString();
            const qint64 committed = readJsonInt64(tf, "committed_offset", guard->m_transfer.offset);
            const qint64 totalSize = readJsonInt64(tf, "total_size", guard->m_transfer.totalSize);
            if (totalSize > 0) {
                guard->m_transfer.totalSize = totalSize;
            }

            if (isErrorStatus(tfStatus)) {
                const QString tfErr = tf.value(QStringLiteral("error")).toString();
                guard->failActiveTransfer(tfErr.isEmpty() ? tr("传输失败 (%1)").arg(tfStatus) : tfErr);
                return;
            }

            if (guard->m_transfer.direction == TransferDirection::Push) {
                if (tfStatus == QLatin1String("completed") ||
                    (guard->m_transfer.totalSize > 0 &&
                     committed >= guard->m_transfer.totalSize &&
                     guard->m_transfer.sentAtLeastOnce)) {
                    guard->m_transfer.offset = committed;
                    guard->completeActiveTransfer(tr("上传完成"));
                    return;
                }
                if (committed > guard->m_transfer.offset) {
                    guard->m_transfer.offset = committed;
                    guard->m_transfer.waitingTaskId = 0;
                    if (guard->m_transferPollTimer && guard->m_transferPollTimer->isActive()) {
                        guard->m_transferPollTimer->stop();
                    }
                    guard->sendNextUploadChunk();
                }
            } else if (guard->m_transfer.direction == TransferDirection::Pull) {
                guard->showTransferBar(
                    tr("下载 %1 (%2 / %3)")
                        .arg(guard->m_transfer.filename,
                             models::FileTreeModel::formatByteSize(committed),
                             guard->m_transfer.totalSize > 0
                                 ? models::FileTreeModel::formatByteSize(guard->m_transfer.totalSize)
                                 : QStringLiteral("?")),
                    committed,
                    guard->m_transfer.totalSize);

                if (tfStatus == QLatin1String("completed")) {
                    guard->fetchCompletedPullFile();
                    return;
                }
                if (committed > guard->m_transfer.offset) {
                    guard->m_transfer.offset = committed;
                    guard->m_transfer.waitingTaskId = 0;
                    if (guard->m_transferPollTimer && guard->m_transferPollTimer->isActive()) {
                        guard->m_transferPollTimer->stop();
                    }
                    guard->requestNextPullChunk();
                }
            }
        });
}

void FileBrowserWorkspace::cancelActiveTransfer() {
    if (!m_transfer.active) {
        return;
    }
    ++m_transferGeneration;
    if (m_transferPollTimer && m_transferPollTimer->isActive()) {
        m_transferPollTimer->stop();
    }
    if (m_downloadReply) {
        m_downloadReply->disconnect(this);
        m_downloadReply->abort();
        m_downloadReply->deleteLater();
        m_downloadReply.clear();
    }
    if (m_downloadFile) {
        const QString partialPath = m_downloadFile->fileName();
        m_downloadFile->close();
        m_downloadFile.reset();
        if (!partialPath.isEmpty()) {
            QFile::remove(partialPath);
        }
    }
    const qint64 tid = m_transfer.transferId;
    m_transfer = ActiveTransfer{};
    m_uploadFile.reset();
    hideTransferBar();

    if (tid > 0 && m_api && !m_beacon.id.isEmpty()) {
        QPointer<FileBrowserWorkspace> guard(this);
        m_api->deleteReq(
            QStringLiteral("/agents/%1/transfers/%2").arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id))).arg(tid),
            [guard](const QByteArray&, int, const QString&) {
                if (!guard) {
                    return;
                }
            });
    }
}

void FileBrowserWorkspace::completeActiveTransfer(const QString& statusMessage) {
    Q_UNUSED(statusMessage);
    ++m_transferGeneration;
    if (m_transferPollTimer && m_transferPollTimer->isActive()) {
        m_transferPollTimer->stop();
    }
    const bool wasPush = (m_transfer.direction == TransferDirection::Push);
    m_transfer = ActiveTransfer{};
    m_uploadFile.reset();
    m_downloadFile.reset();
    m_downloadReply.clear();
    hideTransferBar();
    if (wasPush) {
        refreshDirectory();
    }
}

void FileBrowserWorkspace::failActiveTransfer(const QString& errorMessage) {
    ++m_transferGeneration;
    if (m_transferPollTimer && m_transferPollTimer->isActive()) {
        m_transferPollTimer->stop();
    }
    if (m_downloadReply) {
        m_downloadReply->disconnect(this);
        m_downloadReply->abort();
        m_downloadReply->deleteLater();
        m_downloadReply.clear();
    }
    if (m_downloadFile) {
        const QString partialPath = m_downloadFile->fileName();
        m_downloadFile->close();
        m_downloadFile.reset();
        if (!partialPath.isEmpty()) {
            QFile::remove(partialPath);
        }
    }
    m_transfer = ActiveTransfer{};
    m_uploadFile.reset();
    hideTransferBar();
    showErrorBanner(errorMessage);
}

void FileBrowserWorkspace::trackPendingTask(PendingTaskKind kind,
                                            qint64 id,
                                            const QString& path,
                                            quint64 lsGeneration) {
    if (id <= 0) {
        return;
    }
    // Only the latest listing may fill the tree: an older, slower `ls` result
    // must not overwrite the directory the operator has already moved to.
    if (kind == PendingTaskKind::Ls) {
        if (lsGeneration != m_lsGeneration) {
            return;
        }
        m_pendingTasks.removeIf([id](const PendingTask& t) {
            return t.kind == PendingTaskKind::Ls && t.id != id;
        });
    }
    for (PendingTask& existing : m_pendingTasks) {
        if (existing.id == id) {
            existing.kind = kind;
            existing.lsGeneration = lsGeneration;
            if (!path.isEmpty()) {
                existing.path = path;
            }
            if (m_taskPollTimer && !m_taskPollTimer->isActive()) {
                m_taskPollTimer->start();
            }
            return;
        }
    }
    m_pendingTasks.append(PendingTask{kind, id, path, 0, lsGeneration});
    if (m_taskPollTimer && !m_taskPollTimer->isActive()) {
        m_taskPollTimer->start();
    }
}

void FileBrowserWorkspace::onPendingTaskPollTimeout() {
    if (m_pendingTasks.isEmpty()) {
        if (m_taskPollTimer) {
            m_taskPollTimer->stop();
        }
        return;
    }
    const QList<PendingTask> snapshot = m_pendingTasks;
    for (const PendingTask& pending : snapshot) {
        fetchPendingTaskResult(pending.id);
    }
}

// Directory listings and file operations finish on the beacon asynchronously.
// The WebSocket task_update frame carries at most a 200-char preview, and
// silent types such as "ls" are not broadcast at all, so the browser settles
// every operation from the full task detail (GET /agents/:id/tasks/:taskId).
void FileBrowserWorkspace::fetchPendingTaskResult(qint64 id) {
    if (!m_api || id <= 0 || m_taskFetchInFlight.contains(id)) {
        return;
    }
    m_taskFetchInFlight.insert(id);
    QPointer<FileBrowserWorkspace> guard(this);
    m_api->get(
        QStringLiteral("/agents/%1/tasks/%2")
            .arg(QString::fromLatin1(QUrl::toPercentEncoding(m_beacon.id)))
            .arg(id),
        [guard, id](const QByteArray& body, int status, const QString& err) {
            if (!guard) {
                return;
            }
            guard->m_taskFetchInFlight.remove(id);
            PendingTask pending;
            bool found = false;
            for (const PendingTask& candidate : guard->m_pendingTasks) {
                if (candidate.id == id) {
                    pending = candidate;
                    found = true;
                    break;
                }
            }
            if (!found) {
                return;
            }
            if (!err.isEmpty() || status < 200 || status >= 300) {
                // A transient transport or 5xx failure is retried for a few
                // ticks. A 404 (task row absent / not visible) is terminal.
                const bool terminal = status == 404 || status == 403 || status == 400;
                for (PendingTask& candidate : guard->m_pendingTasks) {
                    if (candidate.id == id) {
                        ++candidate.transientFailures;
                        if (terminal || candidate.transientFailures >= 4) {
                            guard->failPendingTask(candidate, formatHttpError(status, err));
                            guard->m_pendingTasks.removeIf([id](const PendingTask& t) { return t.id == id; });
                        }
                        break;
                    }
                }
                return;
            }
            const QJsonObject data = unwrapEnvelopeObject(body);
            const QString taskStatus = data.value(QStringLiteral("status")).toString().trimmed().toLower();
            if (taskStatus.isEmpty()) {
                for (PendingTask& candidate : guard->m_pendingTasks) {
                    if (candidate.id == id && ++candidate.transientFailures >= 4) {
                        guard->failPendingTask(candidate, guard->tr("服务器返回的任务详情缺少状态"));
                        guard->m_pendingTasks.removeIf([id](const PendingTask& t) { return t.id == id; });
                        break;
                    }
                }
                return;
            }
            if (isSuccessStatus(taskStatus)) {
                guard->finishPendingTask(pending, data);
                guard->m_pendingTasks.removeIf([id](const PendingTask& t) { return t.id == id; });
                return;
            }
            if (taskStatus == QLatin1String("pending_approval")) {
                guard->failPendingTask(pending, guard->tr("任务 #%1 正在等待另一名操作员审批，获批后才会下发到目标").arg(id));
                guard->m_pendingTasks.removeIf([id](const PendingTask& t) { return t.id == id; });
                return;
            }
            if (isErrorStatus(taskStatus)) {
                // Failed directory/file tasks may report their cause in either
                // error (server-side failure) or result (agent-side failure).
                // A non-empty result must be shown, not replaced by the status.
                const QString errText = data.value(QStringLiteral("error")).toString().trimmed();
                const QString resText = data.value(QStringLiteral("result")).toString().trimmed();
                QString detail = errText;
                if (detail.isEmpty()) {
                    detail = resText.isEmpty() ? taskStatus : resText;
                }
                guard->failPendingTask(pending, detail.isEmpty() ? taskStatus : detail);
                guard->m_pendingTasks.removeIf([id](const PendingTask& t) { return t.id == id; });
                return;
            }
            // pending / running / sent: keep polling until a terminal state.
        });
}

void FileBrowserWorkspace::finishPendingTask(const PendingTask& pending, const QJsonObject& data) {
    const QString result = data.value(QStringLiteral("result")).toString();
    switch (pending.kind) {
    case PendingTaskKind::Ls:
        if (pending.lsGeneration != m_lsGeneration) {
            return;
        }
        m_model->setEntries(parseLsText(result, pending.path, isUnixTarget()));
        break;
    case PendingTaskKind::Drives:
        applyDrivesText(result);
        break;
    case PendingTaskKind::Read:
        showFilePreviewDialog(pending.path, result);
        break;
    case PendingTaskKind::Op:
        refreshDirectory();
        break;
    }
}

void FileBrowserWorkspace::failPendingTask(const PendingTask& pending, const QString& detail) {
    const QString reason = detail.isEmpty() ? tr("未知错误") : detail;
    switch (pending.kind) {
    case PendingTaskKind::Ls:
        if (pending.lsGeneration != m_lsGeneration) {
            return;
        }
        showErrorBanner(tr("目录列举失败: %1").arg(reason));
        break;
    case PendingTaskKind::Drives:
        showErrorBanner(tr("获取驱动器失败: %1").arg(reason));
        break;
    case PendingTaskKind::Read:
        showErrorBanner(tr("读取文件失败: %1").arg(reason));
        break;
    case PendingTaskKind::Op:
        showErrorBanner(tr("文件操作失败: %1").arg(reason));
        break;
    }
}

void FileBrowserWorkspace::onTaskUpdated(const core::Task& task) {
    if (task.beaconId != m_beacon.id) {
        return;
    }

    const qint64 tid = task.id.toLongLong();
    if (tid <= 0) {
        return;
    }

    // Terminal notification for a tracked directory/file task: pull the full
    // result over REST instead of trusting the WebSocket preview.
    bool tracked = false;
    for (const PendingTask& pending : m_pendingTasks) {
        if (pending.id == tid) {
            tracked = true;
            break;
        }
    }
    if (tracked) {
        const QString lower = task.status.trimmed().toLower();
        if (isSuccessStatus(lower) || isErrorStatus(lower) ||
            (lower == QLatin1String("pending_approval") && task.type != QLatin1String("upload") &&
             task.type != QLatin1String("download"))) {
            fetchPendingTaskResult(tid);
        }
        return;
    }

    if (m_transfer.active && m_transfer.waitingTaskId > 0 && tid == m_transfer.waitingTaskId) {
        if (isErrorStatus(task.status)) {
            failActiveTransfer(tr("传输任务失败: %1").arg(task.output.isEmpty() ? task.status : task.output));
        } else if (isSuccessStatus(task.status)) {
            pollActiveTransferStatus();
        }
    }
}

} // namespace zshell::ui
