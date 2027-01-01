#include <QtTest/QtTest>

#include <QApplication>
#include <QComboBox>
#include <QCoreApplication>
#include <QDockWidget>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSettings>
#include <QSortFilterProxyModel>
#include <QStandardItem>
#include <QStandardItemModel>
#include <QStandardPaths>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QTimer>
#include <QTreeView>
#include <QUrl>
#include <QUrlQuery>
#include <memory>

#include "core/app_state.h"
#include "core/models.h"
#include "models/file_tree_model.h"
#include "net/api_client.h"
#include "net/transport_iface.h"
#include "ui/main_window.h"
#include "ui/theme/light_palette.h"
#include "ui/views/sessions_view.h"
#include "ui/workspaces/file_browser_workspace.h"
#include "ui/workspaces/process_tree_workspace.h"
#include "ui/workspaces/workspace_window.h"

namespace {

struct RecordedRequest {
    QString method;
    QString path;
    QJsonValue jsonBody;
    QByteArray rawBody;
    QString contentType;
};

class MockFileProcessTransport : public zshell::net::TransportIface {
    Q_OBJECT
public:
    explicit MockFileProcessTransport(QObject* parent = nullptr) : TransportIface(parent) {}

    void setBaseUrl(const QUrl& url) override { m_baseUrl = url; }
    QUrl baseUrl() const override { return m_baseUrl; }

    void login(const QString&, const QString&, zshell::net::ApiCallback) override {}

    void get(const QString& path, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("GET"), path, {}, {}, {}});
        if (nextGetErrorStatus >= 400 && path.contains(QLatin1String("process-tree"))) {
            if (cb) {
                cb(QByteArrayLiteral("{\"success\":false,\"error\":\"snapshot unavailable\"}"),
                   nextGetErrorStatus,
                   QStringLiteral("snapshot unavailable"));
            }
            return;
        }
        if (path.contains(QLatin1String("/transfers/42/file"))) {
            if (cb) {
                cb(downloadPayload, 200, {});
            }
            return;
        }
        if (path.endsWith(QLatin1String("/transfers/42")) && !transferStatusResponse.isEmpty()) {
            if (cb) {
                cb(transferStatusResponse, 200, {});
            }
            return;
        }
        if (path.contains(QLatin1String("/process-tree")) && deferProcessTreeGet && cb) {
            deferredProcessTreeCallbacks.append(std::move(cb));
            return;
        }
        if (path.contains(QLatin1String("/process-tree")) && !processTreeResponse.isEmpty()) {
            if (cb) {
                cb(processTreeResponse, 200, {});
            }
            return;
        }
        // Contract-faithful task detail: `ls`/`drives`/`mkdir` are silent task
        // types (no WebSocket broadcast), and the broadcast that does go out
        // for other types carries only a 200-char preview. The file browser
        // has to settle these by polling the task detail endpoint.
        auto detailIt = taskDetails.constFind(path);
        if (detailIt != taskDetails.constEnd()) {
            if (cb) {
                cb(detailIt.value(), 200, {});
            }
            return;
        }
        if (cb) {
            cb(QByteArrayLiteral("{}"), 200, {});
        }
    }

    void postJson(const QString& path, const QJsonValue& body, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("POST"), path, body, {}, QStringLiteral("application/json")});
        if (path.endsWith(QLatin1String("/transfers"))) {
            if (deferTransferCreate && cb) {
                deferredTransferCreateCallbacks.append(std::move(cb));
                return;
            }
            transferCommittedOffset = 0;
            const qint64 totalSize = body.toObject().value(QStringLiteral("total_size")).toInteger();
            const QString dir = body.toObject().value(QStringLiteral("direction")).toString();
            const QString remote = body.toObject().value(QStringLiteral("path")).toString();
            const QJsonObject transfer{
                {QStringLiteral("id"), 42},
                {QStringLiteral("direction"), dir},
                {QStringLiteral("remote_path"), remote},
                {QStringLiteral("total_size"), totalSize},
                {QStringLiteral("committed_offset"), 0},
                {QStringLiteral("status"), QStringLiteral("active")},
            };
            const QJsonObject resp{
                {QStringLiteral("success"), true},
                {QStringLiteral("data"), QJsonObject{{QStringLiteral("transfer"), transfer}}},
            };
            if (cb) {
                cb(QJsonDocument(resp).toJson(QJsonDocument::Compact), 200, {});
            }
            return;
        }
        if (path.endsWith(QLatin1String("/transfers/42/resume"))) {
            const QString statusStr = resumeReturnsCompleted ? QStringLiteral("completed") : QStringLiteral("active");
            const qint64 committed = resumeReturnsCompleted ? downloadPayload.size() : 0;
            const QJsonObject transfer{
                {QStringLiteral("id"), 42},
                {QStringLiteral("committed_offset"), committed},
                {QStringLiteral("status"), statusStr},
            };
            const QJsonObject resp{
                {QStringLiteral("success"), true},
                {QStringLiteral("data"), QJsonObject{{QStringLiteral("task_id"), 100}, {QStringLiteral("transfer"), transfer}}},
            };
            if (cb) {
                cb(QJsonDocument(resp).toJson(QJsonDocument::Compact), 200, {});
            }
            return;
        }
        if (path.endsWith(QLatin1String("/drives"))) {
            const QJsonObject resp{
                {QStringLiteral("success"), true},
                {QStringLiteral("data"), QJsonObject{{QStringLiteral("task_id"), 301}, {QStringLiteral("status"), QStringLiteral("pending")}}},
            };
            if (cb) {
                cb(QJsonDocument(resp).toJson(QJsonDocument::Compact), 200, {});
            }
            return;
        }
        if (cb) {
            cb(QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {});
        }
    }

    void putJson(const QString& path, const QJsonValue& body, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("PUT"), path, body, {}, QStringLiteral("application/json")});
        if (path.contains(QLatin1String("/transfers/")) && path.endsWith(QLatin1String("/chunk"))) {
            const QJsonObject obj = body.toObject();
            const QByteArray decoded = QByteArray::fromBase64(
                obj.value(QStringLiteral("data_base64")).toString().toLatin1());
            uploadedChunkSizes.append(decoded.size());
            uploadedBytes.append(decoded);
            transferCommittedOffset += decoded.size();
            const bool isFinal = obj.value(QStringLiteral("final")).toBool();
            const bool markDone = isFinal && !deferChunkCompletion;
            const QJsonObject transfer{
                {QStringLiteral("id"), 42},
                {QStringLiteral("committed_offset"), transferCommittedOffset},
                {QStringLiteral("status"), markDone ? QStringLiteral("completed") : QStringLiteral("active")},
            };
            const QJsonObject resp{
                {QStringLiteral("success"), true},
                {QStringLiteral("data"), QJsonObject{
                    {QStringLiteral("task_id"), 99},
                    {QStringLiteral("transfer"), transfer},
                }},
            };
            if (cb) {
                cb(QJsonDocument(resp).toJson(QJsonDocument::Compact), 200, {});
            }
            return;
        }
        if (cb) {
            cb(QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {});
        }
    }

    void deleteReq(const QString& path, zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("DELETE"), path, {}, {}, {}});
        if (cb) {
            cb(QByteArrayLiteral("{\"success\":true}"), 200, {});
        }
    }

    void postRaw(const QString& path,
                 const QByteArray& data,
                 const QString& contentType,
                 zshell::net::ApiCallback cb) override {
        requests.append({QStringLiteral("POST_RAW"), path, {}, data, contentType});
        if (path.endsWith(QLatin1String("/files/ls"))) {
            const qint64 taskId = nextLsTaskId > 0 ? nextLsTaskId++ : 300;
            const QByteArray payload = QJsonDocument(QJsonObject{
                {QStringLiteral("success"), true},
                {QStringLiteral("data"), QJsonObject{
                    {QStringLiteral("task_id"), taskId},
                    {QStringLiteral("queued"), true},
                    {QStringLiteral("kind"), QStringLiteral("ls_task")},
                }},
            }).toJson(QJsonDocument::Compact);
            if (deferLsResponse && cb) {
                deferredLsCallbacks.append([cb = std::move(cb), payload]() mutable {
                    cb(payload, 200, {});
                });
                return;
            }
            if (cb) {
                cb(payload, 200, {});
            }
            return;
        }
        if (path.endsWith(QLatin1String("/files/mkdir"))) {
            const QJsonObject resp{
                {QStringLiteral("success"), true},
                {QStringLiteral("data"), QJsonObject{{QStringLiteral("task_id"), 302}, {QStringLiteral("status"), QStringLiteral("pending")}}},
            };
            if (cb) {
                cb(QJsonDocument(resp).toJson(QJsonDocument::Compact), 200, {});
            }
            return;
        }
        if (cb) {
            cb(QByteArrayLiteral("{\"success\":true,\"data\":{}}"), 200, {});
        }
    }

    QNetworkReply* getStream(const QString& path) override {
        if (streamClient) {
            return streamClient->getStream(path);
        }
        return nullptr;
    }

    QList<RecordedRequest> requests;
    QHash<QString, QByteArray> taskDetails;
    QByteArray processTreeResponse;
    QByteArray downloadPayload;
    QByteArray transferStatusResponse;
    bool deferTransferCreate = false;
    QList<zshell::net::ApiCallback> deferredTransferCreateCallbacks;
    bool deferChunkCompletion = false;
    bool resumeReturnsCompleted = true;
    bool deferLsResponse = false;
    bool deferProcessTreeGet = false;
    qint64 nextLsTaskId = 0;
    QList<std::function<void()>> deferredLsCallbacks;
    QList<zshell::net::ApiCallback> deferredProcessTreeCallbacks;
    zshell::net::ApiClient* streamClient = nullptr;
    int nextGetErrorStatus = 0;
    qint64 transferCommittedOffset = 0;
    QList<qsizetype> uploadedChunkSizes;
    QByteArray uploadedBytes;

private:
    QUrl m_baseUrl;
};

zshell::core::Beacon makeBeacon(const QString& id,
                                   const QString& hostname = QStringLiteral("WIN-APP01")) {
    zshell::core::Beacon b;
    b.id = id;
    b.hostname = hostname;
    b.internalIp = QStringLiteral("10.10.1.5");
    b.username = QStringLiteral("CORP\\svc");
    b.os = QStringLiteral("windows");
    b.arch = QStringLiteral("amd64");
    b.status = QStringLiteral("online");
    return b;
}

int countModelItems(const QAbstractItemModel* model, const QModelIndex& parent = QModelIndex()) {
    int total = 0;
    const int rows = model->rowCount(parent);
    for (int r = 0; r < rows; ++r) {
        ++total;
        total += countModelItems(model, model->index(r, 0, parent));
    }
    return total;
}

QModelIndex findPidIndex(const QAbstractItemModel* model, int targetPid, const QModelIndex& parent = QModelIndex()) {
    const int rows = model->rowCount(parent);
    for (int r = 0; r < rows; ++r) {
        const QModelIndex idx = model->index(r, 0, parent);
        if (idx.data(Qt::DisplayRole).toString().toInt() == targetPid) {
            return idx;
        }
        const QModelIndex childFound = findPidIndex(model, targetPid, idx);
        if (childFound.isValid()) {
            return childFound;
        }
    }
    return {};
}

} // namespace

class FileAndProcessTest : public QObject {
    Q_OBJECT

private:
    std::unique_ptr<QTemporaryDir> m_tempDir;

private slots:
    void initTestCase() {
        QStandardPaths::setTestModeEnabled(true);
        m_tempDir = std::make_unique<QTemporaryDir>(
            QCoreApplication::applicationDirPath() + QStringLiteral("/file-proc-test-XXXXXX"));
        QVERIFY2(m_tempDir->isValid(), qPrintable(m_tempDir->errorString()));
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, m_tempDir->path());
        if (auto* app = qobject_cast<QApplication*>(QCoreApplication::instance())) {
            zshell::theme::applyLightTheme(*app);
        }
    }

    void cleanupTestCase() {
        m_tempDir.reset();
    }

    void processTreeBuildsParentChildHierarchyAndHandlesOrphans() {
        QList<zshell::core::ProcessNode> nodes;
        nodes.append({4, 0, QStringLiteral("System"), QStringLiteral("NT AUTHORITY\\SYSTEM"), QStringLiteral("amd64"), {}});
        nodes.append({100, 4, QStringLiteral("services.exe"), QStringLiteral("SYSTEM"), QStringLiteral("amd64"), QStringLiteral("C:\\Windows\\System32\\services.exe")});
        nodes.append({200, 100, QStringLiteral("svchost.exe"), QStringLiteral("LOCAL SERVICE"), QStringLiteral("amd64"), QStringLiteral("C:\\Windows\\System32\\svchost.exe")});
        nodes.append({300, 9999, QStringLiteral("orphan.exe"), QStringLiteral("user"), QStringLiteral("amd64"), {}});
        nodes.append({400, 400, QStringLiteral("selfloop.exe"), QStringLiteral("user"), QStringLiteral("amd64"), {}});
        nodes.append({500, 501, QStringLiteral("cycle_a.exe"), QStringLiteral("user"), QStringLiteral("amd64"), {}});
        nodes.append({501, 500, QStringLiteral("cycle_b.exe"), QStringLiteral("user"), QStringLiteral("amd64"), {}});

        std::unique_ptr<QStandardItemModel> model(
            zshell::ui::ProcessTreeWorkspace::buildProcessTreeModel(nodes));
        QVERIFY(model != nullptr);
        QCOMPARE(countModelItems(model.get()), 7);

        const QModelIndex idx4 = findPidIndex(model.get(), 4);
        const QModelIndex idx100 = findPidIndex(model.get(), 100);
        const QModelIndex idx200 = findPidIndex(model.get(), 200);
        const QModelIndex idx300 = findPidIndex(model.get(), 300);
        const QModelIndex idx400 = findPidIndex(model.get(), 400);
        const QModelIndex idx500 = findPidIndex(model.get(), 500);
        const QModelIndex idx501 = findPidIndex(model.get(), 501);

        QVERIFY(idx4.isValid());
        QVERIFY(idx100.isValid());
        QVERIFY(idx200.isValid());
        QVERIFY(idx300.isValid());
        QVERIFY(idx400.isValid());
        QVERIFY(idx500.isValid());
        QVERIFY(idx501.isValid());

        QVERIFY(!idx4.parent().isValid());
        QCOMPARE(idx100.parent(), idx4);
        QCOMPARE(idx200.parent(), idx100);
        QVERIFY(!idx300.parent().isValid());
        QVERIFY(!idx400.parent().isValid());
    }

    void fileTreeModelSortsDirectoriesBeforeFiles() {
        zshell::models::FileTreeModel model;
        QList<zshell::core::FileEntry> entries;
        entries.append({QStringLiteral("Zebra.bin"), QStringLiteral("C:\\Zebra.bin"), false, 2048, QStringLiteral("2026-01-01"), QStringLiteral("-rw-")});
        entries.append({QStringLiteral("zeta"), QStringLiteral("C:\\zeta"), true, 0, QStringLiteral("2026-01-01"), QStringLiteral("drwx")});
        entries.append({QStringLiteral("alpha.txt"), QStringLiteral("C:\\alpha.txt"), false, 512, QStringLiteral("2026-01-01"), QStringLiteral("-rw-")});
        entries.append({QStringLiteral("Beta"), QStringLiteral("C:\\Beta"), true, 0, QStringLiteral("2026-01-01"), QStringLiteral("drwx")});

        model.setEntries(entries);
        QCOMPARE(model.rowCount(), 4);

        QCOMPARE(model.entryAt(0)->name, QStringLiteral("Beta"));
        QVERIFY(model.entryAt(0)->isDir);
        QCOMPARE(model.entryAt(1)->name, QStringLiteral("zeta"));
        QVERIFY(model.entryAt(1)->isDir);
        QCOMPARE(model.entryAt(2)->name, QStringLiteral("alpha.txt"));
        QVERIFY(!model.entryAt(2)->isDir);
        QCOMPARE(model.entryAt(3)->name, QStringLiteral("Zebra.bin"));
        QVERIFY(!model.entryAt(3)->isDir);

        QCOMPARE(zshell::models::FileTreeModel::formatByteSize(0), QStringLiteral("0 B"));
        QCOMPARE(zshell::models::FileTreeModel::formatByteSize(1536), QStringLiteral("1.5 KB"));
        QCOMPARE(zshell::models::FileTreeModel::formatByteSize(2LL * 1024 * 1024), QStringLiteral("2.0 MB"));
        QCOMPARE(zshell::models::FileTreeModel::formatByteSize(1024LL * 1024 * 1024), QStringLiteral("1.0 GB"));
    }

    void processTreeWorkspaceFiltersRecursivelyAndSurfacesErrors() {
        zshell::core::AppState state;
        MockFileProcessTransport transport;
        transport.processTreeResponse = QByteArrayLiteral(
            R"({"success":true,"data":{"processes":"PID\tPPID\tUSER\tNAME\n4\t0\tSYSTEM\tSystem\n100\t4\tSYSTEM\tservices.exe\n200\t100\tSVC\tsvchost.exe\n","source":"process_tree","kind":"process_tree","collected_at":"2026-12-01T10:00:00Z"}})");

        zshell::ui::ProcessTreeWorkspace procWs(makeBeacon(QStringLiteral("b-proc")), &state, &transport);

        auto* treeView = procWs.findChild<QTreeView*>(QStringLiteral("processTreeView"));
        auto* searchEdit = procWs.findChild<QLineEdit*>(QStringLiteral("processSearchEdit"));
        auto* errorBanner = procWs.findChild<QWidget*>(QStringLiteral("processErrorBanner"));
        QVERIFY(treeView && searchEdit && errorBanner);
        QVERIFY(errorBanner->isHidden());

        // Filtering for grandchild "svchost" must keep ancestor chain (4 -> 100 -> 200) visible.
        searchEdit->setText(QStringLiteral("svchost"));
        const QAbstractItemModel* viewModel = treeView->model();
        QVERIFY(viewModel != nullptr);
        const QModelIndex rootIdx = viewModel->index(0, 0);
        QVERIFY(rootIdx.isValid());
        QCOMPARE(rootIdx.data(Qt::DisplayRole).toString(), QStringLiteral("4"));
        const QModelIndex childIdx = viewModel->index(0, 0, rootIdx);
        QVERIFY(childIdx.isValid());
        QCOMPARE(childIdx.data(Qt::DisplayRole).toString(), QStringLiteral("100"));
        const QModelIndex grandIdx = viewModel->index(0, 0, childIdx);
        QVERIFY(grandIdx.isValid());
        QCOMPARE(grandIdx.data(Qt::DisplayRole).toString(), QStringLiteral("200"));

        // Refresh failure surfaces error banner cleanly.
        transport.nextGetErrorStatus = 404;
        auto* refreshBtn = procWs.findChild<QPushButton*>(QStringLiteral("processRefreshBtn"));
        QVERIFY(refreshBtn != nullptr);
        refreshBtn->click();
        QVERIFY(!errorBanner->isHidden());
    }

    void fileBrowserStreamsChunkedUploadAndMountsInMainWindow() {
        zshell::core::AppState state;
        MockFileProcessTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-file-mw"));
        state.setBeacons({beacon});

        // Create a 600 KB local file (must stream in 256 KB + 256 KB + 88 KB = 3 chunks).
        const QString uploadSrc = m_tempDir->filePath(QStringLiteral("payload.bin"));
        QByteArray expectedBytes(600 * 1024, 'A');
        for (int i = 0; i < expectedBytes.size(); ++i) {
            expectedBytes[i] = static_cast<char>('A' + (i % 26));
        }
        {
            QFile f(uploadSrc);
            QVERIFY(f.open(QIODevice::WriteOnly));
            QCOMPARE(f.write(expectedBytes), expectedBytes.size());
        }

        zshell::ui::FileBrowserWorkspace fileWs(beacon, &state, &transport);
        fileWs.uploadFileToPath(uploadSrc, QStringLiteral("C:\\Temp\\payload.bin"));

        QTRY_COMPARE_WITH_TIMEOUT(transport.uploadedChunkSizes.size(), 3, 2000);
        QCOMPARE(transport.uploadedChunkSizes.at(0), qsizetype(256 * 1024));
        QCOMPARE(transport.uploadedChunkSizes.at(1), qsizetype(256 * 1024));
        QCOMPARE(transport.uploadedChunkSizes.at(2), qsizetype(88 * 1024));
        QCOMPARE(transport.uploadedBytes, expectedBytes);

        // Verify MainWindow opens FileBrowserWorkspace and ProcessTreeWorkspace
        // as independent top-level windows from the beacon context-menu route.
        zshell::ui::MainWindow win(&state, &transport);
        win.sessionsView()->selectBeaconById(QStringLiteral("b-file-mw"));
        QVERIFY(win.findChild<QDockWidget*>(QStringLiteral("inspectorDrawer")) == nullptr);
        QVERIFY(win.findChild<QDockWidget*>(QStringLiteral("workspaceDock")) == nullptr);

        win.openBeaconWorkspace(QStringLiteral("files"), beacon);
        QVERIFY(win.hasWorkspaceWindow(QStringLiteral("files:b-file-mw")));
        auto* filesWindow = win.workspaceWindow(QStringLiteral("files:b-file-mw"));
        QVERIFY(filesWindow != nullptr);
        QVERIFY(filesWindow->isWindow());
        QVERIFY(filesWindow->isVisible());
        QVERIFY(qobject_cast<zshell::ui::FileBrowserWorkspace*>(filesWindow->content()) != nullptr);

        win.openBeaconWorkspace(QStringLiteral("process"), beacon);
        QVERIFY(win.hasWorkspaceWindow(QStringLiteral("process:b-file-mw")));
        auto* processWindow = win.workspaceWindow(QStringLiteral("process:b-file-mw"));
        QVERIFY(processWindow != nullptr);
        QVERIFY(processWindow->isWindow());
        QVERIFY(processWindow->isVisible());
        QVERIFY(processWindow != filesWindow);
        QVERIFY(qobject_cast<zshell::ui::ProcessTreeWorkspace*>(processWindow->content()) != nullptr);
        QCOMPARE(win.workspaceWindowCount(), 2);

        // Verify chunked pull download writes file cleanly and TSV ls parsing handles dirs/files.
        transport.downloadPayload = QByteArrayLiteral("downloaded-chunk-bytes-0123456789");
        const QString downloadDst = m_tempDir->filePath(QStringLiteral("pulled.bin"));
        fileWs.downloadFileToPath(QStringLiteral("C:\\Temp\\pulled.bin"), downloadDst, transport.downloadPayload.size());
        QTRY_VERIFY_WITH_TIMEOUT(QFile::exists(downloadDst), 2000);
        {
            QFile dl(downloadDst);
            QVERIFY(dl.open(QIODevice::ReadOnly));
            QCOMPARE(dl.readAll(), transport.downloadPayload);
        }

        const auto parsedEntries = zshell::ui::FileBrowserWorkspace::parseLsText(
            QStringLiteral("Type\tName\tSize\tModified\nFILE\tz.log\t1536\t2026-12-01\nDIR\talpha\t-\t2026-12-01\n"),
            QStringLiteral("C:\\Temp"),
            false);
        QCOMPARE(parsedEntries.size(), 2);
        QCOMPARE(zshell::ui::FileBrowserWorkspace::parentRemotePath(QStringLiteral("C:\\Temp\\Sub"), false),
                 QStringLiteral("C:\\Temp"));
        QCOMPARE(zshell::ui::FileBrowserWorkspace::parentRemotePath(QStringLiteral("/var/log"), true),
                 QStringLiteral("/var"));
    }

    void zeroByteUploadWaitsForCompletedStatus() {
        zshell::core::AppState state;
        MockFileProcessTransport transport;
        transport.deferChunkCompletion = true;

        const QString emptySrc = m_tempDir->filePath(QStringLiteral("empty.txt"));
        {
            QFile f(emptySrc);
            QVERIFY(f.open(QIODevice::WriteOnly));
        }

        zshell::ui::FileBrowserWorkspace fileWs(makeBeacon(QStringLiteral("b-zero")), &state, &transport);
        auto* transferBar = fileWs.findChild<QWidget*>(QStringLiteral("fileTransferBar"));
        QVERIFY(transferBar != nullptr);

        fileWs.uploadFileToPath(emptySrc, QStringLiteral("C:\\Temp\\empty.txt"));

        // 0-byte upload must send exactly 1 chunk and remain active (not complete early or loop)
        // while server status is still "active".
        QTRY_COMPARE_WITH_TIMEOUT(transport.uploadedChunkSizes.size(), 1, 2000);
        QCOMPARE(transport.uploadedChunkSizes.at(0), qsizetype(0));
        QTest::qWait(50);
        QCOMPARE(transport.uploadedChunkSizes.size(), 1);
        QVERIFY(!transferBar->isHidden());

        // Now server finishes task 99 and reports transfer status "completed".
        transport.transferStatusResponse = QByteArrayLiteral(
            R"({"success":true,"data":{"transfer":{"id":42,"committed_offset":0,"status":"completed"}}})");
        zshell::core::Task doneTask;
        doneTask.id = QStringLiteral("99");
        doneTask.beaconId = QStringLiteral("b-zero");
        doneTask.type = QStringLiteral("upload");
        doneTask.status = QStringLiteral("completed");
        emit state.taskUpdated(doneTask);

        QTRY_VERIFY_WITH_TIMEOUT(transferBar->isHidden(), 2000);
    }

    void streamingDownloadUsesGetStreamAndGuardsDuplicates() {
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost, 0));

        const QByteArray streamBody = QByteArrayLiteral("streamed-chunk-1|") + QByteArray(128 * 1024, 'Z');
        int fileGetCount = 0;
        QObject::connect(&server, &QTcpServer::newConnection, &server, [&]() {
            while (QTcpSocket* sock = server.nextPendingConnection()) {
                QObject::connect(sock, &QTcpSocket::readyRead, sock, [sock, &streamBody, &fileGetCount]() {
                    const QByteArray req = sock->readAll();
                    if (req.contains("/transfers/42/file")) {
                        ++fileGetCount;
                        const QByteArray hdr = QByteArrayLiteral(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                            "Connection: close\r\nContent-Length: ") +
                            QByteArray::number(streamBody.size()) + QByteArrayLiteral("\r\n\r\n");
                        sock->write(hdr);
                        sock->write(streamBody);
                        sock->flush();
                        sock->disconnectFromHost();
                    }
                });
            }
        });

        zshell::core::AppState state;
        zshell::net::ApiClient streamApi;
        streamApi.setBaseUrl(QUrl(QStringLiteral("http://127.0.0.1:%1").arg(server.serverPort())));

        MockFileProcessTransport transport;
        transport.streamClient = &streamApi;
        transport.resumeReturnsCompleted = false;
        transport.downloadPayload = streamBody;

        zshell::ui::FileBrowserWorkspace fileWs(makeBeacon(QStringLiteral("b-stream")), &state, &transport);
        const QString destPath = m_tempDir->filePath(QStringLiteral("streamed.bin"));
        fileWs.downloadFileToPath(QStringLiteral("C:\\Temp\\streamed.bin"), destPath, streamBody.size());

        // Trigger two rapid completion notifications (simulating poll timer + taskUpdated race).
        transport.transferStatusResponse = QStringLiteral(
            R"({"success":true,"data":{"transfer":{"id":42,"committed_offset":%1,"total_size":%1,"status":"completed"}}})")
            .arg(streamBody.size())
            .toUtf8();

        zshell::core::Task pullTask;
        pullTask.id = QStringLiteral("100");
        pullTask.beaconId = QStringLiteral("b-stream");
        pullTask.type = QStringLiteral("download");
        pullTask.status = QStringLiteral("completed");
        emit state.taskUpdated(pullTask);
        emit state.taskUpdated(pullTask);

        auto* transferBar = fileWs.findChild<QWidget*>(QStringLiteral("fileTransferBar"));
        QVERIFY(transferBar != nullptr);
        QTRY_VERIFY_WITH_TIMEOUT(transferBar->isHidden() && QFile::exists(destPath), 3000);

        QCOMPARE(fileGetCount, 1);
        QFile out(destPath);
        QVERIFY(out.open(QIODevice::ReadOnly));
        QCOMPARE(out.readAll(), streamBody);
    }

    // Guard: real beacon listings are TSV (Type\tName\tSize\tModified) with a
    // header row and a ruler line. Only DIR/FILE rows may become entries, and
    // 64-bit sizes must survive the parse.
    void fileBrowserShowsPdtListingEntries() {
        const auto entries = zshell::ui::FileBrowserWorkspace::parseLsText(
            QStringLiteral("Type\tName\tSize\tModified\r\n"
                           "--------------------------------------------------------------------------------\r\n"
                           "DIR\t$Recycle.Bin\t-\t2025-03-16 22:45\r\n"
                           "DIR\tProgram Files\t-\t2026-12-13 16:36\r\n"
                           "FILE\tCrashRepoterLog.txt\t44\t2025-07-07 19:54\r\n"
                           "FILE\tpagefile.sys\t28991029248\t2026-12-12 02:30\r\n"),
            QStringLiteral("C:\\"),
            false);
        QCOMPARE(entries.size(), 4);
        QCOMPARE(entries.at(0).name, QStringLiteral("$Recycle.Bin"));
        QVERIFY(entries.at(0).isDir);
        QCOMPARE(entries.at(1).name, QStringLiteral("Program Files"));
        QVERIFY(entries.at(1).isDir);
        QCOMPARE(entries.at(2).name, QStringLiteral("CrashRepoterLog.txt"));
        QVERIFY(!entries.at(2).isDir);
        QCOMPARE(entries.at(2).size, qint64(44));
        QCOMPARE(entries.at(2).modified, QStringLiteral("2025-07-07 19:54"));
        QCOMPARE(entries.at(3).size, qint64(28991029248LL));
    }

    // Regression: the file browser used to rely on the WebSocket task_update
    // frame to fill the directory model. The server never broadcasts `ls`
    // (silent task type) and caps other previews at 200 chars, so the list
    // stayed empty / truncated forever. Directory listing and drives must be
    // settled by polling the full task detail.
    // Failed directory tasks may carry the real cause in "result" (agent-side
    // failure) with an empty "error". The banner must show that result instead
    // of degrading to the bare status word.
    void fileBrowserShowsResultTextWhenTaskErrorIsEmpty() {
        zshell::core::AppState state;
        MockFileProcessTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-failresult"));
        state.setBeacons({beacon});
        transport.taskDetails.insert(
            QStringLiteral("/agents/b-failresult/tasks/300"),
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":300,\"type\":\"ls\",\"status\":\"failed\","
                              "\"error\":\"\",\"result\":\"access denied: C:\\\\System Volume Information\"}}"));

        zshell::ui::FileBrowserWorkspace ws(beacon, &state, &transport);
        auto* banner = ws.findChild<QWidget*>(QStringLiteral("fileErrorBanner"));
        QVERIFY(banner != nullptr);
        QTRY_VERIFY_WITH_TIMEOUT(!banner->isHidden(), 4000);
        auto* errorLabel = ws.findChild<QLabel*>(QStringLiteral("fileErrorLabel"));
        QVERIFY(errorLabel != nullptr);
        QVERIFY2(errorLabel->text().contains(QStringLiteral("access denied: C:\\System Volume Information")),
                 qPrintable(errorLabel->text()));
    }

    void fileBrowserLoadsDirectoryAndDrivesFromTaskDetail() {
        zshell::core::AppState state;
        MockFileProcessTransport transport;
        const auto beacon = makeBeacon(QStringLiteral("b-browse"));
        state.setBeacons({beacon});

        const auto endsWithAny = [&transport](const QString& suffix) {
            for (const RecordedRequest& r : transport.requests) {
                if (r.path.endsWith(suffix)) {
                    return true;
                }
            }
            return false;
        };
        transport.taskDetails.insert(
            QStringLiteral("/agents/b-browse/tasks/300"),
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":300,\"type\":\"ls\",\"status\":\"completed\","
                              "\"result\":\"Type\\tName\\tSize\\tModified\\nDIR\\tProgram Files\\t-\\t2026-12-13 16:36\\n"
                              "FILE\\treport.txt\\t2048\\t2026-12-12 10:00\\nFILE\\tcache.bin\\t100\\t2026-12-11 09:00\\n\"}}"));
        transport.taskDetails.insert(
            QStringLiteral("/agents/b-browse/tasks/301"),
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":301,\"type\":\"drives\",\"status\":\"completed\","
                              "\"result\":\"DeviceID DriveType FreeSpaceGB SizeGB\\n-------- --------- ----------- ------\\n"
                              "C:               3       568.8 951.76\\nD:               3        12.5  64.00\\n\"}}"));

        zshell::ui::FileBrowserWorkspace ws(beacon, &state, &transport);
        auto* tree = ws.findChild<QTreeView*>(QStringLiteral("fileTreeView"));
        QVERIFY(tree != nullptr);
        // ls is never pushed over the WebSocket: only the REST poll can settle it.
        QTRY_COMPARE_WITH_TIMEOUT(tree->model()->rowCount(), 3, 3000);
        QCOMPARE(tree->model()->index(0, 0).data().toString(), QStringLiteral("Program Files"));
        QCOMPARE(tree->model()->index(1, 0).data().toString(), QStringLiteral("cache.bin"));
        QCOMPARE(tree->model()->index(2, 0).data().toString(), QStringLiteral("report.txt"));
        QVERIFY(endsWithAny(QStringLiteral("/agents/b-browse/tasks/300")));

        auto* combo = ws.findChild<QComboBox*>(QStringLiteral("fileDriveCombo"));
        QVERIFY(combo != nullptr);
        QTRY_COMPARE_WITH_TIMEOUT(combo->findText(QStringLiteral("C:\\")), 0, 3000);
        QCOMPARE(combo->findText(QStringLiteral("D:\\")), 1);
        // Headers and numeric rule rows must not become drive entries.
        QCOMPARE(combo->findText(QStringLiteral("DeviceID")), -1);
        QCOMPARE(combo->findText(QStringLiteral("--------")), -1);
        QCOMPARE(combo->findText(QStringLiteral("3")), -1);
        QVERIFY(endsWithAny(QStringLiteral("/agents/b-browse/tasks/301")));

        // pending_approval (remote two-man mode) is a terminal error for the
        // browser: the task was never handed to the beacon, so polling it
        // forever would leave a silently empty pane.
        transport.taskDetails.insert(
            QStringLiteral("/agents/b-browse/tasks/300"),
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":300,\"type\":\"ls\",\"status\":\"pending_approval\"}}"));
        zshell::ui::FileBrowserWorkspace ws2(beacon, &state, &transport);
        auto* banner = ws2.findChild<QWidget*>(QStringLiteral("fileErrorBanner"));
        QVERIFY(banner != nullptr);
        QTRY_VERIFY_WITH_TIMEOUT(!banner->isHidden(), 4000);
        auto* errorLabel = ws2.findChild<QLabel*>(QStringLiteral("fileErrorLabel"));
        QVERIFY(errorLabel != nullptr);
        QVERIFY2(errorLabel->text().contains(QStringLiteral("等待另一名操作员审批")), qPrintable(errorLabel->text()));
    }

    // Regression: navigating quickly from SlowDir to FastDir must ignore both
    // a late HTTP /files/ls response and a late task-detail completion from
    // SlowDir so the table stays synced with m_currentPath (FastDir).
    void fileBrowserIgnoresStaleLsAfterNavigation() {
        zshell::core::AppState state;
        MockFileProcessTransport transport;
        transport.deferLsResponse = true;
        transport.nextLsTaskId = 400; // constructor -> 400, SlowDir -> 401, FastDir -> 402
        const auto beacon = makeBeacon(QStringLiteral("b-race"));
        state.setBeacons({beacon});

        transport.taskDetails.insert(
            QStringLiteral("/agents/b-race/tasks/401"),
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":401,\"type\":\"ls\",\"status\":\"completed\","
                              "\"result\":\"Type\\tName\\tSize\\tModified\\nFILE\\tstale_slow.txt\\t10\\t2026-12-12 10:00\\n\"}}"));
        transport.taskDetails.insert(
            QStringLiteral("/agents/b-race/tasks/402"),
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":402,\"type\":\"ls\",\"status\":\"completed\","
                              "\"result\":\"Type\\tName\\tSize\\tModified\\nFILE\\tfresh_fast.txt\\t20\\t2026-12-12 10:00\\n\"}}"));

        zshell::ui::FileBrowserWorkspace ws(beacon, &state, &transport);
        // Constructor issued initial navigateTo (callback 0). Now navigate to
        // SlowDir (callback 1) and immediately to FastDir (callback 2).
        ws.navigateTo(QStringLiteral("C:\\SlowDir"));
        ws.navigateTo(QStringLiteral("C:\\FastDir"));
        QCOMPARE(transport.deferredLsCallbacks.size(), 3);

        // FastDir's POST /files/ls finishes FIRST, then SlowDir's stale POST
        // finishes AFTER FastDir. SlowDir must be ignored (must not evict 402).
        transport.deferredLsCallbacks[2]();
        transport.deferredLsCallbacks[1]();
        transport.deferredLsCallbacks[0]();

        auto* tree = ws.findChild<QTreeView*>(QStringLiteral("fileTreeView"));
        QVERIFY(tree != nullptr);
        QTRY_COMPARE_WITH_TIMEOUT(tree->model()->rowCount(), 1, 3000);
        QCOMPARE(tree->model()->index(0, 0).data().toString(), QStringLiteral("fresh_fast.txt"));
        QCOMPARE(ws.currentPath(), QStringLiteral("C:\\FastDir"));

        // Also verify a late failure notification for superseded task 401 does
        // not overwrite the UI or raise a stale error banner.
        transport.taskDetails.insert(
            QStringLiteral("/agents/b-race/tasks/401"),
            QByteArrayLiteral("{\"success\":true,\"data\":{\"id\":401,\"type\":\"ls\",\"status\":\"failed\","
                              "\"error\":\"slow dir failed\"}}"));
        zshell::core::Task staleTask;
        staleTask.id = QStringLiteral("401");
        staleTask.beaconId = QStringLiteral("b-race");
        staleTask.type = QStringLiteral("ls");
        staleTask.status = QStringLiteral("failed");
        emit state.taskUpdated(staleTask);
        QTest::qWait(50);

        auto* banner = ws.findChild<QWidget*>(QStringLiteral("fileErrorBanner"));
        QVERIFY(banner != nullptr);
        QVERIFY(banner->isHidden());
        QCOMPARE(tree->model()->rowCount(), 1);
        QCOMPARE(tree->model()->index(0, 0).data().toString(), QStringLiteral("fresh_fast.txt"));
    }

    // Regression: an older in-flight GET /process-tree response or error must
    // not overwrite a newer refreshTree() or live taskUpdated() process snapshot.
    void processTreeIgnoresStaleRefreshResponse() {
        zshell::core::AppState state;
        MockFileProcessTransport transport;
        transport.deferProcessTreeGet = true;

        zshell::ui::ProcessTreeWorkspace procWs(makeBeacon(QStringLiteral("b-proc-race")), &state, &transport);
        // Constructor fired refresh #1; click refresh again for refresh #2.
        procWs.refreshTree();
        QCOMPARE(transport.deferredProcessTreeCallbacks.size(), 2);

        const QByteArray freshResp = QByteArrayLiteral(
            R"({"success":true,"data":{"processes":"PID\tPPID\tUSER\tNAME\n900\t0\tSYSTEM\tfresh_proc.exe\n"}})");
        const QByteArray staleResp = QByteArrayLiteral(
            R"({"success":true,"data":{"processes":"PID\tPPID\tUSER\tNAME\n100\t0\tSYSTEM\tstale_proc.exe\n"}})");

        // Refresh #2 completes first, then stale refresh #1 arrives with old data
        // (and test an error on an even older refresh after live taskUpdated).
        transport.deferredProcessTreeCallbacks[1](freshResp, 200, {});
        transport.deferredProcessTreeCallbacks[0](staleResp, 200, {});

        auto* treeView = procWs.findChild<QTreeView*>(QStringLiteral("processTreeView"));
        auto* errorBanner = procWs.findChild<QWidget*>(QStringLiteral("processErrorBanner"));
        QVERIFY(treeView && errorBanner);
        QCOMPARE(treeView->model()->rowCount(), 1);
        QCOMPARE(treeView->model()->index(0, 0).data().toString(), QStringLiteral("900"));
        QVERIFY(errorBanner->isHidden());

        // Start refresh #3, then supersede it with a live taskUpdated() result.
        procWs.refreshTree();
        QCOMPARE(transport.deferredProcessTreeCallbacks.size(), 3);
        zshell::core::Task liveTask;
        liveTask.id = QStringLiteral("500");
        liveTask.beaconId = QStringLiteral("b-proc-race");
        liveTask.type = QStringLiteral("process_tree");
        liveTask.status = QStringLiteral("completed");
        liveTask.output = QStringLiteral("PID\tPPID\tUSER\tNAME\n777\t0\tSYSTEM\tlive_proc.exe\n");
        emit state.taskUpdated(liveTask);

        // Stale refresh #3 fails with 503 after live data arrived -> must be ignored.
        transport.deferredProcessTreeCallbacks[2](QByteArrayLiteral("{\"error\":\"timeout\"}"), 503, QStringLiteral("timeout"));
        QCOMPARE(treeView->model()->rowCount(), 1);
        QCOMPARE(treeView->model()->index(0, 0).data().toString(), QStringLiteral("777"));
        QVERIFY(errorBanner->isHidden());
    }

    // Regression: cancelling Upload A while POST /transfers is in flight and
    // immediately starting Upload B must NOT allow Upload A's late error or
    // response to abort or overwrite Upload B.
    void fileTransferIgnoresStaleCallbackAfterCancelAndRestart() {
        QVERIFY(m_tempDir && m_tempDir->isValid());
        const QString fileA = m_tempDir->filePath(QStringLiteral("race-a.bin"));
        const QString fileB = m_tempDir->filePath(QStringLiteral("race-b.bin"));
        {
            QFile fa(fileA);
            QVERIFY(fa.open(QIODevice::WriteOnly));
            fa.write(QByteArray("AAAA"));
        }
        {
            QFile fb(fileB);
            QVERIFY(fb.open(QIODevice::WriteOnly));
            fb.write(QByteArray("BBBBBBBB"));
        }

        zshell::core::AppState state;
        MockFileProcessTransport transport;
        transport.deferTransferCreate = true;
        zshell::ui::FileBrowserWorkspace ws(makeBeacon(QStringLiteral("b-tf-race")), &state, &transport);

        // Start Upload A, cancel it while POST /transfers is pending, then start Upload B.
        ws.uploadFileToPath(fileA, QStringLiteral("C:\\a.bin"));
        QCOMPARE(transport.deferredTransferCreateCallbacks.size(), 1);
        ws.cancelActiveTransfer();

        ws.uploadFileToPath(fileB, QStringLiteral("C:\\b.bin"));
        QCOMPARE(transport.deferredTransferCreateCallbacks.size(), 2);

        // Upload A's stale callback now fails with 500 -> must NOT cancel Upload B or show error.
        transport.deferredTransferCreateCallbacks[0](
            QByteArrayLiteral("{\"error\":\"stale A failed\"}"), 500, QStringLiteral("stale A failed"));
        auto* errorBanner = ws.findChild<QWidget*>(QStringLiteral("fileErrorBanner"));
        auto* transferBar = ws.findChild<QWidget*>(QStringLiteral("fileTransferBar"));
        QVERIFY(errorBanner && transferBar);
        QVERIFY(errorBanner->isHidden());
        QVERIFY(!transferBar->isHidden());

        // Deliver Upload B's response -> Upload B completes cleanly with B's bytes.
        transport.uploadedBytes.clear();
        const QByteArray respB = QByteArrayLiteral(
            R"({"success":true,"data":{"transfer":{"id":42,"direction":"push","remote_path":"C:\\b.bin","total_size":8,"committed_offset":0,"status":"active"}}})");
        transport.deferredTransferCreateCallbacks[1](respB, 200, {});

        QCOMPARE(transport.uploadedBytes, QByteArray("BBBBBBBB"));
        QVERIFY(errorBanner->isHidden());
        QVERIFY(transferBar->isHidden());
    }
};

QTEST_MAIN(FileAndProcessTest)
#include "test_file_and_process.moc"
