#pragma once

#include "core/models.h"

#include <QList>
#include <QPointer>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QWidget>
#include <memory>

class QComboBox;
class QFile;
class QFrame;
class QLabel;
class QLineEdit;
class QNetworkReply;
class QPoint;
class QProgressBar;
class QPushButton;
class QTimer;
class QToolButton;
class QTreeView;

namespace zshell::core {
class AppState;
}

namespace zshell::models {
class FileTreeModel;
}

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

class FileBrowserWorkspace : public QWidget {
    Q_OBJECT

public:
    static constexpr qint64 kChunkSize = 256 * 1024;
    static constexpr qint64 kMaxTransferBytes = 50LL * 1024 * 1024;

    explicit FileBrowserWorkspace(const core::Beacon& beacon,
                                  core::AppState* state,
                                  net::TransportIface* api,
                                  QWidget* parent = nullptr);
    ~FileBrowserWorkspace() override;

    const core::Beacon& beacon() const { return m_beacon; }
    QString currentPath() const { return m_currentPath; }

    void navigateTo(const QString& path);
    void navigateUp();
    void refreshDirectory();
    void refreshDrives();

    void uploadFileToPath(const QString& localPath, const QString& remoteDestPath);
    void downloadFileToPath(const QString& remotePath,
                            const QString& localDestPath,
                            qint64 knownSize = 0);

    static QList<core::FileEntry> parseLsText(const QString& text, const QString& baseDir, bool isUnix);
    static QStringList parseDrivesText(const QString& text);
    static QString joinRemotePath(const QString& base, const QString& name, bool isUnix);
    static QString parentRemotePath(const QString& path, bool isUnix);

public slots:
    void cancelActiveTransfer();
    void clearErrorBanner();

private slots:
    void onContextMenuRequested(const QPoint& pos);
    void onEntryDoubleClicked(const QModelIndex& index);
    void onTaskUpdated(const zshell::core::Task& task);
    void onTransferPollTimeout();

private:
    enum class TransferDirection {
        None = 0,
        Push,
        Pull,
    };
    enum class PendingTaskKind {
        Ls,
        Drives,
        Read,
        Op,
    };
    struct PendingTask {
        PendingTaskKind kind = PendingTaskKind::Ls;
        qint64 id = 0;
        QString path;
        int transientFailures = 0;
        quint64 lsGeneration = 0;
    };

    struct ActiveTransfer {
        bool active = false;
        TransferDirection direction = TransferDirection::None;
        qint64 transferId = 0;
        qint64 totalSize = 0;
        qint64 offset = 0;
        qint64 waitingTaskId = 0;
        bool sentAtLeastOnce = false;
        bool fetchingFile = false;
        bool pollInFlight = false;
        QString remotePath;
        QString localPath;
        QString filename;
    };

    void setupUi();
    bool isUnixTarget() const;
    QString defaultRootPath() const;

    void showErrorBanner(const QString& message);
    void showTransferBar(const QString& label, qint64 done, qint64 total);
    void hideTransferBar();

    void sendNextUploadChunk();
    void requestNextPullChunk();
    void fetchCompletedPullFile();
    void pollActiveTransferStatus();
    void completeActiveTransfer(const QString& statusMessage);
    void failActiveTransfer(const QString& errorMessage);

    void handleLsResponse(const QByteArray& body,
                          int httpStatus,
                          const QString& err,
                          const QString& requestedPath,
                          quint64 lsGeneration);
    void handleDrivesResponse(const QByteArray& body, int httpStatus, const QString& err, quint64 drivesGen);
    void applyDrivesText(const QString& text);
    void trackPendingTask(PendingTaskKind kind, qint64 id, const QString& path = {}, quint64 lsGeneration = 0);
    void fetchPendingTaskResult(qint64 id);
    void onPendingTaskPollTimeout();
    void finishPendingTask(const PendingTask& pending, const QJsonObject& data);
    void failPendingTask(const PendingTask& pending, const QString& detail);
    void showFilePreviewDialog(const QString& filePath, const QString& content);

    void readRemoteFile(const core::FileEntry& entry);
    void promptAndUploadToCurrentDir();
    void promptAndDownloadEntry(const core::FileEntry& entry);
    void promptAndMkdir();
    void promptAndRenameEntry(const core::FileEntry& entry);
    void confirmAndDeleteEntry(const core::FileEntry& entry);

    core::Beacon m_beacon;
    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    QString m_currentPath;
    quint64 m_lsGeneration = 0;
    quint64 m_drivesGeneration = 0;
    quint64 m_transferGeneration = 0;

    QComboBox* m_driveCombo = nullptr;
    QToolButton* m_drivesRefreshBtn = nullptr;
    QLineEdit* m_pathEdit = nullptr;
    QPushButton* m_goBtn = nullptr;
    QPushButton* m_upBtn = nullptr;
    QPushButton* m_refreshBtn = nullptr;

    QFrame* m_errorBanner = nullptr;
    QLabel* m_errorLabel = nullptr;

    QFrame* m_transferBar = nullptr;
    QLabel* m_transferLabel = nullptr;
    QProgressBar* m_transferProgress = nullptr;
    QPushButton* m_transferCancelBtn = nullptr;

    QTreeView* m_treeView = nullptr;
    models::FileTreeModel* m_model = nullptr;

    // Directory/file tasks are rendered from the authoritative REST task
    // detail (GET /agents/:id/tasks/:taskId). The WebSocket task_update only
    // carries a short preview, and `ls` is a silent task type that is not
    // broadcast at all, so depending on it left the browser permanently empty.
    QList<PendingTask> m_pendingTasks;
    QSet<qint64> m_taskFetchInFlight;
    QTimer* m_taskPollTimer = nullptr;

    ActiveTransfer m_transfer;
    std::unique_ptr<QFile> m_uploadFile;
    std::unique_ptr<QFile> m_downloadFile;
    QPointer<QNetworkReply> m_downloadReply;
    QTimer* m_transferPollTimer = nullptr;
};

} // namespace zshell::ui
