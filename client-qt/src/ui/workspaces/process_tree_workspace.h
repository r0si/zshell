#pragma once

#include "core/models.h"

#include <QList>
#include <QString>
#include <QWidget>

class QFrame;
class QLabel;
class QLineEdit;
class QPoint;
class QPushButton;
class QSortFilterProxyModel;
class QStandardItemModel;
class QTreeView;

namespace zshell::core {
class AppState;
}

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

class ProcessTreeWorkspace : public QWidget {
    Q_OBJECT

public:
    enum Column {
        ColPid = 0,
        ColPpid,
        ColName,
        ColUser,
        ColArch,
        ColPath,
        ColCount
    };

    static constexpr int PidRole = Qt::UserRole + 1;
    static constexpr int PpidRole = Qt::UserRole + 2;
    static constexpr int PathRole = Qt::UserRole + 3;

    explicit ProcessTreeWorkspace(const core::Beacon& beacon,
                                  core::AppState* state,
                                  net::TransportIface* api,
                                  QWidget* parent = nullptr);
    ~ProcessTreeWorkspace() override = default;

    const core::Beacon& beacon() const { return m_beacon; }

    void setProcessNodes(const QList<core::ProcessNode>& nodes);
    void refreshTree();
    void collectProcessTree();

    static QStandardItemModel* buildProcessTreeModel(const QList<core::ProcessNode>& nodes,
                                                     QObject* parent = nullptr);
    static QList<core::ProcessNode> parseProcessText(const QString& text);
    static QList<core::ProcessNode> parseProcessResponse(const QByteArray& body,
                                                         QString* metaTextOut = nullptr);

public slots:
    void clearErrorBanner();

private slots:
    void onSearchTextChanged(const QString& text);
    void onContextMenuRequested(const QPoint& pos);
    void onTaskUpdated(const zshell::core::Task& task);

private:
    void setupUi();
    void showErrorBanner(const QString& message);

    int selectedPid(QString* nameOut = nullptr, QString* pathOut = nullptr) const;
    void killProcess(int pid, const QString& name);
    void promptMigrateProcess(int pid, const QString& defaultPath);
    void promptInjectProcess(int pid, const QString& name);

    core::Beacon m_beacon;
    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    QLabel* m_metaLabel = nullptr;
    QLineEdit* m_searchEdit = nullptr;
    QPushButton* m_refreshBtn = nullptr;
    QPushButton* m_collectBtn = nullptr;

    QFrame* m_errorBanner = nullptr;
    QLabel* m_errorLabel = nullptr;

    QTreeView* m_treeView = nullptr;
    QStandardItemModel* m_model = nullptr;
    QSortFilterProxyModel* m_proxy = nullptr;
    quint64 m_refreshGeneration = 0;
};

} // namespace zshell::ui
