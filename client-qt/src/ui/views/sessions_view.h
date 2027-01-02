#pragma once

#include "core/models.h"
#include "ui/beacon_interaction_actions.h"

#include <QList>
#include <QString>
#include <QWidget>

class QButtonGroup;
class QFrame;
class QItemSelection;
class QLabel;
class QLineEdit;
class QPushButton;
class QStackedWidget;
class QTableView;
class QTimer;
class QToolButton;

namespace zshell::core {
class AppState;
}

namespace zshell::models {
class BeaconFilterProxyModel;
class BeaconTableModel;
}

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

class SessionsView : public QWidget {
    Q_OBJECT

public:
    explicit SessionsView(core::AppState* state,
                          net::TransportIface* api,
                          QWidget* parent = nullptr);
    ~SessionsView() override = default;

    models::BeaconTableModel* tableModel() const { return m_model; }
    models::BeaconFilterProxyModel* proxyModel() const { return m_proxyModel; }
    QTableView* tableView() const { return m_tableView; }

    void setTopologyWidget(QWidget* widget);
    void selectBeaconById(const QString& id);
    QList<core::Beacon> selectedBeacons() const;
    void resetForServerSwitch();

public slots:
    void refreshBeacons();
    void collectBrowserHistory();
    void collectQQContacts();
    void collectWechatContacts();
    void showActionNotice(const QString& message);
    void showActionError(const QString& message);
    void clearActionNotice();

signals:
    void beaconSelected(zshell::core::Beacon beacon);
    void openWorkspaceRequested(QString kind, zshell::core::Beacon beacon);
    void askAiForBeaconRequested(const QString& beaconId);
    void suggestNextStepsRequested(const QString& beaconId);

private slots:
    void onSelectionChanged(const QItemSelection& selected, const QItemSelection& deselected);
    void onTableContextMenuRequested(const QPoint& pos);

private:
    void setupUi();
    void wireState();
    void showSleepDialog(const QList<core::Beacon>& targets);
    void showNoteDialog(const QList<core::Beacon>& targets);
    void showBatchTaskDialog(const QList<core::Beacon>& targets);
    void showTerminateDialog(const QList<core::Beacon>& targets);
    void showDeleteAgentDialog(const QList<core::Beacon>& targets);
    void refreshAgentTasks();
    void rebuildPendingTasksPanel();
    const core::Beacon* beaconForProxyIndex(const QModelIndex& proxyIndex) const;
    void updateSummaryCount();
    void showErrorBanner(const QString& message);
    void clearErrorBanner();

    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    models::BeaconTableModel* m_model = nullptr;
    models::BeaconFilterProxyModel* m_proxyModel = nullptr;

    QButtonGroup* m_viewToggleGroup = nullptr;
    QToolButton* m_listToggleBtn = nullptr;
    QToolButton* m_topoToggleBtn = nullptr;
    QLineEdit* m_searchEdit = nullptr;
    QButtonGroup* m_statusChipGroup = nullptr;
    QPushButton* m_refreshBtn = nullptr;
    QPushButton* m_browserHistoryBtn = nullptr;
    QPushButton* m_qqContactsBtn = nullptr;
    QPushButton* m_wechatContactsBtn = nullptr;
    QLabel* m_countLabel = nullptr;

    QFrame* m_errorBanner = nullptr;
    QLabel* m_errorLabel = nullptr;

    QFrame* m_actionNoticeBanner = nullptr;
    QLabel* m_actionNoticeLabel = nullptr;
    QTimer* m_actionNoticeTimer = nullptr;
    InteractionMenuActions m_interactionActions;

    // Tasks awaiting a second operator's approval (pending_approval) are never
    // claimed by the beacon. The headless server creates them for dangerous
    // task types (kill, uninstall, ...); the console surfaces them here with
    // explicit approve / reject controls so they cannot sit until expiry.
    QFrame* m_pendingTasksPanel = nullptr;
    QLabel* m_pendingTasksLabel = nullptr;
    QWidget* m_pendingTasksHost = nullptr;
    QList<core::Task> m_pendingTasks;
    bool m_tasksRefreshInFlight = false;
    quint64 m_refreshGen = 0;

    QStackedWidget* m_stack = nullptr;
    QTableView* m_tableView = nullptr;
    QWidget* m_topologyWidget = nullptr;
};

} // namespace zshell::ui
