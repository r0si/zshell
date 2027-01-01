#pragma once

#include "core/models.h"

#include <QWidget>

class QFrame;
class QComboBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QStandardItemModel;
class QStackedWidget;
class QTableView;
class QTimer;

namespace zshell::core {
class AppState;
}

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

class PageHeader;

class InfraPayloadsView : public QWidget {
    Q_OBJECT

public:
    enum class Section {
        Listeners = 0,
        Payloads = 1,
    };

    explicit InfraPayloadsView(core::AppState* state,
                               net::TransportIface* api,
                               QWidget* parent = nullptr);
    ~InfraPayloadsView() override = default;

    // Each section is addressable from the left navigation rail on its own;
    // the view swaps its single host header and content page accordingly.
    void setActiveSection(Section section);
    Section activeSection() const { return m_activeSection; }
    /** Build id returned by the last accepted quick build (empty before one is submitted). */
    QString quickBuildId() const { return m_quickBuildId; }
    /** Current quick-build status line text (read-only accessor for tests). */
    QString quickBuildStatusText() const;
    void resetForServerSwitch();

public slots:
    void refreshListeners();
    void refreshBuilds();
    /** Submit a quick build from the payload page form (POST /generate/<format>). */
    void quickBuild();
    /** Poll GET /generate/builds/<id> for the last quick build. */
    void pollQuickBuild();
    /** Save the artifact of the last completed quick build. */
    void saveQuickBuild();
    /** Save the last completed quick build to an explicit path (used by tests; saveQuickBuild() asks via QFileDialog). */
    void saveQuickBuildTo(const QString& savePath);

private slots:
    void syncListenersFromState();
    void syncQuickListeners();
    void onCreateListenerClicked();
    void onStartListenerClicked();
    void onStopListenerClicked();
    void onDeleteListenerClicked();
    void onGeneratePayloadClicked();
    void onDownloadBuildClicked();

private:
    void setupUi();
    QWidget* createListenersPage();
    QWidget* createPayloadsPage();
    void openCreateListenerDialog();

    QString selectedListenerId() const;
    QString selectedBuildId() const;
    void showErrorBanner(const QString& message);
    void clearErrorBanner();
    void setQuickStatus(const QString& text);

    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    QFrame* m_errorBanner = nullptr;
    QLabel* m_errorLabel = nullptr;
    PageHeader* m_header = nullptr;
    QStackedWidget* m_pages = nullptr;
    Section m_activeSection = Section::Listeners;

    // Listeners tab
    QTableView* m_listenersTable = nullptr;
    QStandardItemModel* m_listenersModel = nullptr;

    // Payloads tab
    QTableView* m_buildsTable = nullptr;
    QStandardItemModel* m_buildsModel = nullptr;
    // Quick build bar (POST /generate/<fmt>, GET /generate/builds/<id>[/download]).
    QComboBox* m_quickListenerCombo = nullptr;
    QComboBox* m_quickFormatCombo = nullptr;
    QComboBox* m_quickDisguiseCombo = nullptr;
    QComboBox* m_quickArchCombo = nullptr;
    QLineEdit* m_quickFilenameEdit = nullptr;
    QLineEdit* m_quickBuildVersionEdit = nullptr;
    QPushButton* m_quickBuildBtn = nullptr;
    QPushButton* m_quickSaveBtn = nullptr;
    QLabel* m_quickStatusLabel = nullptr;
    QTimer* m_quickPollTimer = nullptr;
    bool m_quickPollInFlight = false;
    bool m_quickSubmitInFlight = false;
    bool m_openingPayloadDialog = false;
    quint64 m_viewGen = 0;
    QString m_quickBuildId;
    QString m_quickFilename;

};

} // namespace zshell::ui
