#pragma once

#include <QWidget>
#include <QStringList>

class QCheckBox;
class QComboBox;
class QFile;
class QFrame;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QStandardItemModel;
class QStackedWidget;
class QTableView;

namespace zshell::core {
class AppState;
}

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

class PageHeader;

class OpsLootView : public QWidget {
    Q_OBJECT

public:
    enum class Section {
        Credentials = 0,
        Loot = 1,
        Bof = 2,
        Pivoting = 3,
        Opsec = 4,
    };

    explicit OpsLootView(core::AppState* state,
                         net::TransportIface* api,
                         QWidget* parent = nullptr);
    ~OpsLootView() override = default;

    // Each post-exploitation capability is reachable from the left nav rail on
    // its own; the view swaps its host header and stacked page in place.
    void setActiveSection(Section section);
    Section activeSection() const { return m_activeSection; }
    void resetForServerSwitch();

public slots:
    void refreshCredentials();
    void refreshLoot();
    void refreshBofs();
    void refreshPivoting();
    void refreshOpsecRules();
    // P5 delivery instrumentation: recent landing-page opens and payload
    // downloads recorded by the payload host and the panel download route.
    void refreshDeliveryEvents();
    // Copy the operator landing URL, or a QR SVG of it (GET /api/payloads/qr),
    // to the clipboard for sharing with the delivery kit.
    void copyLandingLink();
    void copyLandingQR();

public:
    // Delivery panel state (read by the Qt tests and the palette).
    int deliveryEventCount() const;
    QString deliveryStatusText() const;
    QString lastSavedUploadPath() const { return m_lastSavedUploadPath; }
    QString uploadsStatusText() const;
    int uploadCount() const;
    /** Save the selected upload to an explicit path (used by tests; onSaveUploadClicked() asks via QFileDialog). */
    void saveSelectedUploadTo(const QString& savePath);
    QString lastCopiedText() const { return m_lastCopied; }
    QString lastDeliveryQrSvg() const { return m_lastDeliveryQrSvg; }
    void setDeliveryLandingUrl(const QString& url);

private slots:
    void onAddCredentialClicked();
    void onConfirmCredentialClicked();
    void onDeleteCredentialClicked();
    void onToggleSecretVisibility(bool show);
    void onLootBulkDeleteClicked();
    void onUploadsAgentChanged(int index);
    void onSaveUploadClicked();
    void onDeleteUploadClicked();
    void onRunBofClicked();
    void onDeleteBofClicked();
    void onRunOpsecCheckClicked();

private:
    void setupUi();
    QWidget* createCredentialsPage();
    QWidget* createLootPage();
    QWidget* createBofPage();
    QWidget* createPivotingPage();
    QWidget* createOpsecPage();

    QString selectedRowId(QTableView* table, QStandardItemModel* model) const;
    QStringList selectedUploadIds() const;
    QString selectedUploadFilename() const;
    void syncUploadAgents();
    void setUploadsStatus(const QString& text);
    void showErrorBanner(const QString& message);
    void clearErrorBanner();

    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    QFrame* m_errorBanner = nullptr;
    QLabel* m_errorLabel = nullptr;
    PageHeader* m_header = nullptr;
    QStackedWidget* m_pages = nullptr;
    Section m_activeSection = Section::Credentials;

    // Credentials
    QTableView* m_credsTable = nullptr;
    QStandardItemModel* m_credsModel = nullptr;
    bool m_showSecrets = false;

    // Loot
    QTableView* m_lootTable = nullptr;
    QStandardItemModel* m_lootModel = nullptr;

    // Stored agent uploads (GET /agents/:id/uploads): files the implant pushed
    // into the uploads store, e.g. telegram_pack archives that auto-exfiltrated.
    QFrame* m_uploadsCard = nullptr;
    QComboBox* m_uploadsAgentCombo = nullptr;
    QLabel* m_uploadsStatus = nullptr;
    QTableView* m_uploadsTable = nullptr;
    QStandardItemModel* m_uploadsModel = nullptr;
    QString m_lastSavedUploadPath;
    quint64 m_uploadsGeneration = 0;
    quint64 m_viewGen = 0;

    // Delivery instrumentation (P5 §7.2), on the Loot page: recent landing-page
    // opens / payload downloads plus copy-link and copy-QR actions.
    QStandardItemModel* m_deliveryModel = nullptr;
    QTableView* m_deliveryTable = nullptr;
    QLineEdit* m_landingEdit = nullptr;
    QLabel* m_deliveryStatus = nullptr;
    QString m_lastCopied;
    QString m_lastDeliveryQrSvg;
    QString m_deliveryCounts;

    // BOF
    QTableView* m_bofTable = nullptr;
    QStandardItemModel* m_bofModel = nullptr;
    QPlainTextEdit* m_bofResultsView = nullptr;

    // Pivoting
    QTableView* m_socksTable = nullptr;
    QStandardItemModel* m_socksModel = nullptr;
    QTableView* m_rportfwdTable = nullptr;
    QStandardItemModel* m_rportfwdModel = nullptr;

    // OPSEC
    QTableView* m_opsecRulesTable = nullptr;
    QStandardItemModel* m_opsecRulesModel = nullptr;
    QLineEdit* m_opsecAgentEdit = nullptr;
    QLineEdit* m_opsecTaskTypeEdit = nullptr;
    QLineEdit* m_opsecUserEdit = nullptr;
    QLineEdit* m_opsecHostEdit = nullptr;
    QCheckBox* m_opsecDaCheck = nullptr;
    QLabel* m_opsecResultLabel = nullptr;
};

} // namespace zshell::ui
