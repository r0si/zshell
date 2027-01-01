#pragma once

#include <QDialog>
#include <QHash>
#include <QJsonObject>
#include <QString>
#include <QStringList>

class QCheckBox;
class QComboBox;
class QFrame;
class QJsonArray;
class QLabel;
class QLineEdit;
class QListWidget;
class QPlainTextEdit;
class QPushButton;
class QTabWidget;
class QTableWidget;
class QTimer;

namespace zshell::core {
class AppState;
}

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

class PayloadDialog : public QDialog {
    Q_OBJECT

public:
    explicit PayloadDialog(core::AppState* state,
                           net::TransportIface* api,
                           QWidget* parent = nullptr);
    ~PayloadDialog() override = default;

    QString targetOs() const;
    QString targetArch() const;
    QString payloadFormat() const;
    /** Disguise key sent as disguise_as (empty = no disguise). */
    QString disguiseAs() const;
    /** True when the build should also emit a .lnk shortcut and bundle a ZIP. */
    bool lnkDisguise() const;
    /** Select a disguise key (unknown names leave the combo unchanged). */
    void setDisguise(const QString& disguise);
    void setLnkDisguise(bool enabled);
    /** Payload download URL used by docm/xlsm macro documents. */
    QString macroUrl() const;
    void setMacroUrl(const QString& url);
    QString selectedListenerId() const;
    QString cradleText() const;
    QString buildVersion() const;
    /** True once the current build finished and its artifact can be fetched. */
    bool lastBuildReady() const;
    /** Id of the build currently tracked by the dialog (empty if none). */
    QString lastBuildId() const { return m_lastBuildId; }
    /** Optional plugin_host directory hot-loader path; empty = disabled. */
    QString moduleHostWatchDir() const;
    /** Comma-separated list of included optional modules; empty = all. */
    QString selectedModules() const;
    /** Names of the module checkboxes currently ticked. */
    QStringList checkedModuleNames() const;
    /** Payload bytes embedded in the next delivery kit (set by tests or a file pick). */
    void setDeliveryKitPayload(const QByteArray& payload);
    /** Bytes currently queued as the delivery payload (manual pick or pulled from the last build). */
    QByteArray deliveryKitPayload() const;
    /** Base64-decoded zip returned by the last successful POST /api/payloads/delivery-kit. */
    QByteArray deliveryKitZip() const;
    /** CHM archive returned by the last successful POST /generate/delivery (format=chm). */
    QByteArray chmArchive() const;
    /** Current wrapper format on the delivery-kit tab: chm, lnk, iso, iso_lnk, or zip. */
    QString deliveryFormat() const;
    /** Select the wrapper format by name (unknown names leave the combo unchanged). */
    void setDeliveryFormat(const QString& format);
    /** Bytes returned by the last successful POST /generate/delivery (any format). */
    QByteArray deliveryOutput() const;
    /** Server-reported (or default) file name of that wrapper. */
    QString deliveryOutputName() const;
    /** Server-reported MIME type of that wrapper. */
    QString deliveryOutputMime() const;
    /** SVG returned by the last QR fetch or embedded in the last delivery-kit response. */
    QString deliveryKitQrSvg() const;
    /** Zip bytes returned by the last successful POST /api/payloads/sideload. */
    QByteArray sideloadBundle() const;
    /** Bundle file name reported by the last successful sideload response. */
    QString sideloadBundleName() const;
    /** Sideload metadata object (host/proxy arch, imports, dll name, sizes) from the last response. */
    QJsonObject sideloadInfo() const;
    /** Inject the operator's signed host EXE + proxy DLL bytes (used by tests; the file pickers fill the same fields). */
    void setSideloadPair(const QByteArray& hostExe, const QByteArray& proxyDll);
    /** Id of the rollout currently selected in the Rollouts tab (empty if none). */
    QString selectedRolloutId() const { return m_rolloutSelectedId; }
    /** Status text of the Rollouts tab. */
    QString rolloutStatusText() const;
    /** Number of rows in the per-wave assignment table. */
    int rolloutAssignmentCount() const;

public slots:
    void generatePayload();
    void generateOneLiner();
    void copyCradle();
    void downloadCurrentBuild();
    /** Load the agent module catalogue from GET /api/generate/modules. */
    void loadModules();
    /** Load the rollout list from GET /api/rollouts. */
    void refreshRollouts();
    /** Load the selected rollout's assignments from GET /api/rollouts/<id>. */
    void loadRolloutDetail();
    /** Pause the selected rollout (POST /api/rollouts/<id>/pause). */
    void pauseSelectedRollout();
    /** Resume the selected rollout (POST /api/rollouts/<id>/resume). */
    void resumeSelectedRollout();
    /** Cancel the selected rollout (POST /api/rollouts/<id>/cancel). */
    void cancelSelectedRollout();
    /** Roll the selected rollout back (POST /api/rollouts/<id>/rollback). */
    void rollbackSelectedRollout();
    /** Save the selected rollout's id directly (used by tests; the table click path sets the same value). */
    void selectRolloutById(const QString& id);
    /** Build a themed delivery-kit zip via POST /api/payloads/delivery-kit. */
    void generateDeliveryKit();
    /** Save the zip from the last generateDeliveryKit() response. */
    void saveDeliveryKit();
    /** Fetch GET /api/payloads/qr?url=... for the landing URL field and preview it. */
    void refreshLandingQR();
    /** Choose a local payload file for the delivery kit. */
    void chooseDeliveryKitPayload();
    /** Poll GET /generate/builds/<lastBuildId> once (also driven by the timer). */
    void pollBuildStatus();
    /** Wrap the selected payload/command in the chosen format via POST /generate/delivery (chm, lnk, iso, iso_lnk, zip). */
    void exportDelivery();
    /** Save the wrapper returned by the last exportDelivery() response. */
    void saveDelivery();
    /** Compatibility wrapper: force format=chm, then exportDelivery(). */
    void exportChm();
    /** Compatibility wrapper: saveDelivery(). */
    void saveChm();
    /** Pick the operator-supplied signed host EXE for the sideload bundle. */
    void chooseSideloadHost();
    /** Fill or refresh the delivery payload from the last completed build via GET /generate/builds/<id>/download. */
    void useRecentBuildPayload();
    /** Pick the compiled proxy DLL for the sideload bundle. */
    void chooseSideloadProxy();
    /** Validate + zip the chosen host EXE and proxy DLL via POST /api/payloads/sideload. */
    void generateSideload();
    /** Save the zip returned by the last generateSideload() response. */
    void saveSideload();

signals:
    void buildSubmitted(const QString& buildId);

private:
    void setupUi();
    void setupGenerationTab(QWidget* parent);
    void setupRolloutsTab(QWidget* parent);
    void setupDeliveryKitTab(QWidget* parent);
    void setupSideloadTab(QWidget* parent);
    void populateListeners();
    void populateModules(const QJsonArray& modules);
    void populateRollouts(const QJsonArray& rollouts);
    void updateRolloutControls();
    void postRolloutAction(const QString& verb, const QString& doneLabel);
    void setKitStatus(const QString& text);
    bool renderKitQrPreview(const QString& svg);
    /** Fetch GET /generate/builds/<id>/download, then continue with "kit" or "export". */
    void requestBuildPayload(const QString& continuation);
    void showErrorBanner(const QString& message);
    void clearErrorBanner();

    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    QComboBox* m_osCombo = nullptr;
    QComboBox* m_archCombo = nullptr;
    QComboBox* m_formatCombo = nullptr;
    QComboBox* m_disguiseCombo = nullptr;
    QCheckBox* m_lnkDisguiseCheck = nullptr;
    QComboBox* m_listenerCombo = nullptr;
    QLineEdit* m_profileEdit = nullptr;
    QLineEdit* m_filenameEdit = nullptr;
    QLineEdit* m_buildVersionEdit = nullptr;
    QLineEdit* m_moduleHostWatchDirEdit = nullptr;
    QListWidget* m_moduleList = nullptr;
    QTimer* m_moduleTimer = nullptr;

    QPushButton* m_generateBtn = nullptr;
    QPushButton* m_cradleBtn = nullptr;
    QPushButton* m_downloadBtn = nullptr;
    QPushButton* m_copyCradleBtn = nullptr;
    QPushButton* m_refreshRolloutsBtn = nullptr;

    QLabel* m_buildStatusLabel = nullptr;
    QPlainTextEdit* m_cradleEdit = nullptr;
    QLabel* m_rolloutStatusLabel = nullptr;
    QTableWidget* m_rolloutTable = nullptr;
    QTableWidget* m_rolloutAssignmentsTable = nullptr;
    QPushButton* m_rolloutDetailBtn = nullptr;
    QPushButton* m_rolloutPauseBtn = nullptr;
    QPushButton* m_rolloutResumeBtn = nullptr;
    QPushButton* m_rolloutCancelBtn = nullptr;
    QPushButton* m_rolloutRollbackBtn = nullptr;
    QLabel* m_rolloutAssignmentsLabel = nullptr;
    QString m_rolloutSelectedId;
    QString m_rolloutSelectedStatus;
    QString m_rolloutStatusNote;
    bool m_rolloutActionBusy = false;
    quint64 m_rolloutsGen = 0;
    quint64 m_rolloutDetailGen = 0;
    quint64 m_exportGen = 0;
    QFrame* m_errorBanner = nullptr;
    QLabel* m_errorLabel = nullptr;
    QTabWidget* m_tabs = nullptr;

    QHash<QString, QCheckBox*> m_moduleChecks;
    QString m_lastBuildId;
    bool m_lastBuildReady = false;
    bool m_pollInFlight = false;
    bool m_fetchingBuildPayload = false;
    QString m_autoPayloadContinuation;
    QTimer* m_pollTimer = nullptr;

    // Delivery-kit tab (POST /api/payloads/delivery-kit, GET /api/payloads/qr).
    QComboBox* m_kitThemeCombo = nullptr;
    QLineEdit* m_kitTitleEdit = nullptr;
    QLineEdit* m_kitPayloadNameEdit = nullptr;
    QLineEdit* m_kitLandingEdit = nullptr;
    QLineEdit* m_kitShortcutEdit = nullptr;
    QPlainTextEdit* m_kitTalkEdit = nullptr;
    QPushButton* m_kitGenerateBtn = nullptr;
    QPushButton* m_kitSaveBtn = nullptr;
    QPushButton* m_kitQrBtn = nullptr;
    QComboBox* m_kitFormatCombo = nullptr;
    QLineEdit* m_kitLnkCommandEdit = nullptr;
    QLineEdit* m_kitMacroUrlEdit = nullptr;
    QPushButton* m_kitExportBtn = nullptr;
    QPushButton* m_kitExportSaveBtn = nullptr;
    QPushButton* m_kitPayloadFileBtn = nullptr;
    QPushButton* m_kitUseBuildBtn = nullptr;
    QLabel* m_kitStatusLabel = nullptr;
    QLabel* m_kitQrPreview = nullptr;
    QByteArray m_kitPayloadBytes;
    bool m_kitPayloadFromBuild = false;
    QString m_lastBuildName;
    QString m_kitAutoPayloadName;
    QByteArray m_kitZip;
    QString m_kitFilename;
    QString m_kitQrSvg;
    QByteArray m_deliveryBytes;
    QString m_deliveryFilename;
    QString m_deliveryMime;
    QString m_deliveryFormat;

    // Sideload tab (POST /api/payloads/sideload; operator-supplied signed host + proxy DLL).
    QLineEdit* m_sideloadHostEdit = nullptr;
    QLineEdit* m_sideloadProxyNameEdit = nullptr;
    QLineEdit* m_sideloadDllEdit = nullptr;
    QPushButton* m_sideloadHostBtn = nullptr;
    QPushButton* m_sideloadDllBtn = nullptr;
    QPushButton* m_sideloadGenerateBtn = nullptr;
    QPushButton* m_sideloadSaveBtn = nullptr;
    QLabel* m_sideloadStatusLabel = nullptr;
    QByteArray m_sideloadHostBytes;
    QByteArray m_sideloadProxyBytes;
    QByteArray m_sideloadZip;
    QString m_sideloadFilename;
    QJsonObject m_sideloadInfo;
};

} // namespace zshell::ui
