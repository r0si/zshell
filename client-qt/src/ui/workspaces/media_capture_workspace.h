#pragma once

#include "core/models.h"

#include <QByteArray>
#include <QElapsedTimer>
#include <QImage>
#include <QList>
#include <QPair>
#include <QString>
#include <QStringList>
#include <QWidget>

class QComboBox;
class QFrame;
class QLabel;
class QPushButton;
class QSpinBox;
class QTabWidget;
class QTimer;

namespace zshell::core {
class AppState;
}

namespace zshell::net {
class TransportIface;
}

namespace zshell::ui {

// Camera and microphone capture workspace for one beacon.
//
// Flow:
//   1. refreshDevices() -> POST /agents/:id/media_devices, polls the task and
//      fills the camera/microphone pickers with the enumerated indices.
//   2. capturePhoto() -> POST /agents/:id/webcam {device_index}, polls the
//      task, decodes the base64 JPEG, shows a preview and keeps the original
//      bytes so the operator can save them.
//   3. recordAudio() -> POST /agents/:id/mic {device_index,duration}, polls the
//      task, validates and keeps the base64 WAV for saving/playing.
//
// The REST task detail endpoint returns the full result; the WebSocket preview
// for non-shell tasks is intentionally short and is not used here.
class MediaCaptureWorkspace : public QWidget {
    Q_OBJECT

public:
    static constexpr int kPollIntervalMs = 500;
    static constexpr int kPhotoTimeoutMs = 60000;
    static constexpr int kDevicesTimeoutMs = 45000;
    static constexpr int kAudioTimeoutPaddingMs = 30000;
    static constexpr int kMaxDurationSeconds = 60;
    static constexpr int kMaxImageBytes = 8 << 20;
    static constexpr int kMaxAudioBytes = 8 << 20;

    explicit MediaCaptureWorkspace(const core::Beacon& beacon,
                                   core::AppState* state,
                                   net::TransportIface* api,
                                   QWidget* parent = nullptr);
    ~MediaCaptureWorkspace() override;

    const core::Beacon& beacon() const { return m_beacon; }

    int cameraCount() const { return m_cameraCount; }
    int microphoneCount() const { return m_microphoneCount; }
    QImage lastImage() const { return m_lastImage; }
    QByteArray lastImageBytes() const { return m_lastImageBytes; }
    QByteArray lastAudioBytes() const { return m_lastAudioBytes; }

    QString devicesStatusText() const;
    QString cameraStatusText() const;
    QString audioStatusText() const;
    QString errorText() const;
    bool hasPendingDevices() const;
    bool hasPendingPhoto() const;
    bool hasPendingAudio() const;

    bool saveImageToFile(const QString& filePath, QString* errorOut = nullptr) const;
    bool saveAudioToFile(const QString& filePath, QString* errorOut = nullptr) const;
    void selectTab(const QString& kind);

    // Pure parser for the media_devices task result:
    //   {"cameras":[{"index":0,"name":"..."}], "microphones":[...]}
    // Returns false and sets errorOut when the payload is not a device list.
    static bool parseMediaDevicesJson(const QByteArray& body,
                                      QList<QPair<int, QString>>* cameras,
                                      QList<QPair<int, QString>>* microphones,
                                      QString* errorOut = nullptr);

public slots:
    void refreshDevices();
    void capturePhoto();
    void recordAudio();
    void saveImage();
    void saveAudio();
    void playAudio();
    void clearErrorBanner();

private slots:
    void pollDevicesTask();
    void pollPhotoTask();
    void pollAudioTask();

private:
    void setupUi();
    void showErrorBanner(const QString& message);
    void applyDeviceList(const QList<QPair<int, QString>>& cameras,
                         const QList<QPair<int, QString>>& microphones);
    void setPhotoBusy(bool busy);
    void setAudioBusy(bool busy);
    void setDevicesBusy(bool busy);
    void updateActionControls();
    void handlePhotoFailure(const QString& message);
    void handleAudioFailure(const QString& message);
    void handleDevicesFailure(const QString& message);
    void cleanupAudioPlaybackFiles();
    QString agentPath(const QString& suffix) const;

    core::Beacon m_beacon;
    core::AppState* m_state = nullptr;
    net::TransportIface* m_api = nullptr;

    QFrame* m_errorBanner = nullptr;
    QLabel* m_errorLabel = nullptr;

    QLabel* m_devicesStatusLabel = nullptr;
    QPushButton* m_refreshDevicesBtn = nullptr;

    QTabWidget* m_tabs = nullptr;
    QComboBox* m_cameraCombo = nullptr;
    QPushButton* m_captureBtn = nullptr;
    QLabel* m_imagePreview = nullptr;
    QPushButton* m_saveImageBtn = nullptr;
    QLabel* m_cameraStatusLabel = nullptr;

    QComboBox* m_micCombo = nullptr;
    QSpinBox* m_durationSpin = nullptr;
    QPushButton* m_recordBtn = nullptr;
    QPushButton* m_saveAudioBtn = nullptr;
    QPushButton* m_playAudioBtn = nullptr;
    QLabel* m_audioStatusLabel = nullptr;

    QTimer* m_devicesTimer = nullptr;
    QTimer* m_photoTimer = nullptr;
    QTimer* m_audioTimer = nullptr;
    QElapsedTimer m_devicesElapsed;
    QString m_devicesTaskId;
    QString m_photoTaskId;
    QString m_audioTaskId;
    QElapsedTimer m_photoElapsed;
    QElapsedTimer m_audioElapsed;
    int m_audioDuration = 0;
    bool m_devicesBusy = false;
    bool m_photoBusy = false;
    bool m_audioBusy = false;
    bool m_devicesPollInFlight = false;
    bool m_photoPollInFlight = false;
    bool m_audioPollInFlight = false;
    QStringList m_audioPlaybackPaths;

    int m_cameraCount = 0;
    int m_microphoneCount = 0;
    QImage m_lastImage;
    QByteArray m_lastImageBytes;
    QByteArray m_lastAudioBytes;
};

} // namespace zshell::ui
