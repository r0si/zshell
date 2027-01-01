#pragma once

#include <QByteArray>
#include <QObject>
#include <QPointer>
#include <QProcess>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QUrl>

class QNetworkAccessManager;
class QNetworkReply;

namespace zshell::net {

class ServerLauncher : public QObject {
    Q_OBJECT

public:
    static constexpr int kReadyTimeoutMs = 15000;
    static constexpr int kProbeIntervalMs = 200;

    explicit ServerLauncher(QObject* parent = nullptr);
    ~ServerLauncher() override;

    static QString defaultDataDir();
    static QString portableDataDir();
    static bool testWritableDir(const QString& dataDir, QString* errorOut = nullptr);
    static QString defaultServerExePath();
    static QUrl parseConsoleListenLine(const QString& line);

    void startLocalServer(const QString& serverExePath, const QString& dataDir = QString());
    void startCustomProcess(const QString& program, const QStringList& args);
    void stopGracefully(int timeoutMs = 4000);

    bool isRunning() const;
    QUrl consoleUrl() const { return m_consoleUrl; }
    QString loopbackCertFingerprint() const { return m_loopbackCertFingerprint; }

signals:
    void ready(QUrl consoleUrl);
    void failed(QString reason);
    void stopped(int exitCode);

private slots:
    void onReadyReadStandardOutput();
    void onReadyReadStandardError();
    void onProcessFinished(int exitCode, QProcess::ExitStatus exitStatus);
    void onProcessError(QProcess::ProcessError error);
    void onReadyTimeout();
    void probeHealth();

private:
    void processStdoutLines(bool flushRemainder = false);
    void abortLaunchWithError(const QString& reason);
    void abortActiveProbe();

    QProcess* m_process = nullptr;
    QNetworkAccessManager* m_probeNam = nullptr;
    QPointer<QNetworkReply> m_activeProbeReply;
    QTimer m_probeTimer;
    QTimer m_readyTimeoutTimer;

    QUrl m_consoleUrl;
    QString m_loopbackCertFingerprint;
    QString m_stdoutBuffer;
    QByteArray m_stderrBytes;
    bool m_expectReadiness = false;
    bool m_readyEmitted = false;
    bool m_stopping = false;
    bool m_probeInFlight = false;
    quint64 m_launchGen = 0;
};

} // namespace zshell::net
