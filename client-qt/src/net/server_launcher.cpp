#include "net/server_launcher.h"
#include "net/transport_iface.h"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHostAddress>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QProcessEnvironment>
#include <QSslError>
#include <QStandardPaths>

namespace zshell::net {
namespace {

bool isLoopbackHost(const QString& host) {
    const QString h = host.trimmed().toLower();
    if (h == QLatin1String("localhost") || h == QLatin1String("127.0.0.1") ||
        h == QLatin1String("::1")) {
        return true;
    }
    const QHostAddress addr(h);
    return !addr.isNull() && addr.isLoopback();
}

} // namespace

ServerLauncher::ServerLauncher(QObject* parent)
    : QObject(parent),
      m_process(new QProcess(this)),
      m_probeNam(new QNetworkAccessManager(this)) {
    m_probeTimer.setSingleShot(true);
    m_readyTimeoutTimer.setSingleShot(true);

    m_process->setProcessChannelMode(QProcess::SeparateChannels);

    connect(m_process, &QProcess::readyReadStandardOutput,
            this, &ServerLauncher::onReadyReadStandardOutput);
    connect(m_process, &QProcess::readyReadStandardError,
            this, &ServerLauncher::onReadyReadStandardError);
    connect(m_process, &QProcess::finished,
            this, &ServerLauncher::onProcessFinished);
    connect(m_process, &QProcess::errorOccurred,
            this, &ServerLauncher::onProcessError);

    connect(&m_probeTimer, &QTimer::timeout, this, &ServerLauncher::probeHealth);
    connect(&m_readyTimeoutTimer, &QTimer::timeout, this, &ServerLauncher::onReadyTimeout);
}

ServerLauncher::~ServerLauncher() {
    if (m_process) {
        QObject::disconnect(m_process, nullptr, this, nullptr);
    }
    stopGracefully();
}

void ServerLauncher::abortActiveProbe() {
    if (m_activeProbeReply) {
        QNetworkReply* reply = m_activeProbeReply;
        m_activeProbeReply = nullptr;
        reply->abort();
    }
}

QString ServerLauncher::defaultDataDir() {
#ifdef Q_OS_WIN
    const QString appData = qEnvironmentVariable("APPDATA").trimmed();
    if (!appData.isEmpty()) {
        return QDir::cleanPath(QDir(appData).filePath(QStringLiteral("Zshell")));
    }
#endif
    const QString genericData =
        QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation);
    if (!genericData.isEmpty()) {
        return QDir::cleanPath(QDir(genericData).filePath(QStringLiteral("Zshell")));
    }
    return QDir::cleanPath(QDir::home().filePath(QStringLiteral(".zshell/Zshell")));
}

QString ServerLauncher::portableDataDir() {
    return QDir::cleanPath(QCoreApplication::applicationDirPath());
}

bool ServerLauncher::testWritableDir(const QString& dataDir, QString* errorOut) {
    const QString effectiveDir =
        dataDir.trimmed().isEmpty() ? defaultDataDir() : QDir::cleanPath(dataDir.trimmed());
    const QString logsDir = QDir(effectiveDir).filePath(QStringLiteral("data/logs"));
    if (!QDir(logsDir).exists() && !QDir().mkpath(logsDir)) {
        if (errorOut) {
            *errorOut = tr("无法创建目录: %1").arg(QDir::toNativeSeparators(logsDir));
        }
        return false;
    }

    const QString probePath = QDir(logsDir).filePath(QStringLiteral(".write_test"));
    QFile probe(probePath);
    if (!probe.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (errorOut) {
            *errorOut = tr("目录不可写: %1 (%2)")
                            .arg(QDir::toNativeSeparators(logsDir), probe.errorString());
        }
        return false;
    }
    const qint64 written = probe.write("ok");
    probe.close();
    QFile::remove(probePath);
    if (written != 2) {
        if (errorOut) {
            *errorOut = tr("写入测试失败: %1").arg(QDir::toNativeSeparators(logsDir));
        }
        return false;
    }
    return true;
}

QString ServerLauncher::defaultServerExePath() {
#ifdef Q_OS_WIN
    const QString exeName = QStringLiteral("zshell-server.exe");
#else
    const QString exeName = QStringLiteral("zshell-server");
#endif
    const QString appDir = QCoreApplication::applicationDirPath();
    const QStringList candidates = {
        QDir(appDir).filePath(exeName),
        QDir(QDir::currentPath()).filePath(exeName),
        QDir(QDir::currentPath()).filePath(QStringLiteral("dist/") + exeName),
    };
    for (const QString& candidate : candidates) {
        const QFileInfo fi(candidate);
        if (fi.exists() && fi.isFile()) {
            return QDir::cleanPath(fi.absoluteFilePath());
        }
    }
    return QStandardPaths::findExecutable(exeName);
}

QUrl ServerLauncher::parseConsoleListenLine(const QString& line) {
    const QString trimmed = line.trimmed();
    static const QLatin1String prefix("CONSOLE_LISTEN=");
    if (!trimmed.startsWith(prefix)) {
        return {};
    }
    const QString rawUrl = trimmed.mid(prefix.size()).trimmed();
    if (rawUrl.isEmpty()) {
        return {};
    }
    const QUrl url(rawUrl);
    if (!url.isValid() || url.scheme().isEmpty() || url.host().isEmpty() || url.port() <= 0) {
        return {};
    }
    return url;
}

void ServerLauncher::startLocalServer(const QString& serverExePath, const QString& dataDir) {
    if (isRunning()) {
        stopGracefully(2000);
    }

    const QString exe = serverExePath.trimmed();
    if (exe.isEmpty()) {
        emit failed(tr("请指定本地 Teamserver 可执行文件路径"));
        return;
    }

    const QFileInfo exeInfo(exe);
    const QString resolvedExe =
        (exeInfo.exists() && exeInfo.isFile()) ? exeInfo.absoluteFilePath()
                                               : QStandardPaths::findExecutable(exe);
    if (resolvedExe.isEmpty()) {
        emit failed(tr("未找到本地 Teamserver 可执行文件: %1").arg(exe));
        return;
    }

    const QString effectiveDataDir =
        dataDir.trimmed().isEmpty() ? defaultDataDir() : QDir::cleanPath(dataDir.trimmed());
    const QString innerDataDir = QDir(effectiveDataDir).filePath(QStringLiteral("data"));
    QString writeErr;
    if (!testWritableDir(effectiveDataDir, &writeErr)) {
        emit failed(tr("%1（可能被权限或安全软件拦截，建议点击「便携目录」或「浏览...」更换目录）")
                        .arg(writeErr));
        return;
    }

    QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
    env.insert(QStringLiteral("FORGEC2_DATA_DIR"), QDir::toNativeSeparators(innerDataDir));
    m_process->setProcessEnvironment(env);
    m_process->setWorkingDirectory(effectiveDataDir);

    ++m_launchGen;
    abortActiveProbe();
    m_consoleUrl.clear();
    m_loopbackCertFingerprint.clear();
    m_stdoutBuffer.clear();
    m_stderrBytes.clear();
    m_expectReadiness = true;
    m_readyEmitted = false;
    m_stopping = false;
    m_probeInFlight = false;

    const QString configPath =
        QDir::toNativeSeparators(QDir(effectiveDataDir).filePath(QStringLiteral("config.yaml")));
    const QStringList args{
        QStringLiteral("-local-loopback-noauth"),
        QStringLiteral("-console-listen"),
        QStringLiteral("127.0.0.1:0"),
        QStringLiteral("-config"),
        configPath,
    };

    m_readyTimeoutTimer.start(kReadyTimeoutMs);
    m_process->start(resolvedExe, args);
}

void ServerLauncher::startCustomProcess(const QString& program, const QStringList& args) {
    if (isRunning()) {
        stopGracefully(1000);
    }

    ++m_launchGen;
    abortActiveProbe();
    m_consoleUrl.clear();
    m_loopbackCertFingerprint.clear();
    m_stdoutBuffer.clear();
    m_stderrBytes.clear();
    m_expectReadiness = false;
    m_readyEmitted = false;
    m_stopping = false;
    m_probeInFlight = false;

    m_process->setProcessEnvironment(QProcessEnvironment::systemEnvironment());
    m_process->start(program, args);
    m_process->waitForStarted(3000);
}

void ServerLauncher::stopGracefully(int timeoutMs) {
    ++m_launchGen;
    abortActiveProbe();
    m_probeTimer.stop();
    m_readyTimeoutTimer.stop();
    m_expectReadiness = false;
    m_probeInFlight = false;

    if (!m_process || m_process->state() == QProcess::NotRunning) {
        return;
    }

    m_stopping = true;
    m_process->closeWriteChannel();
#ifndef Q_OS_WIN
    m_process->terminate();
#endif
    if (!m_process->waitForFinished(qMax(0, timeoutMs))) {
        m_process->kill();
        m_process->waitForFinished(1000);
    }
}

bool ServerLauncher::isRunning() const {
    return m_process && m_process->state() != QProcess::NotRunning;
}

void ServerLauncher::onReadyReadStandardOutput() {
    const QByteArray chunk = m_process->readAllStandardOutput();
    if (!m_expectReadiness || m_readyEmitted || m_stopping) {
        m_stdoutBuffer.clear();
        return;
    }
    m_stdoutBuffer.append(QString::fromUtf8(chunk));
    processStdoutLines(false);
    if (!m_expectReadiness || m_readyEmitted || m_stopping) {
        m_stdoutBuffer.clear();
    } else if (m_stdoutBuffer.size() > 65536) {
        m_stdoutBuffer = m_stdoutBuffer.right(8192);
    }
}

void ServerLauncher::onReadyReadStandardError() {
    const QByteArray chunk = m_process->readAllStandardError();
    if (!m_expectReadiness || m_readyEmitted || m_stopping) {
        m_stderrBytes.clear();
        return;
    }
    m_stderrBytes.append(chunk);
    if (m_stderrBytes.size() > 8192) {
        m_stderrBytes = m_stderrBytes.right(4096);
        // Drop leading UTF-8 continuation bytes so the trimmed tail decodes cleanly.
        int trim = 0;
        while (trim < m_stderrBytes.size() &&
               (static_cast<unsigned char>(m_stderrBytes.at(trim)) & 0xC0) == 0x80) {
            ++trim;
        }
        if (trim > 0) {
            m_stderrBytes.remove(0, trim);
        }
    }
}

void ServerLauncher::processStdoutLines(bool flushRemainder) {
    if (!m_expectReadiness || m_readyEmitted || m_stopping) {
        return;
    }

    qsizetype newlineIdx = -1;
    while ((newlineIdx = m_stdoutBuffer.indexOf(QLatin1Char('\n'))) >= 0) {
        const QString line = m_stdoutBuffer.left(newlineIdx);
        m_stdoutBuffer.remove(0, newlineIdx + 1);

        if (m_consoleUrl.isEmpty()) {
            const QUrl parsed = parseConsoleListenLine(line);
            if (parsed.isValid()) {
                m_consoleUrl = parsed;
                probeHealth();
            }
        }
    }

    if (flushRemainder && !m_stdoutBuffer.isEmpty() && m_consoleUrl.isEmpty()) {
        const QUrl parsed = parseConsoleListenLine(m_stdoutBuffer);
        m_stdoutBuffer.clear();
        if (parsed.isValid()) {
            m_consoleUrl = parsed;
            probeHealth();
        }
    }
}

void ServerLauncher::onProcessFinished(int exitCode, QProcess::ExitStatus) {
    ++m_launchGen;
    abortActiveProbe();
    m_probeTimer.stop();
    m_readyTimeoutTimer.stop();
    m_probeInFlight = false;

    const bool unexpectedExit = m_expectReadiness && !m_readyEmitted && !m_stopping;
    m_expectReadiness = false;

    if (unexpectedExit) {
        const QString errSnippet = QString::fromUtf8(m_stderrBytes).trimmed();
        const QString reason = errSnippet.isEmpty()
            ? tr("本地 Teamserver 提前退出 (exitCode=%1)").arg(exitCode)
            : tr("本地 Teamserver 提前退出 (exitCode=%1): %2").arg(exitCode).arg(errSnippet);
        emit failed(reason);
    }

    emit stopped(exitCode);
}

void ServerLauncher::onProcessError(QProcess::ProcessError) {
    if (m_expectReadiness && !m_readyEmitted && !m_stopping) {
        abortLaunchWithError(tr("本地 Teamserver 进程错误: %1").arg(m_process->errorString()));
    }
}

void ServerLauncher::onReadyTimeout() {
    if (m_expectReadiness && !m_readyEmitted && !m_stopping) {
        const QString reason = m_consoleUrl.isEmpty()
            ? tr("等待本地 Teamserver 输出监听地址超时 (15s)")
            : tr("等待本地 Teamserver /api/me 就绪超时 (15s)");
        abortLaunchWithError(reason);
    }
}

void ServerLauncher::abortLaunchWithError(const QString& reason) {
    m_expectReadiness = false;
    m_probeTimer.stop();
    m_readyTimeoutTimer.stop();
    stopGracefully(1000);
    emit failed(reason);
}

void ServerLauncher::probeHealth() {
    if (!m_expectReadiness || m_readyEmitted || m_stopping || m_probeInFlight ||
        !m_consoleUrl.isValid()) {
        return;
    }

    QUrl probeUrl = m_consoleUrl;
    probeUrl.setPath(QStringLiteral("/api/me"));

    QNetworkRequest req(probeUrl);
    req.setTransferTimeout(2000);

    m_probeInFlight = true;
    const quint64 launchGen = m_launchGen;
    QNetworkReply* reply = m_probeNam->get(req);
    m_activeProbeReply = reply;

    if (probeUrl.scheme().compare(QLatin1String("https"), Qt::CaseInsensitive) == 0 &&
        isLoopbackHost(probeUrl.host())) {
        connect(reply, &QNetworkReply::sslErrors, reply,
                [reply](const QList<QSslError>& errors) { reply->ignoreSslErrors(errors); });
    }

    connect(reply, &QNetworkReply::finished, this, [this, reply, launchGen]() {
        if (m_activeProbeReply == reply) {
            m_activeProbeReply = nullptr;
        }
        if (launchGen != m_launchGen) {
            reply->deleteLater();
            return;
        }
        m_probeInFlight = false;
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        const QNetworkReply::NetworkError netErr = reply->error();
        QSslCertificate peerCert;
        if (netErr == QNetworkReply::NoError && status == 200 &&
            reply->url().scheme().compare(QLatin1String("https"), Qt::CaseInsensitive) == 0) {
            const QSslConfiguration sslCfg = reply->sslConfiguration();
            peerCert = sslCfg.peerCertificate();
            if (peerCert.isNull() && !sslCfg.peerCertificateChain().isEmpty()) {
                peerCert = sslCfg.peerCertificateChain().first();
            }
        }
        reply->deleteLater();

        if (!m_expectReadiness || m_readyEmitted || m_stopping) {
            return;
        }

        if (netErr == QNetworkReply::NoError && status == 200) {
            if (!peerCert.isNull()) {
                m_loopbackCertFingerprint = formatCertSha256(peerCert);
            }
            m_readyEmitted = true;
            m_expectReadiness = false;
            m_stdoutBuffer.clear();
            m_stderrBytes.clear();
            m_probeTimer.stop();
            m_readyTimeoutTimer.stop();
            emit ready(m_consoleUrl);
            return;
        }

        m_probeTimer.start(kProbeIntervalMs);
    });
}

} // namespace zshell::net
