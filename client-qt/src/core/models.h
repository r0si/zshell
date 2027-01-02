#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QList>
#include <QString>
#include <QStringList>
#include <QtGlobal>

namespace zshell::core {

struct Beacon {
    QString id;
    QString hostname;
    QString internalIp;
    QString externalIp;
    QString username;
    QString os;
    QString arch;
    int pid = 0;
    QString processName;
    QString integrity;
    QString status; // "online" | "sleep" | "offline"
    QString activeWindow; // foreground window title reported with each check-in
    int sleepSec = 0;
    int jitterPct = 0;
    QString lastSeen;
    QString note;
    QStringList tags;
    QString listenerId;
    QString parentId;

    static Beacon fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const Beacon& other) const = default;
};

struct Task {
    QString id;
    QString beaconId;
    QString type;
    QString command;
    QString status;
    QString output;
    QString createdAt;
    QString updatedAt;
    QString createdBy;   // operator username that queued the task (approval audit)

    static Task fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const Task& other) const = default;
};

struct Listener {
    QString id;
    QString name;
    QString protocol;
    QString host;
    int port = 0;
    QString status;
    QString profile;
    bool tlsEnabled = false;

    static Listener fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const Listener& other) const = default;
};

struct EventItem {
    QString id;
    QString level;
    QString category;
    QString message;
    QString beaconId;
    QString timestamp;

    static EventItem fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const EventItem& other) const = default;
};

struct FileEntry {
    QString name;
    QString path;
    bool isDir = false;
    qint64 size = 0;
    QString modified;
    QString permissions;

    static FileEntry fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const FileEntry& other) const = default;
};

struct ProcessNode {
    int pid = 0;
    int ppid = 0;
    QString name;
    QString user;
    QString arch;
    QString path;

    static ProcessNode fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const ProcessNode& other) const = default;
};

struct CredentialItem {
    QString id;
    QString username;
    QString secret;
    QString type;
    QString host;
    QString source;
    QString createdAt;

    static CredentialItem fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const CredentialItem& other) const = default;
};

struct LootItem {
    QString id;
    QString beaconId;
    QString name;
    QString kind;
    qint64 size = 0;
    QString createdAt;

    static LootItem fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const LootItem& other) const = default;
};

struct BofItem {
    QString id;
    QString name;
    QString description;
    QString arch;
    QString createdAt;

    static BofItem fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const BofItem& other) const = default;
};

struct PivotItem {
    QString id;
    QString beaconId;
    QString kind;
    QString listenAddr;
    QString targetAddr;
    QString status;

    static PivotItem fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const PivotItem& other) const = default;
};

struct AuditRow {
    QString id;
    QString action;
    QString actor;
    QString target;
    QString hash;
    QString prevHash;
    bool signatureValid = false;
    QString timestamp;

    static AuditRow fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const AuditRow& other) const = default;
};

struct AiSession {
    QString id;
    QString title;
    QString updatedAt;
    QString profileId;
    QString contextAgentId;
    QString writePolicy = QStringLiteral("approval");

    static AiSession fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const AiSession& other) const = default;
};

struct AiMessage {
    QString id;
    QString role;
    QString content;
    QString createdAt;
    QString toolName;
    QString reasoning;

    static AiMessage fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const AiMessage& other) const = default;
};

struct AiToolApproval {
    QString callId;
    QString sessionId;
    QString toolName;
    QString argumentsJson;
    QString status;

    static AiToolApproval fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const AiToolApproval& other) const = default;
};

struct ConnectionProfile {
    QString name;
    QString url;
    QString username;
    bool isLocal = false;
    QString trustedFingerprint;
    QString clientCertPath;

    static ConnectionProfile fromJson(const QJsonObject& obj);
    QJsonObject toJson() const;
    bool operator==(const ConnectionProfile& other) const = default;
};

QList<Beacon> parseBeaconsResponse(const QByteArray& body);

} // namespace zshell::core
