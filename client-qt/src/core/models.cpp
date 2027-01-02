#include "core/models.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QJsonValue>
#include <initializer_list>

namespace zshell::core {
namespace {

QString jsonValueToIdString(const QJsonValue& val) {
    if (val.isString()) {
        return val.toString();
    }
    if (val.isDouble()) {
        return QString::number(val.toInteger());
    }
    return {};
}

QString readString(const QJsonObject& obj, std::initializer_list<const char*> keys) {
    for (const char* key : keys) {
        const QString k = QString::fromLatin1(key);
        if (!obj.contains(k)) continue;
        const QJsonValue v = obj.value(k);
        if (v.isNull() || v.isUndefined()) continue;
        if (v.isString()) return v.toString();
        if (v.isDouble()) return QString::number(v.toInteger());
    }
    return {};
}

int readInt(const QJsonObject& obj, std::initializer_list<const char*> keys, int fallback = 0) {
    for (const char* key : keys) {
        const QString k = QString::fromLatin1(key);
        if (!obj.contains(k)) continue;
        const QJsonValue v = obj.value(k);
        if (v.isDouble()) return v.toInt(fallback);
        if (v.isString()) {
            bool ok = false;
            const int parsed = v.toString().toInt(&ok);
            if (ok) return parsed;
        }
    }
    return fallback;
}

qint64 readInt64(const QJsonObject& obj, std::initializer_list<const char*> keys, qint64 fallback = 0) {
    for (const char* key : keys) {
        const QString k = QString::fromLatin1(key);
        if (!obj.contains(k)) continue;
        const QJsonValue v = obj.value(k);
        if (v.isDouble()) return v.toInteger(fallback);
        if (v.isString()) {
            bool ok = false;
            const qint64 parsed = v.toString().toLongLong(&ok);
            if (ok) return parsed;
        }
    }
    return fallback;
}

bool readBool(const QJsonObject& obj, std::initializer_list<const char*> keys, bool fallback = false) {
    for (const char* key : keys) {
        const QString k = QString::fromLatin1(key);
        if (!obj.contains(k)) continue;
        const QJsonValue v = obj.value(k);
        if (v.isBool()) return v.toBool(fallback);
    }
    return fallback;
}

QStringList readStringList(const QJsonObject& obj, const char* key) {
    const QJsonValue v = obj.value(QString::fromLatin1(key));
    QStringList result;
    if (v.isArray()) {
        const QJsonArray arr = v.toArray();
        result.reserve(arr.size());
        for (const QJsonValue& item : arr) {
            const QString s = item.toString().trimmed();
            if (!s.isEmpty()) result.append(s);
        }
        return result;
    }
    if (v.isString()) {
        const QString raw = v.toString();
        const QStringList parts = raw.split(QLatin1Char(','), Qt::SkipEmptyParts);
        for (const QString& part : parts) {
            const QString trimmed = part.trimmed();
            if (!trimmed.isEmpty()) result.append(trimmed);
        }
    }
    return result;
}

QString readJsonOrString(const QJsonObject& obj, std::initializer_list<const char*> keys) {
    for (const char* key : keys) {
        const QString k = QString::fromLatin1(key);
        if (!obj.contains(k)) continue;
        const QJsonValue v = obj.value(k);
        if (v.isString()) return v.toString();
        if (v.isObject()) {
            return QString::fromUtf8(QJsonDocument(v.toObject()).toJson(QJsonDocument::Compact));
        }
        if (v.isArray()) {
            return QString::fromUtf8(QJsonDocument(v.toArray()).toJson(QJsonDocument::Compact));
        }
    }
    return {};
}

} // namespace

Beacon Beacon::fromJson(const QJsonObject& obj) {
    Beacon b;
    b.id = readString(obj, {"id", "agent_id", "beaconId"});
    b.hostname = readString(obj, {"hostname"});
    b.internalIp = readString(obj, {"internalIp", "internal_ip", "ip"});
    b.externalIp = readString(obj, {"externalIp", "external_ip", "public_ip"});
    b.username = readString(obj, {"username"});
    b.os = readString(obj, {"os"});
    b.arch = readString(obj, {"arch"});
    b.pid = readInt(obj, {"pid"});
    b.processName = readString(obj, {"processName", "process_name"});
    b.integrity = readString(obj, {"integrity"});
    b.status = readString(obj, {"status"});
    b.activeWindow = readString(obj, {"active_window", "activeWindow"});
    b.sleepSec = readInt(obj, {"sleepSec", "sleep_sec", "current_interval"});
    b.jitterPct = readInt(obj, {"jitterPct", "jitter_pct", "current_jitter"});
    b.lastSeen = readString(obj, {"lastSeen", "last_seen"});
    b.note = readString(obj, {"note", "notes"});
    b.tags = readStringList(obj, "tags");
    b.listenerId = readString(obj, {"listenerId", "listener_id"});
    b.parentId = readString(obj, {"parentId", "parent_id", "parent_agent_id"});
    return b;
}

QJsonObject Beacon::toJson() const {
    QJsonArray tagArr;
    for (const QString& t : tags) {
        tagArr.append(t);
    }
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("hostname"), hostname},
        {QStringLiteral("internalIp"), internalIp},
        {QStringLiteral("externalIp"), externalIp},
        {QStringLiteral("username"), username},
        {QStringLiteral("os"), os},
        {QStringLiteral("arch"), arch},
        {QStringLiteral("pid"), pid},
        {QStringLiteral("processName"), processName},
        {QStringLiteral("integrity"), integrity},
        {QStringLiteral("status"), status},
        {QStringLiteral("activeWindow"), activeWindow},
        {QStringLiteral("sleepSec"), sleepSec},
        {QStringLiteral("jitterPct"), jitterPct},
        {QStringLiteral("lastSeen"), lastSeen},
        {QStringLiteral("note"), note},
        {QStringLiteral("tags"), tagArr},
        {QStringLiteral("listenerId"), listenerId},
        {QStringLiteral("parentId"), parentId},
    };
}

Task Task::fromJson(const QJsonObject& obj) {
    Task t;
    t.id = readString(obj, {"id", "task_id"});
    t.beaconId = readString(obj, {"beaconId", "beacon_id", "agent_id"});
    t.type = readString(obj, {"type", "task_type"});
    t.command = readString(obj, {"command"});
    t.status = readString(obj, {"status"});
    t.output = readString(obj, {"output", "result"});
    t.createdAt = readString(obj, {"createdAt", "created_at"});
    t.updatedAt = readString(obj, {"updatedAt", "updated_at"});
    t.createdBy = readString(obj, {"createdBy", "created_by"});
    return t;
}

QJsonObject Task::toJson() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("beaconId"), beaconId},
        {QStringLiteral("type"), type},
        {QStringLiteral("command"), command},
        {QStringLiteral("status"), status},
        {QStringLiteral("output"), output},
        {QStringLiteral("createdAt"), createdAt},
        {QStringLiteral("updatedAt"), updatedAt},
        {QStringLiteral("createdBy"), createdBy},
    };
}

Listener Listener::fromJson(const QJsonObject& obj) {
    Listener l;
    l.id = jsonValueToIdString(obj.value(QStringLiteral("id")));
    if (l.id.isEmpty()) {
        l.id = jsonValueToIdString(obj.value(QStringLiteral("listener_id")));
    }
    l.name = readString(obj, {"name"});
    l.protocol = readString(obj, {"protocol", "scheme", "type", "listener_type"});
    l.host = readString(obj, {"host"});
    l.port = readInt(obj, {"port"});
    l.status = readString(obj, {"status"});
    if (l.status.isEmpty() && obj.contains(QStringLiteral("enabled"))) {
        l.status = obj.value(QStringLiteral("enabled")).toBool() ? QStringLiteral("running")
                                                                 : QStringLiteral("stopped");
    }
    l.profile = readString(obj, {"profile"});
    if (obj.contains(QStringLiteral("tlsEnabled")) || obj.contains(QStringLiteral("tls_enabled"))) {
        l.tlsEnabled = readBool(obj, {"tlsEnabled", "tls_enabled"});
    } else {
        const QString protoLower = l.protocol.toLower();
        l.tlsEnabled = (protoLower == QLatin1String("https") || protoLower == QLatin1String("tls"));
    }
    return l;
}

QJsonObject Listener::toJson() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("name"), name},
        {QStringLiteral("protocol"), protocol},
        {QStringLiteral("host"), host},
        {QStringLiteral("port"), port},
        {QStringLiteral("status"), status},
        {QStringLiteral("profile"), profile},
        {QStringLiteral("tlsEnabled"), tlsEnabled},
    };
}

EventItem EventItem::fromJson(const QJsonObject& obj) {
    EventItem e;
    e.id = readString(obj, {"id"});
    e.level = readString(obj, {"level", "severity"});
    e.category = readString(obj, {"category", "type"});
    e.message = readString(obj, {"message"});
    e.beaconId = readString(obj, {"beaconId", "beacon_id", "agent_id"});
    e.timestamp = readString(obj, {"timestamp", "created_at"});
    return e;
}

QJsonObject EventItem::toJson() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("level"), level},
        {QStringLiteral("category"), category},
        {QStringLiteral("message"), message},
        {QStringLiteral("beaconId"), beaconId},
        {QStringLiteral("timestamp"), timestamp},
    };
}

FileEntry FileEntry::fromJson(const QJsonObject& obj) {
    FileEntry f;
    f.name = readString(obj, {"name"});
    f.path = readString(obj, {"path"});
    f.isDir = readBool(obj, {"isDir", "is_dir"});
    f.size = readInt64(obj, {"size"});
    f.modified = readString(obj, {"modified", "modified_at", "mod_time"});
    f.permissions = readString(obj, {"permissions", "perms", "mode"});
    return f;
}

QJsonObject FileEntry::toJson() const {
    return {
        {QStringLiteral("name"), name},
        {QStringLiteral("path"), path},
        {QStringLiteral("isDir"), isDir},
        {QStringLiteral("size"), size},
        {QStringLiteral("modified"), modified},
        {QStringLiteral("permissions"), permissions},
    };
}

ProcessNode ProcessNode::fromJson(const QJsonObject& obj) {
    ProcessNode p;
    p.pid = readInt(obj, {"pid"});
    p.ppid = readInt(obj, {"ppid"});
    p.name = readString(obj, {"name"});
    p.user = readString(obj, {"user", "username"});
    p.arch = readString(obj, {"arch"});
    p.path = readString(obj, {"path", "exe", "command_line"});
    return p;
}

QJsonObject ProcessNode::toJson() const {
    return {
        {QStringLiteral("pid"), pid},
        {QStringLiteral("ppid"), ppid},
        {QStringLiteral("name"), name},
        {QStringLiteral("user"), user},
        {QStringLiteral("arch"), arch},
        {QStringLiteral("path"), path},
    };
}

CredentialItem CredentialItem::fromJson(const QJsonObject& obj) {
    CredentialItem c;
    c.id = readString(obj, {"id"});
    c.username = readString(obj, {"username"});
    c.secret = readString(obj, {"secret", "password", "hash"});
    c.type = readString(obj, {"type", "kind"});
    c.host = readString(obj, {"host", "domain"});
    c.source = readString(obj, {"source"});
    c.createdAt = readString(obj, {"createdAt", "created_at"});
    return c;
}

QJsonObject CredentialItem::toJson() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("username"), username},
        {QStringLiteral("secret"), secret},
        {QStringLiteral("type"), type},
        {QStringLiteral("host"), host},
        {QStringLiteral("source"), source},
        {QStringLiteral("createdAt"), createdAt},
    };
}

LootItem LootItem::fromJson(const QJsonObject& obj) {
    LootItem l;
    l.id = readString(obj, {"id"});
    l.beaconId = readString(obj, {"beaconId", "beacon_id", "agent_id"});
    l.name = readString(obj, {"name", "filename", "title"});
    l.kind = readString(obj, {"kind", "type"});
    l.size = readInt64(obj, {"size"});
    l.createdAt = readString(obj, {"createdAt", "created_at"});
    return l;
}

QJsonObject LootItem::toJson() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("beaconId"), beaconId},
        {QStringLiteral("name"), name},
        {QStringLiteral("kind"), kind},
        {QStringLiteral("size"), size},
        {QStringLiteral("createdAt"), createdAt},
    };
}

BofItem BofItem::fromJson(const QJsonObject& obj) {
    BofItem b;
    b.id = readString(obj, {"id"});
    b.name = readString(obj, {"name"});
    b.description = readString(obj, {"description"});
    b.arch = readString(obj, {"arch"});
    b.createdAt = readString(obj, {"createdAt", "created_at"});
    return b;
}

QJsonObject BofItem::toJson() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("name"), name},
        {QStringLiteral("description"), description},
        {QStringLiteral("arch"), arch},
        {QStringLiteral("createdAt"), createdAt},
    };
}

PivotItem PivotItem::fromJson(const QJsonObject& obj) {
    PivotItem p;
    p.id = readString(obj, {"id"});
    p.beaconId = readString(obj, {"beaconId", "beacon_id", "agent_id"});
    p.kind = readString(obj, {"kind", "type"});
    p.listenAddr = readString(obj, {"listenAddr", "listen_addr"});
    p.targetAddr = readString(obj, {"targetAddr", "target_addr"});
    p.status = readString(obj, {"status"});
    return p;
}

QJsonObject PivotItem::toJson() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("beaconId"), beaconId},
        {QStringLiteral("kind"), kind},
        {QStringLiteral("listenAddr"), listenAddr},
        {QStringLiteral("targetAddr"), targetAddr},
        {QStringLiteral("status"), status},
    };
}

AuditRow AuditRow::fromJson(const QJsonObject& obj) {
    AuditRow a;
    a.id = readString(obj, {"id"});
    a.action = readString(obj, {"action"});
    a.actor = readString(obj, {"actor", "username"});
    a.target = readString(obj, {"target", "resource"});
    a.hash = readString(obj, {"hash"});
    a.prevHash = readString(obj, {"prevHash", "prev_hash"});
    a.signatureValid = readBool(obj, {"signatureValid", "signature_valid"});
    a.timestamp = readString(obj, {"timestamp", "created_at"});
    return a;
}

QJsonObject AuditRow::toJson() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("action"), action},
        {QStringLiteral("actor"), actor},
        {QStringLiteral("target"), target},
        {QStringLiteral("hash"), hash},
        {QStringLiteral("prevHash"), prevHash},
        {QStringLiteral("signatureValid"), signatureValid},
        {QStringLiteral("timestamp"), timestamp},
    };
}

AiSession AiSession::fromJson(const QJsonObject& obj) {
    AiSession s;
    s.id = readString(obj, {"id"});
    s.title = readString(obj, {"title"});
    s.updatedAt = readString(obj, {"updatedAt", "updated_at"});
    s.profileId = readString(obj, {"profileId", "profile_id"});
    s.contextAgentId = readString(obj, {"contextAgentId", "context_agent_id"});
    const QString policy = readString(obj, {"writePolicy", "write_policy"});
    s.writePolicy = policy.isEmpty() ? QStringLiteral("approval") : policy;
    return s;
}

QJsonObject AiSession::toJson() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("title"), title},
        {QStringLiteral("updatedAt"), updatedAt},
        {QStringLiteral("profileId"), profileId},
        {QStringLiteral("contextAgentId"), contextAgentId},
        {QStringLiteral("writePolicy"), writePolicy},
    };
}

AiMessage AiMessage::fromJson(const QJsonObject& obj) {
    AiMessage m;
    m.id = readString(obj, {"id"});
    m.role = readString(obj, {"role"});
    m.content = readString(obj, {"content"});
    m.createdAt = readString(obj, {"createdAt", "created_at"});
    m.toolName = readString(obj, {"toolName", "tool_name"});
    m.reasoning = readString(obj, {"reasoning"});
    return m;
}

QJsonObject AiMessage::toJson() const {
    return {
        {QStringLiteral("id"), id},
        {QStringLiteral("role"), role},
        {QStringLiteral("content"), content},
        {QStringLiteral("createdAt"), createdAt},
        {QStringLiteral("toolName"), toolName},
        {QStringLiteral("reasoning"), reasoning},
    };
}

AiToolApproval AiToolApproval::fromJson(const QJsonObject& obj) {
    AiToolApproval a;
    a.callId = readString(obj, {"callId", "call_id"});
    a.sessionId = readString(obj, {"sessionId", "session_id"});
    a.toolName = readString(obj, {"toolName", "tool_name"});
    a.argumentsJson = readJsonOrString(obj, {"argumentsJson", "arguments_json", "arguments"});
    a.status = readString(obj, {"status"});
    return a;
}

QJsonObject AiToolApproval::toJson() const {
    return {
        {QStringLiteral("callId"), callId},
        {QStringLiteral("sessionId"), sessionId},
        {QStringLiteral("toolName"), toolName},
        {QStringLiteral("argumentsJson"), argumentsJson},
        {QStringLiteral("status"), status},
    };
}

ConnectionProfile ConnectionProfile::fromJson(const QJsonObject& obj) {
    ConnectionProfile p;
    p.name = readString(obj, {"name"});
    p.url = readString(obj, {"url"});
    p.username = readString(obj, {"username"});
    p.isLocal = readBool(obj, {"isLocal", "is_local"});
    p.trustedFingerprint = readString(obj, {"trustedFingerprint", "trusted_fingerprint"});
    p.clientCertPath = readString(obj, {"clientCertPath", "client_cert_path"});
    return p;
}

QJsonObject ConnectionProfile::toJson() const {
    return {
        {QStringLiteral("name"), name},
        {QStringLiteral("url"), url},
        {QStringLiteral("username"), username},
        {QStringLiteral("isLocal"), isLocal},
        {QStringLiteral("trustedFingerprint"), trustedFingerprint},
        {QStringLiteral("clientCertPath"), clientCertPath},
    };
}

QList<Beacon> parseBeaconsResponse(const QByteArray& body) {
    QJsonParseError parseError{};
    const QJsonDocument doc = QJsonDocument::fromJson(body, &parseError);
    if (parseError.error != QJsonParseError::NoError || doc.isNull()) {
        return {};
    }

    QJsonArray arr;
    if (doc.isArray()) {
        arr = doc.array();
    } else if (doc.isObject()) {
        const QJsonObject root = doc.object();
        const QJsonValue dataVal = root.value(QStringLiteral("data"));
        if (dataVal.isObject()) {
            const QJsonObject dataObj = dataVal.toObject();
            if (dataObj.value(QStringLiteral("agents")).isArray()) {
                arr = dataObj.value(QStringLiteral("agents")).toArray();
            } else if (dataObj.value(QStringLiteral("beacons")).isArray()) {
                arr = dataObj.value(QStringLiteral("beacons")).toArray();
            }
        } else if (dataVal.isArray()) {
            arr = dataVal.toArray();
        } else if (root.value(QStringLiteral("agents")).isArray()) {
            arr = root.value(QStringLiteral("agents")).toArray();
        } else if (root.value(QStringLiteral("beacons")).isArray()) {
            arr = root.value(QStringLiteral("beacons")).toArray();
        }
    }

    QList<Beacon> beacons;
    beacons.reserve(arr.size());
    for (const QJsonValue& item : arr) {
        if (item.isObject()) {
            beacons.append(Beacon::fromJson(item.toObject()));
        }
    }
    return beacons;
}

} // namespace zshell::core
