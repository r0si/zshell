#include "core/app_state.h"

#include <QDateTime>
#include <QJsonArray>
#include <QJsonValue>

namespace zshell::core {
namespace {

QJsonObject unwrapObject(const QJsonObject& payload, std::initializer_list<const char*> nestedKeys) {
    for (const char* key : nestedKeys) {
        const QJsonValue val = payload.value(QString::fromLatin1(key));
        if (val.isObject()) {
            QJsonObject merged = val.toObject();
            for (auto it = payload.constBegin(); it != payload.constEnd(); ++it) {
                if (it.key() != QLatin1String(key) && !merged.contains(it.key())) {
                    merged.insert(it.key(), it.value());
                }
            }
            return merged;
        }
    }
    return payload;
}

QString extractId(const QJsonObject& obj, std::initializer_list<const char*> keys) {
    for (const char* key : keys) {
        const QJsonValue val = obj.value(QString::fromLatin1(key));
        if (val.isString() && !val.toString().isEmpty()) {
            return val.toString();
        }
        if (val.isDouble()) {
            return QString::number(val.toInteger());
        }
    }
    return {};
}

void mergeBeaconFields(Beacon& target, const Beacon& incoming, const QJsonObject& srcObj) {
    if (!incoming.hostname.isEmpty()) target.hostname = incoming.hostname;
    if (!incoming.internalIp.isEmpty()) target.internalIp = incoming.internalIp;
    if (!incoming.externalIp.isEmpty()) target.externalIp = incoming.externalIp;
    if (!incoming.username.isEmpty()) target.username = incoming.username;
    if (!incoming.os.isEmpty()) target.os = incoming.os;
    if (!incoming.arch.isEmpty()) target.arch = incoming.arch;
    if (incoming.pid != 0 || srcObj.contains(QStringLiteral("pid"))) target.pid = incoming.pid;
    if (!incoming.processName.isEmpty()) target.processName = incoming.processName;
    if (!incoming.integrity.isEmpty()) target.integrity = incoming.integrity;
    if (!incoming.status.isEmpty()) target.status = incoming.status;
    if (!incoming.activeWindow.isEmpty() || srcObj.contains(QStringLiteral("active_window")) ||
        srcObj.contains(QStringLiteral("activeWindow"))) {
        target.activeWindow = incoming.activeWindow;
    }
    if (incoming.sleepSec != 0 || srcObj.contains(QStringLiteral("sleepSec")) ||
        srcObj.contains(QStringLiteral("sleep_sec")) ||
        srcObj.contains(QStringLiteral("current_interval"))) {
        target.sleepSec = incoming.sleepSec;
    }
    if (incoming.jitterPct != 0 || srcObj.contains(QStringLiteral("jitterPct")) ||
        srcObj.contains(QStringLiteral("jitter_pct")) ||
        srcObj.contains(QStringLiteral("current_jitter"))) {
        target.jitterPct = incoming.jitterPct;
    }
    if (!incoming.lastSeen.isEmpty()) target.lastSeen = incoming.lastSeen;
    if (!incoming.note.isEmpty() || srcObj.contains(QStringLiteral("note")) ||
        srcObj.contains(QStringLiteral("notes"))) {
        target.note = incoming.note;
    }
    if (!incoming.tags.isEmpty() || srcObj.contains(QStringLiteral("tags"))) {
        target.tags = incoming.tags;
    }
    if (!incoming.listenerId.isEmpty()) target.listenerId = incoming.listenerId;
    if (!incoming.parentId.isEmpty()) target.parentId = incoming.parentId;
}

} // namespace

AppState::AppState(QObject* parent) : QObject(parent) {}

std::optional<Beacon> AppState::beaconById(const QString& id) const {
    const auto it = m_beaconIndexById.constFind(id);
    if (it == m_beaconIndexById.cend()) {
        return std::nullopt;
    }
    const qsizetype idx = it.value();
    if (idx < 0 || idx >= m_beacons.size()) {
        return std::nullopt;
    }
    return m_beacons.at(idx);
}

void AppState::setBeacons(const QList<Beacon>& list) {
    m_beacons = list;
    rebuildBeaconIndex();
    emit beaconsReset();
}

void AppState::setListeners(const QList<Listener>& list) {
    m_listeners = list;
    emit listenersChanged();
}

void AppState::setConnectionMeta(const QString& serverUrl, bool wsConnected, int latencyMs) {
    if (m_serverUrl == serverUrl && m_wsConnected == wsConnected && m_wsLatencyMs == latencyMs) {
        return;
    }
    m_serverUrl = serverUrl;
    m_wsConnected = wsConnected;
    m_wsLatencyMs = latencyMs;
    emit connectionMetaChanged();
}

void AppState::resetForServerSwitch() {
    m_beacons.clear();
    m_beaconIndexById.clear();
    m_listeners.clear();
    m_events.clear();
    m_wsConnected = false;
    m_wsLatencyMs = -1;
    emit beaconsReset();
    emit listenersChanged();
    emit eventsReset();
    emit connectionMetaChanged();
}

void AppState::handleWsFrame(const QString& type, const QJsonObject& payload) {
    if (type == QLatin1String("beacon_checkin") ||
        type == QLatin1String("agent_online") ||
        type == QLatin1String("agent_updated") ||
        type == QLatin1String("agent_data_update") ||
        type == QLatin1String("agent_offline")) {
        upsertBeaconFromJson(type, payload);
        return;
    }

    if (type == QLatin1String("agent_removed")) {
        removeBeaconFromJson(payload);
        return;
    }

    if (type == QLatin1String("task_updated") ||
        type == QLatin1String("task_result") ||
        type == QLatin1String("task_update")) {
        updateTaskFromJson(payload);
        return;
    }

    if (type == QLatin1String("task_output")) {
        const QJsonObject obj = unwrapObject(payload, {"data"});
        const QString agentId = extractId(obj, {"agent_id", "beacon_id", "beaconId", "id"});
        const QString taskId = extractId(obj, {"task_id", "id"});
        QString chunk = obj.value(QStringLiteral("chunk")).toString();
        if (chunk.isEmpty()) {
            chunk = obj.value(QStringLiteral("data")).toString();
        }
        if (!agentId.isEmpty() && !chunk.isEmpty()) {
            emit beaconOutputChunk(agentId, taskId, chunk, QStringLiteral("stdout"));
        }
        return;
    }

    if (type == QLatin1String("shell_output")) {
        const QJsonObject obj = unwrapObject(payload, {"payload"});
        const QString agentId = extractId(obj, {"agent_id", "beacon_id", "beaconId", "id"});
        const QString shellId = extractId(obj, {"shell_id", "task_id", "id"});
        QString data = obj.value(QStringLiteral("data")).toString();
        if (data.isEmpty()) {
            data = obj.value(QStringLiteral("chunk")).toString();
        }
        const QString encoding = obj.value(QStringLiteral("encoding")).toString().trimmed().toLower();
        if (encoding == QLatin1String("base64") && !data.isEmpty()) {
            data = QString::fromUtf8(QByteArray::fromBase64(data.toLatin1()));
        }
        if (!agentId.isEmpty() && !data.isEmpty()) {
            emit beaconOutputChunk(agentId, shellId, data, QStringLiteral("stdout"));
        }
        return;
    }

    if (type == QLatin1String("listener_update") || type == QLatin1String("listener_updated")) {
        updateListenersFromJson(payload);
        return;
    }

    if (type == QLatin1String("event") || type == QLatin1String("log")) {
        appendEventFromJson(type, payload);
        return;
    }

    if (type == QLatin1String("screen_frame") || type == QLatin1String("screenshot")) {
        const QJsonObject obj = unwrapObject(payload, {"data"});
        QString agentId = extractId(obj, {"agent_id", "beacon_id", "beaconId", "id"});
        if (agentId.isEmpty()) {
            agentId = extractId(payload, {"agent_id", "beacon_id", "beaconId", "id"});
        }
        QString rawData = obj.value(QStringLiteral("data")).toString();
        if (rawData.isEmpty()) {
            rawData = obj.value(QStringLiteral("image")).toString();
        }
        if (rawData.isEmpty()) {
            rawData = payload.value(QStringLiteral("data")).toString();
        }
        const qsizetype b64Marker = rawData.indexOf(QStringLiteral("base64,"));
        if (b64Marker >= 0) {
            rawData = rawData.mid(b64Marker + 7);
        }
        const QByteArray bytes = QByteArray::fromBase64(rawData.toLatin1());
        const QString rect = obj.value(QStringLiteral("rect")).toString();
        if (!agentId.isEmpty() && !bytes.isEmpty()) {
            emit screenFrameReceived(agentId, bytes, rect);
        }
        return;
    }

    if (type == QLatin1String("screen_stream_error")) {
        const QString agentId = extractId(payload, {"agent_id", "beacon_id", "beaconId", "id"});
        const QString errMsg = payload.value(QStringLiteral("error")).toString();
        if (!agentId.isEmpty()) {
            emit screenStreamError(agentId, errMsg);
        }
        return;
    }
}

void AppState::rebuildBeaconIndex() {
    m_beaconIndexById.clear();
    m_beaconIndexById.reserve(m_beacons.size());
    for (qsizetype i = 0; i < m_beacons.size(); ++i) {
        if (!m_beacons[i].id.isEmpty()) {
            m_beaconIndexById.insert(m_beacons[i].id, i);
        }
    }
}

void AppState::upsertBeaconFromJson(const QString& frameType, const QJsonObject& payload) {
    const QJsonObject obj = unwrapObject(payload, {"beacon", "agent", "data"});
    Beacon incoming = Beacon::fromJson(obj);
    if (incoming.id.isEmpty()) {
        incoming.id = extractId(payload, {"id", "agent_id", "beaconId"});
    }
    if (incoming.id.isEmpty()) {
        return;
    }

    if (incoming.status.isEmpty()) {
        if (frameType == QLatin1String("beacon_checkin") ||
            frameType == QLatin1String("agent_online")) {
            incoming.status = QStringLiteral("online");
        } else if (frameType == QLatin1String("agent_offline")) {
            incoming.status = QStringLiteral("offline");
        }
    }

    const auto it = m_beaconIndexById.constFind(incoming.id);
    if (it == m_beaconIndexById.cend()) {
        m_beaconIndexById.insert(incoming.id, m_beacons.size());
        m_beacons.append(incoming);
        emit newBeaconArrived(incoming);
        emit beaconUpserted(incoming);
        return;
    }

    const qsizetype idx = it.value();
    mergeBeaconFields(m_beacons[idx], incoming, obj);
    emit beaconUpserted(m_beacons[idx]);
}

void AppState::removeBeaconFromJson(const QJsonObject& payload) {
    const QJsonObject obj = unwrapObject(payload, {"beacon", "agent", "data"});
    const QString id = extractId(obj, {"id", "agent_id", "beaconId"});
    if (id.isEmpty()) {
        return;
    }
    const auto it = m_beaconIndexById.constFind(id);
    if (it == m_beaconIndexById.cend()) {
        return;
    }
    const qsizetype idx = it.value();
    m_beacons.removeAt(idx);
    rebuildBeaconIndex();
    emit beaconRemoved(id);
}

void AppState::updateTaskFromJson(const QJsonObject& payload) {
    const QJsonObject obj = unwrapObject(payload, {"task", "data"});
    Task task = Task::fromJson(obj);
    if (task.id.isEmpty()) {
        task.id = extractId(payload, {"id", "task_id"});
    }
    if (task.beaconId.isEmpty()) {
        task.beaconId = extractId(payload, {"beaconId", "beacon_id", "agent_id"});
    }
    const QString explicitTaskType = obj.value(QStringLiteral("task_type")).toString();
    if (!explicitTaskType.isEmpty()) {
        task.type = explicitTaskType;
    }
    if (task.output.isEmpty()) {
        const QString errText = obj.value(QStringLiteral("error")).toString();
        if (!errText.isEmpty()) {
            task.output = errText;
        }
    }
    emit taskUpdated(task);
}

void AppState::updateListenersFromJson(const QJsonObject& payload) {
    const QJsonValue listVal = payload.value(QStringLiteral("listeners"));
    if (listVal.isArray()) {
        QList<Listener> next;
        const QJsonArray arr = listVal.toArray();
        next.reserve(arr.size());
        for (const QJsonValue& item : arr) {
            if (item.isObject()) {
                next.append(Listener::fromJson(item.toObject()));
            }
        }
        m_listeners = std::move(next);
        emit listenersChanged();
        return;
    }

    const QJsonObject obj = unwrapObject(payload, {"listener", "data"});
    QString action = obj.value(QStringLiteral("action")).toString().trimmed().toLower();
    if (action.isEmpty()) {
        action = payload.value(QStringLiteral("action")).toString().trimmed().toLower();
    }
    if (action == QLatin1String("deleted") || action == QLatin1String("removed")) {
        QString targetId = extractId(obj, {"id", "listener_id"});
        if (targetId.isEmpty()) {
            targetId = extractId(payload, {"id", "listener_id"});
        }
        if (!targetId.isEmpty()) {
            m_listeners.removeIf([&targetId](const Listener& l) { return l.id == targetId; });
        }
        emit listenersChanged();
        return;
    }

    const Listener incoming = Listener::fromJson(obj);
    if (!incoming.id.isEmpty()) {
        bool replaced = false;
        for (Listener& existing : m_listeners) {
            if (existing.id == incoming.id) {
                existing = incoming;
                replaced = true;
                break;
            }
        }
        if (!replaced) {
            m_listeners.append(incoming);
        }
    }
    emit listenersChanged();
}

void AppState::appendEventFromJson(const QString& frameType, const QJsonObject& payload) {
    const QJsonObject obj = unwrapObject(payload, {"event", "data"});
    EventItem item = EventItem::fromJson(obj);
    if (item.category.isEmpty()) {
        item.category = frameType;
    }
    if (item.timestamp.isEmpty()) {
        item.timestamp = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    }

    m_events.append(item);
    while (m_events.size() > kMaxEvents) {
        m_events.removeFirst();
    }
    emit eventAppended(item);
}

} // namespace zshell::core
