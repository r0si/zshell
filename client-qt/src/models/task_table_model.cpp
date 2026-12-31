#include "models/task_table_model.h"

#include "ui/theme/pill_delegate.h"
#include "ui/theme/theme_tokens.h"

namespace zshell::models {
namespace {

theme::PillKind taskStatusPillKind(const QString& status) {
    const QString s = status.trimmed().toLower();
    if (s == QLatin1String("completed") || s == QLatin1String("success") ||
        s == QLatin1String("done") || s == QLatin1String("succeeded")) {
        return theme::PillKind::Online;
    }
    if (s == QLatin1String("pending") || s == QLatin1String("queued") ||
        s == QLatin1String("running") || s == QLatin1String("dispatched") ||
        s == QLatin1String("sent") || s == QLatin1String("awaiting_approval") ||
        s == QLatin1String("pending_approval")) {
        return theme::PillKind::Sleep;
    }
    if (s == QLatin1String("failed") || s == QLatin1String("error") ||
        s == QLatin1String("cancelled") || s == QLatin1String("canceled") ||
        s == QLatin1String("rejected") || s == QLatin1String("timeout") ||
        s == QLatin1String("timed_out") || s == QLatin1String("expired")) {
        return theme::PillKind::Offline;
    }
    return theme::PillKind::Neutral;
}

QString taskStatusLabel(const QString& status) {
    const QString s = status.trimmed().toLower();
    if (s == QLatin1String("completed") || s == QLatin1String("success") ||
        s == QLatin1String("succeeded")) return TaskTableModel::tr("已完成");
    if (s == QLatin1String("pending") || s == QLatin1String("queued")) return TaskTableModel::tr("等待中");
    if (s == QLatin1String("sent")) return TaskTableModel::tr("已发送");
    if (s == QLatin1String("running") || s == QLatin1String("dispatched")) return TaskTableModel::tr("执行中");
    // The server uses pending_approval for work waiting on a second operator;
    // awaiting_approval is kept as a compatibility alias.
    if (s == QLatin1String("pending_approval") || s == QLatin1String("awaiting_approval")) {
        return TaskTableModel::tr("待审批");
    }
    if (s == QLatin1String("failed") || s == QLatin1String("error")) return TaskTableModel::tr("失败");
    if (s == QLatin1String("cancelled") || s == QLatin1String("canceled") ||
        s == QLatin1String("rejected")) return TaskTableModel::tr("已取消");
    if (s == QLatin1String("timeout") || s == QLatin1String("timed_out")) return TaskTableModel::tr("已超时");
    if (s == QLatin1String("expired")) return TaskTableModel::tr("已过期");
    return status.isEmpty() ? QStringLiteral("-") : status;
}

} // namespace

TaskTableModel::TaskTableModel(QObject* parent)
    : QAbstractTableModel(parent) {}

int TaskTableModel::rowCount(const QModelIndex& parent) const {
    if (parent.isValid()) return 0;
    return static_cast<int>(m_tasks.size());
}

int TaskTableModel::columnCount(const QModelIndex& parent) const {
    if (parent.isValid()) return 0;
    return ColCount;
}

QVariant TaskTableModel::data(const QModelIndex& index, int role) const {
    if (!index.isValid()) return {};
    const int row = index.row();
    if (row < 0 || row >= m_tasks.size()) return {};

    const core::Task& t = m_tasks.at(row);

    if (role == TaskIdRole) return t.id;
    if (role == PillKindRole) {
        if (index.column() == ColStatus) {
            return QVariant::fromValue(taskStatusPillKind(t.status));
        }
        return {};
    }
    if (role == Qt::FontRole) {
        if (index.column() == ColId || index.column() == ColBeacon || index.column() == ColCommand) {
            return theme::Tokens::monoFont(9.0);
        }
        return {};
    }
    if (role == Qt::TextAlignmentRole) {
        if (index.column() == ColStatus) {
            return QVariant::fromValue(Qt::AlignCenter);
        }
        return QVariant::fromValue(static_cast<int>(Qt::AlignVCenter | Qt::AlignLeft));
    }
    if (role == Qt::ToolTipRole) {
        if (index.column() == ColCommand) return t.command;
        return {};
    }
    if (role != Qt::DisplayRole) return {};

    switch (index.column()) {
    case ColId:
        return t.id;
    case ColBeacon:
        return t.beaconId;
    case ColType:
        return t.type;
    case ColCommand:
        return t.command;
    case ColStatus:
        return taskStatusLabel(t.status);
    case ColUpdated:
        return t.updatedAt.isEmpty() ? t.createdAt : t.updatedAt;
    default:
        return {};
    }
}

QVariant TaskTableModel::headerData(int section, Qt::Orientation orientation, int role) const {
    if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
    switch (section) {
    case ColId: return tr("ID");
    case ColBeacon: return tr("Beacon");
    case ColType: return tr("类型");
    case ColCommand: return tr("命令");
    case ColStatus: return tr("状态");
    case ColUpdated: return tr("更新时间");
    default: return {};
    }
}

void TaskTableModel::setTasks(const QList<core::Task>& tasks) {
    beginResetModel();
    if (tasks.size() > kMaxTasks) {
        m_tasks = tasks.mid(0, kMaxTasks);
    } else {
        m_tasks = tasks;
    }
    rebuildIndex();
    endResetModel();
}

void TaskTableModel::upsertTask(const core::Task& task) {
    if (task.id.isEmpty()) return;
    const auto it = m_rowById.constFind(task.id);
    if (it != m_rowById.cend()) {
        const int row = it.value();
        if (row >= 0 && row < m_tasks.size()) {
            m_tasks[row] = task;
            emit dataChanged(index(row, 0), index(row, ColCount - 1));
            return;
        }
    }

    if (m_tasks.size() >= kMaxTasks) {
        const QString droppedId = m_tasks.last().id;
        beginRemoveRows(QModelIndex(), static_cast<int>(m_tasks.size()) - 1, static_cast<int>(m_tasks.size()) - 1);
        m_tasks.removeLast();
        endRemoveRows();
        if (!droppedId.isEmpty()) {
            m_rowById.remove(droppedId);
        }
    }

    beginInsertRows(QModelIndex(), 0, 0);
    m_tasks.prepend(task);
    for (auto it = m_rowById.begin(); it != m_rowById.end(); ++it) {
        ++it.value();
    }
    m_rowById.insert(task.id, 0);
    endInsertRows();
}

void TaskTableModel::clear() {
    beginResetModel();
    m_tasks.clear();
    m_rowById.clear();
    endResetModel();
}

const core::Task* TaskTableModel::taskAt(int row) const {
    if (row < 0 || row >= m_tasks.size()) return nullptr;
    return &m_tasks.at(row);
}

int TaskTableModel::rowForId(const QString& id) const {
    return m_rowById.value(id, -1);
}

void TaskTableModel::rebuildIndex() {
    m_rowById.clear();
    m_rowById.reserve(m_tasks.size());
    for (int i = 0; i < m_tasks.size(); ++i) {
        if (!m_tasks.at(i).id.isEmpty()) {
            m_rowById.insert(m_tasks.at(i).id, i);
        }
    }
}

TaskFilterProxyModel::TaskFilterProxyModel(QObject* parent)
    : QSortFilterProxyModel(parent) {
    setDynamicSortFilter(true);
}

void TaskFilterProxyModel::setSourceModel(QAbstractItemModel* sourceModel) {
    m_taskModel = qobject_cast<TaskTableModel*>(sourceModel);
    QSortFilterProxyModel::setSourceModel(sourceModel);
}

void TaskFilterProxyModel::setSearchText(const QString& text) {
    const QString trimmed = text.trimmed();
    if (m_searchText == trimmed) return;
    m_searchText = trimmed;
    invalidateFilter();
}

void TaskFilterProxyModel::setStatusFilter(const QString& status) {
    const QString trimmed = status.trimmed().toLower();
    if (m_statusFilter == trimmed) return;
    m_statusFilter = trimmed;
    invalidateFilter();
}

bool TaskFilterProxyModel::filterAcceptsRow(int sourceRow, const QModelIndex& sourceParent) const {
    Q_UNUSED(sourceParent);
    if (!m_taskModel) return true;
    const core::Task* t = m_taskModel->taskAt(sourceRow);
    if (!t) return false;

    if (!m_statusFilter.isEmpty()) {
        if (t->status.trimmed().toLower() != m_statusFilter) {
            return false;
        }
    }

    if (!m_searchText.isEmpty()) {
        const bool matched =
            t->id.contains(m_searchText, Qt::CaseInsensitive) ||
            t->beaconId.contains(m_searchText, Qt::CaseInsensitive) ||
            t->type.contains(m_searchText, Qt::CaseInsensitive) ||
            t->command.contains(m_searchText, Qt::CaseInsensitive) ||
            t->output.contains(m_searchText, Qt::CaseInsensitive);
        if (!matched) return false;
    }

    return true;
}

} // namespace zshell::models
