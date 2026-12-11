//! Deterministic virtual-time task scheduler (`PluginScheduler`, `FR-08.1`).
//!
//! Operates strictly on explicit virtual timestamps (`now_ms: u64`) with deterministic
//! `(fire_at_ms, TaskId)` ordering, anti-catch-up-storm bounds, and automatic per-plugin task
//! cleanup on `on_disable`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::PluginError;

/// Maximum simultaneously active scheduled tasks permitted per plugin (anti-DoS guardrail).
pub const MAX_TASKS_PER_PLUGIN: usize = 1024;

/// Maximum UTF-8 byte length of a scheduled task name.
pub const MAX_TASK_NAME_BYTES: usize = 128;

/// Maximum consecutive executions emitted for a single repeating task within one `tick(now_ms)`
/// call (prevents tick freeze on large virtual-time jumps).
pub const MAX_REPEATING_FIRES_PER_TICK: usize = 64;

/// Monotonic identifier of a scheduled task inside [`PluginScheduler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TaskId(pub u64);

impl fmt::Display for TaskId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "task#{}", self.0)
    }
}

/// Snapshot of a due scheduled task returned by [`PluginScheduler::poll_due`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DueTask {
    /// Unique task identifier.
    pub id: TaskId,
    /// Owning plugin identifier.
    pub plugin_id: String,
    /// Task label chosen by the plugin.
    pub name: String,
    /// Serializable JSON payload attached when the task was scheduled.
    pub payload: Value,
    /// Exact virtual timestamp at which this execution was scheduled to run.
    pub scheduled_at_ms: u64,
    /// Current virtual timestamp of the tick executing this task.
    pub now_ms: u64,
    /// 1-based execution counter for this task.
    pub run_count: u64,
    /// `true` if this task repeats on an interval; `false` for one-shot tasks.
    pub is_repeating: bool,
}

#[derive(Debug, Clone)]
enum ScheduleKind {
    OneShot { fire_at_ms: u64 },
    Repeating { next_fire_ms: u64, interval_ms: u64 },
}

impl ScheduleKind {
    const fn fire_at_ms(&self) -> u64 {
        match *self {
            Self::OneShot { fire_at_ms } => fire_at_ms,
            Self::Repeating { next_fire_ms, .. } => next_fire_ms,
        }
    }
}

#[derive(Debug, Clone)]
struct ScheduledTaskEntry {
    id: TaskId,
    plugin_id: String,
    name: String,
    payload: Value,
    kind: ScheduleKind,
    run_count: u64,
}

/// Deterministic Sans-I/O virtual-time scheduler bound to `plugin_id` (`FR-08.1`).
#[derive(Debug, Clone, Default)]
pub struct PluginScheduler {
    next_id: u64,
    tasks: BTreeMap<TaskId, ScheduledTaskEntry>,
    timeline: BTreeSet<(u64, TaskId)>,
    by_plugin: BTreeMap<String, BTreeSet<TaskId>>,
}

impl PluginScheduler {
    /// Creates an empty [`PluginScheduler`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Schedules a one-shot task to fire at `now_ms.saturating_add(delay_ms)`.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::InvalidSchedule`] if `name` is invalid or the plugin reached
    /// [`MAX_TASKS_PER_PLUGIN`].
    pub fn schedule_once(
        &mut self,
        plugin_id: &str,
        name: impl Into<String>,
        now_ms: u64,
        delay_ms: u64,
        payload: Value,
    ) -> Result<TaskId, PluginError> {
        let name = name.into();
        self.validate_task_registration(plugin_id, &name)?;
        let fire_at_ms = now_ms.saturating_add(delay_ms);
        Ok(self.insert_task(
            plugin_id,
            name,
            payload,
            ScheduleKind::OneShot { fire_at_ms },
        ))
    }

    /// Schedules a repeating task starting at `now_ms + initial_delay_ms` and firing every
    /// `interval_ms` (`>= 1`).
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::InvalidSchedule`] if `interval_ms == 0`, `name` is invalid, or the
    /// plugin reached [`MAX_TASKS_PER_PLUGIN`].
    pub fn schedule_repeating(
        &mut self,
        plugin_id: &str,
        name: impl Into<String>,
        now_ms: u64,
        initial_delay_ms: u64,
        interval_ms: u64,
        payload: Value,
    ) -> Result<TaskId, PluginError> {
        if interval_ms == 0 {
            return Err(PluginError::InvalidSchedule {
                reason: "repeating task interval_ms must be >= 1".to_owned(),
            });
        }
        let name = name.into();
        self.validate_task_registration(plugin_id, &name)?;
        let next_fire_ms = now_ms.saturating_add(initial_delay_ms);
        Ok(self.insert_task(
            plugin_id,
            name,
            payload,
            ScheduleKind::Repeating {
                next_fire_ms,
                interval_ms,
            },
        ))
    }

    /// Cancels a scheduled task by [`TaskId`]. Returns `true` if the task existed.
    pub fn cancel(&mut self, task_id: TaskId) -> bool {
        let Some(entry) = self.tasks.remove(&task_id) else {
            return false;
        };
        self.timeline.remove(&(entry.kind.fire_at_ms(), task_id));
        if let Some(set) = self.by_plugin.get_mut(&entry.plugin_id) {
            set.remove(&task_id);
            if set.is_empty() {
                self.by_plugin.remove(&entry.plugin_id);
            }
        }
        true
    }

    /// Cancels `task_id` only if it is owned by `plugin_id` (enforces inter-plugin isolation).
    pub fn cancel_owned(&mut self, plugin_id: &str, task_id: TaskId) -> bool {
        let is_owner = self
            .tasks
            .get(&task_id)
            .is_some_and(|entry| entry.plugin_id == plugin_id);
        if !is_owner {
            return false;
        }
        self.cancel(task_id)
    }

    /// Cancels all tasks belonging to `plugin_id` (invoked automatically on `on_disable`).
    /// Returns the number of removed tasks.
    pub fn cancel_for_plugin(&mut self, plugin_id: &str) -> usize {
        let Some(task_ids) = self.by_plugin.remove(plugin_id) else {
            return 0;
        };
        let mut removed = 0usize;
        for task_id in task_ids {
            if let Some(entry) = self.tasks.remove(&task_id) {
                self.timeline.remove(&(entry.kind.fire_at_ms(), task_id));
                removed = removed.saturating_add(1);
            }
        }
        removed
    }

    /// Returns the earliest scheduled virtual deadline across all active tasks, or `None` if idle.
    #[must_use]
    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.timeline.first().map(|(fire_at, _)| *fire_at)
    }

    /// Returns the total number of active scheduled tasks across all plugins.
    #[must_use]
    pub fn active_task_count(&self) -> usize {
        self.tasks.len()
    }

    /// Returns the number of active scheduled tasks belonging to `plugin_id`.
    #[must_use]
    pub fn plugin_task_count(&self, plugin_id: &str) -> usize {
        self.by_plugin.get(plugin_id).map_or(0, BTreeSet::len)
    }

    /// Drains all task executions due at or before `now_ms` in deterministic `(fire_at_ms, TaskId)`
    /// order, rescheduling repeating tasks and capping catch-up bursts per task.
    pub fn poll_due(&mut self, now_ms: u64) -> Vec<DueTask> {
        let mut due = Vec::new();
        let mut fires_per_task: BTreeMap<TaskId, usize> = BTreeMap::new();
        // Repeating tasks capped for this tick or saturated at `u64::MAX` are reinserted after
        // the loop so `poll_due(u64::MAX)` always terminates cleanly without spinning/OOM.
        let mut deferred: Vec<(u64, ScheduledTaskEntry)> = Vec::new();

        while let Some(&(fire_at_ms, task_id)) = self.timeline.first() {
            if fire_at_ms > now_ms {
                break;
            }
            let _ = self.timeline.pop_first();
            let Some(mut entry) = self.tasks.remove(&task_id) else {
                continue;
            };

            entry.run_count = entry.run_count.saturating_add(1);
            let is_repeating = matches!(entry.kind, ScheduleKind::Repeating { .. });
            due.push(DueTask {
                id: entry.id,
                plugin_id: entry.plugin_id.clone(),
                name: entry.name.clone(),
                payload: entry.payload.clone(),
                scheduled_at_ms: fire_at_ms,
                now_ms,
                run_count: entry.run_count,
                is_repeating,
            });

            match entry.kind {
                ScheduleKind::OneShot { .. } => {
                    if let Some(set) = self.by_plugin.get_mut(&entry.plugin_id) {
                        set.remove(&task_id);
                        if set.is_empty() {
                            self.by_plugin.remove(&entry.plugin_id);
                        }
                    }
                }
                ScheduleKind::Repeating { interval_ms, .. } => {
                    let count = fires_per_task.entry(task_id).or_insert(0);
                    *count = count.saturating_add(1);
                    let capped = *count >= MAX_REPEATING_FIRES_PER_TICK;
                    let next_fire_ms = if capped {
                        now_ms.saturating_add(interval_ms)
                    } else {
                        fire_at_ms.saturating_add(interval_ms)
                    };
                    let saturated = next_fire_ms == fire_at_ms;
                    entry.kind = ScheduleKind::Repeating {
                        next_fire_ms,
                        interval_ms,
                    };
                    if capped || saturated {
                        deferred.push((next_fire_ms, entry));
                    } else {
                        self.timeline.insert((next_fire_ms, task_id));
                        self.tasks.insert(task_id, entry);
                    }
                }
            }
        }

        for (next_fire_ms, entry) in deferred {
            let task_id = entry.id;
            self.timeline.insert((next_fire_ms, task_id));
            self.tasks.insert(task_id, entry);
        }

        due
    }

    fn validate_task_registration(&self, plugin_id: &str, name: &str) -> Result<(), PluginError> {
        if name.trim().is_empty()
            || name.len() > MAX_TASK_NAME_BYTES
            || name.chars().any(char::is_control)
        {
            return Err(PluginError::InvalidSchedule {
                reason: format!(
                    "task name must be 1..={MAX_TASK_NAME_BYTES} bytes without control characters"
                ),
            });
        }
        let current = self.plugin_task_count(plugin_id);
        if current >= MAX_TASKS_PER_PLUGIN {
            return Err(PluginError::InvalidSchedule {
                reason: format!(
                    "plugin `{plugin_id}` reached active task limit ({MAX_TASKS_PER_PLUGIN})"
                ),
            });
        }
        Ok(())
    }

    fn insert_task(
        &mut self,
        plugin_id: &str,
        name: String,
        payload: Value,
        kind: ScheduleKind,
    ) -> TaskId {
        self.next_id = self.next_id.saturating_add(1);
        let id = TaskId(self.next_id);
        let fire_at = kind.fire_at_ms();
        self.tasks.insert(
            id,
            ScheduledTaskEntry {
                id,
                plugin_id: plugin_id.to_owned(),
                name,
                payload,
                kind,
                run_count: 0,
            },
        );
        self.timeline.insert((fire_at, id));
        self.by_plugin
            .entry(plugin_id.to_owned())
            .or_default()
            .insert(id);
        id
    }
}
