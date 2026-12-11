//! Reference plugin #1 (`FR-08.4`): `example-greeter`.
//!
//! Demonstrates platform-generic Plugin API v1 features without any game-mode hardcoding:
//! - Manifest and full lifecycle (`on_load`, `on_enable`, `on_reload`, `on_disable`).
//! - `EventBus` (`PlayerJoin` modify + Cyrillic greeting, `ChatMessage` configurable filter).
//! - Hierarchical commands (`/motd`, `/motd set <text...>`, `/greet <player> [message...]`).
//! - Isolated `PluginStorage` (KV `motd` / `total_joins` + Player PDC `visits`).
//! - Deterministic virtual-time repeating announcements via `PluginScheduler`.

use serde::{Deserialize, Serialize};
use tracing::info;
use valleyd_plugin::{
    ArgSpec, ArgType, ChatTarget, CommandInvocation, CommandResponse, CommandSpec, DueTask,
    EventContext, EventKind, EventOutcome, EventPriority, PdcTarget, Plugin, PluginContext,
    PluginEffect, PluginError, PluginEvent, PluginManifest, SemVer,
};

/// Default Russian/Cyrillic Message of the Day demonstrating automatic `LanguageCode::Ru` handling.
pub const DEFAULT_MOTD: &str = "Добро пожаловать в Долину!";

const MAX_MOTD_BYTES: usize = 256;
const KV_MOTD_KEY: &str = "motd";
const KV_TOTAL_JOINS_KEY: &str = "total_joins";
const KV_BLOCKED_WORD_KEY: &str = "blocked_word";
const PDC_VISITS_KEY: &str = "visits";
const TASK_PERIODIC_MOTD: &str = "periodic_motd";

/// Configuration for [`ExampleGreeterPlugin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GreeterConfig {
    /// Initial MOTD written into KV when no persisted value exists yet.
    pub default_motd: String,
    /// Optional periodic MOTD broadcast interval in virtual milliseconds (`None` disables timer).
    pub announce_interval_ms: Option<u64>,
    /// Optional case-insensitive substring blocked in chat messages.
    pub blocked_word: Option<String>,
}

impl Default for GreeterConfig {
    fn default() -> Self {
        Self {
            default_motd: DEFAULT_MOTD.to_owned(),
            announce_interval_ms: Some(60_000),
            blocked_word: None,
        }
    }
}

/// Reference greeter plugin showcasing lifecycle, events, commands, storage, and scheduler.
#[derive(Debug, Clone)]
pub struct ExampleGreeterPlugin {
    config: GreeterConfig,
    cached_motd: String,
    cached_blocked_word: Option<String>,
}

impl ExampleGreeterPlugin {
    /// Creates a new [`ExampleGreeterPlugin`] with `config`.
    #[must_use]
    pub fn new(config: GreeterConfig) -> Self {
        let cached_motd = config.default_motd.clone();
        let cached_blocked_word = config.blocked_word.clone();
        Self {
            config,
            cached_motd,
            cached_blocked_word,
        }
    }

    fn sync_from_storage(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        let mut storage = ctx.storage()?;
        if let Some(saved_motd) = storage.get_kv_typed::<String>(KV_MOTD_KEY)? {
            self.cached_motd = saved_motd;
        } else {
            let _ = storage.set_kv_typed(KV_MOTD_KEY, &self.config.default_motd)?;
            self.cached_motd.clone_from(&self.config.default_motd);
        }
        if let Some(word) = storage.get_kv_typed::<String>(KV_BLOCKED_WORD_KEY)? {
            self.cached_blocked_word = Some(word);
        } else if let Some(ref cfg_word) = self.config.blocked_word {
            let _ = storage.set_kv_typed(KV_BLOCKED_WORD_KEY, cfg_word)?;
            self.cached_blocked_word = Some(cfg_word.clone());
        }
        Ok(())
    }
}

impl Plugin for ExampleGreeterPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("example-greeter", SemVer::new(1, 0, 0))
            .with_name("Example Greeter")
            .with_description("Reference plugin demonstrating greetings, MOTD, KV/PDC, and timers")
            .with_authors(vec!["valleyd".to_owned()])
    }

    fn on_load(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        info!(plugin_id = ctx.plugin_id(), "example-greeter loaded");
        Ok(())
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        self.sync_from_storage(ctx)?;
        ctx.subscribe_event(EventKind::PlayerJoin, EventPriority::Normal, false);
        ctx.subscribe_event(EventKind::ChatMessage, EventPriority::Low, true);

        let motd_cmd = CommandSpec::new("motd")
            .with_description("Show or update the server Message of the Day")
            .with_permission("example.greeter.motd")?
            .with_allow_bare_invocation(true)
            .with_subcommand(
                CommandSpec::new("set")
                    .with_description("Update the persisted MOTD")
                    .with_permission("example.greeter.motd.set")?
                    .with_arg(ArgSpec::required("text", ArgType::GreedyString)),
            );
        ctx.register_command(motd_cmd)?;

        let greet_cmd = CommandSpec::new("greet")
            .with_alias("hi")
            .with_description("Send a greeting message to an online player")
            .with_permission("example.greeter.greet")?
            .with_arg(ArgSpec::required("target", ArgType::Player))
            .with_arg(ArgSpec::optional("message", ArgType::GreedyString));
        ctx.register_command(greet_cmd)?;

        if let Some(interval_ms) = self.config.announce_interval_ms {
            let _ = ctx.schedule_repeating(
                TASK_PERIODIC_MOTD,
                interval_ms,
                interval_ms,
                serde_json::json!({ "source": "periodic" }),
            )?;
        }
        Ok(())
    }

    fn on_reload(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        self.sync_from_storage(ctx)?;
        info!(plugin_id = ctx.plugin_id(), motd = %self.cached_motd, "example-greeter reloaded");
        Ok(())
    }

    fn on_disable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        info!(plugin_id = ctx.plugin_id(), "example-greeter disabled");
        Ok(())
    }

    fn on_event(
        &mut self,
        event: &mut PluginEvent,
        ctx: &mut EventContext<'_>,
    ) -> Result<EventOutcome, PluginError> {
        match event {
            PluginEvent::PlayerJoin(join) => {
                let mut storage = ctx.storage()?;
                let total_joins = storage
                    .get_kv_typed::<u64>(KV_TOTAL_JOINS_KEY)?
                    .unwrap_or(0)
                    .saturating_add(1);
                let _ = storage.set_kv_typed(KV_TOTAL_JOINS_KEY, &total_joins)?;

                let player_target = PdcTarget::Player(join.farmer_id);
                let visits = storage
                    .get_pdc_typed::<u64>(&player_target, PDC_VISITS_KEY)?
                    .unwrap_or(0)
                    .saturating_add(1);
                storage.set_pdc_typed(&player_target, PDC_VISITS_KEY, &visits)?;

                join.join_announcement = Some(format!(
                    "Игрок {} зашёл в мир (визит #{visits}, всего входов: {total_joins})",
                    join.name
                ));
                ctx.emit_effect(PluginEffect::SendChat {
                    target: ChatTarget::Session(join.session_id),
                    message: format!("{} (Визит #{visits})", self.cached_motd),
                    language: None,
                });
                Ok(EventOutcome::Modified)
            }
            PluginEvent::ChatMessage(chat) => {
                if let Some(ref blocked) = self.cached_blocked_word
                    && !blocked.is_empty()
                    && chat
                        .message
                        .to_lowercase()
                        .contains(&blocked.to_lowercase())
                {
                    return Ok(EventOutcome::Cancel {
                        reason: format!("chat message matched blocked term `{blocked}`"),
                    });
                }
                Ok(EventOutcome::Continue)
            }
            _ => Ok(EventOutcome::Continue),
        }
    }

    fn on_command(
        &mut self,
        inv: &CommandInvocation,
        ctx: &mut PluginContext<'_>,
    ) -> Result<CommandResponse, PluginError> {
        match inv.root_command.as_str() {
            "motd" => {
                if inv.subcommand() == Some("set") {
                    let new_motd = inv.get_str("text").unwrap_or("").trim().to_owned();
                    if new_motd.is_empty() || new_motd.len() > MAX_MOTD_BYTES {
                        return Ok(CommandResponse::reply(format!(
                            "MOTD must be 1..={MAX_MOTD_BYTES} bytes."
                        )));
                    }
                    let mut storage = ctx.storage()?;
                    let _ = storage.set_kv_typed(KV_MOTD_KEY, &new_motd)?;
                    self.cached_motd.clone_from(&new_motd);
                    return Ok(CommandResponse::reply(format!("MOTD updated: {new_motd}")));
                }
                Ok(CommandResponse::reply(format!(
                    "MOTD: {}",
                    self.cached_motd
                )))
            }
            "greet" => {
                let (raw, farmer_opt, _) = inv.get_player("target").unwrap_or(("", None, None));
                let Some(farmer_id) = farmer_opt else {
                    return Ok(CommandResponse::reply(format!(
                        "Player `{raw}` is not online."
                    )));
                };
                let custom = inv
                    .get_str("message")
                    .map_or_else(|| self.cached_motd.clone(), str::to_owned);
                ctx.emit_effect(PluginEffect::SendChat {
                    target: ChatTarget::Player(farmer_id),
                    message: format!("Привет, {raw}! {custom}"),
                    language: None,
                });
                Ok(CommandResponse::reply(format!("Greeted {raw}.")))
            }
            _ => Ok(CommandResponse::empty()),
        }
    }

    fn on_task(&mut self, task: &DueTask, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        if task.name == TASK_PERIODIC_MOTD {
            ctx.emit_effect(PluginEffect::SendChat {
                target: ChatTarget::Broadcast,
                message: format!("[Объявление] {}", self.cached_motd),
                language: None,
            });
        }
        Ok(())
    }
}
