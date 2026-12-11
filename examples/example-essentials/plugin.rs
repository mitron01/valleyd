//! Reference plugin #2 (`FR-08.4`): `example-essentials`.
//!
//! Demonstrates platform-generic administrative/utility mechanisms without RP hardcoding:
//! - Optional dependency on `example-greeter` (verifying topological load ordering).
//! - Multi-priority `EventBus` usage:
//!   - `PlayerWarp` (`High`): permission-gated locations with `Cancel` or `Modify` redirect.
//!   - `LocationDeltaValidate` (`Normal`): read-only location protection via Location PDC.
//!   - `DayTransition` (`Monitor`): read-only day-rollover audit counter in World PDC.
//! - Command tree: `/ping`, `/warp <location> [x] [y]`, `/home {set, tp, del, list}`, `/kick`.
//! - Virtual-time delayed teleport via `PluginScheduler` (`schedule_once`).
//! - Typed JSON SMAPI `CustomChannel` (`Valleyd.EssentialsClient` / `ClientPing` -> `ServerPong`).

use std::collections::{BTreeMap, BTreeSet};

use sdv_protocol::packets::FacingDirection;
use serde::{Deserialize, Serialize};
use tracing::info;
use valleyd_plugin::{
    ArgSpec, ArgType, ChannelMessage, ChannelSender, ChannelSubscription, ChatTarget,
    CommandInvocation, CommandResponse, CommandSender, CommandSpec, DayTransitionEventPhase,
    DueTask, EventContext, EventKind, EventOutcome, EventPriority, PdcTarget, PermissionProvider,
    PermissionSubject, Plugin, PluginContext, PluginDependency, PluginEffect, PluginError,
    PluginEvent, PluginManifest, SemVer, SenderRestriction,
};
use valleyd_world::{FarmerId, LocationId, SessionId};

/// SMAPI client mod identifier handled by [`ExampleEssentialsPlugin`].
pub const ESSENTIALS_SMAPI_MOD_ID: &str = "Valleyd.EssentialsClient";

/// Inbound SMAPI channel message type handled by [`ExampleEssentialsPlugin`].
pub const ESSENTIALS_PING_TYPE: &str = "ClientPing";

/// Outbound SMAPI channel message type sent in reply by [`ExampleEssentialsPlugin`].
pub const ESSENTIALS_PONG_TYPE: &str = "ServerPong";

const PDC_HOMES_KEY: &str = "homes";
const PDC_READONLY_KEY: &str = "readonly";
const PDC_DAY_COUNT_KEY: &str = "days_completed";
const TASK_DELAYED_HOME_TP: &str = "delayed_home_tp";

/// Saved player home waypoint persisted inside Player PDC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedHome {
    /// Destination location identifier.
    pub location: LocationId,
    /// Destination tile X coordinate.
    pub tile_x: i32,
    /// Destination tile Y coordinate.
    pub tile_y: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DelayedTeleportPayload {
    session_id: SessionId,
    farmer_id: FarmerId,
    home_name: String,
    home: SavedHome,
}

/// Inbound JSON payload for [`ESSENTIALS_PING_TYPE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EssentialsClientPing {
    /// Client-chosen request sequence number.
    pub seq: u64,
}

/// Outbound JSON payload for [`ESSENTIALS_PONG_TYPE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EssentialsServerPong {
    /// Echoed sequence number.
    pub seq: u64,
    /// Responding plugin identifier.
    pub plugin: String,
}

/// Configuration for [`ExampleEssentialsPlugin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EssentialsConfig {
    /// Virtual-time delay (ms) before `/home tp` executes the warp.
    pub home_teleport_delay_ms: u64,
    /// Location names requiring `example.essentials.warp.enter.<lowercase>` permission.
    pub protected_locations: BTreeSet<String>,
    /// Optional fallback location to redirect unauthorized warps into (if `None`, warp is cancelled).
    pub unauthorized_warp_redirect: Option<LocationId>,
}

impl Default for EssentialsConfig {
    fn default() -> Self {
        Self {
            home_teleport_delay_ms: 3_000,
            protected_locations: BTreeSet::new(),
            unauthorized_warp_redirect: None,
        }
    }
}

/// Reference essentials utility plugin demonstrating the complete `valleyd-plugin` API surface.
#[derive(Debug, Clone)]
pub struct ExampleEssentialsPlugin {
    config: EssentialsConfig,
}

impl ExampleEssentialsPlugin {
    /// Creates a new [`ExampleEssentialsPlugin`] with `config`.
    #[must_use]
    pub fn new(config: EssentialsConfig) -> Self {
        Self { config }
    }

    fn handle_home_command(
        &self,
        inv: &CommandInvocation,
        ctx: &mut PluginContext<'_>,
    ) -> Result<CommandResponse, PluginError> {
        let CommandSender::Player {
            session_id,
            farmer_id,
            location,
            ..
        } = &inv.sender
        else {
            return Ok(CommandResponse::reply("Only players can use /home."));
        };
        let target = PdcTarget::Player(*farmer_id);
        let mut homes: BTreeMap<String, SavedHome> = {
            let storage = ctx.storage()?;
            storage
                .get_pdc_typed(&target, PDC_HOMES_KEY)?
                .unwrap_or_default()
        };

        match inv.subcommand() {
            Some("set") => {
                let name = inv.get_str("name").unwrap_or("default").to_owned();
                homes.insert(
                    name.clone(),
                    SavedHome {
                        location: location.clone(),
                        tile_x: 0,
                        tile_y: 0,
                    },
                );
                let mut storage = ctx.storage()?;
                storage.set_pdc_typed(&target, PDC_HOMES_KEY, &homes)?;
                Ok(CommandResponse::reply(format!(
                    "Saved home `{name}` at `{location}`."
                )))
            }
            Some("del") => {
                let name = inv.get_str("name").unwrap_or("");
                if homes.remove(name).is_some() {
                    let mut storage = ctx.storage()?;
                    storage.set_pdc_typed(&target, PDC_HOMES_KEY, &homes)?;
                    Ok(CommandResponse::reply(format!("Deleted home `{name}`.")))
                } else {
                    Ok(CommandResponse::reply(format!("Home `{name}` not found.")))
                }
            }
            Some("list") => {
                if homes.is_empty() {
                    return Ok(CommandResponse::reply("No homes saved."));
                }
                let names: Vec<String> = homes
                    .iter()
                    .map(|(k, v)| format!("{k} ({})", v.location))
                    .collect();
                Ok(CommandResponse::reply(format!(
                    "Homes: {}",
                    names.join(", ")
                )))
            }
            Some("tp") => {
                let name = inv.get_str("name").unwrap_or("");
                let Some(mut home) = homes.get(name).cloned() else {
                    return Ok(CommandResponse::reply(format!("Home `{name}` not found.")));
                };
                if let Err(denied_msg) = self.authorize_warp_destination(
                    *farmer_id,
                    &mut home.location,
                    &mut home.tile_x,
                    &mut home.tile_y,
                    ctx.permissions(),
                ) {
                    return Ok(CommandResponse::reply(denied_msg));
                }
                let payload = serde_json::to_value(&DelayedTeleportPayload {
                    session_id: *session_id,
                    farmer_id: *farmer_id,
                    home_name: name.to_owned(),
                    home,
                })
                .map_err(|err| PluginError::StorageValidation {
                    reason: err.to_string(),
                })?;
                let task_id = ctx.schedule_once(
                    TASK_DELAYED_HOME_TP,
                    self.config.home_teleport_delay_ms,
                    payload,
                )?;
                Ok(CommandResponse::reply(format!(
                    "Teleporting to `{name}` in {} ms ({task_id}).",
                    self.config.home_teleport_delay_ms
                )))
            }
            _ => Ok(CommandResponse::reply("Unknown /home subcommand.")),
        }
    }

    fn authorize_warp_destination(
        &self,
        farmer_id: FarmerId,
        target: &mut LocationId,
        tile_x: &mut i32,
        tile_y: &mut i32,
        perms: &dyn PermissionProvider,
    ) -> Result<bool, String> {
        if !self.config.protected_locations.contains(target.as_str()) {
            return Ok(false);
        }
        let perm_node = warp_permission_node(target);
        let subject = PermissionSubject::Farmer(farmer_id);
        if perms.has_permission(&subject, &perm_node) {
            return Ok(false);
        }
        if let Some(ref fallback) = self.config.unauthorized_warp_redirect {
            *target = fallback.clone();
            *tile_x = 0;
            *tile_y = 0;
            Ok(true)
        } else {
            Err(format!("Access denied: missing permission `{perm_node}`."))
        }
    }

    fn handle_warp_command(
        &self,
        inv: &CommandInvocation,
        ctx: &mut PluginContext<'_>,
    ) -> CommandResponse {
        let CommandSender::Player {
            session_id,
            farmer_id,
            ..
        } = inv.sender
        else {
            return CommandResponse::reply("Only players can use /warp.");
        };
        let Some(mut target) = inv.get_location("location").cloned() else {
            return CommandResponse::reply("Missing target location.");
        };
        let mut tile_x = i32::try_from(inv.get_i64("x").unwrap_or(0)).unwrap_or(0);
        let mut tile_y = i32::try_from(inv.get_i64("y").unwrap_or(0)).unwrap_or(0);

        if let Err(denied_msg) = self.authorize_warp_destination(
            farmer_id,
            &mut target,
            &mut tile_x,
            &mut tile_y,
            ctx.permissions(),
        ) {
            return CommandResponse::reply(denied_msg);
        }

        ctx.emit_effect(PluginEffect::WarpPlayer {
            session_id,
            location: target.clone(),
            tile_x,
            tile_y,
            facing: FacingDirection::Down,
        });
        CommandResponse::reply(format!("Warping to `{target}` ({tile_x}, {tile_y})."))
    }

    fn handle_kick_command(
        inv: &CommandInvocation,
        ctx: &mut PluginContext<'_>,
    ) -> CommandResponse {
        let (raw, _, session_opt) = inv.get_player("player").unwrap_or(("", None, None));
        let Some(session_id) = session_opt else {
            return CommandResponse::reply(format!("Player `{raw}` is not online."));
        };
        let reason = inv.get_str("reason").map(str::to_owned);
        ctx.emit_effect(PluginEffect::KickPlayer {
            session_id,
            reason: reason.clone(),
        });
        CommandResponse::reply(format!(
            "Kicked `{raw}` ({}).",
            reason.as_deref().unwrap_or("no reason")
        ))
    }
}

impl Plugin for ExampleEssentialsPlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("example-essentials", SemVer::new(1, 0, 0))
            .with_name("Example Essentials")
            .with_description(
                "Reference plugin for warps, homes, permissions, delayed tasks, and SMAPI channels",
            )
            .with_authors(vec!["valleyd".to_owned()])
            .with_dependency(
                PluginDependency::optional("example-greeter")
                    .with_min_version(SemVer::new(1, 0, 0)),
            )
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.subscribe_event(EventKind::PlayerWarp, EventPriority::High, true);
        ctx.subscribe_event(
            EventKind::LocationDeltaValidate,
            EventPriority::Normal,
            true,
        );
        ctx.subscribe_monitor(EventKind::DayTransition);

        ctx.register_command(
            CommandSpec::new("ping").with_description("Check plugin command responsiveness"),
        )?;

        ctx.register_command(
            CommandSpec::new("warp")
                .with_alias("tp")
                .with_description("Warp to a world location")
                .with_permission("example.essentials.warp")?
                .with_sender_restriction(SenderRestriction::PlayerOnly)
                .with_arg(ArgSpec::required("location", ArgType::Location))
                .with_arg(ArgSpec::optional(
                    "x",
                    ArgType::Int {
                        min: Some(-1),
                        max: Some(512),
                    },
                ))
                .with_arg(ArgSpec::optional(
                    "y",
                    ArgType::Int {
                        min: Some(-1),
                        max: Some(512),
                    },
                )),
        )?;

        let home_cmd = CommandSpec::new("home")
            .with_alias("h")
            .with_description("Manage personal saved home waypoints")
            .with_sender_restriction(SenderRestriction::PlayerOnly)
            .with_subcommand(
                CommandSpec::new("set")
                    .with_description("Save current location as a home")
                    .with_permission("example.essentials.home.set")?
                    .with_arg(ArgSpec::required("name", ArgType::String)),
            )
            .with_subcommand(
                CommandSpec::new("tp")
                    .with_description("Teleport to a saved home after a virtual delay")
                    .with_permission("example.essentials.home.tp")?
                    .with_arg(ArgSpec::required("name", ArgType::String)),
            )
            .with_subcommand(
                CommandSpec::new("del")
                    .with_description("Delete a saved home")
                    .with_permission("example.essentials.home.del")?
                    .with_arg(ArgSpec::required("name", ArgType::String)),
            )
            .with_subcommand(
                CommandSpec::new("list")
                    .with_description("List saved homes")
                    .with_permission("example.essentials.home.list")?,
            );
        ctx.register_command(home_cmd)?;

        ctx.register_command(
            CommandSpec::new("kick")
                .with_description("Disconnect an online player with a reason")
                .with_permission("example.essentials.kick")?
                .with_arg(ArgSpec::required("player", ArgType::Player))
                .with_arg(ArgSpec::optional("reason", ArgType::GreedyString)),
        )?;

        ctx.subscribe_channel(ChannelSubscription::exact(
            ESSENTIALS_SMAPI_MOD_ID,
            ESSENTIALS_PING_TYPE,
        ))?;
        info!(plugin_id = ctx.plugin_id(), "example-essentials enabled");
        Ok(())
    }

    fn on_event(
        &mut self,
        event: &mut PluginEvent,
        ctx: &mut EventContext<'_>,
    ) -> Result<EventOutcome, PluginError> {
        match event {
            PluginEvent::PlayerWarp(warp) => {
                match self.authorize_warp_destination(
                    warp.farmer_id,
                    &mut warp.to_location,
                    &mut warp.tile_x,
                    &mut warp.tile_y,
                    ctx.permissions(),
                ) {
                    Ok(false) => Ok(EventOutcome::Continue),
                    Ok(true) => Ok(EventOutcome::Modified),
                    Err(reason) => Ok(EventOutcome::Cancel { reason }),
                }
            }
            PluginEvent::LocationDeltaValidate(loc_ev) => {
                let loc_target = PdcTarget::Location(loc_ev.location.clone());
                let is_readonly = ctx
                    .storage()?
                    .get_pdc_typed::<bool>(&loc_target, PDC_READONLY_KEY)?
                    .unwrap_or(false);
                if !is_readonly {
                    return Ok(EventOutcome::Continue);
                }
                let subject = PermissionSubject::Farmer(loc_ev.farmer_id);
                if ctx
                    .permissions()
                    .has_permission(&subject, "example.essentials.build.bypass")
                {
                    return Ok(EventOutcome::Continue);
                }
                Ok(EventOutcome::Cancel {
                    reason: format!("location `{}` is read-only", loc_ev.location),
                })
            }
            PluginEvent::DayTransition(day) => {
                if matches!(day.phase, DayTransitionEventPhase::Completed) {
                    let mut storage = ctx.storage()?;
                    let count = storage
                        .get_pdc_typed::<u64>(&PdcTarget::World, PDC_DAY_COUNT_KEY)?
                        .unwrap_or(0)
                        .saturating_add(1);
                    storage.set_pdc_typed(&PdcTarget::World, PDC_DAY_COUNT_KEY, &count)?;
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
            "ping" => Ok(CommandResponse::reply("pong")),
            "home" => self.handle_home_command(inv, ctx),
            "warp" => Ok(self.handle_warp_command(inv, ctx)),
            "kick" => Ok(Self::handle_kick_command(inv, ctx)),
            _ => Ok(CommandResponse::empty()),
        }
    }

    fn on_task(&mut self, task: &DueTask, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        if task.name == TASK_DELAYED_HOME_TP {
            let mut payload: DelayedTeleportPayload = serde_json::from_value(task.payload.clone())
                .map_err(|err| PluginError::PluginFailed {
                    plugin_id: "example-essentials".to_owned(),
                    hook: "on_task",
                    message: err.to_string(),
                })?;
            if let Err(denied_msg) = self.authorize_warp_destination(
                payload.farmer_id,
                &mut payload.home.location,
                &mut payload.home.tile_x,
                &mut payload.home.tile_y,
                ctx.permissions(),
            ) {
                ctx.emit_effect(PluginEffect::SendChat {
                    target: ChatTarget::Session(payload.session_id),
                    message: denied_msg,
                    language: None,
                });
                return Ok(());
            }
            ctx.emit_effect(PluginEffect::WarpPlayer {
                session_id: payload.session_id,
                location: payload.home.location.clone(),
                tile_x: payload.home.tile_x,
                tile_y: payload.home.tile_y,
                facing: FacingDirection::Down,
            });
            ctx.emit_effect(PluginEffect::SendChat {
                target: ChatTarget::Session(payload.session_id),
                message: format!(
                    "Телепортация в точку `{}` ({}) выполнена.",
                    payload.home_name, payload.home.location
                ),
                language: None,
            });
        }
        Ok(())
    }

    fn on_channel_message(
        &mut self,
        sender: ChannelSender,
        message: &ChannelMessage,
        ctx: &mut PluginContext<'_>,
    ) -> Result<(), PluginError> {
        let ping: EssentialsClientPing = message.payload_as_typed()?;
        ctx.suppress_channel_relay();
        let pong = ChannelMessage::from_typed(
            ESSENTIALS_SMAPI_MOD_ID,
            ESSENTIALS_PONG_TYPE,
            &EssentialsServerPong {
                seq: ping.seq,
                plugin: "example-essentials".to_owned(),
            },
        )?
        .with_to_mods(vec![ESSENTIALS_SMAPI_MOD_ID.to_owned()])
        .with_to_players(vec![sender.farmer_id]);
        ctx.emit_effect(PluginEffect::SendSmapiMessage { message: pong });
        Ok(())
    }
}

fn warp_permission_node(location: &LocationId) -> String {
    const PREFIX: &str = "example.essentials.warp.enter.";
    let max_segment = valleyd_plugin::MAX_PERMISSION_NODE_BYTES.saturating_sub(PREFIX.len());
    let segment: String = location
        .as_str()
        .chars()
        .map(|ch| {
            let lower = ch.to_ascii_lowercase();
            if lower.is_ascii_alphanumeric() || lower == '-' || lower == '_' {
                lower
            } else {
                '_'
            }
        })
        .take(max_segment)
        .collect();
    let normalized = if segment.is_empty() {
        "unnamed".to_owned()
    } else {
        segment
    };
    format!("{PREFIX}{normalized}")
}
