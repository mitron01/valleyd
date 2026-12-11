//! Interactive operator console (`stdin` or in-memory test channel) and built-in operational
//! command router (`FR-10.2`).

use std::fmt::Write as _;

use sdv_protocol::chat::ChatMessage;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info};
use valleyd_api::{
    AdapterStepOutcome, ControlError, ControlReply, ControlRequest, ExecuteCommandResponse,
    RuntimeTelemetrySnapshot, SaveTrigger, StreamEvent, StreamHub, WorldControlAdapter,
};
use valleyd_plugin::{
    CommandLookupContext, CommandSender, OnlinePlayerRef, PluginManager, WorldEventBridge,
    apply_plugin_effects_with_hook, split_command_head,
};
use valleyd_world::{World, WorldStepOutput};

/// Bounded capacity of the interactive console command queue.
pub const CONSOLE_QUEUE_CAPACITY: usize = 64;

/// Maximum UTF-8 byte length of a single console line accepted before truncation/rejection.
pub const MAX_CONSOLE_LINE_BYTES: usize = 2_048;

/// Single operator line sent from the console reader task into the game loop.
#[derive(Debug)]
pub struct ConsoleRequest {
    /// Raw trimmed input line.
    pub line: String,
    reply_tx: oneshot::Sender<ConsoleReply>,
}

/// Output lines and lifecycle hint produced by executing a [`ConsoleRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleReply {
    /// Human-readable output lines to display to the operator.
    pub lines: Vec<String>,
    /// `true` if the operator issued `stop` / `shutdown` / `quit` / `exit`.
    pub shutdown_requested: bool,
}

/// Non-blocking sender handle for submitting console commands programmatically or from stdin.
#[derive(Debug, Clone)]
pub struct ConsoleSender {
    tx: mpsc::Sender<ConsoleRequest>,
}

/// Receiver side polled by the game loop.
#[derive(Debug)]
pub struct ConsoleReceiver {
    rx: mpsc::Receiver<ConsoleRequest>,
}

/// Creates a bounded `(ConsoleSender, ConsoleReceiver)` pair.
#[must_use]
pub fn console_channel() -> (ConsoleSender, ConsoleReceiver) {
    let (tx, rx) = mpsc::channel(CONSOLE_QUEUE_CAPACITY);
    (ConsoleSender { tx }, ConsoleReceiver { rx })
}

impl ConsoleSender {
    /// Submits a console command line to the running server and awaits its [`ConsoleReply`].
    ///
    /// Returns `None` if the server loop has already stopped.
    pub async fn execute(&self, line: impl Into<String>) -> Option<ConsoleReply> {
        let (reply_tx, reply_rx) = oneshot::channel();
        let req = ConsoleRequest {
            line: line.into(),
            reply_tx,
        };
        if self.tx.send(req).await.is_err() {
            return None;
        }
        reply_rx.await.ok()
    }
}

impl ConsoleReceiver {
    /// Awaits the next queued [`ConsoleRequest`].
    pub async fn recv(&mut self) -> Option<ConsoleRequest> {
        self.rx.recv().await
    }

    /// Non-blockingly pops the next queued [`ConsoleRequest`], if any.
    pub fn try_recv(&mut self) -> Option<ConsoleRequest> {
        self.rx.try_recv().ok()
    }
}

/// Result of executing one console command inside the authoritative game loop.
#[derive(Debug)]
pub struct ConsoleStepOutcome {
    /// Reply returned to the console caller.
    pub reply: ConsoleReply,
    /// Outbound world actions/envelopes to dispatch over Lidgren.
    pub world_outputs: Vec<WorldStepOutput>,
}

/// Spawns a background reader task feeding lines from `reader` into `sender` and writing replies
/// to `writer` until EOF or `shutdown_rx` signals `true`.
pub fn spawn_console_io<R, W>(
    mut reader: R,
    mut writer: W,
    sender: ConsoleSender,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()>
where
    R: AsyncBufRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let mut line = String::new();
        loop {
            line.clear();
            let read_res = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = reader.read_line(&mut line) => res,
            };

            match read_res {
                Ok(0) => {
                    debug!("console input reached EOF");
                    break;
                }
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if trimmed.len() > MAX_CONSOLE_LINE_BYTES {
                        let _ = writer
                            .write_all(b"error: console line exceeds maximum allowed length\n")
                            .await;
                        let _ = writer.flush().await;
                        continue;
                    }
                    let Some(reply) = sender.execute(trimmed.to_owned()).await else {
                        break;
                    };
                    for out_line in &reply.lines {
                        let _ = writer.write_all(out_line.as_bytes()).await;
                        let _ = writer.write_all(b"\n").await;
                    }
                    let _ = writer.flush().await;
                    if reply.shutdown_requested {
                        break;
                    }
                }
                Err(err) => {
                    debug!(error = %err, "console input read failed; stopping reader");
                    break;
                }
            }
        }
    })
}

/// Spawns the interactive `stdin`/`stdout` console loop for `valleyd start`.
#[must_use]
pub fn spawn_stdin_console(
    sender: ConsoleSender,
    shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    let reader = tokio::io::BufReader::new(tokio::io::stdin());
    let writer = tokio::io::stdout();
    spawn_console_io(reader, writer, sender, shutdown_rx)
}

/// Delivers `reply` back to the awaiting console caller.
pub fn reply_console(request: ConsoleRequest, reply: ConsoleReply) {
    let _ = request.reply_tx.send(reply);
}

/// Executes one interactive console line against the authoritative `World` and `PluginManager`.
pub fn handle_console_line(
    raw_line: &str,
    world: &mut World,
    plugins: &mut PluginManager,
    runtime: &RuntimeTelemetrySnapshot,
    save_trigger: &mut dyn SaveTrigger,
    stream: Option<&StreamHub>,
) -> ConsoleStepOutcome {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return ok_reply(Vec::new());
    }

    let (cmd, rest) = match split_command_head(trimmed) {
        Ok(Some(head)) => head,
        Ok(None) => return ok_reply(Vec::new()),
        Err(reason) => return ok_reply(vec![format!("Command parse error: {reason}")]),
    };

    match cmd.as_str() {
        "stop" | "shutdown" | "quit" | "exit" => {
            info!(command = %cmd, "console requested graceful shutdown");
            ConsoleStepOutcome {
                reply: ConsoleReply {
                    lines: vec!["Initiating graceful shutdown...".to_owned()],
                    shutdown_requested: true,
                },
                world_outputs: Vec::new(),
            }
        }
        "help" => handle_console_help(rest, world, plugins),
        "status" => dispatch_control(
            ControlRequest::GetStatus,
            world,
            plugins,
            runtime,
            save_trigger,
            stream,
        ),
        "players" | "list" => dispatch_control(
            ControlRequest::ListPlayers,
            world,
            plugins,
            runtime,
            save_trigger,
            stream,
        ),
        "plugins" => dispatch_control(
            ControlRequest::ListPlugins,
            world,
            plugins,
            runtime,
            save_trigger,
            stream,
        ),
        "save" => dispatch_control(
            ControlRequest::SaveWorld {
                reason: (!rest.is_empty()).then(|| rest.to_owned()),
                actor: "console".to_owned(),
            },
            world,
            plugins,
            runtime,
            save_trigger,
            stream,
        ),
        "kick" => handle_console_kick(
            rest,
            "console",
            world,
            plugins,
            runtime,
            save_trigger,
            stream,
        ),
        "time" => handle_console_time(
            rest,
            "console",
            world,
            plugins,
            runtime,
            save_trigger,
            stream,
        ),
        "reload" => handle_console_reload(rest, world, plugins, runtime, save_trigger, stream),
        "say" => handle_console_say(rest, world, stream),
        _ => execute_plugin_console_command(trimmed, world, plugins),
    }
}

/// Attempts to execute a built-in server console command submitted via Control API
/// `POST /api/v1/commands` (`FR-09.1`).
///
/// Returns `None` if `command` is not a built-in server command so the caller falls through to
/// `PluginManager::execute_command`. Explicitly blocks `stop`/`shutdown` (local console only) and
/// `reload` (requires `Owner` role via `POST /api/v1/plugins/{id}/reload`) to prevent RBAC bypass.
pub fn try_handle_control_api_builtin_command(
    command: &str,
    actor: &str,
    world: &mut World,
    plugins: &mut PluginManager,
    runtime: &RuntimeTelemetrySnapshot,
    save_trigger: &mut dyn SaveTrigger,
    stream: Option<&StreamHub>,
) -> Option<AdapterStepOutcome> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (cmd, rest) = match split_command_head(trimmed) {
        Ok(Some(head)) => head,
        Ok(None) => return None,
        Err(reason) => {
            return Some(AdapterStepOutcome {
                reply: Err(ControlError::BadRequest(reason)),
                world_outputs: Vec::new(),
            });
        }
    };

    let result: Result<(Vec<String>, Vec<WorldStepOutput>), ControlError> = match cmd.as_str() {
        "stop" | "shutdown" | "quit" | "exit" => Err(ControlError::BadRequest(
            "server shutdown is only permitted from the local console or OS signal".to_owned(),
        )),
        "reload" => Err(ControlError::BadRequest(
            "use POST /api/v1/plugins/{id}/reload (requires owner role) to reload plugins"
                .to_owned(),
        )),
        "help" => handle_api_help(rest, actor, world, plugins),
        "say" => handle_api_say(rest, world, stream),
        "status" => run_api_builtin_control(
            ControlRequest::GetStatus,
            world,
            plugins,
            runtime,
            save_trigger,
            stream,
        ),
        "players" | "list" => run_api_builtin_control(
            ControlRequest::ListPlayers,
            world,
            plugins,
            runtime,
            save_trigger,
            stream,
        ),
        "plugins" => run_api_builtin_control(
            ControlRequest::ListPlugins,
            world,
            plugins,
            runtime,
            save_trigger,
            stream,
        ),
        "save" => run_api_builtin_control(
            ControlRequest::SaveWorld {
                reason: (!rest.is_empty()).then(|| rest.to_owned()),
                actor: actor.to_owned(),
            },
            world,
            plugins,
            runtime,
            save_trigger,
            stream,
        ),
        "kick" => handle_api_kick(rest, actor, world, plugins, runtime, save_trigger, stream),
        "time" => handle_api_time(rest, actor, world, plugins, runtime, save_trigger, stream),
        _ => return None,
    };

    Some(finalize_api_builtin_result(
        result, trimmed, actor, world, stream,
    ))
}

fn finalize_api_builtin_result(
    result: Result<(Vec<String>, Vec<WorldStepOutput>), ControlError>,
    command: &str,
    actor: &str,
    world: &World,
    stream: Option<&StreamHub>,
) -> AdapterStepOutcome {
    match result {
        Ok((messages, world_outputs)) => {
            let effects_applied = world_outputs.len();
            info!(
                actor,
                command, effects_applied, "control_api.command.builtin"
            );
            if let Some(hub) = stream {
                hub.publish(StreamEvent::Audit {
                    timestamp_ms: world.now_ms(),
                    actor: actor.to_owned(),
                    action: "command.execute".to_owned(),
                    target: command.to_owned(),
                    outcome: "ok".to_owned(),
                });
            }
            AdapterStepOutcome {
                reply: Ok(ControlReply::CommandExecuted(ExecuteCommandResponse {
                    handled: true,
                    messages,
                    effects_applied,
                })),
                world_outputs,
            }
        }
        Err(err) => AdapterStepOutcome {
            reply: Err(err),
            world_outputs: Vec::new(),
        },
    }
}

fn run_api_builtin_control(
    req: ControlRequest,
    world: &mut World,
    plugins: &mut PluginManager,
    runtime: &RuntimeTelemetrySnapshot,
    save_trigger: &mut dyn SaveTrigger,
    stream: Option<&StreamHub>,
) -> Result<(Vec<String>, Vec<WorldStepOutput>), ControlError> {
    let outcome =
        WorldControlAdapter::handle_request(req, world, plugins, runtime, save_trigger, stream);
    match outcome.reply {
        Ok(reply) => Ok((format_control_reply(&reply), outcome.world_outputs)),
        Err(err) => Err(err),
    }
}

fn handle_api_say(
    rest: &str,
    world: &World,
    stream: Option<&StreamHub>,
) -> Result<(Vec<String>, Vec<WorldStepOutput>), ControlError> {
    if rest.is_empty() {
        return Err(ControlError::BadRequest("Usage: say <message>".to_owned()));
    }
    let chat = ChatMessage::public(rest);
    let step = world
        .send_chat_message(None, &chat)
        .map_err(|err| ControlError::BadRequest(format!("failed to encode chat message: {err}")))?;
    if let Some(hub) = stream {
        hub.publish(StreamEvent::Chat {
            timestamp_ms: world.now_ms(),
            farmer_id: None,
            sender: "Server".to_owned(),
            message: rest.to_owned(),
        });
    }
    Ok((
        vec![format!(
            "[Server] {rest} (sent to {} player(s))",
            world.online_player_count()
        )],
        vec![step],
    ))
}

fn handle_api_kick(
    rest: &str,
    actor: &str,
    world: &mut World,
    plugins: &mut PluginManager,
    runtime: &RuntimeTelemetrySnapshot,
    save_trigger: &mut dyn SaveTrigger,
    stream: Option<&StreamHub>,
) -> Result<(Vec<String>, Vec<WorldStepOutput>), ControlError> {
    let mut parts = rest.splitn(2, char::is_whitespace);
    let Some(id_raw) = parts.next().filter(|s| !s.is_empty()) else {
        return Err(ControlError::BadRequest(
            "Usage: kick <farmer_id> [reason]".to_owned(),
        ));
    };
    let farmer_id = id_raw
        .parse::<i64>()
        .map_err(|_| ControlError::BadRequest(format!("invalid farmer_id `{id_raw}`")))?;
    let reason = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Kicked by server admin")
        .to_owned();
    run_api_builtin_control(
        ControlRequest::KickPlayer {
            farmer_id,
            reason,
            actor: actor.to_owned(),
        },
        world,
        plugins,
        runtime,
        save_trigger,
        stream,
    )
}

fn handle_api_time(
    rest: &str,
    actor: &str,
    world: &mut World,
    plugins: &mut PluginManager,
    runtime: &RuntimeTelemetrySnapshot,
    save_trigger: &mut dyn SaveTrigger,
    stream: Option<&StreamHub>,
) -> Result<(Vec<String>, Vec<WorldStepOutput>), ControlError> {
    if rest.is_empty() {
        return run_api_builtin_control(
            ControlRequest::GetWorld,
            world,
            plugins,
            runtime,
            save_trigger,
            stream,
        );
    }
    let req = match rest.to_ascii_lowercase().as_str() {
        "pause" => ControlRequest::SetWorldTime {
            time_of_day: None,
            paused: Some(true),
            actor: actor.to_owned(),
        },
        "resume" | "unpause" => ControlRequest::SetWorldTime {
            time_of_day: None,
            paused: Some(false),
            actor: actor.to_owned(),
        },
        _ => {
            let tod = rest.parse::<i32>().map_err(|_| {
                ControlError::BadRequest("Usage: time [600..2600 | pause | resume]".to_owned())
            })?;
            ControlRequest::SetWorldTime {
                time_of_day: Some(tod),
                paused: None,
                actor: actor.to_owned(),
            }
        }
    };
    run_api_builtin_control(req, world, plugins, runtime, save_trigger, stream)
}

fn handle_api_help(
    filter: &str,
    actor: &str,
    world: &mut World,
    plugins: &mut PluginManager,
) -> Result<(Vec<String>, Vec<WorldStepOutput>), ControlError> {
    let mut lines = vec![
        "Control API built-in commands:".to_owned(),
        "  help [command]                 Show Control API and accessible plugin commands"
            .to_owned(),
        "  status                         Show TPS, players, world time, and plugins".to_owned(),
        "  players | list                 List online players and locations".to_owned(),
        "  say <message>                  Broadcast system chat message to all players".to_owned(),
        "  kick <farmer_id> [reason]      Kick an online player".to_owned(),
        "  time [600..2600|pause|resume]  Inspect or update world clock".to_owned(),
        "  save [reason]                  Queue a non-blocking world snapshot save".to_owned(),
        "  plugins                        List registered plugins and error counters".to_owned(),
    ];

    let query = if filter.is_empty() {
        "/help".to_owned()
    } else {
        format!("/help {filter}")
    };
    let lookup = build_command_lookup(world);
    let sender = CommandSender::ControlApi {
        actor: actor.to_owned(),
    };
    let resp = plugins.execute_command(sender, &query, &lookup);
    let effects = plugins.drain_effects();
    let (outputs, effect_errors) = apply_console_effects(world, plugins, &effects);
    if let Ok(resp) = resp
        && !resp.messages.is_empty()
    {
        lines.push("Plugin commands:".to_owned());
        lines.extend(resp.messages);
    }
    if let Some(first_err) = effect_errors.into_iter().next() {
        return Err(ControlError::Internal(first_err));
    }
    Ok((lines, outputs))
}

fn handle_console_help(
    filter: &str,
    world: &mut World,
    plugins: &mut PluginManager,
) -> ConsoleStepOutcome {
    let mut lines = vec![
        "Server console commands:".to_owned(),
        "  help [command]             Show server and plugin commands".to_owned(),
        "  status                     Show TPS, players, world time, and plugins".to_owned(),
        "  players | list             List online players and locations".to_owned(),
        "  say <message>              Broadcast system chat message to all players".to_owned(),
        "  kick <farmer_id> [reason]  Kick an online player".to_owned(),
        "  time [600..2600|pause|resume]  Inspect or update world clock".to_owned(),
        "  save [reason]              Queue a non-blocking world snapshot save".to_owned(),
        "  plugins                    List registered plugins and error counters".to_owned(),
        "  reload <plugin_id>         Reload an enabled plugin".to_owned(),
        "  stop | shutdown            Gracefully save and shut down the server".to_owned(),
    ];

    let query = if filter.is_empty() {
        "/help".to_owned()
    } else {
        format!("/help {filter}")
    };
    let lookup = build_command_lookup(world);
    let resp = plugins.execute_command(CommandSender::Console, &query, &lookup);
    let effects = plugins.drain_effects();
    let (outputs, effect_errors) = apply_console_effects(world, plugins, &effects);
    if let Ok(resp) = resp
        && !resp.messages.is_empty()
    {
        lines.push("Plugin commands:".to_owned());
        lines.extend(resp.messages);
    }
    for err in effect_errors {
        lines.push(format!("Effect error: {err}"));
    }
    ConsoleStepOutcome {
        reply: ConsoleReply {
            lines,
            shutdown_requested: false,
        },
        world_outputs: outputs,
    }
}

fn apply_console_effects(
    world: &mut World,
    plugins: &mut PluginManager,
    effects: &[valleyd_plugin::PluginEffect],
) -> (Vec<WorldStepOutput>, Vec<String>) {
    let mut outputs = Vec::new();
    let mut effect_errors = Vec::new();
    for effect in effects {
        let mut bridge = WorldEventBridge::new(plugins);
        match apply_plugin_effects_with_hook(world, std::slice::from_ref(effect), &mut bridge) {
            Ok(mut out) => outputs.append(&mut out),
            Err(err) => effect_errors.push(err.to_string()),
        }
    }
    (outputs, effect_errors)
}

fn handle_console_kick(
    rest: &str,
    actor: &str,
    world: &mut World,
    plugins: &mut PluginManager,
    runtime: &RuntimeTelemetrySnapshot,
    save_trigger: &mut dyn SaveTrigger,
    stream: Option<&StreamHub>,
) -> ConsoleStepOutcome {
    let mut parts = rest.splitn(2, char::is_whitespace);
    let Some(id_raw) = parts.next().filter(|s| !s.is_empty()) else {
        return ok_reply(vec!["Usage: kick <farmer_id> [reason]".to_owned()]);
    };
    let Ok(farmer_id) = id_raw.parse::<i64>() else {
        return ok_reply(vec![format!("Invalid farmer_id `{id_raw}`")]);
    };
    let reason = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Kicked by server console")
        .to_owned();
    dispatch_control(
        ControlRequest::KickPlayer {
            farmer_id,
            reason,
            actor: actor.to_owned(),
        },
        world,
        plugins,
        runtime,
        save_trigger,
        stream,
    )
}

fn handle_console_time(
    rest: &str,
    actor: &str,
    world: &mut World,
    plugins: &mut PluginManager,
    runtime: &RuntimeTelemetrySnapshot,
    save_trigger: &mut dyn SaveTrigger,
    stream: Option<&StreamHub>,
) -> ConsoleStepOutcome {
    if rest.is_empty() {
        return dispatch_control(
            ControlRequest::GetWorld,
            world,
            plugins,
            runtime,
            save_trigger,
            stream,
        );
    }
    let req = match rest.to_ascii_lowercase().as_str() {
        "pause" => ControlRequest::SetWorldTime {
            time_of_day: None,
            paused: Some(true),
            actor: actor.to_owned(),
        },
        "resume" | "unpause" => ControlRequest::SetWorldTime {
            time_of_day: None,
            paused: Some(false),
            actor: actor.to_owned(),
        },
        _ => match rest.parse::<i32>() {
            Ok(tod) => ControlRequest::SetWorldTime {
                time_of_day: Some(tod),
                paused: None,
                actor: actor.to_owned(),
            },
            Err(_) => {
                return ok_reply(vec!["Usage: time [600..2600 | pause | resume]".to_owned()]);
            }
        },
    };
    dispatch_control(req, world, plugins, runtime, save_trigger, stream)
}

fn handle_console_reload(
    rest: &str,
    world: &mut World,
    plugins: &mut PluginManager,
    runtime: &RuntimeTelemetrySnapshot,
    save_trigger: &mut dyn SaveTrigger,
    stream: Option<&StreamHub>,
) -> ConsoleStepOutcome {
    if rest.is_empty() {
        return ok_reply(vec!["Usage: reload <plugin_id>".to_owned()]);
    }
    dispatch_control(
        ControlRequest::ReloadPlugin {
            plugin_id: rest.to_owned(),
            actor: "console".to_owned(),
        },
        world,
        plugins,
        runtime,
        save_trigger,
        stream,
    )
}

fn handle_console_say(rest: &str, world: &World, stream: Option<&StreamHub>) -> ConsoleStepOutcome {
    if rest.is_empty() {
        return ok_reply(vec!["Usage: say <message>".to_owned()]);
    }
    let chat = ChatMessage::public(rest);
    match world.send_chat_message(None, &chat) {
        Ok(step) => {
            if let Some(hub) = stream {
                hub.publish(StreamEvent::Chat {
                    timestamp_ms: world.now_ms(),
                    farmer_id: None,
                    sender: "Server".to_owned(),
                    message: rest.to_owned(),
                });
            }
            ConsoleStepOutcome {
                reply: ConsoleReply {
                    lines: vec![format!(
                        "[Server] {rest} (sent to {} player(s))",
                        world.online_player_count()
                    )],
                    shutdown_requested: false,
                },
                world_outputs: vec![step],
            }
        }
        Err(err) => ok_reply(vec![format!("Failed to broadcast message: {err}")]),
    }
}

fn execute_plugin_console_command(
    raw_line: &str,
    world: &mut World,
    plugins: &mut PluginManager,
) -> ConsoleStepOutcome {
    let lookup = build_command_lookup(world);
    let result = plugins.execute_command(CommandSender::Console, raw_line, &lookup);
    let effects = plugins.drain_effects();
    let (outputs, effect_errors) = apply_console_effects(world, plugins, &effects);

    let mut lines = match result {
        Ok(resp) => {
            if resp.messages.is_empty() {
                vec!["OK".to_owned()]
            } else {
                resp.messages
            }
        }
        Err(err) => vec![format!("Error: {err}")],
    };
    for err in effect_errors {
        lines.push(format!("Effect error: {err}"));
    }
    ConsoleStepOutcome {
        reply: ConsoleReply {
            lines,
            shutdown_requested: false,
        },
        world_outputs: outputs,
    }
}

fn dispatch_control(
    req: ControlRequest,
    world: &mut World,
    plugins: &mut PluginManager,
    runtime: &RuntimeTelemetrySnapshot,
    save_trigger: &mut dyn SaveTrigger,
    stream: Option<&StreamHub>,
) -> ConsoleStepOutcome {
    let outcome =
        WorldControlAdapter::handle_request(req, world, plugins, runtime, save_trigger, stream);
    let lines = match outcome.reply {
        Ok(reply) => format_control_reply(&reply),
        Err(err) => vec![format!("Error: {err}")],
    };
    ConsoleStepOutcome {
        reply: ConsoleReply {
            lines,
            shutdown_requested: false,
        },
        world_outputs: outcome.world_outputs,
    }
}

fn format_control_reply(reply: &ControlReply) -> Vec<String> {
    match reply {
        ControlReply::Status(st) => vec![format!(
            "TPS: {:.1} (p99 {:.2} ms) | Players: {}/{} (lobby {}) | Time: Y{} {} D{} {} (paused={}) | Plugins: {}/{} | Uptime: {}s",
            st.tps,
            st.tick_duration.p99_ms,
            st.online_players,
            st.max_players,
            st.lobby_sessions,
            st.world_time.year,
            st.world_time.season,
            st.world_time.day_of_month,
            st.world_time.formatted_time,
            st.world_time.paused,
            st.plugins_enabled,
            st.plugins_total,
            st.uptime_secs
        )],
        ControlReply::Players(list) => {
            if list.players.is_empty() {
                return vec![format!("Online players: 0/{}", list.max_players)];
            }
            let mut lines = vec![format!(
                "Online players: {}/{}",
                list.total, list.max_players
            )];
            for p in &list.players {
                let mut line = String::new();
                let _ = write!(
                    line,
                    "  #{} {} @ {} ({}, {})",
                    p.farmer_id, p.name, p.location_id, p.tile_x, p.tile_y
                );
                if p.is_smapi {
                    let _ = write!(line, " [SMAPI: {} mods]", p.mods_count);
                }
                lines.push(line);
            }
            lines
        }
        ControlReply::PlayerKicked(k) => vec![format!(
            "Kicked player #{} ({}): {}",
            k.farmer_id, k.name, k.reason
        )],
        ControlReply::World(w) => vec![format!(
            "World `{}` ({}): Y{} {} D{} {} | tick={}ms | phase={} | rev={} | locations={}",
            w.world_id,
            w.server_name,
            w.time.year,
            w.time.season,
            w.time.day_of_month,
            w.time.formatted_time,
            w.ten_minute_tick_ms,
            w.day_sync_phase,
            w.state_revision,
            w.locations.len()
        )],
        ControlReply::WorldTimeUpdated(t) => vec![format!(
            "World time updated: Y{} {} D{} {} (paused={}, manual={})",
            t.time.year,
            t.time.season,
            t.time.day_of_month,
            t.time.formatted_time,
            t.time.paused,
            t.time.manually_paused
        )],
        ControlReply::WorldSaved(s) => vec![format!(
            "World `{}` save {:?} (revision {}, sim {} ms)",
            s.world_id, s.status, s.state_revision, s.captured_at_ms
        )],
        ControlReply::CommandExecuted(c) => c.messages.clone(),
        ControlReply::Plugins(p) => {
            if p.plugins.is_empty() {
                return vec!["No plugins registered.".to_owned()];
            }
            let mut lines = vec![format!("Plugins: {}/{} enabled", p.enabled, p.total)];
            for item in &p.plugins {
                lines.push(format!(
                    "  {} v{} [{:?}]",
                    item.id, item.version, item.state
                ));
            }
            lines
        }
        ControlReply::PluginReloaded(r) => {
            vec![format!(
                "Reloaded plugin `{}` (state={:?})",
                r.plugin_id, r.state
            )]
        }
    }
}

/// Builds a [`CommandLookupContext`] from the current online players and public locations.
#[must_use]
pub fn build_command_lookup(world: &World) -> CommandLookupContext {
    let players = world
        .online_players()
        .map(|p| OnlinePlayerRef {
            session_id: p.session_id,
            farmer_id: p.farmer_id,
            name: p.name.clone(),
            location: p.location.clone(),
        })
        .collect();
    let locations = world
        .locations()
        .iter()
        .filter(|loc| &loc.definition().id != world.host().service_location())
        .map(|loc| loc.definition().id.clone())
        .collect();
    CommandLookupContext { players, locations }
}

const fn ok_reply(lines: Vec<String>) -> ConsoleStepOutcome {
    ConsoleStepOutcome {
        reply: ConsoleReply {
            lines,
            shutdown_requested: false,
        },
        world_outputs: Vec::new(),
    }
}
