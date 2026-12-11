//! TDD integration tests for `M4.1`:
//! - Hierarchical `PermissionProvider` (`DefaultPermissionProvider`: exact nodes, wildcards,
//!   explicit negation, group inheritance with specificity/distance/deny-wins rules, cycle
//!   rejection, and hot-swapping to a custom external provider).
//! - Typed `CommandRegistry`: all 7 argument types (`String`, `Int`, `Float`, `Bool`, `Player`,
//!   `Location`, `GreedyString`), quoted strings, nested subcommand trees, aliases, sender
//!   restrictions (`Player` vs `Console` vs `ControlApi`), permission checks, `/help` generation
//!   with permission filtering, error isolation, and auto-unregistration on plugin disable.

use std::collections::BTreeSet;

use proptest::prelude::*;
use valleyd_plugin::{
    ArgSpec, ArgType, CommandInvocation, CommandLookupContext, CommandResponse, CommandSender,
    CommandSenderKind, CommandSpec, DefaultPermissionProvider, OnlinePlayerRef, PermissionDecision,
    PermissionProvider, PermissionService, PermissionSubject, Plugin, PluginContext, PluginError,
    PluginManager, PluginManifest, SemVer, SenderRestriction,
};
use valleyd_world::{FarmerId, LocationId, SessionId};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn loc(name: &str) -> Result<LocationId, Box<dyn std::error::Error>> {
    Ok(LocationId::new(name)?)
}

struct CustomAllDenyProvider;

impl PermissionProvider for CustomAllDenyProvider {
    fn provider_id(&self) -> &'static str {
        "custom-strict"
    }

    fn evaluate(&self, _subject: &PermissionSubject, node: &str) -> PermissionDecision {
        if node == "custom.allowed" {
            PermissionDecision::Allow
        } else {
            PermissionDecision::Deny
        }
    }

    fn subject_groups(&self, _subject: &PermissionSubject) -> Vec<String> {
        vec!["strict".to_owned()]
    }
}

#[test]
fn permission_group_cycles_and_invalid_nodes_are_rejected() -> TestResult {
    let mut perms = DefaultPermissionProvider::new();
    perms.create_group("default")?;
    perms.create_group("moderator")?;
    perms.create_group("admin")?;
    perms.add_group_parent("moderator", "default")?;
    perms.add_group_parent("admin", "moderator")?;

    assert!(matches!(
        perms.add_group_parent("default", "default"),
        Err(PluginError::PermissionGroupCycle { .. })
    ));
    assert!(matches!(
        perms.add_group_parent("default", "admin"),
        Err(PluginError::PermissionGroupCycle { .. })
    ));

    for bad_node in ["", "valleyd..chat", "valleyd.*.kick", "UpperCase.Node"] {
        assert!(matches!(
            perms.set_group_rule("default", bad_node),
            Err(PluginError::InvalidPermissionNode { .. })
        ));
    }
    Ok(())
}

#[test]
fn permission_hierarchy_wildcards_negation_and_provider_swap() -> TestResult {
    let mut perms = DefaultPermissionProvider::new();
    for g in ["default", "moderator", "admin", "quarantine"] {
        perms.create_group(g)?;
    }
    perms.add_group_parent("moderator", "default")?;
    perms.add_group_parent("admin", "moderator")?;

    perms.set_group_rule("default", "valleyd.chat.send")?;
    perms.set_group_rule("moderator", "valleyd.mod.*")?;
    perms.set_group_rule("moderator", "-valleyd.mod.ban")?;
    perms.set_group_rule("admin", "valleyd.*")?;
    perms.set_group_rule("quarantine", "-valleyd.chat.send")?;

    let alice = PermissionSubject::Farmer(FarmerId(101));
    let bob = PermissionSubject::Farmer(FarmerId(102));
    perms.assign_subject_group(&alice, "moderator")?;

    assert_eq!(
        perms.evaluate(&alice, "valleyd.chat.send"),
        PermissionDecision::Allow
    );
    assert_eq!(
        perms.evaluate(&alice, "valleyd.mod.kick"),
        PermissionDecision::Allow
    );
    assert_eq!(
        perms.evaluate(&alice, "valleyd.mod.mute.temp"),
        PermissionDecision::Allow
    );
    assert_eq!(
        perms.evaluate(&alice, "valleyd.mod.ban"),
        PermissionDecision::Deny
    );
    assert_eq!(
        perms.evaluate(&alice, "valleyd.admin.reload"),
        PermissionDecision::Unset
    );

    // Direct subject rule beats group rule of equal specificity (distance 0 < 1).
    perms.set_subject_rule(&alice, "valleyd.mod.ban")?;
    assert_eq!(
        perms.evaluate(&alice, "valleyd.mod.ban"),
        PermissionDecision::Allow
    );

    // At equal specificity and equal group distance, explicit Deny wins.
    perms.assign_subject_group(&bob, "default")?;
    perms.assign_subject_group(&bob, "quarantine")?;
    assert_eq!(
        perms.evaluate(&bob, "valleyd.chat.send"),
        PermissionDecision::Deny
    );

    // Console is superuser by default; ControlApi requires grants unless overridden.
    assert!(perms.has_permission(&PermissionSubject::Console, "anything.at.all"));
    assert!(!perms.has_permission(
        &PermissionSubject::ControlApi {
            actor: "viewer".to_owned(),
        },
        "valleyd.admin.kick"
    ));

    // Hot-swap provider via PermissionService.
    let mut service = PermissionService::new();
    service.set_provider(Box::new(CustomAllDenyProvider));
    assert_eq!(service.provider().provider_id(), "custom-strict");
    assert!(service.has_permission(&alice, "custom.allowed"));
    assert!(!service.has_permission(&PermissionSubject::Console, "valleyd.admin.kick"));
    service.reset_default_provider();
    assert_eq!(service.provider().provider_id(), "valleyd.default");
    assert!(service.has_permission(&PermissionSubject::Console, "valleyd.admin.kick"));
    Ok(())
}

struct CommandSuitePlugin {
    fail_on_boom: bool,
}

impl Plugin for CommandSuitePlugin {
    fn manifest(&self) -> PluginManifest {
        PluginManifest::new("cmd-suite", SemVer::new(1, 0, 0))
    }

    fn on_enable(&mut self, ctx: &mut PluginContext<'_>) -> Result<(), PluginError> {
        ctx.register_command(
            CommandSpec::new("inspect")
                .with_alias("insp")
                .with_description("Inspect typed arguments")
                .with_permission("suite.inspect")?
                .with_arg(ArgSpec::required("label", ArgType::String))
                .with_arg(ArgSpec::required(
                    "count",
                    ArgType::Int {
                        min: Some(1),
                        max: Some(100),
                    },
                ))
                .with_arg(ArgSpec::required(
                    "ratio",
                    ArgType::Float {
                        min: Some(0.0),
                        max: Some(10.0),
                    },
                ))
                .with_arg(ArgSpec::required("flag", ArgType::Bool))
                .with_arg(ArgSpec::required("target", ArgType::Player))
                .with_arg(ArgSpec::required("place", ArgType::Location))
                .with_arg(ArgSpec::optional("note", ArgType::GreedyString)),
        )?;

        let zone_cmd = CommandSpec::new("zone")
            .with_alias("z")
            .with_description("Manage zones")
            .with_subcommand(
                CommandSpec::new("create")
                    .with_alias("add")
                    .with_description("Create a zone at player location")
                    .with_permission("suite.zone.create")?
                    .with_sender_restriction(SenderRestriction::PlayerOnly)
                    .with_arg(ArgSpec::required("name", ArgType::String)),
            )
            .with_subcommand(
                CommandSpec::new("purge")
                    .with_description("Purge all zones (console/API only)")
                    .with_permission("suite.zone.purge")?
                    .with_sender_restriction(SenderRestriction::ConsoleOrApiOnly),
            );
        ctx.register_command(zone_cmd)?;

        ctx.register_command(
            CommandSpec::new("boom").with_description("Simulates a failing command handler"),
        )?;

        Ok(())
    }

    fn on_command(
        &mut self,
        inv: &CommandInvocation,
        _ctx: &mut PluginContext<'_>,
    ) -> Result<CommandResponse, PluginError> {
        if inv.root_command == "boom" && self.fail_on_boom {
            return Err(PluginError::PluginFailed {
                plugin_id: "cmd-suite".to_owned(),
                hook: "on_command",
                message: "simulated command error".to_owned(),
            });
        }
        if inv.root_command == "inspect" {
            let label = inv.get_str("label").unwrap_or("");
            let count = inv.get_i64("count").unwrap_or(0);
            let ratio = inv.get_f64("ratio").unwrap_or(0.0);
            let flag = inv.get_bool("flag").unwrap_or(false);
            let (_, fid, _) = inv.get_player("target").unwrap_or(("", None, None));
            let place = inv.get_location("place").map_or("", LocationId::as_str);
            let note = inv.get_str("note").unwrap_or("");
            return Ok(CommandResponse::reply(format!(
                "ok:{label}|{count}|{ratio:.1}|{flag}|{fid:?}|{place}|{note}"
            )));
        }
        Ok(CommandResponse::reply(format!(
            "path={}:name={}",
            inv.path.join("."),
            inv.get_str("name").unwrap_or("-")
        )))
    }
}

fn build_command_fixture() -> Result<
    (
        PluginManager,
        CommandSender,
        CommandSender,
        CommandLookupContext,
    ),
    Box<dyn std::error::Error>,
> {
    let mut manager = PluginManager::new();
    manager.register(Box::new(CommandSuitePlugin { fail_on_boom: true }))?;
    manager.load_all()?;
    manager.enable_all()?;

    let alice = CommandSender::Player {
        session_id: SessionId(1),
        farmer_id: FarmerId(101),
        name: "Alice".to_owned(),
        location: loc("Farm")?,
    };
    let bob = CommandSender::Player {
        session_id: SessionId(2),
        farmer_id: FarmerId(102),
        name: "Bob".to_owned(),
        location: loc("Town")?,
    };
    let lookup = CommandLookupContext {
        players: vec![
            OnlinePlayerRef {
                session_id: SessionId(1),
                farmer_id: FarmerId(101),
                name: "Alice".to_owned(),
                location: loc("Farm")?,
            },
            OnlinePlayerRef {
                session_id: SessionId(2),
                farmer_id: FarmerId(102),
                name: "Bob".to_owned(),
                location: loc("Town")?,
            },
        ],
        locations: BTreeSet::from([loc("Farm")?, loc("Town")?]),
    };

    if let Some(default_perms) = manager.permissions_mut().default_provider_mut() {
        default_perms.set_subject_rule(&alice.permission_subject(), "suite.inspect")?;
        default_perms.set_subject_rule(&alice.permission_subject(), "suite.zone.create")?;
    }
    Ok((manager, alice, bob, lookup))
}

#[test]
fn command_registry_parses_all_seven_arg_types_and_rejects_bad_inputs() -> TestResult {
    let (mut manager, alice, bob, lookup) = build_command_fixture()?;

    let res = manager.execute_command(
        alice.clone(),
        r#"/insp "hello \"world\"" 42 3.5 yes Bob Town trailing   spaces here"#,
        &lookup,
    )?;
    assert_eq!(
        res.messages,
        vec![r#"ok:hello "world"|42|3.5|true|Some(FarmerId(102))|Town|trailing   spaces here"#]
    );

    assert!(matches!(
        manager.execute_command(alice.clone(), "/inspect tag 999 1.0 true Bob Town", &lookup),
        Err(PluginError::CommandParse { .. })
    ));
    assert!(matches!(
        manager.execute_command(alice, "/inspect tag 5 NaN true Bob Town", &lookup),
        Err(PluginError::CommandParse { .. })
    ));
    assert!(matches!(
        manager.execute_command(bob, "/inspect tag 5 1.0 true Alice Farm", &lookup),
        Err(PluginError::CommandPermissionDenied { permission, .. }) if permission == "suite.inspect"
    ));
    Ok(())
}

#[test]
fn command_registry_enforces_subcommands_sender_restrictions_help_and_error_isolation() -> TestResult
{
    let (mut manager, alice, bob, lookup) = build_command_fixture()?;

    let z_res = manager.execute_command(alice.clone(), "/z add garden", &lookup)?;
    assert_eq!(z_res.messages, vec!["path=zone.create:name=garden"]);
    assert!(matches!(
        manager.execute_command(CommandSender::Console, "zone create garden", &lookup),
        Err(PluginError::CommandSenderNotAllowed {
            sender_kind: CommandSenderKind::Console,
            ..
        })
    ));

    let purge_res = manager.execute_command(CommandSender::Console, "zone purge", &lookup)?;
    assert_eq!(purge_res.messages, vec!["path=zone.purge:name=-"]);
    assert!(matches!(
        manager.execute_command(alice.clone(), "/zone purge", &lookup),
        Err(PluginError::CommandSenderNotAllowed {
            sender_kind: CommandSenderKind::Player,
            ..
        })
    ));

    let bob_help = manager
        .execute_command(bob, "/help", &lookup)?
        .messages
        .join("\n");
    assert!(bob_help.contains("/boom"));
    assert!(!bob_help.contains("/inspect"));
    assert!(!bob_help.contains("/zone"));

    let alice_help = manager
        .execute_command(alice.clone(), "/help zone", &lookup)?
        .messages
        .join("\n");
    assert!(alice_help.contains("create"));
    assert!(!alice_help.contains("purge"));

    let console_help = manager
        .execute_command(CommandSender::Console, "help zone", &lookup)?
        .messages
        .join("\n");
    assert!(console_help.contains("purge"));
    assert!(!console_help.contains("create"));

    assert!(
        manager
            .execute_command(alice.clone(), "/boom", &lookup)
            .is_err()
    );
    assert_eq!(
        manager
            .plugin_telemetry("cmd-suite")
            .map(|t| t.command_errors),
        Some(1)
    );
    let after = manager.execute_command(alice, "/z add still_ok", &lookup)?;
    assert_eq!(after.messages, vec!["path=zone.create:name=still_ok"]);

    let _ = manager.disable_plugin("cmd-suite")?;
    assert_eq!(manager.commands().command_count(), 0);
    Ok(())
}

proptest! {
    #[test]
    fn prop_command_parser_never_panics_on_arbitrary_input(raw in "\\PC{0,120}") {
        if let Ok((mut manager, alice, _bob, lookup)) = build_command_fixture() {
            let _ = manager.execute_command(alice, &raw, &lookup);
        }
    }

    #[test]
    fn prop_permission_exact_negation_beats_wildcards(
        seg1 in "[a-z0-9]{1,8}",
        seg2 in "[a-z0-9]{1,8}",
        seg3 in "[a-z0-9]{1,8}",
    ) {
        let mut perms = DefaultPermissionProvider::new();
        let node = format!("{seg1}.{seg2}.{seg3}");
        let wildcard = format!("{seg1}.{seg2}.*");
        let negate = format!("-{node}");
        let subject = PermissionSubject::Farmer(FarmerId(7));

        let setup = perms
            .create_group("g")
            .and_then(|()| perms.set_group_rule("g", "*"))
            .and_then(|()| perms.set_group_rule("g", &wildcard))
            .and_then(|()| perms.set_group_rule("g", &negate))
            .and_then(|()| perms.assign_subject_group(&subject, "g"));
        prop_assert!(setup.is_ok());
        prop_assert_eq!(perms.evaluate(&subject, &node), PermissionDecision::Deny);
    }
}
