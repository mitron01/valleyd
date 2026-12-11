//! Runnable offline demonstration of `example-essentials` (`FR-08.4`).

mod plugin;

use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::schema::ProtocolSchema;
use tracing::info;
use valleyd_plugin::{
    CommandLookupContext, CommandSender, PermissionSubject, PluginManager, apply_plugin_effects,
};
use valleyd_world::{FarmerId, LocationDefinition, LocationId, SessionId, World, WorldConfig};

use plugin::{EssentialsConfig, ExampleEssentialsPlugin};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let farm = LocationId::new("Farm")?;
    let town = LocationId::new("Town")?;
    let mut world = World::new(
        WorldConfig::default().with_initial_locations(vec![
            LocationDefinition::outdoors(farm.clone()),
            LocationDefinition::outdoors(town),
        ]),
        schema,
    )?;

    let mut manager = PluginManager::new();
    manager.register(Box::new(ExampleEssentialsPlugin::new(
        EssentialsConfig::default(),
    )))?;
    let _ = manager.load_all()?;
    let _ = manager.enable_all()?;

    if let Some(perms) = manager.permissions_mut().default_provider_mut() {
        perms.set_subject_rule(
            &PermissionSubject::Farmer(FarmerId(101)),
            "example.essentials.*",
        )?;
    }

    let mut client = MockClient::new(MockClientConfig::vanilla(101, "Alice"));
    let disc = world.build_discovery_response()?;
    let _ = client.handle_discovery_response(&disc)?;
    client.on_transport_connected(world.now_ms())?;
    let conn = world.on_session_connected(SessionId(1))?;
    let reqs = client.handle_server_envelope(conn.envelopes_for(SessionId(1))[0])?;
    for req in &reqs {
        let out = world.handle_client_envelope(SessionId(1), req)?;
        for env in out.envelopes_for(SessionId(1)) {
            let _ = client.handle_server_envelope(env)?;
        }
    }

    let sender = CommandSender::Player {
        session_id: SessionId(1),
        farmer_id: FarmerId(101),
        name: "Alice".to_owned(),
        location: farm,
    };
    let lookup = CommandLookupContext::from_world(&world);
    let _ = manager.execute_command(sender.clone(), "/home set base", &lookup)?;
    let _ = manager.execute_command(sender, "/home tp base", &lookup)?;
    let _ = manager.tick(3_000);
    let effects = manager.drain_effects();
    let _ = apply_plugin_effects(&mut world, &effects)?;
    info!("example-essentials demo finished");
    Ok(())
}
