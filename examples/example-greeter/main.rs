//! Runnable offline demonstration of `example-greeter` (`FR-08.4`).

mod plugin;

use sdv_protocol::mock_client::{MockClient, MockClientConfig};
use sdv_protocol::schema::ProtocolSchema;
use tracing::info;
use valleyd_plugin::{CommandLookupContext, CommandSender, PluginManager, apply_plugin_effects};
use valleyd_world::{SessionId, World, WorldConfig};

use plugin::{ExampleGreeterPlugin, GreeterConfig};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let schema = ProtocolSchema::synthetic_offline_1_6_15();
    let mut world = World::new(WorldConfig::default(), schema)?;

    let mut manager = PluginManager::new();
    manager.register(Box::new(
        ExampleGreeterPlugin::new(GreeterConfig::default()),
    ))?;
    let _ = manager.load_all()?;
    let _ = manager.enable_all()?;

    let mut client = MockClient::new(MockClientConfig::vanilla(101, "Иван"));
    let disc = world.build_discovery_response()?;
    let _ = client.handle_discovery_response(&disc)?;
    client.on_transport_connected(world.now_ms())?;

    let conn = world.on_session_connected(SessionId(1))?;
    let reqs = client.handle_server_envelope(conn.envelopes_for(SessionId(1))[0])?;
    for req in &reqs {
        let out = world.handle_client_envelope(SessionId(1), req)?;
        let _ = manager
            .world_bridge()
            .observe_world_step(&out, world.now_ms());
        for env in out.envelopes_for(SessionId(1)) {
            let _ = client.handle_server_envelope(env)?;
        }
    }

    let effects = manager.drain_effects();
    let _ = apply_plugin_effects(&mut world, &effects)?;

    let lookup = CommandLookupContext::from_world(&world);
    let resp = manager.execute_command(CommandSender::Console, "/motd", &lookup)?;
    info!(messages = ?resp.messages, "example-greeter demo finished");
    Ok(())
}
