//! CLI entry point for the standalone `valleyd` dedicated server binary (`FR-10.2`).

use std::io;

use anyhow::Result;
use clap::Parser;
use valleyd_server::{
    Cli, CliCommand, WorldSubcommand, collect_process_env, run_check_config_with_env, run_start,
    run_world_import, run_world_init, write_check_config_report, write_world_import_report,
    write_world_init_report,
};

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        CliCommand::Start(args) => {
            let _report = run_start(&args).await?;
        }
        CliCommand::World(world) => match world.command {
            WorldSubcommand::Init(args) => {
                let report = run_world_init(&args).await?;
                let mut stdout = io::stdout().lock();
                write_world_init_report(&report, args.json, &mut stdout)?;
            }
            WorldSubcommand::Import(args) => {
                let report = run_world_import(&args).await?;
                let mut stdout = io::stdout().lock();
                write_world_import_report(&report, args.json, &mut stdout)?;
            }
        },
        CliCommand::CheckConfig(args) => {
            let env = collect_process_env();
            let report = run_check_config_with_env(&args, &env)?;
            let mut stdout = io::stdout().lock();
            write_check_config_report(&report, args.json, &mut stdout)?;
        }
    }

    Ok(())
}
