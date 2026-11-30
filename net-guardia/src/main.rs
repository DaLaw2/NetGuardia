mod adapter;
mod common;
mod core;
mod domain;
mod infrastructure;
mod interface;

use clap::Parser;
use macros::log;

use crate::common::log::system::SystemLog;
use crate::infrastructure::cli::{Cli, handle_subcommand};
use crate::infrastructure::logger::Logger;
use crate::infrastructure::system::System;
use crate::interface::error::Error;

#[actix_web::main]
async fn main() -> Result<(), Error> {
    let cli = Cli::parse();
    if cli.command.is_some() {
        Logger::initialize_cli()?;
        return handle_subcommand(&cli).await;
    }

    let mut system = System::new(cli.db_path);
    if let Err(err) = system.setup().await {
        log!(SystemLog::StartupFailed(err.to_string()));
        return Err(err);
    }
    let outcome = system.run().await;
    system.terminate().await;
    let mode = outcome.inspect_err(|err| log!(SystemLog::RunFailed(err.to_string())))?;
    system.handle_shutdown(mode).await
}
