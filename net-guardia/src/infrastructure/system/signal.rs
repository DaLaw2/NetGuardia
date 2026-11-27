use tokio::signal::ctrl_c;
use tokio::signal::unix::{SignalKind, signal};

use crate::common::error::system::SystemError;

/// Resolves on SIGINT or SIGTERM. actix-server's own signal handling is disabled, so this is the
/// only path that turns `systemctl stop` into an orderly `System::terminate`.
pub async fn shutdown_signal() -> Result<(), SystemError> {
    let mut terminate = signal(SignalKind::terminate()).map_err(SystemError::SignalHandlerFailed)?;
    tokio::select! {
        result = ctrl_c() => result.map_err(SystemError::SignalHandlerFailed)?,
        _ = terminate.recv() => {}
    }
    Ok(())
}
