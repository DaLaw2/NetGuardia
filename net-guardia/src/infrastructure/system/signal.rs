use tokio::signal::ctrl_c;
use tokio::signal::unix::{SignalKind, signal};

use crate::common::error::system::SystemError;

pub async fn shutdown_signal() -> Result<(), SystemError> {
    let mut terminate = signal(SignalKind::terminate()).map_err(SystemError::SignalHandlerFailed)?;
    tokio::select! {
        result = ctrl_c() => result.map_err(SystemError::SignalHandlerFailed)?,
        _ = terminate.recv() => {}
    }
    Ok(())
}
