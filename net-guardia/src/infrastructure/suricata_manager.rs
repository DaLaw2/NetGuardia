use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use macros::log;
use tokio::process::{Child, Command};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use crate::common::error::suricata::SuricataError;
use crate::common::log::suricata::SuricataLog;
use crate::domain::common::config::AppConfig;
use crate::domain::common::config::suricata::SuricataConfig;
use crate::domain::detection::suricata_health::SuricataHealth;
use crate::infrastructure::health::TaskExit;
use crate::interface::error::Error;
use crate::interface::system::health_query::SuricataHealthQuery;

pub struct SuricataManager {
    config: Arc<ArcSwap<AppConfig>>,
    health: Arc<ArcSwap<SuricataHealth>>,
}

impl SuricataManager {
    pub fn new(config: Arc<ArcSwap<AppConfig>>) -> Arc<Self> {
        let initial = if config.load().suricata.enabled {
            SuricataHealth::Stopped {
                reason: "not yet started".to_string(),
            }
        } else {
            SuricataHealth::Disabled
        };
        Arc::new(Self {
            config,
            health: Arc::new(ArcSwap::from_pointee(initial)),
        })
    }

    pub fn run(self: Arc<Self>) -> (oneshot::Sender<()>, JoinHandle<TaskExit>) {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();

        if !self.config.load().suricata.enabled {
            log!(SuricataLog::Disabled);
            let handle = tokio::spawn(async move {
                let _ = shutdown_rx.await;
                TaskExit::Completed
            });
            return (shutdown_tx, handle);
        }

        let launch = self.config.load_full();
        let handle = tokio::spawn(async move { self.supervisor_loop(launch, shutdown_rx).await });

        (shutdown_tx, handle)
    }

    async fn supervisor_loop(
        self: Arc<Self>,
        launch: Arc<AppConfig>,
        mut shutdown_rx: oneshot::Receiver<()>,
    ) -> TaskExit {
        loop {
            if let Err(e) = Self::preflight(&launch) {
                self.health
                    .store(Arc::new(SuricataHealth::Stopped { reason: e.to_string() }));
                return TaskExit::Completed;
            }

            let mut child = match Self::spawn_child(&launch) {
                Ok(c) => c,
                Err(e) => {
                    self.health
                        .store(Arc::new(SuricataHealth::Stopped { reason: e.to_string() }));
                    return TaskExit::Unexpected;
                }
            };

            let pid = child.id().unwrap_or(0);
            self.health.store(Arc::new(SuricataHealth::Running { pid }));
            log!(SuricataLog::Started(pid));

            tokio::select! {
                exit = child.wait() => {
                    let reason = match exit {
                        Ok(status) => format!("exited with {status}"),
                        Err(e) => format!("wait error: {e}"),
                    };
                    let config = self.config.load();
                    if config.suricata.auto_restart_on_crash {
                        let backoff = config.suricata.restart_backoff_secs;
                        log!(SuricataLog::CrashedRestartPending(reason.clone(), backoff));
                        self.health.store(Arc::new(SuricataHealth::Stopped { reason }));
                        sleep(Duration::from_secs(backoff)).await;
                        continue;
                    } else {
                        log!(SuricataLog::Stopped(reason.clone()));
                        self.health.store(Arc::new(SuricataHealth::Stopped { reason }));
                        return TaskExit::Completed;
                    }
                }
                _ = &mut shutdown_rx => {
                    log!(SuricataLog::ShutdownRequested);
                    Self::graceful_stop(&mut child).await;
                    self.health.store(Arc::new(SuricataHealth::Stopped {
                        reason: "shutdown".to_string(),
                    }));
                    return TaskExit::Completed;
                }
            }
        }
    }

    fn preflight(config: &AppConfig) -> Result<(), Error> {
        let bin = &config.suricata.binary_path;
        if !Path::new(bin).exists() {
            Err(SuricataError::BinaryNotFound(bin.clone()))?;
        }
        let cfg_path = &config.suricata.config_path;
        if !Path::new(cfg_path).exists() {
            Err(SuricataError::ConfigNotFound(cfg_path.clone()))?;
        }
        Ok(())
    }

    fn spawn_child(config: &AppConfig) -> Result<Child, Error> {
        let sc = &config.suricata;
        let iface = &sc.mirror_interface;

        log!(SuricataLog::Spawning(
            sc.binary_path.clone(),
            sc.config_path.clone(),
            iface.clone(),
        ));

        let mut cmd = Command::new(&sc.binary_path);
        cmd.args(Self::command_args(sc)).kill_on_drop(true);

        let child = cmd.spawn().map_err(SuricataError::SpawnFailed)?;
        Ok(child)
    }

    fn command_args(sc: &SuricataConfig) -> [String; 5] {
        let log_dir = Path::new(&sc.eve_log_path)
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| ".".to_string());
        [
            "-c".to_string(),
            sc.config_path.clone(),
            format!("--af-packet={}", sc.mirror_interface),
            "-l".to_string(),
            log_dir,
        ]
    }

    async fn graceful_stop(child: &mut Child) {
        if let Some(pid) = child.id() {
            // SAFETY: SIGTERM to a known child pid. pid was obtained from tokio::process::Child
            let ret = unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
            if ret != 0 {
                log!(SuricataLog::ShutdownSignalFailed(
                    io::Error::last_os_error().to_string(),
                ));
            }
        }
        match timeout(Duration::from_secs(5), child.wait()).await {
            Ok(_) => {}
            Err(_) => {
                if let Err(err) = child.kill().await {
                    log!(SuricataLog::ShutdownKillFailed(err.to_string()));
                }
            }
        }
    }
}

impl SuricataHealthQuery for SuricataManager {
    fn get_suricata_health(&self) -> SuricataHealth {
        (**self.health.load()).clone()
    }
}

#[cfg(test)]
mod tests {
    use super::SuricataManager;
    use crate::domain::common::config::suricata::SuricataConfig;

    #[test]
    fn mirror_interface_is_passed_as_the_af_packet_option_value() {
        let args = SuricataManager::command_args(&SuricataConfig::defaults());

        assert_eq!(
            args,
            [
                "-c",
                "/etc/netguardia/suricata.yaml",
                "--af-packet=ngmirror0",
                "-l",
                "/var/log/netguardia"
            ]
        );
    }
}
