use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use macros::log;
use sd_notify::NotifyState;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::mpsc::{self, Sender};
use tokio::sync::{Semaphore, oneshot};
use tokio::time::interval;

use crate::adapter::model_change_source::NotifyModelChangeSource;
use crate::adapter::model_loading::config_loader::FsModelConfigLoader;
use crate::adapter::suricata_monitor::SuricataMonitor;
use crate::common::error::system::SystemError;
use crate::common::log::reporting::ReportingLog;
use crate::common::log::system::SystemLog;
use crate::core::correlation::engine::CorrelationEngine;
use crate::core::detection::beaconing::BeaconingDetector;
use crate::core::detection::orchestrator::DetectionOrchestrator;
use crate::core::detection::orchestrator::{bridge_ml_to_detection, bridge_ml_to_flow_observation};
use crate::core::inference::drift_detector::run_drift_monitor;
use crate::core::inference::model_watcher::{ModelWatcher, ModelWatcherExit};
use crate::core::reporting::stats_aggregator::StatsAggregator;
use crate::domain::common::event::DetectionEvent;
use crate::domain::detection::flow_observation::FlowObservation;
use crate::domain::detection::log::MLLog;
use crate::domain::detection::model_files::{MODELS_DIR, STAGING_SUBDIR};
use crate::domain::response::log::SoarLog;
use crate::infrastructure::audit_logger::AuditLogger;
use crate::infrastructure::health::TaskExit;
use crate::infrastructure::http_server::{self, HttpServerParams};
use crate::infrastructure::staging_cleanup;
use crate::infrastructure::startup;
use crate::infrastructure::system::data_plane::{DataPlaneHealthMonitor, XdpBringup};
use crate::infrastructure::system::{ShutdownHandle, ShutdownMode, System};
use crate::interface::error::Error;
use crate::interface::reporting::report_snapshot::ReportSnapshotRepo;
use crate::interface::reporting::stats::StatsRepo;
use crate::interface::system::audit::AuditRepo;
use crate::interface::system::health_query::HealthQuery;
use crate::interface::system::http_runtime::{ForceHttpsFlag, ReadyFlag, SetupCompleteFlag};

pub async fn start_data_plane(system: &mut System) -> Result<(), Error> {
    let runtime = system.runtime_mut()?;
    let attached = Arc::new(AtomicBool::new(false));
    let services = runtime.data_plane.ebpf_services.clone();
    let mut monitor = DataPlaneHealthMonitor::new(
        attached.clone(),
        services.xsk_manager.clone(),
        runtime.foundation.ebpf_health.clone(),
        runtime.foundation.readiness.clone(),
        runtime.foundation.database.clone() as Arc<dyn AuditRepo>,
        runtime.response.alert_notifier.clone(),
    );

    let bringup = match runtime.data_plane.xdp.take() {
        Some(mut programs) => {
            if startup::data_plane::aya_log_init(&mut programs.ingress, &mut programs.egress).is_err() {
                log!(SystemLog::EbpfBringupFailed);
            }
            startup::data_plane::set_memory_limit()?;
            let cfg = runtime.foundation.app_config.load();
            let mut bringup = XdpBringup {
                programs,
                services,
                packet_sink: runtime.detection.inference_runtime.ml_engine.packet_sink(),
                runtime_state: runtime.foundation.runtime_state.clone(),
                attached,
                ingress_ifname: cfg.ebpf.ingress_ifname.clone(),
                egress_ifname: cfg.ebpf.egress_ifname.clone(),
            };
            drop(cfg);
            let forwarding = bringup.attach();
            if forwarding {
                bringup.start_forwarding().await;
            }
            Some((bringup, forwarding))
        }
        None => None,
    };

    monitor.evaluate();
    if let Some((bringup, forwarding)) = bringup {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let handle = tokio::spawn(bringup.hold(forwarding, shutdown_rx));
        system.lifecycle.graceful("xdp_bringup", shutdown_tx, handle);
    }
    system.lifecycle.spawn("data_plane_health", monitor.run());
    Ok(())
}

pub async fn start_inference(system: &System) -> Result<(), Error> {
    let runtime = system.runtime()?;
    runtime.detection.inference_runtime.run().await?;
    runtime.foundation.readiness.ml_model_loaded.store(
        runtime.detection.inference_runtime.ml_inference.is_active(),
        Ordering::SeqCst,
    );
    Ok(())
}

pub async fn start_response(system: &mut System) -> Result<(), Error> {
    let rate_limit_owner_runner;
    let soar_engine;
    let threat_tx;
    let readiness;
    let ttl_scheduler;
    let alert_delivery_worker;
    {
        let runtime = system.runtime_mut()?;
        runtime.response.soar_engine.recover_active_blocks().await?;
        rate_limit_owner_runner = runtime.response.rate_limit_owner_runner.take();
        soar_engine = runtime.response.soar_engine.clone();
        threat_tx = runtime.foundation.channels.threat_tx.clone();
        readiness = runtime.foundation.readiness.clone();
        ttl_scheduler = runtime.response.ttl_scheduler.take();
        alert_delivery_worker = runtime.response.alert_delivery_worker.take();
    }

    if let Some(worker) = alert_delivery_worker {
        system.lifecycle.spawn("alert_delivery_worker", worker.run());
    }

    if let Some(runner) = rate_limit_owner_runner {
        system.lifecycle.spawn("rate_limit_owner_runner", async move {
            runner.run().await;
        });
    }
    system.lifecycle.spawn_restartable("soar_threat_consumer", move || {
        let soar_engine = Arc::clone(&soar_engine);
        let mut threat_rx = threat_tx.subscribe();
        async move {
            log!(SoarLog::EngineStarted);
            let semaphore = Arc::new(Semaphore::new(soar_engine.handle_concurrency()));
            loop {
                match threat_rx.recv().await {
                    Ok(event) => {
                        let permit = match Arc::clone(&semaphore).acquire_owned().await {
                            Ok(permit) => permit,
                            Err(_) => break,
                        };
                        let engine = Arc::clone(&soar_engine);
                        tokio::spawn(async move {
                            if let Err(e) = engine.handle_threat_event(&event).await {
                                log!(SoarLog::ThreatEventHandlingFailed(e.to_string()));
                            }
                            drop(permit);
                        });
                    }
                    Err(RecvError::Lagged(n)) => {
                        log!(SoarLog::ReceiverLagged(n));
                    }
                    Err(RecvError::Closed) => {
                        log!(SoarLog::ChannelClosed);
                        break;
                    }
                }
            }
        }
    });
    readiness.soar_engine_running.store(true, Ordering::SeqCst);

    if let Some(ttl) = ttl_scheduler {
        let ttl = Arc::new(ttl);
        system.lifecycle.spawn_restartable("ttl_scheduler", move || {
            let ttl = Arc::clone(&ttl);
            async move {
                log!(SoarLog::TtlSchedulerStarted);
                let mut interval = interval(Duration::from_secs(60));
                interval.tick().await;
                loop {
                    interval.tick().await;
                    if let Err(e) = ttl.sweep().await {
                        log!(SoarLog::TtlSweepFailed(e.to_string()));
                    }
                }
            }
        });
    }

    Ok(())
}

pub fn start_detection_graph(system: &mut System) -> Result<Sender<DetectionEvent>, Error> {
    let (
        app_config,
        threat_tx,
        audit_tx,
        geoip,
        fusion_metrics,
        ml_alert,
        ml_inference,
        model_runtime_loader,
        model_artifact_resolver,
        inference_features,
        attack_types,
        model_status,
    ) = {
        let runtime = system.runtime()?;
        (
            runtime.foundation.app_config.clone(),
            runtime.foundation.channels.threat_tx.clone(),
            runtime.foundation.channels.audit_tx.clone(),
            runtime.response.geoip.clone(),
            runtime.detection.inference_runtime.fusion_metrics.clone(),
            runtime.detection.inference_runtime.ml_alert.clone(),
            runtime.detection.inference_runtime.ml_inference.clone(),
            runtime.detection.inference_runtime.model_runtime_loader.clone(),
            runtime.detection.inference_runtime.model_artifact_resolver.clone(),
            runtime
                .detection
                .inference_runtime
                .ml_inference
                .active_config()
                .map_or(0, |config| config.num_ae_features()),
            runtime.detection.inference_runtime.ml_inference.attack_type_count(),
            runtime.detection.inference_runtime.ml_inference.model_source_status(),
        )
    };
    let (flow_observation_tx, _) = broadcast::channel::<FlowObservation>(1024);

    let (detection_tx, detection_rx) = mpsc::channel::<DetectionEvent>(1024);
    let orchestrator =
        DetectionOrchestrator::new(&app_config, detection_rx, threat_tx, audit_tx, geoip, fusion_metrics);
    system.lifecycle.spawn("detection_orchestrator", async move {
        orchestrator.run().await;
    });

    let correlation_config = app_config.clone();
    let correlation_flow_tx = flow_observation_tx.clone();
    let correlation_detection_tx = detection_tx.clone();
    system.lifecycle.spawn_restartable("correlation_engine", move || {
        CorrelationEngine::new(
            &correlation_config,
            correlation_flow_tx.subscribe(),
            correlation_detection_tx.clone(),
        )
        .run()
    });

    if let Some(connection_rx) = system.runtime_mut()?.detection.connection_rx.take() {
        let beaconing_detector = BeaconingDetector::new(&app_config, connection_rx, detection_tx.clone());
        system.lifecycle.spawn("beaconing_detector", async move {
            beaconing_detector.run().await;
        });
    }

    let suricata_detection_tx = detection_tx.clone();

    let flow_ml_alert = ml_alert.clone();
    system
        .lifecycle
        .spawn_restartable("ml_flow_observation_bridge", move || {
            bridge_ml_to_flow_observation(flow_ml_alert.subscribe_to_alerts(), flow_observation_tx.clone())
        });
    system.lifecycle.spawn_restartable("ml_detection_bridge", move || {
        bridge_ml_to_detection(ml_alert.subscribe_to_alerts(), detection_tx.clone())
    });

    let staging_root = PathBuf::from(MODELS_DIR).join(STAGING_SUBDIR);
    match staging_cleanup::clean_staging_orphans(&staging_root, Duration::from_secs(3600)) {
        Ok(0) => {}
        Ok(n) => log!(MLLog::StagingOrphansCleaned(n as u64)),
        Err(e) => log!(MLLog::StagingOrphansSweepFailed(e.to_string())),
    }

    match serde_json::to_string(&model_status) {
        Ok(s) => log!(MLLog::ModelStatusSummary(s)),
        Err(e) => log!(MLLog::ModelStatusSummary(format!("<unserializable status: {e}>"))),
    }
    log!(MLLog::ConfigLoaded(inference_features, attack_types,));

    let model_watcher = Arc::new(ModelWatcher::new(
        ml_inference,
        app_config,
        model_runtime_loader,
        model_artifact_resolver,
        Arc::new(NotifyModelChangeSource::new(PathBuf::from(MODELS_DIR))),
        Arc::new(FsModelConfigLoader),
    ));
    system.lifecycle.spawn_restartable_finite("model_watcher", move || {
        let model_watcher = Arc::clone(&model_watcher);
        async move {
            match model_watcher.run().await {
                Ok(ModelWatcherExit::ModelsDirMissing) => TaskExit::Completed,
                Ok(ModelWatcherExit::ChangeSourceClosed) => TaskExit::Unexpected,
                Err(e) => {
                    log!(MLLog::InferenceFailed(
                        "ModelWatcher".to_string(),
                        format!("watcher failed to start: {e}"),
                    ));
                    TaskExit::Unexpected
                }
            }
        }
    });

    Ok(suricata_detection_tx)
}

pub async fn start_observability(system: &mut System) -> Result<(), Error> {
    let health;
    let database;
    let audit_tx;
    let drift_detector;
    let drift_tx;
    let report_scheduler;
    let geoip;
    let monitoring_interval_secs;
    {
        let runtime = system.runtime_mut()?;
        monitoring_interval_secs = runtime.foundation.app_config.load().health.monitoring_interval_secs;
        health = runtime.observability.health.clone();
        database = runtime.foundation.database.clone();
        audit_tx = runtime.foundation.channels.audit_tx.clone();
        drift_detector = runtime.detection.drift_detector.clone();
        drift_tx = runtime.foundation.channels.drift_tx.clone();
        report_scheduler = runtime.reporting.report_scheduler.take();
        geoip = runtime.response.geoip.clone();
    }

    let (health_shutdown, health_handle) = health.clone().run(Duration::from_secs(monitoring_interval_secs)).await;
    system
        .lifecycle
        .graceful("system_health", health_shutdown, health_handle);

    let audit_logger = Arc::new(AuditLogger::new(database.clone() as Arc<dyn AuditRepo>));
    let audit_events_logger = audit_logger.clone();
    system
        .lifecycle
        .spawn_restartable("audit_logger_audit_events", move || {
            audit_events_logger.clone().run_audit_events(audit_tx.subscribe())
        });
    let drift_events_tx = drift_tx.clone();
    system
        .lifecycle
        .spawn_restartable("audit_logger_drift_events", move || {
            audit_logger.clone().run_drift_events(drift_events_tx.subscribe())
        });

    let health_query: Arc<dyn HealthQuery> = health;
    let stats_aggregator = Arc::new(StatsAggregator::new(
        database.clone() as Arc<dyn StatsRepo>,
        database as Arc<dyn ReportSnapshotRepo>,
        health_query,
        geoip,
    ));
    system.lifecycle.spawn_restartable("stats_aggregator", move || {
        let stats_aggregator = Arc::clone(&stats_aggregator);
        async move {
            log!(ReportingLog::StatsAggregatorStarted);
            if let Err(e) = stats_aggregator.aggregate().await {
                log!(ReportingLog::InitialStatsAggregationFailed(e.to_string()));
            }
            let mut interval = interval(Duration::from_secs(3600));
            interval.tick().await;
            loop {
                interval.tick().await;
                if let Err(e) = stats_aggregator.aggregate().await {
                    log!(ReportingLog::StatsAggregationFailed(e.to_string()));
                }
            }
        }
    });

    if let Some(runner) = system.runtime_mut()?.detection.drift_detector_runner.take() {
        system.lifecycle.spawn("drift_detector_runner", async move {
            runner.run().await;
        });
    }
    system.lifecycle.spawn_restartable("drift_monitor", move || {
        run_drift_monitor(drift_detector.clone(), drift_tx.clone())
    });

    if let Some(report) = report_scheduler {
        let report = Arc::new(report);
        system.lifecycle.spawn_restartable("report_scheduler", move || {
            let report = Arc::clone(&report);
            async move {
                log!(ReportingLog::WeeklyReportSchedulerStarted);
                let mut interval = interval(Duration::from_secs(3600));
                interval.tick().await;
                loop {
                    interval.tick().await;
                    report.send_if_due().await;
                }
            }
        });
    }
    Ok(())
}

pub async fn start_http(system: &mut System) -> Result<mpsc::Receiver<ShutdownMode>, Error> {
    let force_https = ForceHttpsFlag(Arc::new(AtomicBool::new(
        system.runtime()?.foundation.app_config.load().http_server.force_https,
    )));

    let (shutdown_tx, shutdown_rx) = mpsc::channel::<ShutdownMode>(1);
    let shutdown_handle = Arc::new(ShutdownHandle::new(shutdown_tx));
    system.shutdown_handle = Some(shutdown_handle.clone());

    let ready_flag = ReadyFlag(Arc::new(AtomicBool::new(false)));
    let ready_flag_for_set = ready_flag.0.clone();
    let logger = system.runtime()?.foundation.logger.clone();
    let log_buffer = system.runtime()?.foundation.log_buffer.clone();
    let params = HttpServerParams {
        runtime: system.runtime()?,
        logger,
        log_buffer,
        setup_complete: SetupCompleteFlag::new(true),
        ready: ready_flag,
        force_https,
        shutdown_handle: shutdown_handle.clone(),
    };

    let server = http_server::bind(params)?;
    let ready_for_http = ready_flag_for_set.clone();
    system.lifecycle.track(
        "http_server",
        actix::spawn(async move {
            if let Err(e) = server.await {
                ready_for_http.store(false, Ordering::SeqCst);
                log!(SystemError::HttpServerError(e));
            }
        }),
    );

    ready_flag_for_set.store(true, Ordering::SeqCst);
    if let Err(err) = sd_notify::notify(&[NotifyState::Ready]) {
        log!(SystemLog::SystemdNotifyFailed("Ready", err.to_string()));
    }
    log!(SystemLog::FullInitComplete);

    Ok(shutdown_rx)
}

pub fn start_external(system: &mut System, suricata_detection_tx: Sender<DetectionEvent>) {
    let (suricata_manager, app_config, task_health) = match system.runtime() {
        Ok(runtime) => (
            runtime.observability.suricata_manager.clone(),
            runtime.foundation.app_config.clone(),
            runtime.observability.health.task_health(),
        ),
        Err(err) => {
            log!(SystemError::UnexpectedError(err));
            return;
        }
    };
    if let Some(notify_interval) = sd_notify::watchdog_enabled()
        .map(|watchdog_timeout| watchdog_timeout / 2)
        .filter(|notify_interval| !notify_interval.is_zero())
    {
        system.lifecycle.spawn("systemd_watchdog", async move {
            let mut tick = interval(notify_interval);
            loop {
                tick.tick().await;
                if let Some(task) = task_health.critical_failure() {
                    log!(SystemLog::WatchdogWithheld(task));
                    continue;
                }
                if let Err(err) = sd_notify::notify(&[NotifyState::Watchdog]) {
                    log!(SystemLog::SystemdNotifyFailed("Watchdog", err.to_string()));
                }
            }
        });
    }

    let (suricata_shutdown, suricata_handle) = suricata_manager.run();
    system
        .lifecycle
        .graceful("suricata_manager", suricata_shutdown, suricata_handle);
    if let Some(handle) = SuricataMonitor::new(app_config, suricata_detection_tx).start() {
        system.lifecycle.track("suricata_monitor", handle);
    }
}
