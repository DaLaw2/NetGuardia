use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use aya::Ebpf;
use aya::programs::xdp::XdpLinkId;
use macros::log;
use tokio::sync::oneshot;
use tokio::time::{interval, sleep};

use crate::adapter::ebpf::EbpfServices;
use crate::adapter::ebpf::xsk_manager::XskManager;
use crate::common::log::audit::AuditLog;
use crate::common::log::notification::NotificationLog;
use crate::common::log::system::SystemLog;
use crate::domain::common::system::backoff::Backoff;
use crate::domain::common::system::health::EbpfHealth;
use crate::domain::data_plane::log::EbpfLog;
use crate::infrastructure::readiness::ReadinessState;
use crate::infrastructure::runtime_state::RuntimeState;
use crate::infrastructure::startup::XdpPrograms;
use crate::infrastructure::startup::data_plane::{attach_xdp, detach_xdp};
use crate::interface::data_plane::packet_sink::PacketSink;
use crate::interface::response::notification::AlertNotifier;
use crate::interface::system::audit::AuditRepo;

const ATTACH_RETRY_INITIAL: Duration = Duration::from_secs(5);
const ATTACH_RETRY_MAX: Duration = Duration::from_secs(300);
const HEALTH_POLL_INTERVAL: Duration = Duration::from_secs(1);

pub struct XdpBringup {
    pub programs: XdpPrograms,
    pub services: Arc<EbpfServices>,
    pub packet_sink: Arc<dyn PacketSink>,
    pub runtime_state: Arc<ArcSwap<RuntimeState>>,
    pub attached: Arc<AtomicBool>,
    pub ingress_ifname: String,
    pub egress_ifname: String,
}

impl XdpBringup {
    pub async fn try_attach(&mut self) -> bool {
        let ingress = attach_xdp(&mut self.programs.ingress, &self.ingress_ifname);
        let egress = attach_xdp(&mut self.programs.egress, &self.egress_ifname);
        let (ingress_mode, egress_mode) = match (ingress, egress) {
            (Ok((ingress_mode, _)), Ok((egress_mode, _))) => (ingress_mode, egress_mode),
            (Ok((_, link_id)), Err(_)) => {
                detach_or_log(&mut self.programs.ingress, &self.ingress_ifname, link_id);
                return false;
            }
            (Err(_), Ok((_, link_id))) => {
                detach_or_log(&mut self.programs.egress, &self.egress_ifname, link_id);
                return false;
            }
            (Err(_), Err(_)) => return false,
        };

        let mut next_state = (**self.runtime_state.load()).clone();
        next_state.xdp.ingress_mode = ingress_mode;
        next_state.xdp.egress_mode = egress_mode;
        self.runtime_state.store(Arc::new(next_state));

        if let Err(e) = self.services.clone().run(self.packet_sink.clone()).await {
            log!(EbpfLog::XskSetupFailed(e.to_string()));
        }
        self.attached.store(true, Ordering::Release);
        true
    }

    pub async fn hold(mut self, attached: bool, mut shutdown: oneshot::Receiver<()>) {
        let mut backoff = Backoff::new(ATTACH_RETRY_INITIAL, ATTACH_RETRY_MAX);
        let mut attached = attached;
        while !attached {
            let delay = backoff.next_delay();
            log!(SystemLog::XdpAttachRetryScheduled(delay.as_secs()));
            tokio::select! {
                _ = &mut shutdown => return,
                _ = sleep(delay) => {}
            }
            attached = self.try_attach().await;
        }
        shutdown.await.ok();
    }
}

fn detach_or_log(ebpf: &mut Ebpf, ifname: &str, link_id: XdpLinkId) {
    if let Err(e) = detach_xdp(ebpf, link_id) {
        log!(EbpfLog::XdpDetachFailed(ifname.to_string(), e.to_string()));
    }
}

pub struct DataPlaneHealthMonitor {
    attached: Arc<AtomicBool>,
    xsk_manager: Arc<XskManager>,
    health: Arc<ArcSwap<EbpfHealth>>,
    readiness: Arc<ReadinessState>,
    audit: Arc<dyn AuditRepo>,
    notifier: Option<Arc<dyn AlertNotifier>>,
    current: EbpfHealth,
}

impl DataPlaneHealthMonitor {
    pub fn new(
        attached: Arc<AtomicBool>,
        xsk_manager: Arc<XskManager>,
        health: Arc<ArcSwap<EbpfHealth>>,
        readiness: Arc<ReadinessState>,
        audit: Arc<dyn AuditRepo>,
        notifier: Option<Arc<dyn AlertNotifier>>,
    ) -> Self {
        Self {
            attached,
            xsk_manager,
            health,
            readiness,
            audit,
            notifier,
            current: EbpfHealth::Healthy,
        }
    }

    pub fn evaluate(&mut self) {
        let attached = self.attached.load(Ordering::Acquire);
        let (ingress, egress) = self.xsk_manager.coverage();
        let next = EbpfHealth::derive(attached, ingress, egress);
        self.readiness.ebpf_attached.store(attached, Ordering::SeqCst);
        if next == self.current {
            return;
        }
        self.health.store(Arc::new(next.clone()));
        match &next {
            EbpfHealth::Healthy => log!(SystemLog::DataPlaneRecovered),
            EbpfHealth::Degraded { .. } => log!(SystemLog::DataPlaneDegraded(next.public_message())),
            EbpfHealth::Unavailable => log!(SystemLog::DataPlaneUnavailable),
        }
        self.report(&next);
        self.current = next;
    }

    fn report(&self, health: &EbpfHealth) {
        let action = format!("data_plane_{}", health.public_status());
        let detail = serde_json::json!({
            "state": health.public_status(),
            "message": health.public_message(),
        })
        .to_string();
        let notice = transition_notice(health);
        let audit = self.audit.clone();
        let notifier = self.notifier.clone();
        tokio::spawn(async move {
            if let Err(e) = audit.insert_audit_log("system", &action, &detail).await {
                log!(AuditLog::AuditDbWriteFailed(
                    e.to_string(),
                    "system".to_string(),
                    action
                ));
            }
            if let Some(notifier) = notifier
                && let Err(e) = notifier.send_system_notice(&notice).await
            {
                log!(NotificationLog::SystemNoticeFailed(e.to_string()));
            }
        });
    }

    pub async fn run(mut self) {
        let mut tick = interval(HEALTH_POLL_INTERVAL);
        loop {
            tick.tick().await;
            self.evaluate();
        }
    }
}

fn transition_notice(health: &EbpfHealth) -> String {
    match health {
        EbpfHealth::Healthy => {
            "NetGuardia data plane recovered: XDP attached on both interfaces and every AF_XDP queue bound.".to_string()
        }
        EbpfHealth::Degraded { .. } => format!(
            "NetGuardia data plane degraded: {} Traffic on unbound queues passes through the kernel uninspected.",
            health.public_message()
        ),
        EbpfHealth::Unavailable => {
            "NetGuardia data plane unavailable: XDP is not attached, traffic passes through the kernel unfiltered."
                .to_string()
        }
    }
}
