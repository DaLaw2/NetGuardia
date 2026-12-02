use std::mem;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use aya::Ebpf;
use aya::programs::xdp::XdpLinkId;
use macros::log;
use tokio::sync::oneshot::{self, error::TryRecvError};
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
const RECOVERY_HOLD: Duration = Duration::from_secs(30);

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
    pub fn attach(&mut self) -> bool {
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
        true
    }

    pub async fn start_forwarding(&self) {
        if let Err(e) = self.services.clone().run(self.packet_sink.clone()).await {
            log!(EbpfLog::XskSetupFailed(e.to_string()));
        }
        self.attached.store(true, Ordering::Release);
    }

    pub async fn hold(mut self, forwarding: bool, mut shutdown: oneshot::Receiver<()>) {
        let mut backoff = Backoff::new(ATTACH_RETRY_INITIAL, ATTACH_RETRY_MAX);
        let mut attached = forwarding;
        while !attached {
            let delay = backoff.next_delay();
            log!(SystemLog::XdpAttachRetryScheduled(delay.as_secs()));
            tokio::select! {
                _ = &mut shutdown => return,
                _ = sleep(delay) => {}
            }
            attached = self.attach();
        }
        if !forwarding {
            if !matches!(shutdown.try_recv(), Err(TryRecvError::Empty)) {
                return;
            }
            self.start_forwarding().await;
        }
        shutdown.await.ok();
        self.services.clone().terminate();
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
    gate: HealthGate,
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
            gate: HealthGate::new(),
        }
    }

    pub fn evaluate(&mut self) {
        let attached = self.attached.load(Ordering::Acquire);
        let (ingress, egress) = self.xsk_manager.coverage();
        let next = EbpfHealth::derive(attached, ingress, egress);
        self.readiness.ebpf_attached.store(attached, Ordering::SeqCst);
        let Some(kind_changed) = self.gate.observe(next, Instant::now()) else {
            return;
        };
        let published = self.gate.published.clone();
        self.health.store(Arc::new(published.clone()));
        match &published {
            EbpfHealth::Healthy => log!(SystemLog::DataPlaneRecovered),
            EbpfHealth::Degraded { .. } => log!(SystemLog::DataPlaneDegraded(published.public_message())),
            EbpfHealth::Unavailable => log!(SystemLog::DataPlaneUnavailable),
        }
        if kind_changed {
            self.report(&published);
        }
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

struct HealthGate {
    published: EbpfHealth,
    healthy_since: Option<Instant>,
}

impl HealthGate {
    fn new() -> Self {
        Self {
            published: EbpfHealth::Healthy,
            healthy_since: None,
        }
    }

    fn observe(&mut self, next: EbpfHealth, now: Instant) -> Option<bool> {
        if next == EbpfHealth::Healthy {
            if self.published == EbpfHealth::Healthy {
                return None;
            }
            let since = *self.healthy_since.get_or_insert(now);
            if now.duration_since(since) < RECOVERY_HOLD {
                return None;
            }
            self.healthy_since = None;
            self.published = EbpfHealth::Healthy;
            return Some(true);
        }
        self.healthy_since = None;
        if next == self.published {
            return None;
        }
        let kind_changed = mem::discriminant(&next) != mem::discriminant(&self.published);
        self.published = next;
        Some(kind_changed)
    }
}

fn transition_notice(health: &EbpfHealth) -> String {
    match health {
        EbpfHealth::Healthy => {
            "NetGuardia data plane recovered: XDP attached on both interfaces and every AF_XDP queue bound.".to_string()
        }
        EbpfHealth::Degraded { ingress, egress } => format!(
            "NetGuardia data plane degraded: {}, {}. XDP filtering is active on all traffic; traffic on unbound \
             queues is forwarded by the kernel without userspace inspection (ML/Suricata).",
            ingress.describe("ingress"),
            egress.describe("egress")
        ),
        EbpfHealth::Unavailable => {
            "NetGuardia data plane unavailable: XDP is not attached, traffic passes through the kernel unfiltered."
                .to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::common::system::health::QueueCoverage;

    fn degraded(bound_mask: u64) -> EbpfHealth {
        let full = QueueCoverage {
            bound_mask: 0b11,
            total: 2,
        };
        EbpfHealth::Degraded {
            ingress: QueueCoverage { bound_mask, total: 2 },
            egress: full,
        }
    }

    #[test]
    fn recovery_is_reported_only_after_staying_healthy_and_count_changes_do_not_notify() {
        let start = Instant::now();
        let mut gate = HealthGate::new();

        assert_eq!(gate.observe(degraded(0b01), start), Some(true));
        assert_eq!(gate.observe(degraded(0b00), start), Some(false));

        assert_eq!(gate.observe(EbpfHealth::Healthy, start + Duration::from_secs(1)), None);
        assert_eq!(gate.observe(degraded(0b00), start + Duration::from_secs(2)), None);
        assert_eq!(gate.observe(EbpfHealth::Healthy, start + Duration::from_secs(3)), None);
        assert_eq!(gate.observe(EbpfHealth::Healthy, start + Duration::from_secs(32)), None);
        assert_eq!(gate.published, degraded(0b00));

        assert_eq!(
            gate.observe(EbpfHealth::Healthy, start + Duration::from_secs(33)),
            Some(true)
        );
        assert_eq!(gate.published, EbpfHealth::Healthy);
    }
}
