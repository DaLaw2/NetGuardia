use std::array;
use std::sync::Arc;
use std::time::{Duration, Instant};

use macros::log;
use tokio::sync::{mpsc, oneshot};

use crate::common::log::data_plane::DataPlaneLog;
use crate::domain::common::system::rate_limit_settings::RateLimitSettings;
use crate::domain::data_plane::error::EbpfError;
use crate::interface::data_plane::enforcement::RateLimitWritePort;
use crate::interface::data_plane::rate_limit_api::RateLimitPort;
use crate::interface::error::Error;

const PACKET_RATE_KEY: &str = "packet_rate";
const SYN_RATE_KEY: &str = "syn_rate";
const UDP_RATE_KEY: &str = "udp_rate";
const DNS_RATE_KEY: &str = "dns_rate";
const WINDOW_NS_KEY: &str = "window_ns";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Limits {
    rates: [u64; 4],
    window_ns: u64,
}

impl Limits {
    fn scaled(self, factor: f64) -> Self {
        Self {
            rates: array::from_fn(|i| ((self.rates[i] as f64 * factor) as u64).max(1)),
            window_ns: self.window_ns,
        }
    }

    fn with_settings(mut self, settings: &RateLimitSettings) -> Self {
        let rates = [
            settings.packet_rate,
            settings.syn_rate,
            settings.udp_rate,
            settings.dns_rate,
        ];
        for (slot, value) in self.rates.iter_mut().zip(rates) {
            if let Some(value) = value {
                *slot = value;
            }
        }
        if let Some(window_ns) = settings.window_ns {
            self.window_ns = window_ns;
        }
        self
    }
}

/// A temporary SOAR reduction applied on top of the operator's baseline rates.
struct Adjustment {
    factor: f64,
    baseline: [u64; 4],
    expires: Instant,
}

enum RateLimitCmd {
    Adjust {
        factor: f64,
        ttl_secs: u64,
        source_ip: String,
        attack_type: String,
        reply: oneshot::Sender<Result<String, Error>>,
    },
    RestoreIfExpired {
        reply: oneshot::Sender<Result<RestoreOutcome, Error>>,
    },
    Update {
        settings: RateLimitSettings,
        reply: oneshot::Sender<Result<(), Error>>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOutcome {
    Restored,
    NotExpired,
    NoActiveAdjustment,
}

/// Sends rate-limit changes to the single task that writes the eBPF rate-limit map, so operator
/// updates and SOAR adjustments are applied against one shared baseline.
#[derive(Clone)]
pub struct RateLimitOwnerHandle {
    tx: mpsc::Sender<RateLimitCmd>,
}

pub struct RateLimitOwnerRunner {
    rate_limit: Arc<dyn RateLimitPort>,
    repo: Arc<dyn RateLimitWritePort>,
    rx: mpsc::Receiver<RateLimitCmd>,
    adjustment: Option<Adjustment>,
}

impl RateLimitOwnerHandle {
    pub fn new(
        rate_limit: Arc<dyn RateLimitPort>,
        repo: Arc<dyn RateLimitWritePort>,
        channel_capacity: usize,
    ) -> (Self, RateLimitOwnerRunner) {
        let (tx, rx) = mpsc::channel::<RateLimitCmd>(channel_capacity.max(1));
        let runner = RateLimitOwnerRunner {
            rate_limit,
            repo,
            rx,
            adjustment: None,
        };
        (Self { tx }, runner)
    }

    pub async fn adjust(
        &self,
        factor: f64,
        ttl_secs: u64,
        source_ip: String,
        attack_type: String,
    ) -> Result<String, Error> {
        let (reply, reply_rx) = oneshot::channel();
        self.send(RateLimitCmd::Adjust {
            factor,
            ttl_secs,
            source_ip,
            attack_type,
            reply,
        })
        .await?;
        reply_rx.await.map_err(|_| EbpfError::RateLimitOwnerUnavailable)?
    }

    pub async fn restore_if_expired(&self) -> Result<RestoreOutcome, Error> {
        let (reply, reply_rx) = oneshot::channel();
        self.send(RateLimitCmd::RestoreIfExpired { reply }).await?;
        reply_rx.await.map_err(|_| EbpfError::RateLimitOwnerUnavailable)?
    }

    pub async fn update(&self, settings: RateLimitSettings) -> Result<(), Error> {
        let (reply, reply_rx) = oneshot::channel();
        self.send(RateLimitCmd::Update { settings, reply }).await?;
        reply_rx.await.map_err(|_| EbpfError::RateLimitOwnerUnavailable)?
    }

    async fn send(&self, cmd: RateLimitCmd) -> Result<(), Error> {
        self.tx
            .send(cmd)
            .await
            .map_err(|_| EbpfError::RateLimitOwnerUnavailable)?;
        Ok(())
    }
}

impl RateLimitOwnerRunner {
    /// Applies the persisted operator settings; runs before the owner task starts.
    pub async fn restore(&self) {
        let configs = match self.repo.load_rate_limit_config().await {
            Ok(configs) => configs,
            Err(_) => return,
        };
        for (key, value) in &configs {
            if let Err(e) = write_key(self.rate_limit.as_ref(), key, *value) {
                log!(DataPlaneLog::RateLimitRestoreFailed(key.clone(), e.to_string()));
            }
        }
        if !configs.is_empty() {
            log!(DataPlaneLog::RateLimitsRestored(configs.len()));
        }
    }

    pub async fn run(mut self) {
        while let Some(cmd) = self.rx.recv().await {
            match cmd {
                RateLimitCmd::Adjust {
                    factor,
                    ttl_secs,
                    source_ip,
                    attack_type,
                    reply,
                } => {
                    let _ = reply.send(self.adjust(factor, ttl_secs, &source_ip, attack_type));
                }
                RateLimitCmd::RestoreIfExpired { reply } => {
                    let _ = reply.send(self.restore_if_expired());
                }
                RateLimitCmd::Update { settings, reply } => {
                    let _ = reply.send(self.update(&settings).await);
                }
            }
        }
    }

    fn adjust(&mut self, factor: f64, ttl_secs: u64, source_ip: &str, attack_type: String) -> Result<String, Error> {
        let expires = Instant::now()
            .checked_add(Duration::from_secs(ttl_secs))
            .ok_or(EbpfError::RateLimitTtlTooLarge(ttl_secs))?;

        if let Some(adjustment) = self.adjustment.as_mut() {
            adjustment.expires = expires;
            log!(DataPlaneLog::RateLimitAdjusted(
                format!("{factor}"),
                ttl_secs,
                source_ip.to_string(),
                attack_type,
                "TTL extended (rates already reduced)".to_string(),
            ));
            return Ok(format!(
                "Rate limit TTL extended by {ttl_secs}s (triggered by {source_ip})"
            ));
        }

        let live = read_limits(self.rate_limit.as_ref())?;
        let reduced = live.scaled(factor);
        write_limits(self.rate_limit.as_ref(), &live, &reduced)?;
        self.adjustment = Some(Adjustment {
            factor,
            baseline: live.rates,
            expires,
        });
        log!(DataPlaneLog::RateLimitAdjusted(
            format!("{factor}"),
            ttl_secs,
            source_ip.to_string(),
            attack_type,
            format_change(&live.rates, &reduced.rates),
        ));
        Ok(format!(
            "Rate limits reduced by factor {factor} for {ttl_secs}s (triggered by {source_ip})"
        ))
    }

    fn restore_if_expired(&mut self) -> Result<RestoreOutcome, Error> {
        let Some(adjustment) = self.adjustment.as_ref() else {
            return Ok(RestoreOutcome::NoActiveAdjustment);
        };
        if Instant::now() < adjustment.expires {
            return Ok(RestoreOutcome::NotExpired);
        }

        let live = read_limits(self.rate_limit.as_ref())?;
        let baseline = Limits {
            rates: adjustment.baseline,
            window_ns: live.window_ns,
        };
        if let Err(e) = write_limits(self.rate_limit.as_ref(), &live, &baseline) {
            log!(DataPlaneLog::RateLimitAdjustmentRestoreFailed(e.to_string()));
            return Err(e);
        }
        self.adjustment = None;
        log!(DataPlaneLog::RateLimitAdjustmentRestored);
        Ok(RestoreOutcome::Restored)
    }

    async fn update(&mut self, settings: &RateLimitSettings) -> Result<(), Error> {
        let persist = validated_settings(settings)?;
        let live = read_limits(self.rate_limit.as_ref())?;
        let baseline = match self.adjustment.as_ref() {
            Some(adjustment) => Limits {
                rates: adjustment.baseline,
                window_ns: live.window_ns,
            },
            None => live,
        };
        let new_baseline = baseline.with_settings(settings);
        let target = match self.adjustment.as_ref() {
            Some(adjustment) => new_baseline.scaled(adjustment.factor),
            None => new_baseline,
        };

        write_limits(self.rate_limit.as_ref(), &live, &target)?;
        if let Err(e) = self.repo.set_rate_limits(&persist).await {
            rollback_limits(self.rate_limit.as_ref(), &live);
            return Err(e);
        }
        if let Some(adjustment) = self.adjustment.as_mut() {
            adjustment.baseline = new_baseline.rates;
        }
        Ok(())
    }
}

fn validated_settings(settings: &RateLimitSettings) -> Result<Vec<(String, u64)>, Error> {
    let fields = [
        (PACKET_RATE_KEY, settings.packet_rate),
        (SYN_RATE_KEY, settings.syn_rate),
        (UDP_RATE_KEY, settings.udp_rate),
        (DNS_RATE_KEY, settings.dns_rate),
        (WINDOW_NS_KEY, settings.window_ns),
    ];
    let mut values = Vec::new();
    for (key, value) in fields {
        if let Some(value) = value {
            if value == 0 {
                Err(EbpfError::InvalidRateLimitValue(key.to_string(), value))?;
            }
            values.push((key.to_string(), value));
        }
    }
    Ok(values)
}

fn read_limits(rate_limit: &dyn RateLimitPort) -> Result<Limits, Error> {
    Ok(Limits {
        rates: [
            rate_limit.get_packet_rate()?,
            rate_limit.get_syn_rate()?,
            rate_limit.get_udp_rate()?,
            rate_limit.get_dns_rate()?,
        ],
        window_ns: rate_limit.get_window_ns()?,
    })
}

fn limit_fields(limits: &Limits) -> [(&'static str, u64); 5] {
    [
        (PACKET_RATE_KEY, limits.rates[0]),
        (SYN_RATE_KEY, limits.rates[1]),
        (UDP_RATE_KEY, limits.rates[2]),
        (DNS_RATE_KEY, limits.rates[3]),
        (WINDOW_NS_KEY, limits.window_ns),
    ]
}

/// Moves the map from `current` to `target`; when a write fails, the map is moved back to `current`.
fn write_limits(rate_limit: &dyn RateLimitPort, current: &Limits, target: &Limits) -> Result<(), Error> {
    for ((key, old), (_, new)) in limit_fields(current).into_iter().zip(limit_fields(target)) {
        if old == new {
            continue;
        }
        if let Err(e) = write_key(rate_limit, key, new) {
            rollback_limits(rate_limit, current);
            return Err(e);
        }
    }
    Ok(())
}

fn rollback_limits(rate_limit: &dyn RateLimitPort, target: &Limits) {
    for (key, value) in limit_fields(target) {
        if let Err(e) = write_key(rate_limit, key, value) {
            log!(DataPlaneLog::RateLimitRollbackFailed(key.to_string(), e.to_string()));
        }
    }
}

fn write_key(rate_limit: &dyn RateLimitPort, key: &str, value: u64) -> Result<(), Error> {
    match key {
        PACKET_RATE_KEY => rate_limit.set_packet_rate(value),
        SYN_RATE_KEY => rate_limit.set_syn_rate(value),
        UDP_RATE_KEY => rate_limit.set_udp_rate(value),
        DNS_RATE_KEY => rate_limit.set_dns_rate(value),
        WINDOW_NS_KEY => rate_limit.set_window_ns(value),
        _ => Ok(()),
    }
}

fn format_change(before: &[u64; 4], after: &[u64; 4]) -> String {
    format!(
        "packet {}→{}, syn {}→{}, udp {}→{}, dns {}→{}",
        before[0], after[0], before[1], after[1], before[2], after[2], before[3], after[3],
    )
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::common::error::database::DatabaseError;

    struct FakeRateLimit {
        values: Mutex<[u64; 5]>,
        fail_get: Option<&'static str>,
        fail_set: Option<&'static str>,
    }

    impl FakeRateLimit {
        fn new(values: [u64; 5]) -> Self {
            Self {
                values: Mutex::new(values),
                fail_get: None,
                fail_set: None,
            }
        }

        fn with_fail_get(mut self, key: &'static str) -> Self {
            self.fail_get = Some(key);
            self
        }

        fn with_fail_set(mut self, key: &'static str) -> Self {
            self.fail_set = Some(key);
            self
        }

        fn get_key(&self, key: &'static str, index: usize) -> Result<u64, Error> {
            if self.fail_get == Some(key) {
                Err(EbpfError::MapOperationError(format!("forced get failure: {key}")))?;
            }
            Ok(self.values.lock().expect("test lock")[index])
        }

        fn set_key(&self, key: &'static str, index: usize, value: u64) -> Result<(), Error> {
            if self.fail_set == Some(key) {
                Err(EbpfError::MapOperationError(format!("forced set failure: {key}")))?;
            }
            self.values.lock().expect("test lock")[index] = value;
            Ok(())
        }

        fn snapshot(&self) -> [u64; 5] {
            *self.values.lock().expect("test lock")
        }
    }

    impl RateLimitPort for FakeRateLimit {
        fn set_packet_rate(&self, rate: u64) -> Result<(), Error> {
            self.set_key(PACKET_RATE_KEY, 0, rate)
        }

        fn set_syn_rate(&self, rate: u64) -> Result<(), Error> {
            self.set_key(SYN_RATE_KEY, 1, rate)
        }

        fn set_udp_rate(&self, rate: u64) -> Result<(), Error> {
            self.set_key(UDP_RATE_KEY, 2, rate)
        }

        fn set_dns_rate(&self, rate: u64) -> Result<(), Error> {
            self.set_key(DNS_RATE_KEY, 3, rate)
        }

        fn set_window_ns(&self, ns: u64) -> Result<(), Error> {
            self.set_key(WINDOW_NS_KEY, 4, ns)
        }

        fn get_packet_rate(&self) -> Result<u64, Error> {
            self.get_key(PACKET_RATE_KEY, 0)
        }

        fn get_syn_rate(&self) -> Result<u64, Error> {
            self.get_key(SYN_RATE_KEY, 1)
        }

        fn get_udp_rate(&self) -> Result<u64, Error> {
            self.get_key(UDP_RATE_KEY, 2)
        }

        fn get_dns_rate(&self) -> Result<u64, Error> {
            self.get_key(DNS_RATE_KEY, 3)
        }

        fn get_window_ns(&self) -> Result<u64, Error> {
            self.get_key(WINDOW_NS_KEY, 4)
        }
    }

    #[derive(Default)]
    struct FakeRepo {
        fail: bool,
        values: Mutex<Vec<(String, u64)>>,
    }

    #[async_trait]
    impl RateLimitWritePort for FakeRepo {
        async fn load_rate_limit_config(&self) -> Result<Vec<(String, u64)>, Error> {
            Ok(self.values.lock().expect("test lock").clone())
        }

        async fn set_rate_limits(&self, values: &[(String, u64)]) -> Result<(), Error> {
            if self.fail {
                Err(DatabaseError::QueryFailed("forced db failure"))?;
            }
            self.values.lock().expect("test lock").extend_from_slice(values);
            Ok(())
        }
    }

    fn settings(rates: [Option<u64>; 4]) -> RateLimitSettings {
        RateLimitSettings {
            packet_rate: rates[0],
            syn_rate: rates[1],
            udp_rate: rates[2],
            dns_rate: rates[3],
            window_ns: None,
        }
    }

    fn runner(rate_limit: Arc<FakeRateLimit>, repo: Arc<FakeRepo>) -> RateLimitOwnerRunner {
        RateLimitOwnerHandle::new(rate_limit, repo, 4).1
    }

    #[test]
    fn adjust_propagates_live_read_failure() {
        let rate_limit = Arc::new(FakeRateLimit::new([100, 80, 60, 40, 1]).with_fail_get(SYN_RATE_KEY));
        let mut runner = runner(rate_limit.clone(), Arc::default());

        let err = runner
            .adjust(0.5, 60, "10.0.0.8", "brute_force".to_string())
            .unwrap_err();

        assert!(err.to_string().contains("forced get failure"));
        assert_eq!(rate_limit.snapshot(), [100, 80, 60, 40, 1]);
        assert!(runner.adjustment.is_none());
    }

    #[test]
    fn adjust_rolls_back_partial_live_write_failure() {
        let rate_limit = Arc::new(FakeRateLimit::new([100, 80, 60, 40, 1]).with_fail_set(SYN_RATE_KEY));
        let mut runner = runner(rate_limit.clone(), Arc::default());

        let err = runner
            .adjust(0.5, 60, "10.0.0.8", "brute_force".to_string())
            .unwrap_err();

        assert!(err.to_string().contains("forced set failure"));
        assert_eq!(rate_limit.snapshot(), [100, 80, 60, 40, 1]);
    }

    #[test]
    fn adjust_rejects_ttl_too_large_to_schedule() {
        let rate_limit = Arc::new(FakeRateLimit::new([100, 80, 60, 40, 1]));
        let mut runner = runner(rate_limit.clone(), Arc::default());

        let err = runner
            .adjust(0.5, u64::MAX, "10.0.0.8", "brute_force".to_string())
            .expect_err("oversized ttl should fail");

        assert!(err.to_string().contains("too large to schedule safely"));
        assert_eq!(rate_limit.snapshot(), [100, 80, 60, 40, 1]);
    }

    #[tokio::test]
    async fn owner_restores_pre_adjustment_rates_after_expiry() {
        let rate_limit = Arc::new(FakeRateLimit::new([100, 80, 60, 40, 1]));
        let (owner, runner) = RateLimitOwnerHandle::new(rate_limit.clone(), Arc::new(FakeRepo::default()), 4);
        let runner_task = tokio::spawn(runner.run());

        owner
            .adjust(0.5, 0, "10.0.0.8".to_string(), "brute_force".to_string())
            .await
            .expect("adjust");
        assert_eq!(rate_limit.snapshot(), [50, 40, 30, 20, 1]);

        assert_eq!(
            owner.restore_if_expired().await.expect("restore"),
            RestoreOutcome::Restored
        );
        assert_eq!(rate_limit.snapshot(), [100, 80, 60, 40, 1]);

        drop(owner);
        runner_task.await.expect("runner exits after channel close");
    }

    #[tokio::test]
    async fn operator_update_during_adjustment_survives_restore() {
        let rate_limit = Arc::new(FakeRateLimit::new([100, 80, 60, 40, 1]));
        let repo = Arc::new(FakeRepo::default());
        let mut runner = runner(rate_limit.clone(), repo.clone());
        runner
            .adjust(0.5, 0, "10.0.0.8", "brute_force".to_string())
            .expect("adjust");

        runner
            .update(&settings([Some(1000), None, None, None]))
            .await
            .expect("operator update");
        assert_eq!(rate_limit.snapshot(), [500, 40, 30, 20, 1]);

        runner.restore_if_expired().expect("restore");
        assert_eq!(rate_limit.snapshot(), [1000, 80, 60, 40, 1]);
        assert_eq!(
            *repo.values.lock().expect("test lock"),
            vec![(PACKET_RATE_KEY.to_string(), 1000)]
        );
    }

    #[tokio::test]
    async fn update_rolls_back_live_values_when_later_live_write_fails() {
        let rate_limit = Arc::new(FakeRateLimit::new([10, 20, 30, 40, 50]).with_fail_set(UDP_RATE_KEY));
        let repo = Arc::new(FakeRepo::default());
        let mut runner = runner(rate_limit.clone(), repo.clone());

        let result = runner.update(&settings([Some(100), Some(200), Some(300), None])).await;

        assert!(result.is_err());
        assert_eq!(rate_limit.snapshot(), [10, 20, 30, 40, 50]);
        assert!(repo.values.lock().expect("test lock").is_empty());
    }

    #[tokio::test]
    async fn update_rolls_back_live_values_when_db_write_fails() {
        let rate_limit = Arc::new(FakeRateLimit::new([10, 20, 30, 40, 50]));
        let repo = Arc::new(FakeRepo {
            fail: true,
            values: Mutex::new(Vec::new()),
        });
        let mut runner = runner(rate_limit.clone(), repo);

        let result = runner.update(&settings([Some(100), Some(200), None, None])).await;

        assert!(result.is_err());
        assert_eq!(rate_limit.snapshot(), [10, 20, 30, 40, 50]);
    }

    #[tokio::test]
    async fn update_rejects_zero_values_before_live_write() {
        let rate_limit = Arc::new(FakeRateLimit::new([10, 20, 30, 40, 50]));
        let repo = Arc::new(FakeRepo::default());
        let mut runner = runner(rate_limit.clone(), repo.clone());

        let err = runner
            .update(&settings([Some(0), None, None, None]))
            .await
            .expect_err("zero value should fail");

        match err {
            Error::Ebpf(EbpfError::InvalidRateLimitValue { field, value }) => {
                assert_eq!(field, PACKET_RATE_KEY);
                assert_eq!(value, 0);
            }
            other => panic!("unexpected error: {other}"),
        }
        assert_eq!(rate_limit.snapshot(), [10, 20, 30, 40, 50]);
        assert!(repo.values.lock().expect("test lock").is_empty());
    }

    #[tokio::test]
    async fn restore_applies_persisted_settings() {
        let rate_limit = Arc::new(FakeRateLimit::new([10, 20, 30, 40, 50]));
        let repo = Arc::new(FakeRepo {
            fail: false,
            values: Mutex::new(vec![(SYN_RATE_KEY.to_string(), 7), (WINDOW_NS_KEY.to_string(), 9)]),
        });

        runner(rate_limit.clone(), repo).restore().await;

        assert_eq!(rate_limit.snapshot(), [10, 7, 30, 40, 9]);
    }
}
