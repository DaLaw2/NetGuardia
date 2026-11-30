use std::future::pending;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;

use chrono::{Duration as ChronoDuration, Utc};
use parking_lot::Mutex;

use super::*;
use crate::adapter::persistence::Database;
use crate::core::common::config_loader::{load_app_config, seed_config_defaults};
use crate::core::notification::alert_dispatcher::{AlertDeliveryDeps, AlertDispatcher};
use crate::domain::common::config::AppConfig;
use crate::domain::common::config::notification::SmtpConfig;
use crate::domain::common::event::{DetectionSource, ThreatDetectedEvent};
use crate::domain::data_plane::error::EbpfError;
use crate::domain::data_plane::ip_version::IpVersion;
use crate::domain::detection::attack_type::CanonicalAttackType;
use crate::domain::notification::alert::{AlertPayload, AlertRequest};
use crate::domain::response::condition::{ConditionType, PlaybookCondition};
use crate::domain::response::outcome::{FallbackOutcome, ThreatHandleOutcome};
use crate::domain::response::playbook::{ActionType, Playbook, PlaybookAction, PlaybookActionParams};
use crate::interface::reporting::email_sender::{EmailSender, EmailSenderFactory};
use crate::interface::response::alert_dispatch::AlertDispatchPort;
use crate::interface::response::notification::AlertNotifier;
use crate::interface::response::playbook_data::{ActionInput, CreatePlaybookInput};
use crate::interface::response::soar::PlaybookRepo;
use crate::interface::response::webhook_sender::WebhookSender;
use crate::interface::system::secret_store::SecretStorePort;

impl SoarEngine {
    fn evaluate_conditions(&self, pb: &Playbook, event: &ThreatDetectedEvent) -> bool {
        self.matcher.evaluate_conditions(pb, event)
    }

    fn find_matching_playbooks(&self, event: &ThreatDetectedEvent) -> Vec<Arc<Playbook>> {
        self.matcher
            .triggered_playbooks(event)
            .into_iter()
            .filter(|pb| self.evaluate_conditions(pb, event))
            .collect()
    }
}

struct NoopAlertDispatch;

impl AlertDispatchPort for NoopAlertDispatch {
    fn dispatch(&self, _request: AlertRequest) -> Result<(), Error> {
        Ok(())
    }
}

#[derive(Default)]
struct CountingAlertDispatch {
    dispatched: AtomicUsize,
}

impl AlertDispatchPort for CountingAlertDispatch {
    fn dispatch(&self, _request: AlertRequest) -> Result<(), Error> {
        self.dispatched.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

struct StalledNotifier {
    started: Notify,
}

#[async_trait::async_trait]
impl AlertNotifier for StalledNotifier {
    async fn send_alert(&self, _payload: &AlertPayload) -> Result<(), Error> {
        self.started.notify_one();
        pending::<()>().await;
        Ok(())
    }

    async fn send_test_message(&self) -> Result<(), Error> {
        Ok(())
    }
}

struct NoopEmailSenderFactory;

#[async_trait::async_trait]
impl EmailSenderFactory for NoopEmailSenderFactory {
    async fn build_smtp_sender(
        &self,
        _cfg: &SmtpConfig,
        _secrets: Option<&dyn SecretStorePort>,
    ) -> Result<Option<Box<dyn EmailSender>>, Error> {
        Ok(None)
    }
}

struct NoopWebhookSender;

#[async_trait::async_trait]
impl WebhookSender for NoopWebhookSender {
    async fn post_json(&self, _url: &str, _timeout_secs: u64, _payload: &serde_json::Value) -> Result<u16, Error> {
        Ok(200)
    }
}

fn notify_playbook(cooldown_secs: i64) -> Playbook {
    Playbook {
        cooldown_secs,
        actions: vec![PlaybookAction {
            action_order: 1,
            action_type: ActionType::SendTelegram,
            params: PlaybookActionParams::default(),
        }],
        ..make_playbook(Vec::new())
    }
}

struct MockAccessControl {
    blocked_ips: Mutex<Vec<String>>,
    unblocked_ips: Mutex<Vec<String>>,
    should_fail: AtomicBool,
}

impl MockAccessControl {
    fn new() -> Self {
        Self {
            blocked_ips: Mutex::new(Vec::new()),
            unblocked_ips: Mutex::new(Vec::new()),
            should_fail: AtomicBool::new(false),
        }
    }
}

impl AccessControlPort for MockAccessControl {
    fn block_ip(&self, ip: &str) -> Result<(), Error> {
        if self.should_fail.load(Ordering::SeqCst) {
            Err(EbpfError::UnknownError)?;
        }
        self.blocked_ips.lock().push(ip.to_string());
        Ok(())
    }

    fn unblock_ip(&self, ip: &str) -> Result<(), Error> {
        if self.should_fail.load(Ordering::SeqCst) {
            Err(EbpfError::UnknownError)?;
        }
        self.unblocked_ips.lock().push(ip.to_string());
        Ok(())
    }
}

async fn test_db() -> Arc<Database> {
    Arc::new(Database::new(":memory:").await.expect("Failed to create test database"))
}

async fn test_engine(ac: Arc<dyn AccessControlPort>) -> SoarEngine {
    test_engine_with_dispatch(ac, Arc::new(NoopAlertDispatch)).await
}

async fn test_engine_with_dispatch(
    ac: Arc<dyn AccessControlPort>,
    alert_dispatch: Arc<dyn AlertDispatchPort>,
) -> SoarEngine {
    let db = test_db().await;
    db.seed_default_playbooks().await.ok();
    db.set_config_value("enforce_mode", "enforce").await.ok();
    let cache = Arc::new(AtomicU8::new(2));
    seed_config_defaults(&*db).await.expect("seed config defaults");
    let cfg = load_app_config(&*db).await.expect("load config");
    let config = Arc::new(ArcSwap::from_pointee(cfg));
    SoarEngine::new(SoarEngineDeps {
        db: db as Arc<dyn SoarControlRepo>,
        config,
        access_control: ac,
        alert_dispatch,
        rate_limit: None,
        enforce_level_cache: cache,
    })
    .await
    .expect("Failed to create SOAR engine")
}

#[tokio::test]
async fn block_ip_calls_access_control_port() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock.clone()).await;

    let event = ThreatDetectedEvent {
        source_ip: "1.2.3.4".to_string(),
        dest_ip: "10.0.0.1".to_string(),
        attack_type: "threat_detected".to_string(),
        confidence: 0.95,
        flow_count: 1,
        packet_rate: 0.0,
        protocol: 6,
        geoip_country: None,
        is_repeat_offender: false,
        sources: vec![DetectionSource::ML],
        active_source_count: 1,
        fused_confidence: 0.95,
        diagnostics: Vec::new(),
    };

    let action = PlaybookAction {
        action_order: 1,
        action_type: ActionType::BlockIp,
        params: PlaybookActionParams {
            ttl_secs: Some(600),
            ..Default::default()
        },
    };

    let result = engine.execute_action(&action, &event, 1).await;
    assert!(result.is_ok(), "block_ip action should succeed");

    let blocked = mock.blocked_ips.lock();
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0], "1.2.3.4");
}

#[tokio::test]
async fn block_ip_ipv6_calls_access_control_port() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock.clone()).await;

    let event = ThreatDetectedEvent {
        source_ip: "::1".to_string(),
        dest_ip: "::2".to_string(),
        attack_type: "threat_detected".to_string(),
        confidence: 0.9,
        flow_count: 1,
        packet_rate: 0.0,
        protocol: 6,
        geoip_country: None,
        is_repeat_offender: false,
        sources: vec![DetectionSource::ML],
        active_source_count: 1,
        fused_confidence: 0.95,
        diagnostics: Vec::new(),
    };

    let action = PlaybookAction {
        action_order: 1,
        action_type: ActionType::BlockIp,
        params: PlaybookActionParams {
            ttl_secs: Some(300),
            ..Default::default()
        },
    };

    let result = engine.execute_action(&action, &event, 1).await;
    assert!(result.is_ok());

    let blocked = mock.blocked_ips.lock();
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0], "::1");
}

#[tokio::test]
async fn recover_active_blocks_uses_port() {
    let mock = Arc::new(MockAccessControl::new());
    let db = test_db().await;
    db.seed_default_playbooks().await.ok();

    let expires = (Utc::now() + ChronoDuration::hours(1))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    db.commit_soar_block_to_db("192.168.1.100", IpVersion::V4, 1, &expires)
        .await
        .ok();

    let cache = Arc::new(AtomicU8::new(2));
    seed_config_defaults(&*db).await.expect("seed config defaults");
    let cfg = load_app_config(&*db).await.expect("load config");
    let config = Arc::new(ArcSwap::from_pointee(cfg));
    let engine = SoarEngine::new(SoarEngineDeps {
        db: db as Arc<dyn SoarControlRepo>,
        config,
        access_control: mock.clone(),
        alert_dispatch: Arc::new(NoopAlertDispatch),
        rate_limit: None,
        enforce_level_cache: cache,
    })
    .await
    .expect("Failed to create engine");
    engine.recover_active_blocks().await.expect("Recovery should succeed");

    let blocked = mock.blocked_ips.lock();
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0], "192.168.1.100");
}

#[tokio::test]
async fn recover_logs_warning_on_failure() {
    let mock = Arc::new(MockAccessControl::new());
    mock.should_fail.store(true, Ordering::SeqCst);
    let db = test_db().await;
    db.seed_default_playbooks().await.ok();

    let expires = (Utc::now() + ChronoDuration::hours(1))
        .format("%Y-%m-%d %H:%M:%S")
        .to_string();
    db.commit_soar_block_to_db("10.0.0.1", IpVersion::V4, 1, &expires)
        .await
        .ok();

    let cache = Arc::new(AtomicU8::new(2));
    seed_config_defaults(&*db).await.expect("seed config defaults");
    let cfg = load_app_config(&*db).await.expect("load config");
    let config = Arc::new(ArcSwap::from_pointee(cfg));
    let engine = SoarEngine::new(SoarEngineDeps {
        db: db as Arc<dyn SoarControlRepo>,
        config,
        access_control: mock.clone(),
        alert_dispatch: Arc::new(NoopAlertDispatch),
        rate_limit: None,
        enforce_level_cache: cache,
    })
    .await
    .expect("Failed to create engine");

    let result = engine.recover_active_blocks().await;
    assert!(result.is_ok(), "Recovery should succeed even when block_ip fails");

    assert!(mock.blocked_ips.lock().is_empty());
}

#[tokio::test]
async fn recover_pending_unblocks_removes_successful_retry() {
    let mock = Arc::new(MockAccessControl::new());
    let db = test_db().await;
    db.seed_default_playbooks().await.ok();
    db.insert_pending_unblock("10.0.0.2").await.expect("pending unblock");

    let cache = Arc::new(AtomicU8::new(2));
    seed_config_defaults(&*db).await.expect("seed config defaults");
    let cfg = load_app_config(&*db).await.expect("load config");
    let config = Arc::new(ArcSwap::from_pointee(cfg));
    let engine = SoarEngine::new(SoarEngineDeps {
        db: db.clone() as Arc<dyn SoarControlRepo>,
        config,
        access_control: mock.clone(),
        alert_dispatch: Arc::new(NoopAlertDispatch),
        rate_limit: None,
        enforce_level_cache: cache,
    })
    .await
    .expect("Failed to create engine");

    engine.recover_active_blocks().await.expect("Recovery should succeed");

    {
        let unblocked = mock.unblocked_ips.lock();
        assert_eq!(unblocked.len(), 1);
        assert_eq!(unblocked[0], "10.0.0.2");
    }
    assert!(db.list_pending_unblocks().await.expect("pending unblocks").is_empty());
}

#[tokio::test]
async fn recover_pending_unblocks_increments_failed_retry() {
    let mock = Arc::new(MockAccessControl::new());
    mock.should_fail.store(true, Ordering::SeqCst);
    let db = test_db().await;
    db.seed_default_playbooks().await.ok();
    db.insert_pending_unblock("10.0.0.3").await.expect("pending unblock");

    let cache = Arc::new(AtomicU8::new(2));
    seed_config_defaults(&*db).await.expect("seed config defaults");
    let cfg = load_app_config(&*db).await.expect("load config");
    let config = Arc::new(ArcSwap::from_pointee(cfg));
    let engine = SoarEngine::new(SoarEngineDeps {
        db: db.clone() as Arc<dyn SoarControlRepo>,
        config,
        access_control: mock.clone(),
        alert_dispatch: Arc::new(NoopAlertDispatch),
        rate_limit: None,
        enforce_level_cache: cache,
    })
    .await
    .expect("Failed to create engine");

    engine.recover_active_blocks().await.expect("Recovery should succeed");

    let pending = db.list_pending_unblocks().await.expect("pending unblocks");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].source_ip, "10.0.0.3");
    assert_eq!(pending[0].retry_count, 1);
}

#[tokio::test]
async fn exhausted_pending_unblock_remains_durable_but_is_not_retried() {
    let mock = Arc::new(MockAccessControl::new());
    let db = test_db().await;
    db.insert_pending_unblock("10.0.0.4").await.expect("pending unblock");

    let cache = Arc::new(AtomicU8::new(2));
    seed_config_defaults(&*db).await.expect("seed config defaults");
    let mut cfg = load_app_config(&*db).await.expect("load config");
    cfg.soar.max_pending_unblock_retries = 0;
    let config = Arc::new(ArcSwap::from_pointee(cfg));
    let engine = SoarEngine::new(SoarEngineDeps {
        db: db.clone() as Arc<dyn SoarControlRepo>,
        config,
        access_control: mock.clone(),
        alert_dispatch: Arc::new(NoopAlertDispatch),
        rate_limit: None,
        enforce_level_cache: cache,
    })
    .await
    .expect("Failed to create engine");

    engine.recover_active_blocks().await.expect("Recovery should succeed");
    engine
        .recover_active_blocks()
        .await
        .expect("Second recovery should succeed");

    let pending = db.list_pending_unblocks().await.expect("pending unblocks");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].source_ip, "10.0.0.4");
    assert_eq!(pending[0].retry_count, 0);
    assert!(pending[0].exhausted_at.is_some());
    assert_eq!(pending[0].last_error.as_deref(), Some("max retries exceeded"));
    assert!(
        mock.unblocked_ips.lock().is_empty(),
        "exhausted pending unblock must not be retried automatically"
    );
}

#[tokio::test]
async fn block_ip_respects_cap() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock.clone()).await;

    engine.matcher.active_block_count.store(100, Ordering::SeqCst);

    let event = ThreatDetectedEvent {
        source_ip: "1.2.3.4".to_string(),
        dest_ip: "10.0.0.1".to_string(),
        attack_type: "threat_detected".to_string(),
        confidence: 0.95,
        flow_count: 1,
        packet_rate: 0.0,
        protocol: 6,
        geoip_country: None,
        is_repeat_offender: false,
        sources: vec![DetectionSource::ML],
        active_source_count: 1,
        fused_confidence: 0.95,
        diagnostics: Vec::new(),
    };

    let action = PlaybookAction {
        action_order: 1,
        action_type: ActionType::BlockIp,
        params: PlaybookActionParams {
            ttl_secs: Some(600),
            ..Default::default()
        },
    };

    let result = engine.execute_action(&action, &event, 1).await;
    assert!(result.is_err(), "Should fail when cap is reached");
    assert!(
        mock.blocked_ips.lock().is_empty(),
        "Should not call block_ip when cap reached"
    );
}

#[tokio::test]
async fn cooldown_prevents_duplicate_execution() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock.clone()).await;

    let event = ThreatDetectedEvent {
        source_ip: "1.2.3.4".to_string(),
        dest_ip: "10.0.0.1".to_string(),
        attack_type: "c2_beacon".to_string(),
        confidence: 0.95,
        flow_count: 1,
        packet_rate: 0.0,
        protocol: 6,
        geoip_country: None,
        is_repeat_offender: false,
        sources: vec![DetectionSource::Suricata, DetectionSource::ML],
        active_source_count: 2,
        fused_confidence: 0.97,
        diagnostics: Vec::new(),
    };

    let playbooks = engine.find_matching_playbooks(&event);
    assert!(!playbooks.is_empty(), "Should have matching playbooks");

    let pb = &playbooks[0];

    let result = engine.execute_playbook(pb, &event).await;
    assert!(result.is_ok());
    assert!(!mock.blocked_ips.lock().is_empty());

    let blocked_before = mock.blocked_ips.lock().len();
    let result = engine.execute_playbook(pb, &event).await;
    assert!(result.is_ok());
    let blocked_after = mock.blocked_ips.lock().len();
    assert_eq!(blocked_before, blocked_after, "Should not block again during cooldown");
}

#[tokio::test]
async fn whitelist_prevents_execution() {
    let mock = Arc::new(MockAccessControl::new());
    let db = test_db().await;
    db.seed_default_playbooks().await.ok();
    db.insert_admin_whitelist("1.2.3.4").await.ok();

    let cache = Arc::new(AtomicU8::new(2));
    seed_config_defaults(&*db).await.expect("seed config defaults");
    let cfg = load_app_config(&*db).await.expect("load config");
    let config = Arc::new(ArcSwap::from_pointee(cfg));
    let engine = SoarEngine::new(SoarEngineDeps {
        db: db as Arc<dyn SoarControlRepo>,
        config,
        access_control: mock.clone(),
        alert_dispatch: Arc::new(NoopAlertDispatch),
        rate_limit: None,
        enforce_level_cache: cache,
    })
    .await
    .expect("Failed to create engine");

    let event = ThreatDetectedEvent {
        source_ip: "1.2.3.4".to_string(),
        dest_ip: "10.0.0.1".to_string(),
        attack_type: "c2_beacon".to_string(),
        confidence: 0.95,
        flow_count: 1,
        packet_rate: 0.0,
        protocol: 6,
        geoip_country: None,
        is_repeat_offender: false,
        sources: vec![DetectionSource::Suricata, DetectionSource::ML],
        active_source_count: 2,
        fused_confidence: 0.97,
        diagnostics: Vec::new(),
    };

    let playbooks = engine.find_matching_playbooks(&event);
    assert!(!playbooks.is_empty());

    let result = engine.execute_playbook(&playbooks[0], &event).await;
    assert!(result.is_ok());
    assert!(
        mock.blocked_ips.lock().is_empty(),
        "Whitelisted IP should not be blocked"
    );
}

#[tokio::test]
async fn decrement_block_count_no_underflow() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock).await;

    assert_eq!(engine.matcher.active_block_count.load(Ordering::SeqCst), 0);

    engine.decrement_block_count();
    assert_eq!(engine.matcher.active_block_count.load(Ordering::SeqCst), 0);

    engine.matcher.active_block_count.store(2, Ordering::SeqCst);
    engine.decrement_block_count();
    assert_eq!(engine.matcher.active_block_count.load(Ordering::SeqCst), 1);
    engine.decrement_block_count();
    assert_eq!(engine.matcher.active_block_count.load(Ordering::SeqCst), 0);

    engine.decrement_block_count();
    assert_eq!(engine.matcher.active_block_count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn reload_cache_loads_playbooks_via_join() {
    let mock = Arc::new(MockAccessControl::new());
    let db = test_db().await;
    db.seed_default_playbooks().await.ok();

    let cache = Arc::new(AtomicU8::new(0));
    seed_config_defaults(&*db).await.expect("seed config defaults");
    let cfg = load_app_config(&*db).await.expect("load config");
    let config = Arc::new(ArcSwap::from_pointee(cfg));
    let engine = SoarEngine::new(SoarEngineDeps {
        db: db.clone() as Arc<dyn SoarControlRepo>,
        config,
        access_control: mock,
        alert_dispatch: Arc::new(NoopAlertDispatch),
        rate_limit: None,
        enforce_level_cache: cache,
    })
    .await
    .expect("Failed to create engine");

    let count = engine.matcher.playbooks.load().len();
    assert!(count > 0, "Should have loaded default playbooks");

    let input = CreatePlaybookInput {
        name: "test_pb".to_string(),
        trigger_event: "port_scan".to_string(),
        condition_threshold: None,
        condition_count: None,
        condition_window_secs: None,
        cooldown_secs: 60,
        actions: Vec::new(),
        conditions: Vec::new(),
    };
    let actions = [ActionInput {
        action_order: 1,
        action_type: "log".to_string(),
        params_json: "{}".to_string(),
    }];
    db.insert_playbook_atomic(&input, &actions, &[])
        .await
        .expect("insert playbook");

    assert_eq!(engine.matcher.playbooks.load().len(), count);

    engine.reload_cache().await.expect("reload should succeed");
    assert_eq!(engine.matcher.playbooks.load().len(), count + 1);
}

fn test_event(confidence: f32, country: Option<&str>, ip: &str, repeat: bool) -> ThreatDetectedEvent {
    ThreatDetectedEvent {
        source_ip: ip.to_string(),
        dest_ip: "10.0.0.1".to_string(),
        attack_type: "threat_detected".to_string(),
        confidence,
        flow_count: 1,
        packet_rate: 100.0,
        protocol: 6,
        geoip_country: country.map(|s| s.to_string()),
        is_repeat_offender: repeat,
        sources: vec![DetectionSource::ML],
        active_source_count: 1,
        fused_confidence: 0.95,
        diagnostics: Vec::new(),
    }
}

fn make_playbook(conditions: Vec<PlaybookCondition>) -> Playbook {
    Playbook {
        id: 999,
        name: "test-playbook".to_string(),
        trigger_event: CanonicalAttackType::Unknown,
        cooldown_secs: 60,
        enabled: true,
        actions: vec![],
        conditions,
    }
}

#[tokio::test]
async fn condition_threshold_gte_passes() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock).await;
    let pb = make_playbook(vec![PlaybookCondition {
        condition_type: ConditionType::Threshold,
        operator: ">=".to_string(),
        value: "0.9".to_string(),
        value2: None,
    }]);
    let event = test_event(0.95, None, "1.2.3.4", false);
    assert!(engine.evaluate_conditions(&pb, &event));
}

#[tokio::test]
async fn fallback_does_not_record_cooldown_when_block_fails() {
    let mock = Arc::new(MockAccessControl::new());
    mock.should_fail.store(true, Ordering::SeqCst);
    let engine = test_engine(mock.clone()).await;
    let event = test_event(0.95, None, "1.2.3.4", false);

    let failed = engine
        .execute_fallback(&event)
        .await
        .expect("fallback should persist execution");
    assert_eq!(failed, FallbackOutcome::BlockFailed);

    mock.should_fail.store(false, Ordering::SeqCst);
    let retried = engine
        .execute_fallback(&event)
        .await
        .expect("retry should run after failure");
    assert_eq!(
        retried,
        FallbackOutcome::Blocked,
        "failed fallback block must not suppress a later retry"
    );

    assert_eq!(mock.blocked_ips.lock().as_slice(), &[event.source_ip]);
}

#[tokio::test]
async fn condition_threshold_gte_fails() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock).await;
    let pb = make_playbook(vec![PlaybookCondition {
        condition_type: ConditionType::Threshold,
        operator: ">=".to_string(),
        value: "0.9".to_string(),
        value2: None,
    }]);
    let event = test_event(0.85, None, "1.2.3.4", false);
    assert!(!engine.evaluate_conditions(&pb, &event));
}

#[tokio::test]
async fn condition_threshold_lte() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock).await;
    let pb = make_playbook(vec![PlaybookCondition {
        condition_type: ConditionType::Threshold,
        operator: "<=".to_string(),
        value: "0.5".to_string(),
        value2: None,
    }]);
    assert!(engine.evaluate_conditions(&pb, &test_event(0.3, None, "1.2.3.4", false)));
    assert!(!engine.evaluate_conditions(&pb, &test_event(0.7, None, "1.2.3.4", false)));
}

#[tokio::test]
async fn condition_source_country_in() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock).await;
    let pb = make_playbook(vec![PlaybookCondition {
        condition_type: ConditionType::SourceCountry,
        operator: "in".to_string(),
        value: "CN, RU, KP".to_string(),
        value2: None,
    }]);
    assert!(engine.evaluate_conditions(&pb, &test_event(0.9, Some("CN"), "1.2.3.4", false)));
    assert!(!engine.evaluate_conditions(&pb, &test_event(0.9, Some("US"), "1.2.3.4", false)));
    assert!(!engine.evaluate_conditions(&pb, &test_event(0.9, None, "1.2.3.4", false)));
}

#[tokio::test]
async fn condition_source_country_not_in() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock).await;
    let pb = make_playbook(vec![PlaybookCondition {
        condition_type: ConditionType::SourceCountry,
        operator: "not_in".to_string(),
        value: "US, TW".to_string(),
        value2: None,
    }]);
    assert!(engine.evaluate_conditions(&pb, &test_event(0.9, Some("CN"), "1.2.3.4", false)));
    assert!(!engine.evaluate_conditions(&pb, &test_event(0.9, Some("TW"), "1.2.3.4", false)));
}

#[tokio::test]
async fn condition_ip_pattern_in() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock).await;
    let pb = make_playbook(vec![PlaybookCondition {
        condition_type: ConditionType::IpPattern,
        operator: "in".to_string(),
        value: "10.0.0.0/8".to_string(),
        value2: None,
    }]);
    assert!(engine.evaluate_conditions(&pb, &test_event(0.9, None, "10.1.2.3", false)));
    assert!(!engine.evaluate_conditions(&pb, &test_event(0.9, None, "192.168.1.1", false)));
}

#[tokio::test]
async fn condition_repeat_offender() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock).await;
    let pb = make_playbook(vec![PlaybookCondition {
        condition_type: ConditionType::RepeatOffender,
        operator: "==".to_string(),
        value: "true".to_string(),
        value2: None,
    }]);
    assert!(engine.evaluate_conditions(&pb, &test_event(0.9, None, "1.2.3.4", true)));
    assert!(!engine.evaluate_conditions(&pb, &test_event(0.9, None, "1.2.3.4", false)));
}

#[tokio::test]
async fn condition_and_logic_all_must_pass() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock).await;
    let pb = make_playbook(vec![
        PlaybookCondition {
            condition_type: ConditionType::Threshold,
            operator: ">=".to_string(),
            value: "0.9".to_string(),
            value2: None,
        },
        PlaybookCondition {
            condition_type: ConditionType::SourceCountry,
            operator: "in".to_string(),
            value: "CN".to_string(),
            value2: None,
        },
    ]);
    assert!(engine.evaluate_conditions(&pb, &test_event(0.95, Some("CN"), "1.2.3.4", false)));
    assert!(!engine.evaluate_conditions(&pb, &test_event(0.95, Some("US"), "1.2.3.4", false)));
    assert!(!engine.evaluate_conditions(&pb, &test_event(0.5, Some("CN"), "1.2.3.4", false)));
}

#[tokio::test]
async fn frequency_condition_counts_events() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock).await;
    let pb = make_playbook(vec![PlaybookCondition {
        condition_type: ConditionType::Frequency,
        operator: ">=".to_string(),
        value: "3".to_string(),
        value2: Some("60".to_string()),
    }]);
    let event = test_event(0.9, None, "1.2.3.4", false);
    assert!(!engine.evaluate_conditions(&pb, &event));
    assert!(!engine.evaluate_conditions(&pb, &event));
    assert!(engine.evaluate_conditions(&pb, &event));
}

#[tokio::test]
async fn triggered_playbook_with_unmet_conditions_skips_fallback() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock.clone()).await;
    let pb = make_playbook(vec![PlaybookCondition {
        condition_type: ConditionType::Frequency,
        operator: ">=".to_string(),
        value: "5".to_string(),
        value2: Some("60".to_string()),
    }]);
    let pb = Playbook {
        trigger_event: CanonicalAttackType::BruteForce,
        ..pb
    };
    engine.matcher.playbooks.store(Arc::new(vec![Arc::new(pb)]));
    let event = ThreatDetectedEvent {
        attack_type: CanonicalAttackType::BruteForce.as_str().to_string(),
        ..test_event(0.95, None, "1.2.3.4", false)
    };

    let outcome = engine.handle_threat_event(&event).await.expect("handle event");

    assert_eq!(outcome, ThreatHandleOutcome::ConditionsNotMet);
    assert!(
        mock.blocked_ips.lock().is_empty(),
        "unmet playbook conditions must not fall through to the fallback block"
    );
}

#[tokio::test]
async fn untriggered_event_uses_fallback() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock.clone()).await;
    engine.matcher.playbooks.store(Arc::new(Vec::new()));
    let event = test_event(0.95, None, "1.2.3.4", false);

    let outcome = engine.handle_threat_event(&event).await.expect("handle event");

    assert_eq!(
        outcome,
        ThreatHandleOutcome::Fallback {
            outcome: FallbackOutcome::Blocked
        }
    );
    assert_eq!(mock.blocked_ips.lock().as_slice(), &[event.source_ip]);
}

#[tokio::test]
async fn low_confidence_untriggered_event_is_not_blocked() {
    let mock = Arc::new(MockAccessControl::new());
    let engine = test_engine(mock.clone()).await;
    engine.matcher.playbooks.store(Arc::new(Vec::new()));
    let min = engine.matcher.config.load().soar.fallback_min_confidence;
    let event = test_event(min - 0.1, None, "1.2.3.4", false);

    let outcome = engine.handle_threat_event(&event).await.expect("handle event");

    assert_eq!(
        outcome,
        ThreatHandleOutcome::Fallback {
            outcome: FallbackOutcome::BelowConfidence
        }
    );
    assert!(mock.blocked_ips.lock().is_empty());
}

#[tokio::test]
async fn stalled_notifier_does_not_hold_soar_permit() {
    let notifier = Arc::new(StalledNotifier { started: Notify::new() });
    let (dispatcher, worker) = AlertDispatcher::new(AlertDeliveryDeps {
        config: Arc::new(ArcSwap::from_pointee(AppConfig::defaults())),
        telegram: Some(notifier.clone()),
        geoip: None,
        email_sender_factory: Arc::new(NoopEmailSenderFactory),
        secrets: None,
        webhook_sender: Arc::new(NoopWebhookSender),
    });
    let worker_task = tokio::spawn(worker.run());
    let engine = test_engine_with_dispatch(Arc::new(MockAccessControl::new()), Arc::new(dispatcher)).await;
    let playbook = notify_playbook(60);
    let permits = Arc::new(Semaphore::new(1));

    for ip in ["198.51.100.1", "198.51.100.2", "198.51.100.3"] {
        let permit = timeout(Duration::from_secs(1), Arc::clone(&permits).acquire_owned())
            .await
            .expect("permit must be released after each event")
            .expect("semaphore open");
        timeout(
            Duration::from_secs(1),
            engine.execute_playbook(&playbook, &test_event(0.95, None, ip, false)),
        )
        .await
        .expect("SOAR must not wait for notification delivery")
        .expect("playbook execution");
        drop(permit);
    }

    timeout(Duration::from_secs(1), notifier.started.notified())
        .await
        .expect("delivery worker should have picked up the alert");
    let executions = engine.db.list_soar_executions(10).await.expect("executions");
    assert_eq!(executions.len(), 3);
    assert!(
        executions[0]
            .actions_executed
            .to_string()
            .contains("queued for delivery"),
        "unexpected execution record: {}",
        executions[0].actions_executed
    );
    worker_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_identical_alerts_within_cooldown_dispatch_once() {
    let dispatch = Arc::new(CountingAlertDispatch::default());
    let engine = Arc::new(test_engine_with_dispatch(Arc::new(MockAccessControl::new()), dispatch.clone()).await);
    let playbook = Arc::new(notify_playbook(60));
    let event = test_event(0.95, None, "198.51.100.9", false);

    let mut tasks = JoinSet::new();
    for _ in 0..16 {
        let engine = Arc::clone(&engine);
        let playbook = Arc::clone(&playbook);
        let event = event.clone();
        tasks.spawn(async move { engine.execute_playbook(&playbook, &event).await });
    }
    while let Some(result) = tasks.join_next().await {
        result.expect("task").expect("playbook execution");
    }

    assert_eq!(dispatch.dispatched.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn cooldown_claim_is_exclusive_until_released() {
    let engine = test_engine(Arc::new(MockAccessControl::new())).await;

    let claimed_at = engine
        .matcher
        .try_claim_cooldown(7, "198.51.100.5", 60)
        .expect("first claim succeeds");
    assert!(engine.matcher.try_claim_cooldown(7, "198.51.100.5", 60).is_none());
    assert!(engine.matcher.try_claim_cooldown(7, "198.51.100.6", 60).is_some());

    engine.matcher.release_cooldown(7, "198.51.100.5", Instant::now());
    assert!(
        engine.matcher.try_claim_cooldown(7, "198.51.100.5", 60).is_none(),
        "release with a stale claim must not clear the cooldown"
    );

    engine.matcher.release_cooldown(7, "198.51.100.5", claimed_at);
    assert!(engine.matcher.try_claim_cooldown(7, "198.51.100.5", 60).is_some());
    assert!(engine.matcher.try_claim_cooldown(8, "198.51.100.5", 0).is_some());
    assert!(engine.matcher.try_claim_cooldown(8, "198.51.100.5", 0).is_some());
}
