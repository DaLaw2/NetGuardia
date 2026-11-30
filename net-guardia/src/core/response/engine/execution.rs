use macros::log;

use crate::core::data_plane::rate_limit_owner::RestoreOutcome;
use crate::core::response::engine::SoarEngine;
use crate::domain::common::event::ThreatDetectedEvent;
use crate::domain::response::log::SoarLog;
use crate::domain::response::outcome::ThreatHandleOutcome;
use crate::interface::error::Error;

impl SoarEngine {
    pub fn handle_concurrency(&self) -> usize {
        self.matcher.config.load().soar.handle_concurrency.max(1)
    }

    pub async fn handle_threat_event(&self, event: &ThreatDetectedEvent) -> Result<ThreatHandleOutcome, Error> {
        let triggered = self.matcher.triggered_playbooks(event);

        if triggered.is_empty() {
            if !event.source_ip.is_empty() {
                log!(SoarLog::FallbackTriggered(event.attack_type.clone()));
                let outcome = self.execute_fallback(event).await?;
                return Ok(ThreatHandleOutcome::Fallback { outcome });
            }
            return Ok(ThreatHandleOutcome::NoSourceIp);
        }

        let matching: Vec<_> = triggered
            .into_iter()
            .filter(|playbook| self.matcher.evaluate_conditions(playbook, event))
            .collect();

        if matching.is_empty() {
            return Ok(ThreatHandleOutcome::ConditionsNotMet);
        }

        let mut errors = 0;
        let count = matching.len();
        for playbook in matching {
            if let Err(e) = self.execute_playbook(&playbook, event).await {
                errors += 1;
                log!(SoarLog::PlaybookError(playbook.name.clone(), e.to_string()));
            }
        }

        Ok(ThreatHandleOutcome::PlaybooksExecuted { count, errors })
    }

    pub async fn check_rate_limit_restoration(&self) -> Result<Option<RestoreOutcome>, Error> {
        match &self.rate_limit {
            Some(owner) => owner.restore_if_expired().await.map(Some),
            None => Ok(None),
        }
    }
}
