use crate::core::response::engine::SoarEngine;
use crate::domain::common::event::ThreatDetectedEvent;
use crate::interface::response::dry_run::DryRunMatch;

impl SoarEngine {
    pub fn cleanup_expired_cooldowns(&self) {
        self.matcher.cleanup_expired_cooldowns()
    }

    pub fn decrement_block_count(&self) {
        self.matcher.decrement_block_count()
    }

    pub fn dry_run(&self, event: &ThreatDetectedEvent) -> Vec<DryRunMatch> {
        self.matcher.dry_run(event)
    }
}
