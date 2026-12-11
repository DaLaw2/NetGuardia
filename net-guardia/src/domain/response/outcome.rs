#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatHandleOutcome {
    PlaybooksExecuted { count: usize, errors: usize },
    NoPlaybook,
    ConditionsNotMet,
}
