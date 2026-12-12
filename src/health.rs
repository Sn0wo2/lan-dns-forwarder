use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Selected {
    Primary,
    Backup,
}

impl fmt::Display for Selected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Primary => "primary",
            Self::Backup => "backup",
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Health {
    selected: Selected,
    streak: u32,
    fail_threshold: u32,
    success_threshold: u32,
}

impl Health {
    #[must_use]
    pub const fn new(fail_threshold: u32, success_threshold: u32) -> Self {
        Self {
            selected: Selected::Primary,
            streak: 0,
            fail_threshold,
            success_threshold,
        }
    }

    pub fn record(&mut self, healthy: bool) -> Option<Selected> {
        let (opposes, threshold, next) = match self.selected {
            Selected::Primary => (!healthy, self.fail_threshold, Selected::Backup),
            Selected::Backup => (healthy, self.success_threshold, Selected::Primary),
        };
        if !opposes {
            self.streak = 0;
            return None;
        }
        self.streak += 1;
        (self.streak >= threshold).then(|| {
            self.selected = next;
            self.streak = 0;
            next
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed(health: &mut Health, results: &[bool]) -> Vec<Option<Selected>> {
        results
            .iter()
            .map(|&healthy| health.record(healthy))
            .collect()
    }

    #[test]
    fn stays_on_primary_below_the_failure_threshold() {
        let mut health = Health::new(3, 2);
        assert_eq!(feed(&mut health, &[false, false]), [None, None]);
    }

    #[test]
    fn switches_to_backup_after_consecutive_failures() {
        let mut health = Health::new(3, 2);
        assert_eq!(
            feed(&mut health, &[false, false, false]),
            [None, None, Some(Selected::Backup)]
        );
    }

    #[test]
    fn a_success_resets_the_failure_streak() {
        let mut health = Health::new(3, 2);
        assert_eq!(
            feed(&mut health, &[false, false, true, false, false, true]),
            [None; 6]
        );
        assert_eq!(
            feed(&mut health, &[false, false, false]),
            [None, None, Some(Selected::Backup)]
        );
    }

    #[test]
    fn recovery_needs_consecutive_successes() {
        let mut health = Health::new(1, 3);
        assert_eq!(health.record(false), Some(Selected::Backup));
        assert_eq!(
            feed(&mut health, &[true, true, false, true, true]),
            [None; 5]
        );
        assert_eq!(health.record(true), Some(Selected::Primary));
    }

    #[test]
    fn failures_while_on_backup_do_not_change_the_selection() {
        let mut health = Health::new(1, 2);
        assert_eq!(health.record(false), Some(Selected::Backup));
        assert_eq!(feed(&mut health, &[false; 10]), [None; 10]);
        assert_eq!(
            feed(&mut health, &[true, true]),
            [None, Some(Selected::Primary)]
        );
    }

    #[test]
    fn thresholds_of_one_switch_immediately_both_ways() {
        let mut health = Health::new(1, 1);
        assert_eq!(health.record(false), Some(Selected::Backup));
        assert_eq!(health.record(true), Some(Selected::Primary));
        assert_eq!(health.record(true), None);
    }

    #[test]
    fn selection_displays_as_a_role_name() {
        assert_eq!(Selected::Primary.to_string(), "primary");
        assert_eq!(Selected::Backup.to_string(), "backup");
    }
}
