//! Alert rules with `for` duration, hysteresis and cooldown.

use std::collections::{HashMap, VecDeque};

use trihelm_protocol::{AlertEvent, MonitorSnapshot};

const COOLDOWN_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Warning => "warning",
            Severity::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone)]
struct RuleDef {
    id: &'static str,
    severity: Severity,
    title: &'static str,
    for_ms: u64,
    clear_ms: u64,
}

const RULES: &[RuleDef] = &[
    RuleDef {
        id: "cpu_high",
        severity: Severity::Warning,
        title: "Высокая загрузка CPU",
        for_ms: 60_000,
        clear_ms: 30_000,
    },
    RuleDef {
        id: "mem_high",
        severity: Severity::Warning,
        title: "Высокое потребление памяти",
        for_ms: 60_000,
        clear_ms: 30_000,
    },
    RuleDef {
        id: "disk_high",
        severity: Severity::Warning,
        title: "Диск заполнен",
        for_ms: 300_000,
        clear_ms: 60_000,
    },
    RuleDef {
        id: "disk_critical",
        severity: Severity::Critical,
        title: "Диск почти заполнен",
        for_ms: 300_000,
        clear_ms: 60_000,
    },
    RuleDef {
        id: "temp_high",
        severity: Severity::Warning,
        title: "Высокая температура CPU",
        for_ms: 30_000,
        clear_ms: 30_000,
    },
    RuleDef {
        id: "temp_critical",
        severity: Severity::Critical,
        title: "Критическая температура CPU",
        for_ms: 30_000,
        clear_ms: 30_000,
    },
    RuleDef {
        id: "load_high",
        severity: Severity::Warning,
        title: "Высокая нагрузка (load average)",
        for_ms: 300_000,
        clear_ms: 60_000,
    },
    RuleDef {
        id: "net_errors",
        severity: Severity::Warning,
        title: "Ошибки сети",
        for_ms: 60_000,
        clear_ms: 0,
    },
];

#[derive(Debug, Clone, Default)]
struct RuleState {
    active: bool,
    condition_since: Option<u64>,
    clear_since: Option<u64>,
    firing_since: Option<u64>,
    cooldown_until: u64,
    last_event: Option<AlertEvent>,
}

struct Trigger {
    value: f32,
    threshold: f32,
    message: String,
    clear_value: f32,
}

pub struct AlertEngine {
    ncpu: usize,
    states: HashMap<&'static str, RuleState>,
    recent: VecDeque<AlertEvent>,
    prev_net_errs: Option<(u64, u64, u64, u64)>,
    net_err_delta: u64,
    net_err_since: Option<u64>,
    net_err_last: u64,
}

impl AlertEngine {
    pub fn new(ncpu: usize) -> Self {
        let mut states = HashMap::new();
        for r in RULES {
            states.insert(r.id, RuleState::default());
        }
        Self {
            ncpu: ncpu.max(1),
            states,
            recent: VecDeque::with_capacity(64),
            prev_net_errs: None,
            net_err_delta: 0,
            net_err_since: None,
            net_err_last: 0,
        }
    }

    fn evaluate_trigger(
        &mut self,
        id: &str,
        snap: &MonitorSnapshot,
        now_ms: u64,
    ) -> Option<Trigger> {
        match id {
            "cpu_high" => {
                let v = snap.cpu.total_pct;
                Some(Trigger {
                    value: v,
                    threshold: 90.0,
                    clear_value: 80.0,
                    message: format!("Загрузка CPU {v:.0}% дольше 60 с"),
                })
            }
            "mem_high" => {
                let pct = if snap.mem.total > 0 {
                    snap.mem.used as f32 / snap.mem.total as f32 * 100.0
                } else {
                    0.0
                };
                Some(Trigger {
                    value: pct,
                    threshold: 90.0,
                    clear_value: 85.0,
                    message: format!("Занято {pct:.0}% памяти дольше 60 с"),
                })
            }
            "disk_high" | "disk_critical" => {
                let threshold = if id == "disk_high" { 85.0 } else { 92.0 };
                let (mount, pct) = snap
                    .mounts
                    .iter()
                    .filter(|m| m.fs != "overlay")
                    .map(|m| (m.mount.as_str(), m.used_pct))
                    .fold(("", 0.0f32), |acc, x| if x.1 > acc.1 { x } else { acc });
                Some(Trigger {
                    value: pct,
                    threshold,
                    clear_value: threshold - 3.0,
                    message: format!(
                        "Раздел {mount} заполнен на {pct:.0}% (порог {threshold:.0}%)"
                    ),
                })
            }
            "temp_high" => {
                let v = snap
                    .temps
                    .package_c
                    .or(snap.cpu.temp_c)
                    .or(snap.temps.max_c)
                    .unwrap_or(0.0);
                Some(Trigger {
                    value: v,
                    threshold: 80.0,
                    clear_value: 75.0,
                    message: format!("Температура CPU {v:.0} °C (порог 80 °C)"),
                })
            }
            "temp_critical" => {
                let crit = snap.temps.package_crit_c.unwrap_or(95.0);
                let threshold = crit - 5.0;
                let v = snap
                    .temps
                    .package_c
                    .or(snap.cpu.temp_c)
                    .or(snap.temps.max_c)
                    .unwrap_or(0.0);
                Some(Trigger {
                    value: v,
                    threshold,
                    clear_value: threshold - 5.0,
                    message: format!(
                        "Температура CPU {v:.0} °C близка к критической ({crit:.0} °C)"
                    ),
                })
            }
            "load_high" => {
                let v = snap.cpu.load[0];
                let threshold = self.ncpu as f32;
                Some(Trigger {
                    value: v,
                    threshold,
                    clear_value: threshold * 0.8,
                    message: format!(
                        "Load average {v:.1} выше числа ядер ({threshold:.0}) дольше 5 мин"
                    ),
                })
            }
            "net_errors" => {
                // Active while errors were seen within the last 5 minutes; the generic
                // for_ms=60s makes it fire only if they persist/recur for a minute.
                let recent = self.net_err_since.is_some()
                    && now_ms.saturating_sub(self.net_err_last) <= 300_000;
                Some(Trigger {
                    value: if recent { 1.0 } else { 0.0 },
                    threshold: 0.0,
                    clear_value: 0.0,
                    message: format!("Ошибки/дропы сети: +{} за интервал", self.net_err_delta),
                })
            }
            _ => None,
        }
    }

    /// Evaluate all rules for one snapshot; returns alert transitions (active=true/false).
    pub fn evaluate(&mut self, snap: &MonitorSnapshot, now_ms: u64) -> Vec<AlertEvent> {
        // Network error delta since previous snapshot.
        let errs: (u64, u64, u64, u64) = snap.nets.iter().fold((0, 0, 0, 0), |acc, n| {
            (
                acc.0 + n.rx_errs,
                acc.1 + n.tx_errs,
                acc.2 + n.rx_drops,
                acc.3 + n.tx_drops,
            )
        });
        self.net_err_delta = match self.prev_net_errs {
            Some(p) => {
                (errs.0.saturating_sub(p.0))
                    + (errs.1.saturating_sub(p.1))
                    + (errs.2.saturating_sub(p.2))
                    + (errs.3.saturating_sub(p.3))
            }
            None => 0,
        };
        self.prev_net_errs = Some(errs);
        if self.net_err_delta > 0 {
            if self.net_err_since.is_none() {
                self.net_err_since = Some(now_ms);
            }
            self.net_err_last = now_ms;
        }
        if let Some(since) = self.net_err_since
            && now_ms.saturating_sub(since) > 300_000
            && now_ms.saturating_sub(self.net_err_last) > 300_000
        {
            self.net_err_since = None;
        }

        let mut emitted = Vec::new();
        for rule in RULES {
            let Some(trigger) = self.evaluate_trigger(rule.id, snap, now_ms) else {
                continue;
            };
            let state = self.states.entry(rule.id).or_default();
            let triggered = if state.active {
                // While active, use the clear threshold (hysteresis).
                trigger.value > trigger.clear_value
            } else {
                trigger.value > trigger.threshold
            };

            if !state.active {
                if now_ms < state.cooldown_until {
                    state.condition_since = None;
                    continue;
                }
                if triggered {
                    let since = *state.condition_since.get_or_insert(now_ms);
                    if now_ms.saturating_sub(since) >= rule.for_ms {
                        state.active = true;
                        state.firing_since = Some(now_ms);
                        state.clear_since = None;
                        let ev = AlertEvent {
                            rule: rule.id.into(),
                            severity: rule.severity.as_str().into(),
                            active: true,
                            value: trigger.value,
                            threshold: trigger.threshold,
                            since_ms: since,
                            title: rule.title.into(),
                            message: trigger.message.clone(),
                        };
                        state.last_event = Some(ev.clone());
                        emitted.push(ev);
                    }
                } else {
                    state.condition_since = None;
                }
            } else if !triggered {
                let since = *state.clear_since.get_or_insert(now_ms);
                if now_ms.saturating_sub(since) >= rule.clear_ms {
                    state.active = false;
                    state.condition_since = None;
                    state.clear_since = None;
                    state.cooldown_until = now_ms + COOLDOWN_MS;
                    let ev = AlertEvent {
                        rule: rule.id.into(),
                        severity: rule.severity.as_str().into(),
                        active: false,
                        value: trigger.value,
                        threshold: trigger.threshold,
                        since_ms: state.firing_since.unwrap_or(since),
                        title: rule.title.into(),
                        message: format!("{} — нормализовалось", rule.title),
                    };
                    state.last_event = Some(ev.clone());
                    emitted.push(ev);
                }
            } else {
                state.clear_since = None;
                // Update the stored value while firing.
                if let Some(last) = &mut state.last_event {
                    last.value = trigger.value;
                    last.message = trigger.message;
                }
            }
        }
        for ev in &emitted {
            self.recent.push_back(ev.clone());
            if self.recent.len() > 64 {
                self.recent.pop_front();
            }
        }
        emitted
    }

    /// Current active alerts (latest values).
    pub fn active(&self) -> Vec<AlertEvent> {
        let mut out = Vec::new();
        for rule in RULES {
            if let Some(st) = self.states.get(rule.id)
                && st.active
                && let Some(ev) = &st.last_event
            {
                out.push(ev.clone());
            }
        }
        out
    }

    /// Recent transitions, newest last.
    pub fn recent(&self) -> Vec<AlertEvent> {
        self.recent.iter().cloned().collect()
    }

    pub fn is_active(&self, id: &str) -> bool {
        self.states.get(id).map(|s| s.active).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use trihelm_protocol::{CpuStats, MemStats, MountInfo, NetStats, Temps};

    fn base() -> MonitorSnapshot {
        MonitorSnapshot {
            cpu: CpuStats {
                total_pct: 10.0,
                load: [0.5, 0.5, 0.5],
                ..Default::default()
            },
            mem: MemStats {
                total: 1000,
                used: 100,
                ..Default::default()
            },
            temps: Temps {
                package_c: Some(50.0),
                package_crit_c: Some(90.0),
                ..Default::default()
            },
            mounts: vec![MountInfo {
                mount: "/".into(),
                fs: "ext4".into(),
                used_pct: 30.0,
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn cpu_alert_fires_after_for_and_resolves_with_hysteresis() {
        let mut e = AlertEngine::new(4);
        let mut s = base();
        s.cpu.total_pct = 95.0;
        assert!(e.evaluate(&s, 0).is_empty());
        assert!(e.evaluate(&s, 59_000).is_empty());
        let fired = e.evaluate(&s, 60_000);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule, "cpu_high");
        assert!(fired[0].active);
        assert!(e.is_active("cpu_high"));
        assert_eq!(e.active().len(), 1);

        // Drops to 85%: above clear threshold 80% → stays active.
        s.cpu.total_pct = 85.0;
        assert!(e.evaluate(&s, 70_000).is_empty());
        assert!(e.is_active("cpu_high"));

        // Drops below 80%: clears after 30s.
        s.cpu.total_pct = 50.0;
        assert!(e.evaluate(&s, 80_000).is_empty());
        let resolved = e.evaluate(&s, 110_000);
        assert_eq!(resolved.len(), 1);
        assert!(!resolved[0].active);
        assert!(!e.is_active("cpu_high"));

        // Cooldown prevents immediate refire.
        s.cpu.total_pct = 99.0;
        assert!(e.evaluate(&s, 120_000).is_empty());
        assert!(e.evaluate(&s, 185_000).is_empty());
        assert!(!e.is_active("cpu_high"));
    }

    #[test]
    fn single_spike_does_not_fire() {
        let mut e = AlertEngine::new(4);
        let mut s = base();
        s.cpu.total_pct = 99.0;
        assert!(e.evaluate(&s, 0).is_empty());
        s.cpu.total_pct = 10.0;
        assert!(e.evaluate(&s, 30_000).is_empty());
        s.cpu.total_pct = 99.0;
        assert!(e.evaluate(&s, 40_000).is_empty());
        assert!(
            e.evaluate(&s, 90_000).is_empty(),
            "timer must restart after the drop"
        );
        assert!(e.evaluate(&s, 100_000).len() == 1);
    }

    #[test]
    fn disk_memory_temp_load_rules() {
        let mut e = AlertEngine::new(4);
        let mut s = base();
        s.mem.used = 950;
        s.mounts[0].used_pct = 93.0;
        s.temps.package_c = Some(92.0);
        s.cpu.load = [5.0, 5.0, 5.0];
        e.evaluate(&s, 0);
        let fired = e.evaluate(&s, 300_000);
        let rules: Vec<&str> = fired
            .iter()
            .filter(|x| x.active)
            .map(|x| x.rule.as_str())
            .collect();
        for expected in [
            "mem_high",
            "disk_high",
            "disk_critical",
            "temp_high",
            "temp_critical",
            "load_high",
        ] {
            assert!(
                rules.contains(&expected),
                "expected {expected} in {rules:?}"
            );
        }
    }

    #[test]
    fn net_error_rule_uses_delta() {
        let mut e = AlertEngine::new(4);
        let mut s = base();
        e.evaluate(&s, 0);
        s.nets.push(NetStats {
            name: "enp1s0".into(),
            rx_errs: 3,
            ..Default::default()
        });
        e.evaluate(&s, 1000);
        assert!(
            e.evaluate(&s, 61_000)
                .iter()
                .any(|x| x.rule == "net_errors" && x.active)
        );
        // No errors for more than 5 minutes → resolves immediately (clear_ms = 0).
        let resolved = e.evaluate(&s, 361_002);
        assert!(resolved.iter().any(|x| x.rule == "net_errors" && !x.active));
        assert!(!e.is_active("net_errors"));
    }

    #[test]
    fn recent_history_is_bounded_across_many_transitions() {
        let mut e = AlertEngine::new(4);
        let mut high = base();
        high.cpu.total_pct = 95.0;
        let mut low = base();
        low.cpu.total_pct = 10.0;
        let mut now = 0u64;
        let mut total_emitted = 0usize;
        for _ in 0..80 {
            // Fire after the 60s condition window.
            assert!(e.evaluate(&high, now).is_empty());
            let fired = e.evaluate(&high, now + 60_000);
            assert_eq!(fired.len(), 1);
            total_emitted += fired.len();
            // Resolve after the 30s clear window.
            assert!(e.evaluate(&low, now + 60_001).is_empty());
            let resolved = e.evaluate(&low, now + 90_001);
            assert_eq!(resolved.len(), 1);
            total_emitted += resolved.len();
            // Skip the 60s cooldown before the next cycle.
            now += 150_002;
        }
        assert_eq!(total_emitted, 160);
        assert_eq!(e.recent().len(), 64);
    }
}
