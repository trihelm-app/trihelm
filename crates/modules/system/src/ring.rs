//! In-memory ring buffer of recent 1 Hz snapshots.

use std::collections::VecDeque;

use trihelm_protocol::MonitorSnapshot;

#[derive(Clone)]
pub struct Ring {
    buf: VecDeque<MonitorSnapshot>,
    cap: usize,
}

impl Ring {
    pub fn new(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            buf: VecDeque::with_capacity(cap),
            cap,
        }
    }

    pub fn push(&mut self, snap: MonitorSnapshot) {
        if self.buf.len() == self.cap {
            self.buf.pop_front();
        }
        self.buf.push_back(snap);
    }

    pub fn latest(&self) -> Option<&MonitorSnapshot> {
        self.buf.back()
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.cap
    }

    pub fn iter(&self) -> impl Iterator<Item = &MonitorSnapshot> {
        self.buf.iter()
    }

    pub fn since(&self, from_ms: u64) -> Vec<&MonitorSnapshot> {
        self.buf.iter().filter(|s| s.ts_ms >= from_ms).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(seq: u64) -> MonitorSnapshot {
        MonitorSnapshot {
            seq,
            ts_ms: seq * 1000,
            ..Default::default()
        }
    }

    #[test]
    fn ring_keeps_last_n_in_order() {
        let mut r = Ring::new(3);
        for i in 1..=5 {
            r.push(snap(i));
        }
        assert_eq!(r.len(), 3);
        assert_eq!(r.latest().unwrap().seq, 5);
        let seqs: Vec<u64> = r.iter().map(|s| s.seq).collect();
        assert_eq!(seqs, vec![3, 4, 5]);
        let since: Vec<u64> = r.since(4000).iter().map(|s| s.seq).collect();
        assert_eq!(since, vec![4, 5]);
    }
}
