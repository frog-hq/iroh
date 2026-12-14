use n0_future::time::{Duration, Instant};
use noq::{PathId, PathStats};

use super::Connection;
use crate::socket::StalledPath;

const MIN_DATA_STALL: Duration = Duration::from_millis(600);
const DEFAULT_MAX_ACK_DELAY: Duration = Duration::from_millis(25);
const PROBE_TIMEOUTS: u32 = 3;
const INITIAL_BACKOFF: Duration = Duration::from_secs(2);
const MAX_BACKOFF: Duration = Duration::from_secs(16);

#[derive(Debug, Default)]
#[doc = "Tracks unacknowledged application traffic during an active transfer on one connection."]
pub struct PathWatch {
    previous: Option<(PathId, u64, u64)>,
    outstanding: Option<Instant>,
    probed: bool,
    backoff: Option<(Instant, Duration)>,
}

fn data_stall_timeout(rtt: Duration) -> Duration {
    let initial_rtt_variance = rtt / 2;
    let pto =
        rtt + (4 * initial_rtt_variance).max(Duration::from_millis(1)) + DEFAULT_MAX_ACK_DELAY;
    (PROBE_TIMEOUTS * pto).max(MIN_DATA_STALL)
}

impl PathWatch {
    fn due(&mut self, now: Instant, id: PathId, stats: &PathStats) -> bool {
        let sent = stats
            .frame_tx
            .stream
            .saturating_add(stats.frame_tx.datagram);
        let received = stats.udp_rx.datagrams;
        let Some((path, tx, rx)) = self.previous.replace((id, sent, received)) else {
            return false;
        };
        if path != id || received != rx || sent < tx {
            self.outstanding = None;
            self.probed = false;
            if path != id {
                self.backoff = None;
            }
            return false;
        }
        if sent > tx {
            self.outstanding.get_or_insert(now);
        }
        if self.probed
            || self
                .outstanding
                .is_none_or(|start| now.duration_since(start) < data_stall_timeout(stats.rtt))
            || self
                .backoff
                .is_some_and(|(at, delay)| now.duration_since(at) < delay)
        {
            return false;
        }
        let delay = self
            .backoff
            .filter(|(at, _)| now.duration_since(*at) < 2 * MAX_BACKOFF)
            .map_or(INITIAL_BACKOFF, |(_, delay)| (delay * 2).min(MAX_BACKOFF));
        self.backoff = Some((now, delay));
        self.probed = true;
        true
    }

    #[doc = "Sample at the transfer cadence. Recheck a stalled client IP path with an established relay backup."]
    pub async fn check(&mut self, conn: &Connection) {
        let paths = conn.paths();
        let Some(path) = paths
            .iter()
            .find(|p| p.is_selected() && p.is_ip())
            .filter(|_| conn.side().is_client() && paths.iter().any(|p| p.is_relay()))
        else {
            *self = Self::default();
            return;
        };
        let id = path.id();
        let stats = path.stats();
        if self.due(Instant::now(), id, &stats) {
            conn.request_reprobe(Some(StalledPath {
                id,
                received: stats.udp_rx.datagrams,
            }))
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lan() -> PathStats {
        let mut stats = PathStats::default();
        stats.rtt = Duration::from_millis(6);
        stats
    }

    #[test]
    fn a_frozen_flight_reprobes_once_even_if_the_window_fills() {
        let mut stats = lan();
        let mut watch = PathWatch::default();
        let at = Instant::now();
        let id = PathId::ZERO;
        assert!(!watch.due(at, id, &stats));
        stats.udp_tx.datagrams += 1;
        stats.frame_tx.datagram += 1;
        assert!(!watch.due(at, id, &stats));
        assert!(!watch.due(at + Duration::from_millis(500), id, &stats));
        assert!(watch.due(at + Duration::from_millis(800), id, &stats));
        stats.frame_tx.stream += 1;
        stats.udp_tx.datagrams += 1;
        assert!(!watch.due(at + Duration::from_secs(20), id, &stats));
        stats.udp_rx.datagrams += 1;
        stats.frame_rx.path_acks += 1;
        assert!(!watch.due(at + Duration::from_secs(21), id, &stats));
        stats.frame_tx.stream += 1;
        stats.udp_tx.datagrams += 1;
        assert!(!watch.due(at + Duration::from_secs(22), id, &stats));
        assert!(watch.due(at + Duration::from_secs(23), id, &stats));
    }

    #[test]
    fn intermittent_replies_do_not_restart_the_probe_budget() {
        let mut stats = lan();
        let mut watch = PathWatch::default();
        let mut at = Instant::now();
        let id = PathId::ZERO;
        assert!(!watch.due(at, id, &stats));
        stats.frame_tx.stream += 1;
        assert!(!watch.due(at, id, &stats));
        at += MIN_DATA_STALL;
        assert!(watch.due(at, id, &stats));
        for delay in [2, 4, 8, 16, 16] {
            stats.udp_rx.datagrams += 1;
            assert!(!watch.due(at, id, &stats));
            stats.frame_tx.stream += 1;
            assert!(!watch.due(at, id, &stats));
            at += Duration::from_secs(delay);
            assert!(
                !watch.due(at - Duration::from_millis(1), id, &stats),
                "budget {delay}s"
            );
            assert!(watch.due(at, id, &stats));
        }
    }

    #[test]
    fn idle_keepalives_and_the_first_post_idle_keystroke_do_not_stall() {
        let mut stats = lan();
        let mut watch = PathWatch::default();
        let at = Instant::now();
        for tick in 0..10 {
            stats.udp_tx.datagrams += 1;
            stats.frame_tx.ping += 1;
            assert!(!watch.due(
                at + Duration::from_millis(tick * 2500),
                PathId::ZERO,
                &stats
            ));
            stats.udp_rx.datagrams += 1;
            stats.frame_rx.path_acks += 1;
        }
        stats.udp_tx.datagrams += 1;
        stats.frame_tx.acks += 1;
        assert!(!watch.due(at + Duration::from_secs(23), PathId::ZERO, &stats));
        stats.udp_tx.datagrams += 1;
        stats.frame_tx.stream += 1;
        let key = at + Duration::from_millis(25100);
        assert!(!watch.due(key, PathId::ZERO, &stats));
        stats.udp_rx.datagrams += 1;
        stats.frame_rx.path_acks += 1;
        assert!(!watch.due(key + stats.rtt, PathId::ZERO, &stats));
    }

    #[test]
    fn a_slow_path_with_ack_progress_never_stalls() {
        let mut stats = lan();
        stats.rtt = Duration::from_millis(220);
        let mut watch = PathWatch::default();
        let at = Instant::now();
        for tick in 0..30 {
            stats.frame_tx.datagram += 1;
            stats.udp_tx.datagrams += 1;
            if tick % 7 == 0 {
                stats.udp_rx.datagrams += 1;
                stats.frame_rx.path_acks += 1;
            }
            assert!(!watch.due(at + Duration::from_millis(tick * 200), PathId::ZERO, &stats));
        }
    }

    #[test]
    fn a_new_path_never_inherits_the_old_flight() {
        let mut stats = lan();
        let mut watch = PathWatch::default();
        let at = Instant::now();
        assert!(!watch.due(at, PathId::ZERO, &stats));
        stats.udp_tx.datagrams += 1;
        stats.frame_tx.stream += 1;
        assert!(!watch.due(at, PathId::ZERO, &stats));
        assert!(!watch.due(at + Duration::from_secs(4), PathId::MAX, &stats));
    }
}
