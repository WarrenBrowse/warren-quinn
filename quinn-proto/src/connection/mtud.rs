use crate::{Duration, Instant, MAX_UDP_PAYLOAD, MtuDiscoveryConfig, packet::SpaceId};
use std::cmp;
use tracing::trace;

/// Implements Datagram Packetization Layer Path Maximum Transmission Unit Discovery
///
/// See [`MtuDiscoveryConfig`] for details
#[derive(Clone)]
pub(crate) struct MtuDiscovery {
    /// Detected MTU for the path
    current_mtu: u16,
    /// The state of the MTU discovery, if enabled
    state: Option<EnabledMtuDiscovery>,
    /// The state of the black hole detector
    black_hole_detector: BlackHoleDetector,
}

impl MtuDiscovery {
    pub(crate) fn new(
        initial_plpmtu: u16,
        min_mtu: u16,
        peer_max_udp_payload_size: Option<u16>,
        config: MtuDiscoveryConfig,
    ) -> Self {
        debug_assert!(
            initial_plpmtu >= min_mtu,
            "initial_max_udp_payload_size must be at least {min_mtu}"
        );

        let mut mtud = Self::with_state(
            initial_plpmtu,
            min_mtu,
            Some(EnabledMtuDiscovery::new(config)),
        );

        // We might be migrating an existing connection to a new path, in which case the transport
        // parameters have already been transmitted, and we already know the value of
        // `peer_max_udp_payload_size`
        if let Some(peer_max_udp_payload_size) = peer_max_udp_payload_size {
            mtud.on_peer_max_udp_payload_size_received(peer_max_udp_payload_size);
        }

        mtud
    }

    /// MTU discovery will be disabled and the current MTU will be fixed to the provided value
    pub(crate) fn disabled(plpmtu: u16, min_mtu: u16) -> Self {
        Self::with_state(plpmtu, min_mtu, None)
    }

    fn with_state(current_mtu: u16, min_mtu: u16, state: Option<EnabledMtuDiscovery>) -> Self {
        Self {
            current_mtu,
            state,
            black_hole_detector: BlackHoleDetector::new(min_mtu),
        }
    }

    pub(super) fn reset(&mut self, current_mtu: u16, min_mtu: u16) {
        self.current_mtu = current_mtu;
        if let Some(state) = self.state.take() {
            self.state = Some(EnabledMtuDiscovery::new(state.config));
            self.on_peer_max_udp_payload_size_received(state.peer_max_udp_payload_size);
        }
        self.black_hole_detector = BlackHoleDetector::new(min_mtu);
    }

    /// Returns the current MTU
    pub(crate) fn current_mtu(&self) -> u16 {
        self.current_mtu
    }

    /// Returns the amount of bytes that should be sent as an MTU probe, if any
    pub(crate) fn poll_transmit(&mut self, now: Instant, next_pn: u64) -> Option<u16> {
        self.state
            .as_mut()
            .and_then(|state| state.poll_transmit(now, self.current_mtu, next_pn))
    }

    /// Notifies the [`MtuDiscovery`] that the peer's `max_udp_payload_size` transport parameter has
    /// been received
    pub(crate) fn on_peer_max_udp_payload_size_received(&mut self, peer_max_udp_payload_size: u16) {
        self.current_mtu = self.current_mtu.min(peer_max_udp_payload_size);

        if let Some(state) = self.state.as_mut() {
            // It is possible for black hole detection to trigger before the connection has been
            // fully established, if the initial MTU is greater the minimum MTU. We should never
            // send probes before the connection has been fully established and we have received
            // the peer's transport parameters though.
            debug_assert!(
                !matches!(state.phase, Phase::Searching(_)),
                "Transport parameters received after MTU probing started"
            );
            state.peer_max_udp_payload_size = peer_max_udp_payload_size;
        }
    }

    /// Notifies the [`MtuDiscovery`] that a packet has been ACKed
    ///
    /// Returns true if the packet was an MTU probe
    pub(crate) fn on_acked(&mut self, space: SpaceId, pn: u64, len: u16) -> bool {
        // MTU probes are only sent in application data space
        if space != SpaceId::Data {
            return false;
        }

        // Update the state of the MTU search
        if let Some(new_mtu) = self
            .state
            .as_mut()
            .and_then(|state| state.on_probe_acked(pn))
        {
            self.current_mtu = new_mtu;
            trace!(current_mtu = self.current_mtu, "new MTU detected");

            self.black_hole_detector.on_probe_acked(pn, len);
            true
        } else {
            self.black_hole_detector.on_non_probe_acked(pn, len);
            false
        }
    }

    /// The MTU a black-hole recovery is searching for, if one is under way
    #[cfg(test)]
    pub(super) fn recovering_to(&self) -> Option<u16> {
        self.state.as_ref().and_then(|state| state.recovering_to)
    }

    /// Returns the packet number of the in-flight MTU probe, if any
    pub(crate) fn in_flight_mtu_probe(&self) -> Option<u64> {
        match &self.state {
            Some(EnabledMtuDiscovery {
                phase: Phase::Searching(search_state),
                ..
            }) => search_state.in_flight_probe,
            _ => None,
        }
    }

    /// Notifies the [`MtuDiscovery`] that the in-flight MTU probe was lost
    ///
    /// `path_lossy` says whether ordinary packets were declared lost alongside
    /// it. A lost probe is evidence about the probed SIZE only while the path is
    /// otherwise delivering; when the path is dropping packets of every size,
    /// the probe was dropped for the same reason as the rest and says nothing
    /// about whether the size fits. See [`EnabledMtuDiscovery::on_probe_lost`].
    pub(crate) fn on_probe_lost(&mut self, path_lossy: bool, now: Instant) {
        if let Some(state) = &mut self.state {
            state.on_probe_lost(path_lossy, now, self.current_mtu);
        }
    }

    /// Notifies the [`MtuDiscovery`] that a non-probe packet was lost
    ///
    /// When done notifying of lost packets, [`MtuDiscovery::black_hole_detected`] must be called, to
    /// ensure the last loss burst is properly processed and to trigger black hole recovery logic if
    /// necessary.
    pub(crate) fn on_non_probe_lost(&mut self, pn: u64, len: u16) {
        self.black_hole_detector.on_non_probe_lost(pn, len);
    }

    /// Returns true if a black hole was detected
    ///
    /// Calling this function will close the previous loss burst. If a black hole is detected, the
    /// current MTU will be reset to `min_mtu`.
    pub(crate) fn black_hole_detected(&mut self, now: Instant) -> bool {
        if !self.black_hole_detector.black_hole_detected() {
            return false;
        }

        let previous_mtu = self.current_mtu;
        self.current_mtu = self.black_hole_detector.min_mtu;

        if let Some(state) = &mut self.state {
            state.on_black_hole_detected(now, previous_mtu);
        }

        true
    }
}

/// Additional state for enabled MTU discovery
#[derive(Debug, Clone)]
struct EnabledMtuDiscovery {
    phase: Phase,
    peer_max_udp_payload_size: u16,
    config: MtuDiscoveryConfig,
    /// The MTU the path carried before the last black-hole verdict, while
    /// the searches since have not found it again (only with
    /// [`MtuDiscoveryConfig::black_hole_recovery`])
    ///
    /// A verdict is also what a queue that drops large packets during a
    /// transient squeeze produces on a healthy path, and a search run while
    /// the squeeze lasts settles low or ends on loss. Until this MTU is found
    /// again, the next search comes after [`Self::recovery_backoff`] instead
    /// of the full `interval`.
    recovering_to: Option<u16>,
    /// Delay before the next search while [`Self::recovering_to`] is set:
    /// starts at `black_hole_cooldown` and doubles after each search that
    /// ends short of the target, up to `interval`
    recovery_backoff: Duration,
    /// The wait that led to the search in progress, to tell a search run at
    /// the capped backoff
    last_wait: Duration,
}

impl EnabledMtuDiscovery {
    fn new(config: MtuDiscoveryConfig) -> Self {
        Self {
            phase: Phase::Initial,
            peer_max_udp_payload_size: MAX_UDP_PAYLOAD,
            recovery_backoff: config.black_hole_cooldown,
            last_wait: config.black_hole_cooldown,
            recovering_to: None,
            config,
        }
    }

    /// Waits the current backoff and doubles it, both at most `interval`
    fn backoff_step(&mut self, now: Instant) -> Instant {
        let cap = self.config.interval;
        let wait = self.recovery_backoff.min(cap);
        self.recovery_backoff = self.recovery_backoff.saturating_mul(2).min(cap);
        self.last_wait = wait;
        now + wait
    }

    /// When the next search starts, once the current one ended at
    /// `current_mtu`, `settled` (the binary search converged) or not (ended
    /// early by ordinary loss, having measured nothing)
    fn next_activation(&mut self, now: Instant, current_mtu: u16, settled: bool) -> Instant {
        let Some(target) = self.recovering_to else {
            return now + self.config.interval;
        };
        // Found again: a search from the floor walks a different binary search
        // than the one that found the target, and can stop within
        // `minimum_change` of it.
        if current_mtu.saturating_add(self.config.minimum_change) > target {
            self.recovering_to = None;
            return now + self.config.interval;
        }
        if settled && self.last_wait >= self.config.interval {
            // A search run at the capped backoff settled short of the target:
            // the path really carries less now. Take its MTU as the baseline,
            // so a later verdict starts again from the cooldown. A search ended
            // by ordinary loss measured nothing and keeps the target.
            self.recovering_to = None;
            return now + self.config.interval;
        }
        self.backoff_step(now)
    }

    /// Returns the amount of bytes that should be sent as an MTU probe, if any
    fn poll_transmit(&mut self, now: Instant, current_mtu: u16, next_pn: u64) -> Option<u16> {
        if let Phase::Initial = &self.phase {
            // Start the first search
            self.phase = Phase::Searching(SearchState::new(
                current_mtu,
                self.peer_max_udp_payload_size,
                &self.config,
            ));
        } else if let Phase::Complete(next_mtud_activation) = &self.phase {
            if now < *next_mtud_activation {
                return None;
            }

            // Start a new search (we have reached the next activation time)
            self.phase = Phase::Searching(SearchState::new(
                current_mtu,
                self.peer_max_udp_payload_size,
                &self.config,
            ));
        }

        if let Phase::Searching(state) = &mut self.phase {
            // Nothing to do while there is a probe in flight
            if state.in_flight_probe.is_some() {
                return None;
            }

            // Retransmit lost probes, if any
            if 0 < state.lost_probe_count && state.lost_probe_count < MAX_PROBE_RETRANSMITS {
                state.in_flight_probe = Some(next_pn);
                return Some(state.last_probed_mtu);
            }

            let last_probe_succeeded = state.lost_probe_count == 0;

            // The probe is definitely lost (we reached the MAX_PROBE_RETRANSMITS threshold)
            if !last_probe_succeeded {
                state.lost_probe_count = 0;
                state.in_flight_probe = None;
            }

            if let Some(probe_udp_payload_size) = state.next_mtu_to_probe(last_probe_succeeded) {
                state.in_flight_probe = Some(next_pn);
                state.last_probed_mtu = probe_udp_payload_size;
                return Some(probe_udp_payload_size);
            } else {
                let next_mtud_activation = self.next_activation(now, current_mtu, true);
                self.phase = Phase::Complete(next_mtud_activation);
                return None;
            }
        }

        None
    }

    /// Called when a packet is acknowledged in [`SpaceId::Data`]
    ///
    /// Returns the new `current_mtu` if the packet number corresponds to the in-flight MTU probe
    fn on_probe_acked(&mut self, pn: u64) -> Option<u16> {
        match &mut self.phase {
            Phase::Searching(state) if state.in_flight_probe == Some(pn) => {
                state.in_flight_probe = None;
                state.lost_probe_count = 0;
                Some(state.last_probed_mtu)
            }
            _ => None,
        }
    }

    /// Called when the in-flight MTU probe was lost
    ///
    /// `path_lossy` means ordinary packets were declared lost in the same
    /// detection pass, so the path is dropping traffic of every size and the
    /// probe's loss carries no information about the probed size. RFC 8899
    /// section 3, requirement 4: "The PL is REQUIRED to be robust in the case
    /// where probe packets are lost due to other reasons (including link
    /// transmission error, congestion)." Counting such a loss as a failure
    /// anyway lowers the binary search's upper bound on every congestion drop,
    /// so it converges below the real PMTU while retransmitting the probe for
    /// as long as the link stays congested.
    ///
    /// The round is therefore ENDED with the MTU left exactly where it was, to
    /// be retried at the next activation. Ending it rather than re-probing is
    /// the point: on a link that stays congested, retrying inside the round is
    /// the probe storm this avoids.
    fn on_probe_lost(&mut self, path_lossy: bool, now: Instant, current_mtu: u16) {
        // We might no longer be searching, e.g. if a black hole was detected
        if let Phase::Searching(state) = &mut self.phase {
            if path_lossy {
                let next_mtud_activation = self.next_activation(now, current_mtu, false);
                self.phase = Phase::Complete(next_mtud_activation);
                return;
            }
            state.in_flight_probe = None;
            state.lost_probe_count += 1;
        }
    }

    /// Called when a black hole is detected
    fn on_black_hole_detected(&mut self, now: Instant, previous_mtu: u16) {
        // Stop searching, if applicable, and reset the timer
        if !self.config.black_hole_recovery {
            self.phase = Phase::Complete(now + self.config.black_hole_cooldown);
            return;
        }
        // Every verdict waits the cooldown. Growing the wait on each verdict
        // saves none of them (each is the loss that declared it) and holds a
        // path whose squeeze comes and goes at the floor longer; only searches
        // that end short grow the backoff.
        match self.recovering_to {
            Some(target) => self.recovering_to = Some(target.max(previous_mtu)),
            None => {
                self.recovering_to = Some(previous_mtu);
                self.recovery_backoff = self.config.black_hole_cooldown;
            }
        }
        self.last_wait = self.config.black_hole_cooldown;
        let next_mtud_activation = now + self.config.black_hole_cooldown;
        self.phase = Phase::Complete(next_mtud_activation);
    }
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// We haven't started polling yet
    Initial,
    /// We are currently searching for a higher PMTU
    Searching(SearchState),
    /// Searching has completed and will be triggered again at the provided instant
    Complete(Instant),
}

#[derive(Debug, Clone, Copy)]
struct SearchState {
    /// The lower bound for the current binary search
    lower_bound: u16,
    /// The upper bound for the current binary search
    upper_bound: u16,
    /// The minimum change to stop the current binary search
    minimum_change: u16,
    /// The UDP payload size we last sent a probe for
    last_probed_mtu: u16,
    /// Packet number of an in-flight probe (if any)
    in_flight_probe: Option<u64>,
    /// Lost probes at the current probe size
    lost_probe_count: usize,
}

impl SearchState {
    /// Creates a new search state, with the specified lower bound (the upper bound is derived from
    /// the config and the peer's `max_udp_payload_size` transport parameter)
    fn new(
        mut lower_bound: u16,
        peer_max_udp_payload_size: u16,
        config: &MtuDiscoveryConfig,
    ) -> Self {
        lower_bound = lower_bound.min(peer_max_udp_payload_size);
        let upper_bound = config
            .upper_bound
            .clamp(lower_bound, peer_max_udp_payload_size);

        Self {
            in_flight_probe: None,
            lost_probe_count: 0,
            lower_bound,
            upper_bound,
            minimum_change: config.minimum_change,
            // During initialization, we consider the lower bound to have already been
            // successfully probed
            last_probed_mtu: lower_bound,
        }
    }

    /// Determines the next MTU to probe using binary search
    fn next_mtu_to_probe(&mut self, last_probe_succeeded: bool) -> Option<u16> {
        debug_assert_eq!(self.in_flight_probe, None);

        if last_probe_succeeded {
            self.lower_bound = self.last_probed_mtu;
        } else {
            self.upper_bound = self.last_probed_mtu - 1;
        }

        let next_mtu = (self.lower_bound as i32 + self.upper_bound as i32) / 2;

        // Binary search stopping condition
        if ((next_mtu - self.last_probed_mtu as i32).unsigned_abs() as u16) < self.minimum_change {
            // Special case: if the upper bound is far enough, we want to probe it as a last
            // step (otherwise we will never achieve the upper bound)
            if self.upper_bound.saturating_sub(self.last_probed_mtu) >= self.minimum_change {
                return Some(self.upper_bound);
            }

            return None;
        }

        Some(next_mtu as u16)
    }
}

/// Judges whether packet loss might indicate a drop in MTU
///
/// Our MTU black hole detection scheme is a heuristic based on the order in which packets were sent
/// (the packet number order), their sizes, and which are deemed lost.
///
/// First, contiguous groups of lost packets ("loss bursts") are aggregated, because a group of
/// packets all lost together were probably lost for the same reason.
///
/// A loss burst is deemed "suspicious" if it contains no packets that are (a) smaller than the
/// minimum MTU or (b) smaller than a more recent acknowledged packet, because such a burst could be
/// fully explained by a reduction in MTU.
///
/// When the number of suspicious loss bursts exceeds [`BLACK_HOLE_THRESHOLD`], we judge the
/// evidence for an MTU black hole to be sufficient.
#[derive(Clone)]
struct BlackHoleDetector {
    /// Packet loss bursts currently considered suspicious
    suspicious_loss_bursts: Vec<LossBurst>,
    /// Loss burst currently being aggregated, if any
    current_loss_burst: Option<CurrentLossBurst>,
    /// Packet number of the biggest packet larger than `min_mtu` which we've received
    /// acknowledgment of more recently than any suspicious loss burst, if any
    largest_post_loss_packet: u64,
    /// The maximum of `min_mtu` and the size of `largest_post_loss_packet`, or exactly `min_mtu` if
    /// no larger packets have been received since the most recent loss burst.
    acked_mtu: u16,
    /// The UDP payload size guaranteed to be supported by the network
    min_mtu: u16,
}

impl BlackHoleDetector {
    fn new(min_mtu: u16) -> Self {
        Self {
            suspicious_loss_bursts: Vec::with_capacity(BLACK_HOLE_THRESHOLD + 1),
            current_loss_burst: None,
            largest_post_loss_packet: 0,
            acked_mtu: min_mtu,
            min_mtu,
        }
    }

    fn on_probe_acked(&mut self, pn: u64, len: u16) {
        // MTU probes are always larger than the previous MTU, so no previous loss bursts are
        // suspicious. At most one MTU probe is in flight at a time, so we don't need to worry about
        // reordering between them.
        self.suspicious_loss_bursts.clear();
        self.acked_mtu = len;
        // This might go backwards, but that's okay: a successful ACK means we haven't yet judged a
        // more recently sent packet lost, and we just want to track the largest packet that's been
        // successfully delivered more recently than a loss.
        self.largest_post_loss_packet = pn;
    }

    fn on_non_probe_acked(&mut self, pn: u64, len: u16) {
        if len < self.acked_mtu {
            // We've already seen a larger packet since the most recent suspicious loss burst;
            // nothing to do.
            return;
        }
        if len == self.acked_mtu {
            // Another delivery of the largest size seen since the most recent suspicious loss
            // burst. It doesn't raise `acked_mtu`, but loss bursts that precede it cannot be
            // explained by an MTU reduction either, so remember it as the newest such delivery.
            self.largest_post_loss_packet = self.largest_post_loss_packet.max(pn);
            return;
        }
        self.acked_mtu = len;
        // This might go backwards, but that's okay as described in `on_probe_acked`.
        self.largest_post_loss_packet = pn;
        // Loss bursts packets smaller than this are retroactively deemed non-suspicious.
        self.suspicious_loss_bursts
            .retain(|burst| burst.smallest_packet_size > len);
    }

    fn on_non_probe_lost(&mut self, pn: u64, len: u16) {
        // A loss burst is a group of consecutive packets that are declared lost, so a distance
        // greater than 1 indicates a new burst
        let end_last_burst = self
            .current_loss_burst
            .as_ref()
            .is_some_and(|current| pn - current.latest_non_probe != 1);

        if end_last_burst {
            self.finish_loss_burst();
        }

        self.current_loss_burst = Some(CurrentLossBurst {
            latest_non_probe: pn,
            smallest_packet_size: self
                .current_loss_burst
                .map_or(len, |prev| cmp::min(prev.smallest_packet_size, len)),
        });
    }

    fn black_hole_detected(&mut self) -> bool {
        self.finish_loss_burst();

        if self.suspicious_loss_bursts.len() <= BLACK_HOLE_THRESHOLD {
            return false;
        }

        self.suspicious_loss_bursts.clear();

        true
    }

    /// Marks the end of the current loss burst, checking whether it was suspicious
    fn finish_loss_burst(&mut self) {
        let Some(burst) = self.current_loss_burst.take() else {
            return;
        };
        // If a loss burst contains a packet smaller than the minimum MTU or a more recently
        // transmitted packet, it is not suspicious.
        if burst.smallest_packet_size <= self.min_mtu
            || (burst.latest_non_probe < self.largest_post_loss_packet
                && burst.smallest_packet_size <= self.acked_mtu)
        {
            return;
        }
        // The loss burst is now deemed suspicious.

        // A suspicious loss burst more recent than `largest_post_loss_packet` invalidates it. This
        // makes `acked_mtu` a conservative approximation. Ideally we'd update `safe_mtu` and
        // `largest_post_loss_packet` to describe the largest acknowledged packet sent later than
        // this burst, but that would require tracking the size of an unpredictable number of
        // recently acknowledged packets, and erring on the side of false positives is safe.
        if burst.latest_non_probe > self.largest_post_loss_packet {
            self.acked_mtu = self.min_mtu;
        }

        let burst = LossBurst {
            smallest_packet_size: burst.smallest_packet_size,
        };

        if self.suspicious_loss_bursts.len() <= BLACK_HOLE_THRESHOLD {
            self.suspicious_loss_bursts.push(burst);
            return;
        }

        // To limit memory use, only track the most suspicious loss bursts.
        let smallest = self
            .suspicious_loss_bursts
            .iter_mut()
            .min_by_key(|prev| prev.smallest_packet_size)
            .filter(|prev| prev.smallest_packet_size < burst.smallest_packet_size);
        if let Some(smallest) = smallest {
            *smallest = burst;
        }
    }

    #[cfg(test)]
    fn suspicious_loss_burst_count(&self) -> usize {
        self.suspicious_loss_bursts.len()
    }

    #[cfg(test)]
    fn largest_non_probe_lost(&self) -> Option<u64> {
        self.current_loss_burst.as_ref().map(|x| x.latest_non_probe)
    }
}

#[derive(Copy, Clone)]
struct LossBurst {
    smallest_packet_size: u16,
}

#[derive(Copy, Clone)]
struct CurrentLossBurst {
    smallest_packet_size: u16,
    latest_non_probe: u64,
}

// Corresponds to the RFC's `MAX_PROBES` constant (see
// https://www.rfc-editor.org/rfc/rfc8899#section-5.1.2)
const MAX_PROBE_RETRANSMITS: usize = 3;
/// Maximum number of suspicious loss bursts that will not trigger black hole detection
const BLACK_HOLE_THRESHOLD: usize = 3;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Duration;
    use crate::MAX_UDP_PAYLOAD;
    use crate::packet::SpaceId;
    use assert_matches::assert_matches;

    fn default_mtud() -> MtuDiscovery {
        let config = MtuDiscoveryConfig::default();
        MtuDiscovery::new(1_200, 1_200, None, config)
    }

    fn completed(mtud: &MtuDiscovery) -> bool {
        matches!(mtud.state.as_ref().unwrap().phase, Phase::Complete(_))
    }

    /// Drives mtud until it reaches `Phase::Completed`
    fn drive_to_completion(
        mtud: &mut MtuDiscovery,
        now: Instant,
        link_payload_size_limit: u16,
    ) -> Vec<u16> {
        drive(mtud, now, link_payload_size_limit, false)
    }

    /// Drives mtud until it reaches `Phase::Completed`, reporting every lost
    /// probe with `path_lossy`: whether ordinary packets were lost with it
    fn drive(
        mtud: &mut MtuDiscovery,
        now: Instant,
        link_payload_size_limit: u16,
        path_lossy: bool,
    ) -> Vec<u16> {
        let mut probed_sizes = Vec::new();
        for probe_pn in 1..100 {
            let result = mtud.poll_transmit(now, probe_pn);

            if completed(mtud) {
                break;
            }

            // "Send" next probe
            assert!(result.is_some());
            let probe_size = result.unwrap();
            probed_sizes.push(probe_size);

            if probe_size <= link_payload_size_limit {
                mtud.on_acked(SpaceId::Data, probe_pn, probe_size);
            } else {
                mtud.on_probe_lost(path_lossy, now);
            }
        }
        probed_sizes
    }

    #[test]
    fn black_hole_detector_ignores_burst_containing_non_suspicious_packet() {
        let mut mtud = default_mtud();
        mtud.on_non_probe_lost(2, 1300);
        mtud.on_non_probe_lost(3, 1300);
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), Some(3));
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);

        mtud.on_non_probe_lost(4, 800);
        assert!(!mtud.black_hole_detected(Instant::now()));
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), None);
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);
    }

    #[test]
    fn black_hole_detector_counts_burst_containing_only_suspicious_packets() {
        let mut mtud = default_mtud();
        mtud.on_non_probe_lost(2, 1300);
        mtud.on_non_probe_lost(3, 1300);
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), Some(3));
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);

        assert!(!mtud.black_hole_detected(Instant::now()));
        assert_eq!(mtud.black_hole_detector.largest_non_probe_lost(), None);
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 1);
    }

    #[test]
    fn a_probe_lost_while_the_path_drops_ordinary_packets_does_not_narrow_the_search() {
        // A lost probe is evidence about the probed SIZE only while the path is
        // otherwise delivering. On a congested link the probe is dropped by the
        // queue like everything else, and reading that as "this size does not
        // fit" walks the upper bound down until the search settles far below the
        // real PMTU. Measured on a member's line: 1017 of 1018 probes lost and
        // the MTU parked at 1200 to 1230 on a path whose real PMTU was 1492.
        let mut mtud = default_mtud();
        let now = Instant::now();
        let first = mtud
            .poll_transmit(now, 1)
            .expect("the first probe goes out");

        mtud.on_probe_lost(true, now);

        assert_eq!(
            mtud.current_mtu(),
            1_200,
            "an inconclusive probe must leave the MTU exactly where it was"
        );
        assert_eq!(
            mtud.poll_transmit(now, 2),
            None,
            "the round must END rather than re-probe, or a permanently lossy \
             link reproduces the probe storm this fixes"
        );
        let retry = mtud
            .poll_transmit(now + Duration::from_secs(600), 3)
            .expect("the search comes back after the interval");
        assert_eq!(
            retry, first,
            "the retry must probe the same size: nothing was learned about it"
        );
    }

    #[test]
    fn a_probe_lost_on_an_otherwise_healthy_path_still_narrows_the_search() {
        // The other half: when only the probe is lost and ordinary traffic flows,
        // the size IS the suspect and the binary search must keep working
        // exactly as upstream. Three retransmits, then a smaller size.
        let mut mtud = default_mtud();
        let now = Instant::now();
        let first = mtud
            .poll_transmit(now, 1)
            .expect("the first probe goes out");
        for pn in 2..=3 {
            mtud.on_probe_lost(false, now);
            assert_eq!(
                mtud.poll_transmit(now, pn),
                Some(first),
                "a probe lost on a clean path is retransmitted at the same size"
            );
        }
        mtud.on_probe_lost(false, now);
        let narrowed = mtud.poll_transmit(now, 4).expect("the search continues");
        assert!(
            narrowed < first,
            "after MAX_PROBE_RETRANSMITS the search must conclude the size is \
             unsupported and try a smaller one, got {narrowed} against {first}"
        );
    }

    #[test]
    fn black_hole_detector_ignores_congestion_loss_on_a_uniform_size_flow() {
        // A bulk flow fills every packet, so a congested link produces loss
        // bursts whose smallest packet is exactly the size that is also getting
        // through. `acked_mtu` then equals the burst's size, and a strictly-less
        // comparison finds no packet "larger than the burst" to exonerate it, so
        // every congestion burst reads as suspicious and four of them reset the
        // MTU to the floor. A same-size packet acked more recently than the
        // burst is the evidence that the size is not the problem.
        let mut mtud = default_mtud();
        let size = 1452;
        let mut pn = 1;
        for _ in 0..8 {
            // What a congested link looks like: some packets through, some lost,
            // all of them the same size, the acks arriving first as quinn
            // processes them (on_ack_received acks, then detects losses).
            mtud.on_acked(SpaceId::Data, pn, size);
            pn += 1;
            mtud.on_non_probe_lost(pn, size);
            pn += 1;
            mtud.on_non_probe_lost(pn, size);
            pn += 1;
            assert!(
                !mtud.black_hole_detected(Instant::now()),
                "congestion on a uniform-size flow must never convict the path \
                 of an MTU black hole (round starting at pn {pn})"
            );
        }
        assert_eq!(
            mtud.current_mtu(),
            default_mtud().current_mtu(),
            "the MTU must not have been reset to the floor"
        );
    }

    #[test]
    fn black_hole_detector_still_catches_a_real_ceiling_on_a_mixed_size_flow() {
        // The other half of the discriminant, and the reason the fix above is a
        // comparison and not a switch: when the packets that get through are
        // SMALLER than the ones that are lost, the size IS the problem and the
        // detector must still fire.
        let mut mtud = default_mtud();
        let mut pn = 1;
        let mut detected = false;
        for _ in 0..8 {
            mtud.on_acked(SpaceId::Data, pn, 1_250);
            pn += 1;
            mtud.on_non_probe_lost(pn, 1_452);
            pn += 1;
            mtud.on_non_probe_lost(pn, 1_452);
            pn += 1;
            if mtud.black_hole_detected(Instant::now()) {
                detected = true;
                break;
            }
        }
        assert!(
            detected,
            "a path that passes 1250 and drops 1452 is an MTU ceiling and must \
             still be detected"
        );
    }

    #[test]
    fn black_hole_detector_ignores_empty_burst() {
        let mut mtud = default_mtud();
        assert!(!mtud.black_hole_detected(Instant::now()));
        assert_eq!(mtud.black_hole_detector.suspicious_loss_burst_count(), 0);
    }

    #[test]
    fn mtu_discovery_disabled_does_nothing() {
        let mut mtud = MtuDiscovery::disabled(1_200, 1_200);
        let probe_size = mtud.poll_transmit(Instant::now(), 0);
        assert_eq!(probe_size, None);
    }

    #[test]
    fn mtu_discovery_disabled_lost_four_packet_bursts_triggers_black_hole_detection() {
        let mut mtud = MtuDiscovery::disabled(1_400, 1_250);
        let now = Instant::now();

        for i in 0..4 {
            // The packets are never contiguous, so each one has its own burst
            mtud.on_non_probe_lost(i * 2, 1300);
        }

        assert!(mtud.black_hole_detected(now));
        assert_eq!(mtud.current_mtu, 1250);
        assert_matches!(mtud.state, None);
    }

    #[test]
    fn mtu_discovery_lost_two_packet_bursts_does_not_trigger_black_hole_detection() {
        let mut mtud = default_mtud();
        let now = Instant::now();

        for i in 0..2 {
            mtud.on_non_probe_lost(i, 1300);
            assert!(!mtud.black_hole_detected(now));
        }
    }

    /// The engine's settings: 2 s cooldown, 60 s interval, recovery on.
    fn recovery_config() -> MtuDiscoveryConfig {
        let mut config = MtuDiscoveryConfig::default();
        config
            .black_hole_cooldown(Duration::from_secs(2))
            .interval(Duration::from_secs(60))
            .black_hole_recovery(true);
        config
    }

    /// A path searched from 1280 under `config`, on a link carrying `limit`.
    fn searched_path_with(now: Instant, config: MtuDiscoveryConfig, limit: u16) -> MtuDiscovery {
        let mut mtud = MtuDiscovery::new(1_280, 1_200, None, config);
        drive_to_completion(&mut mtud, now, limit);
        mtud
    }

    /// A path searched up to 1452 under a 2 s cooldown and a 60 s interval.
    fn searched_path(now: Instant) -> MtuDiscovery {
        let mtud = searched_path_with(now, recovery_config(), 1_452);
        assert_eq!(mtud.current_mtu, 1_452);
        mtud
    }

    /// Four separate bursts of full-size packets: a black-hole verdict.
    fn verdict(mtud: &mut MtuDiscovery, now: Instant, first_pn: u64) {
        for i in 0..4 {
            mtud.on_non_probe_lost(first_pn + i * 2, 1_400);
        }
        assert!(mtud.black_hole_detected(now));
        assert_eq!(mtud.current_mtu, 1_200);
    }

    fn next_activation(mtud: &MtuDiscovery) -> Instant {
        match mtud.state.as_ref().unwrap().phase {
            Phase::Complete(at) => at,
            ref other => panic!("not waiting for a search: {other:?}"),
        }
    }

    /// The gaps between the searches run after a verdict on a path that
    /// carries at most `limit`, starting `searches` of them in a row.
    fn gaps_after_verdict(limit: u16, searches: usize) -> Vec<u64> {
        let mut now = Instant::now();
        let mut mtud = searched_path(now);
        verdict(&mut mtud, now, 1_000);
        let mut gaps = vec![(next_activation(&mtud) - now).as_secs()];
        for _ in 0..searches {
            now = next_activation(&mtud);
            drive_to_completion(&mut mtud, now, limit);
            gaps.push((next_activation(&mtud) - now).as_secs());
        }
        gaps
    }

    #[test]
    fn searches_that_settle_below_the_mtu_lost_to_a_verdict_are_retried_on_a_doubling_backoff() {
        // A squeeze that drops what exceeds 1250 bytes outlives the cooldown:
        // every search settles near 1250, short of the 1452 the path carried.
        assert_eq!(gaps_after_verdict(1_250, 7), [2, 2, 4, 8, 16, 32, 60, 60]);
    }

    #[test]
    fn the_backoff_ends_as_soon_as_a_search_finds_the_previous_mtu_again() {
        let mut now = Instant::now();
        let mut mtud = searched_path(now);
        verdict(&mut mtud, now, 1_000);
        now = next_activation(&mtud);
        drive_to_completion(&mut mtud, now, 1_250);
        now = next_activation(&mtud);
        drive_to_completion(&mut mtud, now, 1_452);
        assert_eq!(mtud.current_mtu, 1_452, "the squeeze is over");
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(60));

        // A verdict long after that starts the backoff from the cooldown again.
        now += Duration::from_secs(3_600);
        verdict(&mut mtud, now, 2_000);
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(2));
        now = next_activation(&mtud);
        drive_to_completion(&mut mtud, now, 1_250);
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(2));
    }

    #[test]
    fn a_search_ended_by_ordinary_loss_after_a_verdict_is_retried_on_the_backoff() {
        let mut now = Instant::now();
        let mut mtud = searched_path(now);
        verdict(&mut mtud, now, 1_000);
        now = next_activation(&mtud);
        assert!(mtud.poll_transmit(now, 3_000).is_some(), "a probe goes out");
        mtud.on_probe_lost(true, now);
        assert_eq!(
            next_activation(&mtud) - now,
            Duration::from_secs(2),
            "not the 60 s interval"
        );
    }

    #[test]
    fn a_path_that_never_declares_a_black_hole_searches_at_the_interval_as_before() {
        let mut now = Instant::now();
        let mut mtud = searched_path(now);
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(60));
        now = next_activation(&mtud);
        assert!(
            mtud.poll_transmit(now, 3_000).is_none(),
            "already at the bound"
        );
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(60));

        // A search ended by ordinary loss waits the interval too.
        let mut fresh = MtuDiscovery::new(1_280, 1_200, None, recovery_config());
        let start = Instant::now();
        assert!(fresh.poll_transmit(start, 1).is_some());
        fresh.on_probe_lost(true, start);
        assert_eq!(next_activation(&fresh) - start, Duration::from_secs(60));
    }

    #[test]
    fn a_really_reduced_path_is_found_and_then_searched_no_more_often_than_the_interval() {
        // The path really dropped to 1300: every search finds 1300 (short of
        // 1452), the backoff climbs to the interval and stays there.
        let gaps = gaps_after_verdict(1_300, 10);
        assert_eq!(gaps[..7], [2, 2, 4, 8, 16, 32, 60]);
        assert!(gaps[7..].iter().all(|&g| g == 60), "{gaps:?}");
    }

    #[test]
    fn a_verdict_soon_after_a_recovery_waits_only_the_cooldown() {
        // A squeeze that comes and goes: each verdict is followed by a search
        // that finds the full MTU again. Growing the wait on each verdict does
        // not save a single verdict (each one is the loss that declared it)
        // and holds the path at the floor longer, so every verdict waits the
        // cooldown.
        let mut now = Instant::now();
        let mut mtud = searched_path(now);
        for round in 0..5u64 {
            verdict(&mut mtud, now, 10_000 * (round + 1));
            assert_eq!(
                next_activation(&mtud) - now,
                Duration::from_secs(2),
                "round {round}"
            );
            now = next_activation(&mtud);
            drive_to_completion(&mut mtud, now, 1_452);
            assert_eq!(mtud.current_mtu, 1_452);
        }
    }

    #[test]
    fn a_verdict_during_a_recovery_waits_the_cooldown_and_keeps_the_backoff() {
        let mut now = Instant::now();
        let mut mtud = searched_path(now);
        verdict(&mut mtud, now, 1_000);
        let mut gaps = Vec::new();
        for _ in 0..2 {
            now = next_activation(&mtud);
            drive_to_completion(&mut mtud, now, 1_300);
            gaps.push((next_activation(&mtud) - now).as_secs());
        }
        assert_eq!(gaps, [2, 4]);
        // The squeeze tightens: a verdict on the 1300 the searches found.
        verdict(&mut mtud, now, 5_000);
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(2));
        now = next_activation(&mtud);
        drive_to_completion(&mut mtud, now, 1_300);
        assert_eq!(
            next_activation(&mtud) - now,
            Duration::from_secs(8),
            "the backoff goes on where it was"
        );
        assert_eq!(
            mtud.recovering_to(),
            Some(1_452),
            "the target is the larger MTU"
        );
    }

    #[test]
    fn without_black_hole_recovery_a_search_short_of_the_previous_mtu_waits_the_interval() {
        // The knob's default keeps the fork.17 behaviour.
        let mut config = recovery_config();
        config.black_hole_recovery(false);
        let mut now = Instant::now();
        let mut mtud = searched_path_with(now, config, 1_452);
        verdict(&mut mtud, now, 1_000);
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(2));
        now = next_activation(&mtud);
        drive_to_completion(&mut mtud, now, 1_250);
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(60));
        now = next_activation(&mtud);
        assert!(mtud.poll_transmit(now, 3_000).is_some());
        mtud.on_probe_lost(true, now);
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(60));
    }

    #[test]
    fn a_search_from_the_floor_that_stops_within_minimum_change_of_the_previous_mtu_has_found_it() {
        // A link carrying 1444: the search from 1280 and the search from the
        // 1200 floor walk different binary searches and stop at different
        // sizes, both within `minimum_change` of the real limit.
        let mut now = Instant::now();
        let mut mtud = searched_path_with(now, recovery_config(), 1_444);
        let before = mtud.current_mtu;
        verdict(&mut mtud, now, 1_000);
        now = next_activation(&mtud);
        drive_to_completion(&mut mtud, now, 1_444);
        let after = mtud.current_mtu;
        assert!(
            after < before && before - after < 20,
            "the two searches must land on different sizes within 20 bytes: \
             {before} then {after}"
        );
        assert_eq!(
            next_activation(&mtud) - now,
            Duration::from_secs(60),
            "found again: no more backoff"
        );
        assert_eq!(mtud.state.as_ref().unwrap().recovering_to, None);
    }

    #[test]
    fn a_search_at_the_capped_backoff_that_falls_short_takes_the_path_mtu_as_the_new_baseline() {
        // The path really dropped to 1300. Once a search run at the capped
        // backoff still finds 1300, 1300 is the path's MTU: a later verdict is
        // a first verdict again, and its search finds 1300 after the cooldown.
        let mut now = Instant::now();
        let mut mtud = searched_path(now);
        verdict(&mut mtud, now, 1_000);
        let mut gaps = Vec::new();
        for _ in 0..8 {
            now = next_activation(&mtud);
            drive_to_completion(&mut mtud, now, 1_300);
            gaps.push((next_activation(&mtud) - now).as_secs());
        }
        assert_eq!(gaps, [2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(mtud.state.as_ref().unwrap().recovering_to, None);

        verdict(&mut mtud, now, 5_000);
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(2));
        now = next_activation(&mtud);
        drive_to_completion(&mut mtud, now, 1_300);
        assert!(mtud.current_mtu + 20 > 1_300, "{}", mtud.current_mtu);
        assert_eq!(
            next_activation(&mtud) - now,
            Duration::from_secs(60),
            "recovered after one cooldown"
        );
    }

    #[test]
    fn a_capped_search_ended_by_ordinary_loss_measured_nothing_and_keeps_the_target() {
        // Loss on every size for minutes: every search ends early on ordinary
        // loss, the floor is not a measurement, and must not become the path's
        // baseline once the backoff reaches the interval.
        let mut now = Instant::now();
        let mut mtud = searched_path(now);
        verdict(&mut mtud, now, 1_000);
        let mut gaps = Vec::new();
        for _ in 0..9 {
            now = next_activation(&mtud);
            drive(&mut mtud, now, 1_250, true);
            gaps.push((next_activation(&mtud) - now).as_secs());
        }
        assert_eq!(gaps, [2, 4, 8, 16, 32, 60, 60, 60, 60]);
        assert_eq!(mtud.recovering_to(), Some(1_452), "nothing was measured");

        // The loss stops: a clean search finds 1452 and ends the recovery.
        now = next_activation(&mtud);
        drive_to_completion(&mut mtud, now, 1_452);
        assert_eq!(mtud.current_mtu, 1_452);
        assert_eq!(mtud.recovering_to(), None);
    }

    #[test]
    fn the_backoff_saturates_instead_of_overflowing() {
        let mut config = recovery_config();
        config.interval(Duration::from_secs(8));
        let mut mtud = MtuDiscovery::new(1_280, 1_200, None, config);
        let state = mtud.state.as_mut().unwrap();
        state.recovery_backoff = Duration::MAX;
        let now = Instant::now();
        assert_eq!(state.backoff_step(now), now + Duration::from_secs(8));
        assert_eq!(state.recovery_backoff, Duration::from_secs(8));
    }

    #[test]
    fn a_cooldown_longer_than_the_interval_waits_the_cooldown_then_the_interval() {
        let mut config = recovery_config();
        config.black_hole_cooldown(Duration::from_secs(120));
        let mut now = Instant::now();
        let mut mtud = searched_path_with(now, config, 1_452);
        verdict(&mut mtud, now, 1_000);
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(120));
        for _ in 0..3 {
            now = next_activation(&mtud);
            drive_to_completion(&mut mtud, now, 1_250);
            assert_eq!(next_activation(&mtud) - now, Duration::from_secs(60));
        }
        // A later verdict waits the cooldown again.
        verdict(&mut mtud, now, 5_000);
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(120));
    }

    #[test]
    fn a_verdict_long_after_the_last_recovery_starts_again_from_the_cooldown() {
        let mut now = Instant::now();
        let mut mtud = searched_path(now);
        for round in 0..4u64 {
            verdict(&mut mtud, now, 10_000 * (round + 1));
            assert_eq!(next_activation(&mtud) - now, Duration::from_secs(2));
            now = next_activation(&mtud);
            drive_to_completion(&mut mtud, now, 1_452);
            // One quiet interval after the recovery.
            now += Duration::from_secs(60);
        }
    }

    #[test]
    fn searches_ended_by_ordinary_loss_alongside_the_probe_keep_the_backoff_until_one_is_clean() {
        let mut now = Instant::now();
        let mut mtud = searched_path(now);
        verdict(&mut mtud, now, 1_000);
        let mut gaps = Vec::new();
        for _ in 0..3 {
            now = next_activation(&mtud);
            drive(&mut mtud, now, 1_250, true);
            assert_eq!(mtud.current_mtu, 1_200, "a lossy search learns nothing");
            gaps.push((next_activation(&mtud) - now).as_secs());
        }
        assert_eq!(gaps, [2, 4, 8]);
        now = next_activation(&mtud);
        drive(&mut mtud, now, 1_452, true);
        assert_eq!(mtud.current_mtu, 1_452, "no probe lost, the path is back");
        assert_eq!(next_activation(&mtud) - now, Duration::from_secs(60));
    }

    #[test]
    fn mtu_discovery_lost_four_packet_bursts_triggers_black_hole_detection_and_resets_timer() {
        let mut mtud = default_mtud();
        let now = Instant::now();

        for i in 0..4 {
            // The packets are never contiguous, so each one has its own burst
            mtud.on_non_probe_lost(i * 2, 1300);
        }

        assert!(mtud.black_hole_detected(now));
        assert_eq!(mtud.current_mtu, 1200);
        if let Phase::Complete(next_mtud_activation) = mtud.state.unwrap().phase {
            assert_eq!(next_mtud_activation, now + Duration::from_secs(60));
        } else {
            panic!("Unexpected MTUD phase!");
        }
    }

    #[test]
    fn mtu_discovery_after_complete_reactivates_when_interval_elapsed() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(9_000);
        let mut mtud = MtuDiscovery::new(1_200, 1_200, None, config);
        let now = Instant::now();
        drive_to_completion(&mut mtud, now, 1_500);

        // Polling right after completion does not cause new packets to be sent
        assert_eq!(mtud.poll_transmit(now, 42), None);
        assert!(completed(&mtud));
        assert_eq!(mtud.current_mtu, 1_471);

        // Polling after the interval has passed does (taking the current mtu as lower bound)
        assert_eq!(
            mtud.poll_transmit(now + Duration::from_secs(600), 43),
            Some(5235)
        );

        match mtud.state.unwrap().phase {
            Phase::Searching(state) => {
                assert_eq!(state.lower_bound, 1_471);
                assert_eq!(state.upper_bound, 9_000);
            }
            _ => {
                panic!("Unexpected MTUD phase!")
            }
        }
    }

    #[test]
    fn mtu_discovery_lost_three_probes_lowers_probe_size() {
        let mut mtud = default_mtud();

        let mut probe_sizes = (0..4).map(|i| {
            let probe_size = mtud.poll_transmit(Instant::now(), i);
            assert!(probe_size.is_some(), "no probe returned for packet {i}");

            mtud.on_probe_lost(false, Instant::now());
            probe_size.unwrap()
        });

        // After the first probe is lost, it gets retransmitted twice
        let first_probe_size = probe_sizes.next().unwrap();
        for _ in 0..2 {
            assert_eq!(probe_sizes.next().unwrap(), first_probe_size)
        }

        // After the third probe is lost, we decrement our probe size
        let fourth_probe_size = probe_sizes.next().unwrap();
        assert!(fourth_probe_size < first_probe_size);
        assert_eq!(
            fourth_probe_size,
            first_probe_size - (first_probe_size - 1_200) / 2 - 1
        );
    }

    #[test]
    fn mtu_discovery_with_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut mtud = default_mtud();

        mtud.on_peer_max_udp_payload_size_received(1300);
        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(mtud.state.as_ref().unwrap().peer_max_udp_payload_size, 1300);
        assert_eq!(mtud.current_mtu, 1300);
        let expected_probed_sizes = &[1250, 1275, 1300];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_with_previous_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut mtud = MtuDiscovery::new(1500, 1_200, Some(1400), MtuDiscoveryConfig::default());

        assert_eq!(mtud.current_mtu, 1400);
        assert_eq!(mtud.state.as_ref().unwrap().peer_max_udp_payload_size, 1400);

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        assert_eq!(mtud.current_mtu, 1400);
        assert!(probed_sizes.is_empty());
        assert!(completed(&mtud));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "Transport parameters received after MTU probing started")]
    fn mtu_discovery_with_peer_max_udp_payload_size_during_search_panics() {
        let mut mtud = default_mtud();
        assert!(mtud.poll_transmit(Instant::now(), 0).is_some());
        assert!(matches!(
            mtud.state.as_ref().unwrap().phase,
            Phase::Searching(_)
        ));
        mtud.on_peer_max_udp_payload_size_received(1300);
    }

    #[test]
    fn mtu_discovery_with_1500_limit() {
        let mut mtud = default_mtud();

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        let expected_probed_sizes = &[1326, 1389, 1420, 1452];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert_eq!(mtud.current_mtu, 1452);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_with_1500_limit_and_10000_upper_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(10_000);
        let mut mtud = MtuDiscovery::new(1_200, 1_200, None, config);

        let probed_sizes = drive_to_completion(&mut mtud, Instant::now(), 1500);

        let expected_probed_sizes = &[
            5600, 5600, 5600, 3399, 3399, 3399, 2299, 2299, 2299, 1749, 1749, 1749, 1474, 1611,
            1611, 1611, 1542, 1542, 1542, 1507, 1507, 1507,
        ];
        assert_eq!(probed_sizes, expected_probed_sizes);
        assert_eq!(mtud.current_mtu, 1474);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_no_lost_probes_finds_maximum_udp_payload() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(MAX_UDP_PAYLOAD);
        let mut mtud = MtuDiscovery::new(1200, 1200, None, config);

        drive_to_completion(&mut mtud, Instant::now(), u16::MAX);

        assert_eq!(mtud.current_mtu, 65527);
        assert!(completed(&mtud));
    }

    #[test]
    fn mtu_discovery_lost_half_of_probes_finds_maximum_udp_payload() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(MAX_UDP_PAYLOAD);
        let mut mtud = MtuDiscovery::new(1200, 1200, None, config);

        let now = Instant::now();
        let mut iterations = 0;
        for i in 1..100 {
            iterations += 1;

            let probe_pn = i * 2 - 1;
            let other_pn = i * 2;

            let result = mtud.poll_transmit(Instant::now(), probe_pn);

            if completed(&mtud) {
                break;
            }

            // "Send" next probe
            assert!(result.is_some());
            assert!(mtud.in_flight_mtu_probe().is_some());

            // Nothing else to send while the probe is in-flight
            assert_matches!(mtud.poll_transmit(now, other_pn), None);

            if i % 2 == 0 {
                // ACK probe and ensure it results in an increase of current_mtu
                let previous_max_size = mtud.current_mtu;
                mtud.on_acked(SpaceId::Data, probe_pn, result.unwrap());
                println!(
                    "ACK packet {}. Previous MTU = {previous_max_size}. New MTU = {}",
                    result.unwrap(),
                    mtud.current_mtu
                );
                // assert!(mtud.current_mtu > previous_max_size);
            } else {
                mtud.on_probe_lost(false, now);
            }
        }

        assert_eq!(iterations, 25);
        assert_eq!(mtud.current_mtu, 65527);
        assert!(completed(&mtud));
    }

    #[test]
    fn search_state_lower_bound_higher_than_upper_bound_clamps_upper_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(1400);

        let state = SearchState::new(1500, u16::MAX, &config);
        assert_eq!(state.lower_bound, 1500);
        assert_eq!(state.upper_bound, 1500);
    }

    #[test]
    fn search_state_lower_bound_higher_than_peer_max_udp_payload_size_clamps_lower_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(9000);

        let state = SearchState::new(1500, 1300, &config);
        assert_eq!(state.lower_bound, 1300);
        assert_eq!(state.upper_bound, 1300);
    }

    #[test]
    fn search_state_upper_bound_higher_than_peer_max_udp_payload_size_clamps_upper_bound() {
        let mut config = MtuDiscoveryConfig::default();
        config.upper_bound(9000);

        let state = SearchState::new(1200, 1450, &config);
        assert_eq!(state.lower_bound, 1200);
        assert_eq!(state.upper_bound, 1450);
    }

    // Loss of packets larger than have been acknowledged should indicate a black hole
    #[test]
    fn simple_black_hole_detection() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1300);
        for i in 0..BLACK_HOLE_THRESHOLD {
            bhd.on_non_probe_lost(i as u64 * 2, 1400);
        }
        // But not before `BLACK_HOLE_THRESHOLD + 1` bursts
        assert!(!bhd.black_hole_detected());
        bhd.on_non_probe_lost(BLACK_HOLE_THRESHOLD as u64 * 2, 1400);
        assert!(bhd.black_hole_detected());
    }

    // Loss of packets followed in transmission order by confirmation of a larger packet should not
    // indicate a black hole
    #[test]
    fn non_suspicious_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1500);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2, 1400);
        }
        assert!(!bhd.black_hole_detected());
    }

    // Loss of packets smaller than have been acknowledged previously should still indicate a black
    // hole
    #[test]
    fn dynamic_mtu_reduction() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked(0, 1500);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2, 1400);
        }
        assert!(bhd.black_hole_detected());
    }

    // Bursts containing heterogeneous packets are judged based on the smallest
    #[test]
    fn mixed_non_suspicious_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 3, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 3, 1500);
            bhd.on_non_probe_lost(i as u64 * 3 + 1, 1300);
        }
        assert!(!bhd.black_hole_detected());
    }

    // Multi-packet bursts are only counted once
    #[test]
    fn bursts_count_once() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 3, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD) {
            bhd.on_non_probe_lost(i as u64 * 3, 1500);
            bhd.on_non_probe_lost(i as u64 * 3 + 1, 1500);
        }
        assert!(!bhd.black_hole_detected());
        bhd.on_non_probe_lost(BLACK_HOLE_THRESHOLD as u64 * 3, 1500);
        assert!(bhd.black_hole_detected());
    }

    // Non-suspicious bursts don't interfere with detection of suspicious bursts
    #[test]
    fn interleaved_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 4, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 4, 1500);
            bhd.on_non_probe_lost(i as u64 * 4 + 2, 1300);
        }
        assert!(bhd.black_hole_detected());
    }

    // Bursts that are non-suspicious before a delivered packet become suspicious past it
    #[test]
    fn suspicious_after_acked() {
        let mut bhd = BlackHoleDetector::new(1200);
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1400);
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2, 1300);
        }
        assert!(
            !bhd.black_hole_detected(),
            "1300 byte losses preceding a 1400 byte delivery are not suspicious"
        );
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost((BLACK_HOLE_THRESHOLD as u64 + 1 + i as u64) * 2, 1300);
        }
        assert!(
            bhd.black_hole_detected(),
            "1300 byte losses following a 1400 byte delivery are suspicious"
        );
    }

    // Loss bursts that precede the delivery of another packet of the largest size seen so far
    // are not suspicious: that delivery proves the path still carries packets of that size, even
    // though it does not raise `acked_mtu`. This is the steady state of a bulk transfer, where
    // every packet is full-size and one ACK typically both confirms new packets and reveals
    // older losses.
    #[test]
    fn equal_size_delivery_clears_preceding_bursts() {
        let mut bhd = BlackHoleDetector::new(1200);
        // A full-size packet was delivered long ago...
        bhd.on_non_probe_acked(0, 1400);
        // ...and a newer full-size packet is delivered now, before loss detection runs
        bhd.on_non_probe_acked((BLACK_HOLE_THRESHOLD + 1) as u64 * 2, 1400);
        // Loss detection then reveals bursts that were transmitted before that delivery
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost(i as u64 * 2 + 1, 1400);
        }
        assert!(
            !bhd.black_hole_detected(),
            "full-size losses preceding a full-size delivery are not suspicious"
        );
        // Full-size losses transmitted after the last delivery are still suspicious
        for i in 0..(BLACK_HOLE_THRESHOLD + 1) {
            bhd.on_non_probe_lost((BLACK_HOLE_THRESHOLD as u64 + 1 + i as u64) * 2 + 1, 1400);
        }
        assert!(
            bhd.black_hole_detected(),
            "full-size losses following the last full-size delivery are suspicious"
        );
    }

    // Acknowledgment of a packet marks prior loss bursts with the same packet size as
    // non-suspicious
    #[test]
    fn retroactively_non_suspicious() {
        let mut bhd = BlackHoleDetector::new(1200);
        for i in 0..BLACK_HOLE_THRESHOLD {
            bhd.on_non_probe_lost(i as u64 * 2, 1400);
        }
        bhd.on_non_probe_acked(BLACK_HOLE_THRESHOLD as u64 * 2, 1400);
        bhd.on_non_probe_lost(BLACK_HOLE_THRESHOLD as u64 * 2 + 1, 1400);
        assert!(!bhd.black_hole_detected());
    }
}
