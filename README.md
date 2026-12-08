<p align="center">
  <img src=".github/warren-logo.svg" alt="Warren" width="130"/>
</p>

# warren-quinn

A thin fork of [quinn](https://github.com/quinn-rs/quinn) (quinn 0.11.12,
quinn-proto 0.11.19, quinn-udp 0.6.1) carrying a small set of transport
deltas, published as renamed crates so downstreams inherit them transitively
(no `[patch.crates-io]` required):

- `warren-quinn` (lib `quinn`)
- `warren-quinn-proto` (lib `quinn_proto`)
- `warren-quinn-udp` (lib `quinn_udp`)

The lib names are unchanged, so consumers depend with a package rename and keep
`use quinn` untouched:

```toml
quinn = { git = "https://github.com/WarrenBrowse/warren-quinn", tag = "v0.11.19-fork.19", package = "warren-quinn" }
```

The fork level `N` in `-fork.<N>` is repo-wide: all three crates bump it in
lockstep (quinn `0.11.12-fork.19`, quinn-proto `0.11.19-fork.19`, quinn-udp
`0.6.1-fork.19`).

`v0.11.16-fork.8` was cut only after a Hetzner A/B bench cleared the behaviour
changes folded in from upstream 0.11.15/0.11.16, chiefly the **BBR RNG switch
to PCG**, which lands in the default congestion controller, and the CUBIC
fast-convergence fix. Tunnel TCP came back flat within ±0.5% against the
`fork.6` baseline on the same hardware (report:
`warren-core/bench/results/2026-07-13_QUINN-FORK8_ab-hetzner.md`). A tag is
never cut on this repo without that bench.

`v0.11.19-fork.16`, the re-sync onto upstream quinn-proto 0.11.19, cleared
the same gate on 2026-10-13: six interleaved blocks on two ccx23 boxes, tunnel
TCP up 427.4 to 429.3 Mbit/s (+0.4%) and down 752.6 to 771.0 Mbit/s (+2.5%),
with the out-of-tunnel control moving more than either.

`v0.11.19-fork.17` adds one upstream security backport to the quinn-udp
overlay and nothing else (see "Upstream backports on the quinn-udp overlay"
below). It was cut without the A/B bench because the changed function,
`recv_single`, is not on the benched datapath: the Linux exits and clients
receive through `recvmmsg`, and Apple hosts through `recvmsg_x` whenever the
fast datapath resolves.

`v0.11.19-fork.18` adds delta 11 (the black-hole recovery backoff, below) and
one upstream backport to `quinn` (below). Delta 11 changes behaviour only
after a black-hole verdict and only with its knob on, so its gate was the
recovery it exists for plus a no-regression check, both on one Hetzner lane
with the arms interleaved (warren-core `bench/results`, the third
iroh-over-Warren bench, 2026-12-05). After a 5 s squeeze of large packets on
one leg, the leg was back at its MTU 3.4 to 3.9 s after the squeeze against
57.3 to 57.6 s on fork.17 (n = 5 each); after 30 s, 3.0 to 3.3 s against 32.3
to 32.6 s; with eight bonded legs all convicted, 2.4 to 7.6 s against 48.7 to
54.6 s (n = 3). With no impairment neither arm declared a verdict (n = 5), and
doc 22's throughput suite stayed within noise: tunnel TCP up 570 against
583.5 Mbit/s, down 939 against 927.5 (medians of four interleaved blocks, the
out-of-tunnel control steady at 16.4 to 17.0 Gbit/s).

`v0.11.19-fork.19` adds delta 12 (below), the negotiated key-exchange group
readable on `HandshakeData` in every build, and nothing else. It was cut
without the A/B bench because it changes no behaviour: the field is filled
only when a caller asks for the handshake data, from a value rustls already
holds.

## Upstream base (true git ancestry)

`main` sits directly on upstream git history: upstream branch `0.11.x` at
commit `8192ed39` (tag `quinn-proto-0.11.19`, which also carries quinn
0.11.12 from tag `quinn-0.11.12`), followed by one fork commit per concern.
`git log upstream/0.11.x..main` therefore lists only fork commits, and moving to a newer upstream 0.11.x state is a plain `git rebase`
or merge instead of a tree reconstruction. `main` is protected against
force-push since fork.16, so the move onto `8192ed39` lands as a merge of the
upstream tag whose tree is the rebased fork: the one-commit-per-delta form of
that state is the branch `rebased/fork.16`, which the patch files below are
generated from.

### What the move from `d2cf48f1` to `8192ed39` brought in

19 upstream commits (quinn-proto 0.11.18 and 0.11.19, quinn 0.11.12). They
clear the three RustSec advisories that the advisory watch matched against
the old base version:

- **`4c929554`** (upstream PR #2868): RUSTSEC-2026-0338, a remote peer can
  panic quinn-proto with zero-length STREAM frames during unordered reads
  (empty ranges in `RangeSet::replace`).
- **`9a66201e`** (upstream PR #2868): RUSTSEC-2026-0340, a peer's minimum ACK
  delay can panic quinn-proto when ACK_FREQUENCY transmission is enabled.
- RUSTSEC-2026-0343 (upstream PR #2806, the double subtraction when evicting
  outgoing datagrams) was already fixed in the previous base by `f650e0f2`,
  and the fork's own send queue replaces that buffer; the watch matched it on
  the base version number alone.

`3c0adcc0` and `abca0089` bound stream send memory (abandoned send buffers
released on reset, send windows budgeted against retained storage).

One upstream behaviour change lands on a fork delta: **`8ada074d`** pads
Initial datagrams to the configured `min_mtu` instead of the fixed 1200 bytes,
on the same two `pad_to` calls as delta 1. The resolution pads to the larger
of `initial_datagram_min_size` and upstream's `min_mtu`, clamped to the path
MTU, so the knob at its default reproduces upstream's new behaviour and a
Warren floor above `min_mtu` still wins. The same commit's test
`min_mtu_does_not_pad_application_data` calls the datagram `send` without the
`now` argument the fork's AQM queue takes; the call site is adapted inside the
datagram send-queue commit.

The rest are upstream correctness fixes: a potential CID leak in
`connect()`, state cleanup when a transmit fails, a stale waker in blocked
readers, cancellation-safe `handshake_data`, `MAX_STREAM_DATA` checked against
the limit on remote bidi streams, close-frame space reserved after large
Initial headers, Initial tokens that would prevent packet construction
rejected, `wait_idle` woken when the endpoint driver drops, and
semver-compatible dependency updates. The two `udp` commits (`6862d3dc`,
`8192ed39`) touch the 0.5 line that the overlay below replaces, so they do not
reach the fork.

One deliberate mix: `quinn-udp` is not the 0.5.15 of branch 0.11.x but an
overlay of tag `quinn-udp-0.6.1` (commit `38c036ad`, upstream **main**
lineage), because the Apple fast-datapath work targets the udp 0.6 line. The
overlay is its own commit and brings the `[workspace.lints]` table that udp
0.6.1 expects into the 0.11.x workspace root. The overlay was not moved to
`quinn-udp-0.6.3` in the `8192ed39` re-sync: 0.6.3 carries upstream's own
Apple fast datapath (`apple_fast.rs`, superseding delta 4) and splits
`unix.rs` into a `linux.rs` backend, so moving to it is a datapath change of
its own, with its own A/B bench and an Apple and Windows validation. Upstream
fixes it would bring include three cmsg aliasing fixes (soundness, no
advisory); the receive-error handling ahead of truncation flags (`462865a6`)
was backported on its own in fork.17 because an advisory was filed against it
(below).

### Upstream backports on the quinn-udp overlay

Fixes taken from a later quinn-udp release onto the 0.6.1 overlay, without
moving the overlay. They are upstream code, not fork deltas: the next overlay
move to a quinn-udp release that contains them drops them.

- **`462865a6`** (quinn-udp 0.6.3, GHSA-6pp4-4cxf-xf88, high): after a
  datagram larger than the receive buffer, `recv_single` kept `MSG_TRUNC`
  from the previous call and looped on `recvmsg` returning `EAGAIN`, pegging a
  core until another datagram arrived. Any host that can reach the socket can
  trigger it with one oversized UDP datagram. `recv_single` is the receive
  path on Apple when the fast datapath does not resolve (and always without
  the `fast-apple-datapath` feature), and on the BSDs and illumos. Linux uses
  `recvmmsg` and was never affected. Fork.17 ships the upstream fix and its
  two tests; `recv_single_skips_truncated_datagrams` sets a read timeout
  instead of a non-blocking socket, because on macOS loopback the second
  datagram is not always queued when the first is skipped (5 failures in 25
  runs as upstream wrote it).

History note: up to the `v0.11.15-fork.*` tags the repo was an orphan tree
with no upstream ancestry. That history stays reachable through the released
tags (and the `archive/orphan-history-fork.7` branch), so consumers pinning
old tags are unaffected; only `main` was rebuilt.

### Upstream backports on quinn ahead of a 0.11.x release

- **`c2a47f6d`** (upstream `0.11.x`, 2026-10-23, in no release yet):
  `AsyncUdpSocket::poll_recv` looped on any receive error other than
  `WouldBlock`, and since tokio clears readiness only for `WouldBlock` the
  loop never yielded (seen upstream as a pegged core on iOS after the bound
  interface went away). The error now reaches the endpoint driver, which
  ignores `ConnectionReset` and ends on anything else. Fork.18 ships it with
  a test, `quinn/tests/recv_error.rs`, that runs off Linux only: on Linux a
  pending socket error never woke tokio's reader in the measurement, so there
  the change is inert. A forged ICMP port-unreachable flood at a live tunnel's
  exit and client sockets left both processes, their CPU and the upload
  unchanged in both arms of the bench.

## Deltas vs upstream

1. **Initial-packet fragmentation control** (`TransportConfig::initial_datagram_min_size`,
   `TransportConfig::initial_crypto_first_fragment_size`): pad the first Initial
   datagram(s) to a configurable floor and cap the first CRYPTO fragment so the
   handshake spans two or more UDP datagrams. Anti-ossification; defaults are
   no-ops (RFC 9000 floor / no fragmentation). Spec-compliant (RFC 9000 sect 7.5).
   The padding floor is clamped to the RFC 9000 minimum from below and to the
   current path MTU from above (an over-MTU floor previously emitted an
   undeliverable datagram and stalled the handshake; raise
   `TransportConfig::initial_mtu` alongside the floor to go past 1200). A
   `Some(0)` fragment cap is clamped to `Some(1)` (a zero cap can never advance
   the CRYPTO offset and would stall the handshake in an endless empty-CRYPTO
   datagram loop). Both knobs are covered in-fork by sans-io pair tests in
   `quinn-proto/src/tests` (`initial_datagram_min_size_*`,
   `initial_crypto_first_fragment_*`), including the defaults-match-upstream,
   above-MTU-clamp and zero-cap-clamp cases.
2. **GSO transmit sizing**: `MAX_TRANSMIT_DATAGRAMS` 20 -> 80,
   `MAX_TRANSMIT_SEGMENTS` 10 -> 40, send-buffer pre-allocation.
3. **Socket buffer sizing**: kernel send/recv buffers auto-sized at socket
   creation on unix and windows (upstream only exposes manual setters).
4. **Apple fast datapath** (quinn-udp): upstream PR #2672 partial-send tail
   buffering, ported with buffering enabled, auto-enabled when the private
   `sendmsg_x`/`recvmsg_x` symbols resolve. Includes release hardening beyond
   the PR: an out-of-contract `Ok(0)` from `sendmsg_x` is treated as
   backpressure (`WouldBlock`) instead of spinning on a zero-progress loop.
5. **BBR STARTUP cwnd bound fix** (upstream bugs, two related port defects):
   (a) `calculate_cwnd` compared `cwnd_gain` (a gain factor) against
   `target_window` (bytes), a condition that is always true, so a connection
   stuck in STARTUP (every app-limited round skips full-bandwidth detection,
   and a tunnel is app-limited whenever inner traffic does not fill the
   window) grew cwnd by every acked byte, unbounded. The fix compares `cwnd`
   as upstream Chromium/quiche does. (b) the bandwidth estimator refused
   app-limited samples entirely (`!app_limited && ...`), so a connection
   app-limited from birth kept a zero estimate; with
   `expected_bytes_acked = 0` the ack-aggregation epoch never resets and
   `excess_acked` (= cumulative acked bytes) re-inflates `target_window`
   without bound, reopening the same hole (a) closed. quiche's admission
   rule is restored: non-app-limited samples always feed the windowed max
   filter (which is also what lets the estimate decay), app-limited samples
   only when they raise it. Observed in production before the fixes:
   half-gigabyte congestion windows on VPN-exit connections, i.e.
   congestion control effectively off; reproduced deterministically by the
   warren-core `lastmile-paired.sh` harness (cwnd == cumulative acked bytes
   after 30 s of app-limited streaming). Regression-tested by
   `congestion::bbr::tests` (seeded and from-birth app-limited scenarios
   stay near target_window; ramp below target still grows). Proposed
   upstream as quinn-rs/quinn#2798 (draft). Upstream plans to DELETE the
   whole bbr module in favour of a spec-faithful BBRv3
   (quinn-rs/quinn#2481): that implementation carries both fixes natively
   (draft-05 admission rule in `update_max_bw`; cwnd capped by
   `max_inflight` on every update), replaces `BbrConfig` with `Bbr3Config`,
   and reworks pacing. The re-sync that brings it in drops this delta,
   migrates the `warrenguard` config call site, and is a BEHAVIOUR change:
   it does not ship without the interleaved A/B bench gate.
6. **Datagram send-queue AQM** (`TransportConfig::datagram_send_aqm`,
   FQ-CoDel/RFC 8289+8290): the outgoing datagram buffer is a deep FIFO; on a
   path slower than the offered load it holds seconds of standing queue before
   the drop-oldest overflow fires. With the AQM (on by default: 15 ms target /
   100 ms interval), queue heads whose sojourn time keeps the queue above
   target for a full interval are head-dropped with the CoDel control law,
   bounding queue latency at any link speed; drops are counted in
   `ConnectionStats::datagram_tx` (`dropped_aqm`, plus `dropped_overflow` for
   the pre-existing silent overflow evictions). `send`/`write` carry
   `now: Instant` for sojourn timestamping. Since fork.11 the queue is
   FQ-CoDel-shaped: the caller classifies each datagram
   (`Connection::send_datagram_classified` with a `DatagramClass` holding an
   inner-packet flow key + ECN codepoint, computed pre-encryption via
   `DatagramClass::of_inner_ip_packet`); flows spread over per-flow queues
   (`DatagramAqmConfig::flow_queues`, default 1024, `1` = the plain
   single-queue CoDel), scheduled DRR with new-flow priority and a
   12-datagram packet-train quantum (a per-packet round-robin shreds GSO/GRO
   batching: 13-20% clean-path cost measured), each flow running its own
   CoDel, and overflow evicting from the fattest flow. A bulk flow's standing
   queue can no longer starve or delay a sparse flow multiplexed on the same
   connection.

   Since fork.14 that reordering is bounded (`DatagramAqmConfig::max_reorder`,
   default 768, `None` = unbounded). A receiver that numbers its datagrams and
   gates them with a sliding anti-replay window (RFC 6479; a tunnel's is
   typically 1024 wide) discards any datagram that arrives more than the window
   behind the newest one it has seen. New-flow priority sends a sparse datagram
   ahead of a bulk flow's whole backlog, so once that backlog is deeper than
   the window, every bulk datagram left behind is rejected on arrival: on a
   loopback probe with a 1024 window, up to 37k of 38k bulk datagrams under a
   3.6x overload and 3-30k per run at 200-400 Mbps. The scheduler now indexes
   the enqueue order (one `u32` per queued datagram, charged in
   `QUEUED_OVERHEAD`) and never lets a queued datagram fall `max_reorder` or
   more positions behind the newest one sent: when DRR's choice would, the
   oldest queued datagram goes first. It is dropped instead when it has
   already waited past the CoDel target AND its flow holds at least its fair
   share of the queued bytes (RFC 8290's overlimit victim, the flow building
   the backlog), so a sparse flow is not held over target by a backlog it did
   not build (its own CoDel would then punish it), while a thin flow left
   oldest by a sender stall or by overflow eviction is always sent, never made
   the victim. Two earlier cuts got the victim wrong and a Hetzner A/B caught
   both: dropping any stale datagram killed a tunnel's path-health probes, and
   comparing only against the flow DRR picked let a ping make a 1 Mbit/s flow
   the victim (39% loss under overload). `send_buffer_space()` also counts
   the bound: with several flows queued it is capped at the free slots under
   `max_reorder` (in datagrams of `max_size()`), because past that depth a new
   datagram forces older ones out. Without it a caller that backs off on low
   space (the tunnel exit's reader-side tail-drop) never saw the queue fill,
   kept sealing datagrams the queue then discarded, and its sender slowed.
   `datagram_tx.reorder_forced` and `dropped_reorder` count the two outcomes.
   Below the bound the scheduler is unchanged, which keeps the fork.11
   behaviour wherever the backlog is shallower than the window.
7. **BDP-adaptive datagram send buffer**
   (`TransportConfig::datagram_send_buffer_bdp`, on by default): the fixed
   `datagram_send_buffer_size` is a worst-case constant, 1-2 orders of
   magnitude above a slow last mile's real BDP; the adaptation shrinks the
   effective limit to `clamp(4 x EWMA(bw x min_rtt), 1 MiB, configured)`
   using a new `congestion::Controller::bdp_estimate` hook (implemented by
   BBR; loss-based controllers keep the fixed size). Bench: queue capped at
   ~1 MiB instead of 16 MiB on a 40 Mbit last mile with no clean-path cost.
8. **Inner-ECN distribution counters** (measurement only):
   `ConnectionStats::datagram_tx.ecn_{not_ect,ect0,ect1,ce}` count the
   caller-classified inner-packet ECN codepoints at enqueue, the data basis
   for any future mark-instead-of-drop AQM decision.
9. **A lost MTU probe is evidence about SIZE only on a path that is otherwise
   delivering** (`MtuDiscovery::on_probe_lost` takes `path_lossy`): upstream
   counts every lost probe toward `MAX_PROBE_RETRANSMITS` and then calls
   `next_mtu_to_probe(false)`, which lowers the binary search's upper bound. On
   a congested link the probe is dropped by the queue like everything else, so
   the search walks its bound down on each congestion drop and settles below
   the real PMTU while retransmitting for as long as the link stays congested.
   When ordinary packets are declared lost in the same detection pass the probe
   result is inconclusive, so the round ENDS with the MTU untouched and is
   retried at the next activation; ending it rather than re-probing is what
   keeps a permanently lossy link from reproducing the probe storm. A path that
   only loses the probe, which is what a real MTU ceiling looks like, is
   unaffected and still narrows the search. RFC 8899 sect 3, requirement 4:
   "The PL is REQUIRED to be robust in the case where probe packets are lost
   due to other reasons (including link transmission error, congestion)".
   Covered by `connection::mtud::tests`
   (`a_probe_lost_while_the_path_drops_ordinary_packets_does_not_narrow_the_search`,
   `a_probe_lost_on_an_otherwise_healthy_path_still_narrows_the_search`).

   This delta is independent of the black-hole detector fixes the `d2cf48f1`
   re-sync brought in, and smaller than them: the detector bug was what pinned
   a production connection at `min_mtu`, and its fix is upstream's. Both tests
   above pass unchanged against the pre-backport detector, which is how the
   two were told apart. The delta has no A/B bench of its own yet, because the
   local narrow-link harness never reproduced the search-bound walk
   (`warren-core/bench/results/2026-09-13_lastmile_local-container_mtu-probe-loss.md`).

   **Checked against quiche** (cloudflare/quiche `c8da372`, `quiche/src/pmtud.rs`
   and the call sites in `path.rs` / `lib.rs`), because a delta the other major
   QUIC implementation does not need is a delta worth doubting:

   - quiche does **not** discriminate either. `Pmtud::failed_probe` is called
     from the lost-frame handler for a `Ping { mtu_probe }` with no notion of
     whether ordinary packets were lost in the same pass, and after
     `max_probes` (3) consecutive failures it records
     `smallest_failed_probe_size` and binary-searches down. The gap this delta
     closes is common to both implementations, not a quinn quirk.
   - quiche **gates the probe on the congestion window**:
     `Path::should_send_pmtu_probe` requires
     `recovery.cwnd_available() > pmtud.get_probe_size()` and an otherwise
     empty frame set. quinn sends the probe whenever the send buffer is empty
     and the connection is established, with no window check and no
     `congestion.on_sent` accounting, so a collapsed cwnd does not slow probing
     down at all. RFC 8899 section 3, requirement 7 permits either ("A PL MAY
     use a congestion controller to decide when to send a probe packet"). This
     is a real second lever and it is deliberately NOT taken here: delta 9
     already prevents the harmful consequence, and a thin fork does not carry
     two overlapping unbenched behaviour changes. Revisit it if the bench ever
     reproduces the search-bound walk with delta 9 in place.
   - quiche has **no black-hole detector**. Its operating MTU is
     `largest_successful_probe_size`, which only moves on PROBE outcomes, so
     the class of bug upstream quinn fixed in `dcb9eabe` (ordinary full-size
     loss bursts pinning the connection at `min_mtu`) cannot occur there. That
     is independent corroboration that the detector, not the search, was what
     pinned the field connection at 1200.
   - The cost of quiche's design is the other way round: once `pmtu` is set it
     never searches upward again, and `revalidate_pmtu()` re-probes the same
     size and is left to the application to call. quinn re-searches on its own
     every `interval` (600 s by default), so a PMTU that settled too low
     recovers without help.

10. **A rebind to another local address restarts the path's congestion state**
    (`Connection::local_path_changed`, called by `quinn`'s rebind handler).
    Upstream keeps the congestion controller and the RTT estimator across
    `Endpoint::rebind` (`local_address_changed` only rotates the CID and
    pings), so a connection formed on one network and moved to another keeps
    the old path's round trip. BBR sizes its window as `bw x min_rtt` and reads
    `min_rtt` from the estimator's lifetime minimum: a client whose tunnel was
    born on a 0.4 ms path and moved to a 40 ms one kept a window of a few
    kilobytes and uploaded at 6.1 Mbit/s against 292 once restarted over the
    first 30 s after the move (Hetzner A/B, n=8,
    `warren-core/bench/results/2026-09-28_quinn-path-change_hetzner_migration-ab.md`).
    RFC 9000 section 9.4: "Packets sent on the old path MUST NOT contribute to
    congestion control or RTT estimation for the new path", and state may be
    kept only when the change is known to be port-only.

    The rule: `quinn` compares the old and the new socket's local address;
    two sockets bound to the same specific IP stay on the same path (a new
    port, what a NAT rebinding is to the peer) and keep everything, any other
    rebind (another IP, a wildcard socket whose source the routing table picks
    per packet, an unreadable address) calls `local_path_changed`. That
    restarts the RTT estimator, the controller, the pacer and the in-flight
    accounting under a new path generation, and keeps the MTU (the black hole
    detector lowers it if the new path is narrower, where restarting it would
    refuse every datagram above the initial MTU until discovery runs again).
    Two gates make the old path's packets inert: an ACK passes a packet to the
    controller only if it was sent under the current generation, and the RTT
    estimator only takes a sample from a newly largest acknowledged packet of
    the current generation (a sample from a packet sent before the move took
    half its round trip on the old path: 24.75 ms instead of 40 in the pair
    test without this gate). The server side is upstream's and unchanged: a
    peer that arrives from another IP gets a fresh `PathData`, a port-only
    change on the same IPv4 keeps its state. `min_rtt` on a stable path is
    untouched; the five BBR-internal candidates that tried to renew it are on
    the `bench/bbr-*` branches with the reasons they were rejected.

    Covered by `quinn-proto/src/tests/path_change.rs` (a 20 Mbit/s simulated
    bottleneck: the uplink after a move collapses to 2 Mbit/s without the
    restart; old-path packets must not sample the new path; the server's own
    reset; a same-address rebind keeps state) and `connection::rebind_tests`
    in `quinn` (the same-path rule).

11. **Black-hole recovery** (`MtuDiscoveryConfig::black_hole_recovery`, off
    by default, which keeps delta 9's behaviour): a black-hole verdict drops
    the MTU to `min_mtu`, and upstream searches again once, after
    `black_hole_cooldown`; a search that ends short of the old MTU (settled
    low, or ended early by delta 9 because ordinary packets were lost with the
    probe) then waits the full `interval`. A queue that drops large packets
    during a transient squeeze produces exactly that verdict on a healthy
    path, and the squeeze usually outlives a short cooldown, so the path sat
    at the floor for a whole `interval` after a squeeze of a few seconds. With
    the knob on, the MTU the path had before the verdict is remembered until a
    search finds it again, within `minimum_change` (a search from the floor
    walks a different binary search than the one that found it: 1420 against
    1430 on a link carrying 1444). Until then each search that ends short
    waits twice as long as the last, from `black_hole_cooldown` up to
    `interval`; a search run at that cap that still settles low takes the
    current MTU as the path's own, so a later verdict starts from the cooldown
    again. A search ended by ordinary loss measured nothing: it never clears
    the target, so minutes of loss on every size do not make the floor the
    baseline. Every verdict waits `black_hole_cooldown`, and one that comes
    during a recovery keeps the backoff where it was: growing the wait on each
    verdict was tried and measured (in-process, a 1 s squeeze every 10 s) at
    the same verdict count and 71 % of the time at the floor against 20 %,
    because each verdict is the loss that declared it and a longer wait saves
    none. The state follows
    `PathData`: a NAT rebinding keeps it, a new peer address or a path change
    clears it. Covered by `connection::mtud::tests` (the backoff, the
    tolerance, the expiry, verdicts in a row, saturation, a cooldown longer than
    the interval, searches ended by ordinary loss, the default off) and
    `connection::paths::tests` (rebinding keeps, new path clears).
12. **The negotiated key-exchange group is readable in every build**
    (`crypto::rustls::HandshakeData::negotiated_key_exchange_group`, an
    `Option<NamedGroup>`). Upstream declares the field only under its internal
    `__rustls-post-quantum-test` feature, which also switches the provider to
    aws-lc-rs, and fills it with an `expect` that would panic on a server whose
    handshake data is read between a `ClientHello` and the end of a
    `HelloRetryRequest` round trip. A client that requires a post-quantum
    hybrid key exchange must read the group its connection settled on, and a
    ring build has no other way to reach it, so the field is declared
    unconditionally and is `None` until rustls reports the key exchange
    complete. Pure exposure: nothing on the handshake or datapath changes, the
    value is computed only when the caller asks for the handshake data, so no
    bench gate applies. Covered by
    `tests::handshake_data_reports_the_negotiated_key_exchange_group` (both
    sides report the client's first group) and upstream's
    `quinn/tests/post_quantum.rs`, adapted to the `Option`. Same change worth
    proposing upstream; not proposed yet.

## Patch files (portable form of the deltas)

Each fork delta is also committed as an isolated patch at the repo root,
regenerated from the rebased history, branch `rebased/fork.16` since fork.16
(each file is the exact diff of its fork
commit). They are the fallback when upstream refactors force a manual port;
the primary upgrade path is now a plain `git rebase`.

- `upstream-initial-fragmentation.patch`: the two Initial-fragmentation knobs
  plus their pair tests, the only delta proposed for upstream (see
  `UPSTREAM-PR.md`). Applies clean on upstream `0.11.x` commit `8192ed39`;
  a submission against upstream **main** needs a manual port (main has moved
  to the 0.12 line).
- `fork-mtud-probe-loss.patch`: delta 9, the probe-loss discriminant in
  `quinn-proto/src/connection/mtud.rs` plus its one call site in
  `connection/mod.rs` (fork-local, two tests included).
- `fork-gso.patch`: GSO transmit sizing in `quinn/src/connection.rs`
  (fork-local). Applies on the quinn content of `8192ed39`.
- `fork-windows-sockbuf.patch`: kernel socket-buffer auto-sizing at socket
  creation, `quinn-udp/src/windows.rs` plus the matching `unix.rs` hunk
  (fork-local). Applies on tag `quinn-udp-0.6.1`.
- `fork-apple-datapath.patch`: the PR #2672 port (partial `sendmsg_x` tail
  buffering, auto-enable via `dlsym`, `Ok(0)` hardening) in
  `quinn-udp/src/unix.rs`, its `parking_lot` feature wiring, and its tests
  (fork-local). Applies on its parent fork commit (tag `quinn-udp-0.6.1` +
  `fork-windows-sockbuf.patch`); its manifest hunks reference the fork's
  renamed Cargo.toml files, so on a pristine upstream base apply the patches
  in the order listed here and fix the manifest context by hand.

- `upstream-bbr-startup-cwnd.patch`: the BBR repair fixes (delta 5) plus
  their regression tests. Applies clean on `8192ed39`; the `pub(crate)`
  widening of `RttEstimator::new` the tests need landed upstream in
  `33ce0c21`, so it is no longer part of the fork delta. The same one-token
  STARTUP bug is present on upstream main.
- `fork-path-change-reset.patch`: delta 10, `local_path_changed` and the
  generation gates in `quinn-proto`, the rebind rule in `quinn`, the
  bottleneck link model in the pair harness and the path-change tests
  (fork-local).
- `fork-datagram-fqcodel-bdp.patch`: the whole datagram send-queue delta
  (deltas 6-8): the AQM config and queue timestamping, FQ-CoDel per-flow
  queues + DRR, the `DatagramClass` classification API, the BDP-adaptive send
  buffer with the `Controller::bdp_estimate` hook, the inner-ECN counters,
  and the `now`-carrying `send`/`write` signatures with their call sites.
  One patch since the `d2cf48f1` re-sync: upstream reworked the same queue
  into a `DatagramBuffer` with per-entry accounting, so the fork's four
  historical steps were re-applied as a single resolution against it rather
  than re-resolved four times.
- `fork-datagram-reorder-bound.patch`: the reorder bound on that queue
  (delta 6, since fork.14) with its tests. Applies on top of
  `fork-datagram-fqcodel-bdp.patch`.
- `fork-mtud-black-hole-recovery.patch`: delta 11, the recovery backoff in
  `quinn-proto/src/connection/mtud.rs`, its knob in `config/transport.rs` and
  the path-state tests in `connection/paths.rs` (`git diff` from the fork.17
  tag over `quinn-proto`, three commits). Applies on top of
  `fork-mtud-probe-loss.patch`.
- `fork-handshake-kx-group.patch`: delta 12, the unconditional
  `negotiated_key_exchange_group` field in `quinn-proto/src/crypto/rustls.rs`,
  its test in `quinn-proto/src/tests/mod.rs` and the upstream post-quantum
  test adapted to the `Option`. Applies on upstream `0.11.x` commit
  `8192ed39`.

The `fork-` prefix marks deltas that stay fork-local per `UPSTREAM-PR.md`;
the `upstream-` patches are intended for submission.

**Cutting a new fork tag**: derive the next `-fork.N` from
`git tag -l 'v*-fork.*' | sort -V | tail -1` and cross-check
`git ls-remote --tags origin`. Never a bare `git tag -l | tail`: tag listings
sort lexicographically and hide double-digit versions behind single-digit ones
(the 2026-07-19 warren-app v1.9.1-vs-v1.11.0 mis-tag class). Consumers pin
fork tags explicitly, so a mis-numbered tag confuses pins rather than shipping
a regression, but the discipline is the same.

**Moving to a new upstream 0.11.x state**: `git rebase` the fork commits onto
the new upstream commit (or merge upstream in), re-run the proto and udp test
suites (`cargo test -p warren-quinn-proto`, `cargo test -p warren-quinn-udp
--features fast-apple-datapath` on a Mac), then regenerate every patch file
(`git diff <commit>^ <commit> > <file>.patch`) so the next move starts clean.

Licensed `MIT OR Apache-2.0`, same as upstream quinn.
