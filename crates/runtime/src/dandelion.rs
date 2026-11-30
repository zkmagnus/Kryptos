//! Dandelion++ routing: a transaction first travels a random stem, one
//! peer at a time, then fluffs to everyone. This hides which node created
//! it from observers who watch where a broadcast starts.
//!
//! Each epoch every inbound peer is mapped to one outbound successor and
//! our own transactions get a successor too. A stem transaction is
//! forwarded to the mapped successor with probability `1 - q`, else it
//! fluffs. An embargo timer fluffs anything we have not seen come back.

use std::collections::HashMap;
use std::hash::Hash;

use protocol::transaction::TxId;
use rand_core::RngCore;

/// Seconds per epoch, before re-randomizing the stem map.
pub const EPOCH_SECONDS: u64 = 10 * 60;
/// Percent chance a stem transaction fluffs at each hop.
pub const FLUFF_PERCENT: u64 = 10;
/// Minimum seconds a stem transaction stays under embargo.
pub const EMBARGO_MIN: u64 = 10;
/// Extra random seconds of embargo.
pub const EMBARGO_JITTER: u64 = 20;
/// Maximum pending embargoes. New transactions fluff when this limit is reached.
pub const MAX_EMBARGOES: usize = 10_000;

/// Where to send a transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route<P> {
    /// Forward as a stem transaction to this peer only.
    Stem(P),
    /// Announce to every peer.
    Fluff,
}

/// The routing state.
#[derive(Debug)]
pub struct Dandelion<P: Copy + Eq + Hash> {
    epoch_start: u64,
    epoch_initialized: bool,
    outbound: Vec<P>,
    successors: HashMap<P, Option<P>>,
    own_successor: Option<P>,
    embargo: HashMap<TxId, Embargo<P>>,
}

#[derive(Debug)]
struct Embargo<P> {
    deadline: u64,
    successor: P,
}

impl<P: Copy + Eq + Hash> Dandelion<P> {
    /// A router with an empty epoch; call [`Self::new_epoch`] with peers.
    pub fn new(now: u64) -> Self {
        Self {
            epoch_start: now,
            epoch_initialized: false,
            outbound: Vec::new(),
            successors: HashMap::new(),
            own_successor: None,
            embargo: HashMap::new(),
        }
    }

    /// Whether an epoch has been populated, even if no outbound peers were available.
    pub fn epoch_initialized(&self) -> bool {
        self.epoch_initialized
    }

    /// Whether the epoch still has any connected outbound candidates.
    /// An empty epoch may be initialized again when outbound peers recover.
    pub fn has_outbound_peers(&self) -> bool {
        !self.outbound.is_empty()
    }

    /// Whether the epoch has expired.
    pub fn epoch_expired(&self, now: u64) -> bool {
        now.saturating_sub(self.epoch_start) >= EPOCH_SECONDS
    }

    /// Starts an epoch: maps every peer in `inbound` and ourselves to a
    /// random member of `outbound`, excluding the sender. Peers arriving
    /// later get a stable mapping on their first stem. With no outbound
    /// peers everything fluffs. Existing embargo deadlines are preserved.
    pub fn new_epoch(&mut self, now: u64, inbound: &[P], outbound: &[P], rng: &mut impl RngCore) {
        self.epoch_start = now;
        self.epoch_initialized = true;
        self.outbound.clear();
        for peer in outbound {
            if !self.outbound.contains(peer) {
                self.outbound.push(*peer);
            }
        }
        self.successors.clear();
        self.own_successor = pick(&self.outbound, rng);
        for peer in inbound {
            self.successors
                .entry(*peer)
                .or_insert_with(|| pick_excluding(&self.outbound, *peer, rng));
        }
    }

    /// Invalidates a disconnected peer without reshuffling surviving mappings.
    /// Pending embargoes retain their original fail-safe deadlines.
    pub fn remove_peer(&mut self, peer: &P) {
        self.outbound.retain(|candidate| candidate != peer);
        self.successors.remove(peer);
        for successor in self.successors.values_mut() {
            if *successor == Some(*peer) {
                *successor = None;
            }
        }
        if self.own_successor == Some(*peer) {
            self.own_successor = None;
        }
    }

    /// Routes a transaction we created.
    pub fn route_own(&mut self, txid: TxId, now: u64, rng: &mut impl RngCore) -> Route<P> {
        if let Some(pending) = self.embargo.get(&txid) {
            // Repeated local submission must neither sample another route nor
            // extend the deadline, including across an epoch boundary.
            return if self.outbound.contains(&pending.successor) {
                Route::Stem(pending.successor)
            } else {
                self.fluff(&txid)
            };
        }
        match self.own_successor {
            Some(peer) => self.start_embargo(txid, peer, now, rng),
            None => self.fluff(&txid),
        }
    }

    /// Routes a stem transaction received from `from`.
    pub fn route_stem(
        &mut self,
        from: P,
        txid: TxId,
        now: u64,
        rng: &mut impl RngCore,
    ) -> Route<P> {
        if self.embargo.contains_key(&txid) {
            // A stem reaching this router again has completed a loop. Release
            // it instead of forwarding indefinitely or refreshing its timer.
            return self.fluff(&txid);
        }
        let successor = *self
            .successors
            .entry(from)
            .or_insert_with(|| pick_excluding(&self.outbound, from, rng));
        match successor {
            Some(peer) if peer != from && random_below(rng, 100) >= FLUFF_PERCENT => {
                self.start_embargo(txid, peer, now, rng)
            }
            _ => self.fluff(&txid),
        }
    }

    fn start_embargo(
        &mut self,
        txid: TxId,
        successor: P,
        now: u64,
        rng: &mut impl RngCore,
    ) -> Route<P> {
        if self.embargo.len() >= MAX_EMBARGOES {
            return self.fluff(&txid);
        }
        let deadline = now
            .saturating_add(EMBARGO_MIN)
            .saturating_add(random_below(rng, EMBARGO_JITTER));
        self.embargo.insert(
            txid,
            Embargo {
                deadline,
                successor,
            },
        );
        Route::Stem(successor)
    }

    fn fluff(&mut self, txid: &TxId) -> Route<P> {
        self.embargo.remove(txid);
        Route::Fluff
    }

    /// Whether this transaction is still private to the stem path.
    /// Callers must not serve it through public transaction lookup messages.
    pub fn is_embargoed(&self, txid: &TxId) -> bool {
        self.embargo.contains_key(txid)
    }

    /// Records that a transaction was seen fluffed, lifting its embargo.
    pub fn seen_fluffed(&mut self, txid: &TxId) {
        self.embargo.remove(txid);
    }

    /// Transactions whose embargo expired; we must fluff them ourselves.
    pub fn expired_embargoes(&mut self, now: u64) -> Vec<TxId> {
        let expired: Vec<TxId> = self
            .embargo
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in &expired {
            self.embargo.remove(id);
        }
        expired
    }

    /// Transactions currently under embargo.
    pub fn embargoed(&self) -> usize {
        self.embargo.len()
    }
}

// Private sampling helpers keep relay policy independent of transport internals.
#[allow(clippy::arithmetic_side_effects)] // `max(1)` makes the modulo safe
fn random_below(rng: &mut impl RngCore, bound: u64) -> u64 {
    rng.next_u64() % bound.max(1)
}

fn random_index(rng: &mut impl RngCore, len: usize) -> Option<usize> {
    if len == 0 {
        return None;
    }
    usize::try_from(random_below(rng, u64::try_from(len).unwrap_or(u64::MAX))).ok()
}

fn pick<P: Copy>(peers: &[P], rng: &mut impl RngCore) -> Option<P> {
    random_index(rng, peers.len())
        .and_then(|i| peers.get(i))
        .copied()
}

fn pick_excluding<P: Copy + Eq>(peers: &[P], excluded: P, rng: &mut impl RngCore) -> Option<P> {
    let eligible = peers.iter().filter(|peer| **peer != excluded).count();
    random_index(rng, eligible)
        .and_then(|index| peers.iter().filter(|peer| **peer != excluded).nth(index))
        .copied()
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand_chacha::ChaCha20Rng;

    use super::*;

    fn txid(b: u8) -> TxId {
        TxId::from_bytes([b; 32])
    }

    #[test]
    fn without_outbound_peers_everything_fluffs() {
        let mut rng = ChaCha20Rng::seed_from_u64(1);
        let mut d: Dandelion<u8> = Dandelion::new(0);
        d.new_epoch(0, &[1, 2], &[], &mut rng);
        assert_eq!(d.route_own(txid(1), 0, &mut rng), Route::Fluff);
        assert_eq!(d.route_stem(1, txid(2), 0, &mut rng), Route::Fluff);
        assert_eq!(d.embargoed(), 0);
    }

    #[test]
    fn own_transactions_stem_to_the_epoch_successor_under_embargo() {
        let mut rng = ChaCha20Rng::seed_from_u64(2);
        let mut d: Dandelion<u8> = Dandelion::new(0);
        d.new_epoch(0, &[1], &[10, 11], &mut rng);
        let route = d.route_own(txid(1), 0, &mut rng);
        assert!(matches!(route, Route::Stem(10 | 11)));
        assert_eq!(d.embargoed(), 1);
        assert_eq!(d.expired_embargoes(EMBARGO_MIN - 1).len(), 0);
        assert_eq!(
            d.expired_embargoes(EMBARGO_MIN + EMBARGO_JITTER),
            vec![txid(1)]
        );
        assert_eq!(d.embargoed(), 0);
    }

    #[test]
    fn stem_relays_mostly_continue_and_sometimes_fluff() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        let mut d: Dandelion<u8> = Dandelion::new(0);
        d.new_epoch(0, &[1], &[10], &mut rng);
        let mut stems = 0;
        for i in 0..200u8 {
            match d.route_stem(1, txid(i), 0, &mut rng) {
                Route::Stem(10) => stems += 1,
                Route::Stem(_) => panic!("unexpected successor"),
                Route::Fluff => {}
            }
        }
        assert!(
            stems > 150 && stems < 200,
            "about 90 percent stem, got {stems}"
        );
    }

    #[test]
    fn seen_fluffed_lifts_the_embargo_and_removed_peers_fluff() {
        let mut rng = ChaCha20Rng::seed_from_u64(4);
        let mut d: Dandelion<u8> = Dandelion::new(0);
        d.new_epoch(0, &[1], &[10], &mut rng);
        d.route_own(txid(1), 0, &mut rng);
        d.seen_fluffed(&txid(1));
        assert_eq!(d.expired_embargoes(1_000).len(), 0);
        d.remove_peer(&10);
        assert_eq!(d.route_own(txid(2), 0, &mut rng), Route::Fluff);
        assert_eq!(d.route_stem(1, txid(3), 0, &mut rng), Route::Fluff);
    }

    #[test]
    fn epochs_expire() {
        let mut d: Dandelion<u8> = Dandelion::new(100);
        assert!(!d.epoch_initialized());
        assert!(!d.epoch_expired(100 + EPOCH_SECONDS - 1));
        assert!(d.epoch_expired(100 + EPOCH_SECONDS));
        let mut rng = ChaCha20Rng::seed_from_u64(5);
        d.new_epoch(100, &[], &[], &mut rng);
        assert!(d.epoch_initialized());
    }

    #[test]
    fn repeated_local_routes_keep_the_original_deadline_and_successor() {
        let mut rng = ChaCha20Rng::seed_from_u64(6);
        let mut d = Dandelion::new(0);
        d.new_epoch(0, &[1], &[10, 11], &mut rng);
        let original = d.route_own(txid(1), 0, &mut rng);
        let deadline = d.embargo[&txid(1)].deadline;
        d.new_epoch(5, &[1], &[10, 11], &mut rng);
        assert_eq!(d.route_own(txid(1), 9, &mut rng), original);
        assert_eq!(d.embargo[&txid(1)].deadline, deadline);
        assert!(d.is_embargoed(&txid(1)));
        assert_eq!(d.expired_embargoes(deadline), vec![txid(1)]);
        assert!(!d.is_embargoed(&txid(1)));
    }

    #[test]
    fn returning_stems_break_loops_and_clear_the_embargo() {
        let mut rng = ChaCha20Rng::seed_from_u64(7);
        let mut d = Dandelion::new(0);
        d.new_epoch(0, &[1], &[10], &mut rng);
        assert_eq!(d.route_own(txid(1), 0, &mut rng), Route::Stem(10));
        assert_eq!(d.route_stem(1, txid(1), 9, &mut rng), Route::Fluff);
        assert!(!d.is_embargoed(&txid(1)));
        assert!(d.expired_embargoes(100).is_empty());
    }

    #[test]
    fn late_sources_get_independent_stable_mappings() {
        let mut rng = ChaCha20Rng::seed_from_u64(8);
        let mut d = Dandelion::new(0);
        d.new_epoch(0, &[1], &[10, 11], &mut rng);
        let original = d.successors[&1];
        for source in [2, 3, 10] {
            let mut chosen = None;
            for transaction in 0..40 {
                let mut bytes = [source; 32];
                bytes[0] = transaction;
                if let Route::Stem(peer) =
                    d.route_stem(source, TxId::from_bytes(bytes), 0, &mut rng)
                {
                    assert_ne!(peer, source);
                    assert_eq!(*chosen.get_or_insert(peer), peer);
                }
            }
            assert!(chosen.is_some());
            assert_eq!(d.successors[&source], chosen);
        }
        assert_eq!(d.successors[&1], original);
    }

    #[test]
    fn sources_are_never_their_own_successors() {
        let mut rng = ChaCha20Rng::seed_from_u64(9);
        let mut d = Dandelion::new(0);
        d.new_epoch(0, &[10], &[10], &mut rng);
        assert_eq!(d.route_stem(10, txid(1), 0, &mut rng), Route::Fluff);
        // Even an outbound peer first encountered after the epoch began must
        // not inherit our own successor and reflect its transaction.
        d.new_epoch(0, &[], &[10], &mut rng);
        assert_eq!(d.route_stem(10, txid(2), 0, &mut rng), Route::Fluff);
        assert_eq!(d.embargoed(), 0);
    }

    #[test]
    fn disconnects_do_not_remap_sources_or_abandon_pending_embargoes() {
        let mut rng = ChaCha20Rng::seed_from_u64(10);
        let mut d = Dandelion::new(0);
        d.new_epoch(0, &[1, 2, 3], &[10, 11], &mut rng);
        let Route::Stem(successor) = d.route_own(txid(1), 0, &mut rng) else {
            panic!("an outbound successor is available");
        };
        let deadline = d.embargo[&txid(1)].deadline;
        let previous = d.successors.clone();
        d.remove_peer(&successor);
        assert!(d.is_embargoed(&txid(1)));
        for (source, target) in previous {
            assert_eq!(
                d.successors[&source],
                target.filter(|target| *target != successor)
            );
        }
        assert_eq!(d.expired_embargoes(deadline), vec![txid(1)]);
        assert!(!d.outbound.contains(&successor));
    }

    #[test]
    fn local_retry_fluffs_if_its_original_successor_disconnected() {
        let mut rng = ChaCha20Rng::seed_from_u64(11);
        let mut d = Dandelion::new(0);
        d.new_epoch(0, &[], &[10, 11], &mut rng);
        let Route::Stem(successor) = d.route_own(txid(1), 0, &mut rng) else {
            panic!("an outbound successor is available");
        };
        d.remove_peer(&successor);
        assert_eq!(d.route_own(txid(1), 1, &mut rng), Route::Fluff);
        assert!(!d.is_embargoed(&txid(1)));
    }

    #[test]
    fn embargo_capacity_fluffs_new_work_without_evicting_earlier_deadlines() {
        let mut rng = ChaCha20Rng::seed_from_u64(12);
        let mut d = Dandelion::new(0);
        d.new_epoch(0, &[1], &[10], &mut rng);
        let make_id = |index: usize| {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&u64::try_from(index).unwrap().to_le_bytes());
            TxId::from_bytes(bytes)
        };
        for index in 0..MAX_EMBARGOES {
            assert_eq!(d.route_own(make_id(index), 0, &mut rng), Route::Stem(10));
        }
        let deadline = d.embargo[&make_id(0)].deadline;
        assert_eq!(
            d.route_own(make_id(MAX_EMBARGOES), 0, &mut rng),
            Route::Fluff
        );
        assert!(!d.is_embargoed(&make_id(MAX_EMBARGOES)));
        assert_eq!(d.embargoed(), MAX_EMBARGOES);
        assert_eq!(d.route_own(make_id(0), 9, &mut rng), Route::Stem(10));
        assert_eq!(d.embargo[&make_id(0)].deadline, deadline);
        assert_eq!(
            d.expired_embargoes(EMBARGO_MIN + EMBARGO_JITTER).len(),
            MAX_EMBARGOES
        );
    }

    #[test]
    fn duplicate_outbound_entries_do_not_bias_peer_selection() {
        let mut rng = ChaCha20Rng::seed_from_u64(13);
        let mut d = Dandelion::new(0);
        d.new_epoch(0, &[1, 1], &[10, 10, 11], &mut rng);
        assert_eq!(d.outbound, vec![10, 11]);
        assert_eq!(d.successors.len(), 1);
    }

    #[test]
    fn deadlines_saturate_and_remain_expirable_near_the_clock_limit() {
        let mut rng = ChaCha20Rng::seed_from_u64(14);
        let mut d = Dandelion::new(u64::MAX - 1);
        d.new_epoch(u64::MAX - 1, &[], &[10], &mut rng);
        assert_eq!(
            d.route_own(txid(1), u64::MAX - 1, &mut rng),
            Route::Stem(10)
        );
        assert!(d.expired_embargoes(u64::MAX - 1).is_empty());
        assert_eq!(d.expired_embargoes(u64::MAX), vec![txid(1)]);
    }
}
