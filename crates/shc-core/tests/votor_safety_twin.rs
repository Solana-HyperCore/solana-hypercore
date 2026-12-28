//! Votor safety twin: exhaustive quorum-intersection checks and
//! randomized event-sequence safety invariants over the public API.
//! Model only: unauthenticated inputs, no BLS, not finality evidence.

use shc_core::consensus_model::{
    AlpenglowVote, AlpenglowVoteKind, BlockRoot, StakeEntry, StakeSnapshot, sim_validator,
};
use shc_core::votor_safety_twin::{
    TwinAction, TwinEvent, VotorSafetyTwin, VotorTwinConfig, quorum_intersection_lower_bound,
    replay_votor_twin,
};
use std::collections::BTreeMap;

fn root(n: u8) -> BlockRoot {
    [n; 32]
}

fn snapshot(n_validators: u64, stake: u64) -> StakeSnapshot {
    StakeSnapshot::new(
        3,
        (1..=n_validators)
            .map(|n| StakeEntry {
                validator: sim_validator(n),
                stake_lamports: stake,
            })
            .collect(),
    )
    .unwrap()
}

/// Exhaustive: 5 validators x 20 stake. For every pair of subsets
/// that both reach a 60% certificate, the overlap (double-voting
/// stake) is at least 20% — the 20+20 safety arithmetic, checked
/// over all 32x32 subset pairs rather than sampled.
#[test]
fn exhaustive_conflicting_sixty_percent_certificates_need_twenty_overlap() {
    let stakes = [20u128; 5];
    let total: u128 = stakes.iter().sum();
    let subset_stake = |mask: u32| -> u128 {
        (0..5)
            .filter(|i| mask & (1 << i) != 0)
            .map(|i| stakes[i])
            .sum()
    };
    let mut checked = 0usize;
    for a in 0..32u32 {
        for b in 0..32u32 {
            let (sa, sb) = (subset_stake(a), subset_stake(b));
            if sa >= 60 && sb >= 60 {
                let overlap = subset_stake(a & b);
                assert!(
                    overlap >= 20,
                    "60/60 certificates with only {overlap} overlap"
                );
                assert!(overlap >= quorum_intersection_lower_bound(sa, sb, total));
                checked += 1;
            }
            // 80% fast-finalization vs 60% skip needs >= 40 overlap.
            if sa >= 80 && sb >= 60 {
                assert!(subset_stake(a & b) >= 40);
            }
        }
    }
    assert!(checked > 0);
}

/// Exhaustive honest-twin safety over event orderings: every
/// permutation of a small adversarial event set (competing blocks,
/// timeout, competing notarize votes reaching safe-to thresholds)
/// must preserve the twin's own-vote invariants.
#[test]
fn exhaustive_event_permutations_preserve_own_vote_safety() {
    let genesis = root(200);
    let a = root(1);
    let b = root(2);
    let vote = |n: u64, kind: AlpenglowVoteKind, r: Option<BlockRoot>| {
        TwinEvent::ObserveVote(AlpenglowVote {
            validator: sim_validator(n),
            slot: 0,
            kind,
            root: r,
        })
    };
    let events = vec![
        TwinEvent::ObserveParentReady {
            slot: 0,
            parent_root: genesis,
        },
        TwinEvent::Block {
            slot: 0,
            root: a,
            parent_root: genesis,
        },
        TwinEvent::Block {
            slot: 0,
            root: b,
            parent_root: genesis,
        },
        TwinEvent::Timeout { slot: 0 },
        vote(2, AlpenglowVoteKind::Notarize, Some(a)),
        vote(3, AlpenglowVoteKind::Notarize, Some(b)),
        vote(4, AlpenglowVoteKind::Skip, None),
    ];
    let mut permutations = 0usize;
    permute(&events, &mut |perm| {
        permutations += 1;
        let (twin, _actions) = replay_votor_twin(
            snapshot(10, 10),
            sim_validator(1),
            VotorTwinConfig::default(),
            perm,
        )
        .unwrap();
        assert_own_vote_invariants(&twin);
    });
    assert_eq!(permutations, 5040);
}

fn permute<T: Clone>(items: &[T], f: &mut impl FnMut(&[T])) {
    fn go<T: Clone>(items: &mut Vec<T>, k: usize, f: &mut impl FnMut(&[T])) {
        if k == items.len() {
            f(items);
            return;
        }
        for i in k..items.len() {
            items.swap(k, i);
            go(items, k + 1, f);
            items.swap(k, i);
        }
    }
    go(&mut items.to_vec(), 0, f);
}

/// Invariants over the twin's own cast votes, in cast order:
/// one initial vote per slot; finalize only after notarizing the
/// same root and never after a bad-window vote in that slot;
/// fallback only after an initial vote in that slot; nothing
/// after finalize in that slot except initial votes in *other*
/// window slots (trySkipWindow).
fn assert_own_vote_invariants(twin: &VotorSafetyTwin) {
    #[derive(Default)]
    struct SlotTrack {
        initial: Option<AlpenglowVote>,
        bad_window: bool,
        finalized: bool,
    }
    let mut slots: BTreeMap<u64, SlotTrack> = BTreeMap::new();
    for vote in twin.own_votes() {
        let track = slots.entry(vote.slot).or_default();
        match vote.kind {
            AlpenglowVoteKind::Notarize | AlpenglowVoteKind::Skip => {
                assert!(
                    track.initial.is_none(),
                    "second initial vote in slot {}: {vote:?}",
                    vote.slot
                );
                assert!(!track.finalized);
                if vote.kind == AlpenglowVoteKind::Skip {
                    track.bad_window = true;
                }
                track.initial = Some(*vote);
            }
            AlpenglowVoteKind::Finalize => {
                let initial = track.initial.expect("finalize before initial vote");
                assert_eq!(initial.kind, AlpenglowVoteKind::Notarize);
                assert_eq!(initial.root, vote.root);
                assert!(!track.bad_window, "finalize from bad-window slot");
                assert!(!track.finalized, "second finalize in slot");
                track.finalized = true;
            }
            AlpenglowVoteKind::NotarizeFallback | AlpenglowVoteKind::SkipFallback => {
                assert!(
                    track.initial.is_some(),
                    "fallback before initial vote in slot {}",
                    vote.slot
                );
                assert!(
                    !track.finalized,
                    "fallback after finalize (ItsOver) in slot {}",
                    vote.slot
                );
                track.bad_window = true;
            }
        }
    }
    // Finalized output: at most one root per slot by construction
    // (map), tip is the maximum finalized slot.
    let finalized = twin.finalized();
    if let Some((tip_slot, tip_root)) = twin.finalized_tip() {
        assert!(finalized.contains(&(tip_slot, tip_root)));
        assert!(finalized.iter().all(|(s, _)| *s <= tip_slot));
    }
}

/// Deterministic randomized fuzz: adversarial mixes of blocks,
/// timeouts, and votes (including equivocation) across several
/// windows. The twin may freeze on a safety violation, but must
/// never panic and never break its own-vote invariants.
#[test]
fn randomized_adversarial_event_sequences_keep_invariants() {
    for seed in 0..200u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1);
        let mut next = move || {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let mut twin = VotorSafetyTwin::new(
            snapshot(10, 10),
            sim_validator(1),
            VotorTwinConfig::default(),
        )
        .unwrap();
        // Bootstrap parent-ready for the first window.
        let _ = twin.apply(TwinEvent::ObserveParentReady {
            slot: 0,
            parent_root: root(200),
        });
        for _ in 0..200 {
            if twin.is_frozen() {
                break;
            }
            let slot = next() % 12;
            let event = match next() % 6 {
                0 => TwinEvent::Block {
                    slot,
                    root: root((slot as u8).wrapping_add(1)),
                    parent_root: if slot == 0 {
                        root(200)
                    } else {
                        root(slot as u8)
                    },
                },
                1 => TwinEvent::Block {
                    // Competing block, same slot, different root.
                    slot,
                    root: root(100 + slot as u8),
                    parent_root: root(200),
                },
                2 => TwinEvent::Timeout { slot },
                _ => {
                    let kind = match next() % 5 {
                        0 => AlpenglowVoteKind::Notarize,
                        1 => AlpenglowVoteKind::Finalize,
                        2 => AlpenglowVoteKind::Skip,
                        3 => AlpenglowVoteKind::NotarizeFallback,
                        _ => AlpenglowVoteKind::SkipFallback,
                    };
                    TwinEvent::ObserveVote(AlpenglowVote {
                        validator: sim_validator(2 + next() % 9),
                        slot,
                        kind,
                        root: if kind.requires_root() {
                            Some(root((slot as u8).wrapping_add(1)))
                        } else {
                            None
                        },
                    })
                }
            };
            match twin.apply(event) {
                Ok(actions) => {
                    for action in &actions {
                        if let TwinAction::CastVote(vote) = action {
                            assert_eq!(vote.validator, sim_validator(1));
                        }
                    }
                }
                Err(_) => break,
            }
            assert_own_vote_invariants(&twin);
        }
        assert_own_vote_invariants(&twin);
    }
}

/// End-to-end liveness under leader equivocation: honest stake
/// splits between two blocks, neither reaches 60 notarize, but
/// safe-to-notar fallback votes form a notar-fallback certificate
/// (the slot still decides) — and the twin never finalizes either.
#[test]
fn leader_equivocation_split_still_decides_via_fallback() {
    let genesis = root(200);
    let a = root(1);
    let b = root(2);
    let mut twin = VotorSafetyTwin::new(
        snapshot(10, 10),
        sim_validator(1),
        VotorTwinConfig::default(),
    )
    .unwrap();
    twin.apply(TwinEvent::ObserveParentReady {
        slot: 0,
        parent_root: genesis,
    })
    .unwrap();
    twin.apply(TwinEvent::Block {
        slot: 0,
        root: a,
        parent_root: genesis,
    })
    .unwrap();
    // Others split: 40 notarize B, 30 notarize A (with ours A=40).
    for n in 2..=5 {
        twin.apply(TwinEvent::ObserveVote(AlpenglowVote {
            validator: sim_validator(n),
            slot: 0,
            kind: AlpenglowVoteKind::Notarize,
            root: Some(b),
        }))
        .unwrap();
    }
    for n in 6..=8 {
        twin.apply(TwinEvent::ObserveVote(AlpenglowVote {
            validator: sim_validator(n),
            slot: 0,
            kind: AlpenglowVoteKind::Notarize,
            root: Some(a),
        }))
        .unwrap();
    }
    // We notarized A, B hit 40: SafeToNotar(B) -> notar-fallback B.
    assert!(
        twin.own_votes()
            .iter()
            .any(|v| { v.kind == AlpenglowVoteKind::NotarizeFallback && v.root == Some(b) })
    );
    // Remaining validators fallback-vote B: union 40+10+20 = 70.
    for n in 9..=10 {
        twin.apply(TwinEvent::ObserveVote(AlpenglowVote {
            validator: sim_validator(n),
            slot: 0,
            kind: AlpenglowVoteKind::NotarizeFallback,
            root: Some(b),
        }))
        .unwrap();
    }
    let report = twin.report();
    assert!(report.certificates.iter().any(|(slot, kind, r)| {
        *slot == 0
            && *kind == shc_core::consensus_model::AlpenglowCertificateKind::NotarFallback
            && *r == Some(b)
    }));
    assert!(twin.finalized().is_empty());
    assert!(!twin.is_frozen());
    assert_own_vote_invariants(&twin);
}
