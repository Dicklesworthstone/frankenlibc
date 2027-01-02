//! Offline shadow scheduling. Vertices are dispatch positions, including mode.
//! A conflict is a whole observed subsequence, never its pairwise expansion.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

const MAX_CASES: usize = 4096;
const MAX_CONFLICTS: usize = 65_536;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const CASE_SCRATCH_BYTES: usize = 1024 * 1024;
const BUDGET: Duration = Duration::from_millis(100);

// Shared across the entire offline campaign. Charge each case dispatched
// to a fresh worker, separately from the wall-clock bound on scheduling.
pub(crate) const MAX_REDUCTION_DISPATCHES: usize = 4096;

/// Keep the failing case last. The caller must distinguish an exact
/// reproduction (true), isolated-equivalent results (false) and any other
/// change (error). Try deleting blocks of predecessors first, then restart
/// the single-case scan after each success because an earlier case may
/// become redundant. This proves single-deletion minimality only.
pub(crate) fn reduce_conflict(
    modes: &[&str],
    prefix: &[usize],
    remaining: &mut usize,
    mut reproduce: impl FnMut(&[usize]) -> Result<bool, String>,
) -> Result<Vec<usize>, String> {
    if modes.len() > MAX_CASES || prefix.len() < 2 || prefix.len() > modes.len() {
        return Err("invalid reduction size".into());
    }
    let mode = modes.get(prefix[0]).ok_or("missing reduction case")?;
    if !matches!(*mode, "strict" | "hardened")
        || prefix.iter().any(|&v| modes.get(v) != Some(mode))
        || !prefix.is_sorted_by(|a, b| a < b)
    {
        return Err("mixed modes or invalid reduction order".into());
    }
    let mut probe = |cases: &[usize], remaining: &mut usize| {
        *remaining = remaining
            .checked_sub(cases.len())
            .ok_or("reduction dispatch budget")?;
        reproduce(cases)
    };
    if !probe(prefix, remaining)? {
        return Err("grouped failure did not reproduce".into());
    }
    let mut edge = prefix.to_vec();
    // For a sparse interaction, replaying almost the whole prefix once
    // per irrelevant case would exhaust the shared budget. Never infer
    // anything about a subset from a failed block deletion.
    let mut width = (edge.len() - 1) / 2;
    let mut candidate = Vec::with_capacity(edge.len());
    'blocks: while width > 1 {
        let mut i = 0;
        while i + width < edge.len() {
            // If all n final checks of n-1 cases still fit, reserve them.
            // When even that scan cannot fit, only shrinking can help.
            let checks = edge.len() * (edge.len() - 1);
            if *remaining >= checks && *remaining - checks < edge.len() - width {
                break 'blocks;
            }
            candidate.clear();
            candidate.extend_from_slice(&edge[..i]);
            candidate.extend_from_slice(&edge[i + width..]);
            if probe(&candidate, remaining)? {
                if candidate.len() == 1 {
                    return Err("failing singleton".into());
                }
                std::mem::swap(&mut edge, &mut candidate);
            } else {
                i += width;
            }
        }
        width /= 2;
    }
    let mut i = 0;
    while i + 1 < edge.len() {
        let removed = edge.remove(i);
        if probe(&edge, remaining)? {
            if edge.len() == 1 {
                return Err("failing singleton".into());
            }
            i = 0;
        } else {
            edge.insert(i, removed);
            i += 1;
        }
    }
    if probe(&edge[..edge.len() - 1], remaining)? {
        return Err("failing predecessors".into());
    }
    Ok(edge)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Schedule {
    /// Strict and hardened streams, each in original execution order.
    pub shared: [Vec<usize>; 2],
    pub singletons: Vec<usize>,
    /// Indices of pairwise disjoint conflicts. Each needs its own singleton.
    pub disjoint: Vec<usize>,
}

fn check_time(start: Instant) -> Result<(), &'static str> {
    if start.elapsed() >= BUDGET {
        Err("planning timeout")
    } else {
        Ok(())
    }
}

/// Check the partition and both bounds without relying on selection scores.
/// Equal bounds certify a minimum for these conflicts and this batching model.
fn verify(
    modes: &[&str],
    edges: &[Vec<usize>],
    plan: &Schedule,
    start: Instant,
) -> Result<(), &'static str> {
    let mut membership = vec![0u8; modes.len()];
    for (batch, mode) in plan.shared.iter().zip(["strict", "hardened"]) {
        if !batch.is_sorted() {
            return Err("changed dispatch order");
        }
        for &v in batch {
            if modes.get(v) != Some(&mode) || membership[v] != 0 {
                return Err("wrong mode or duplicate case");
            }
            membership[v] = 1;
        }
    }
    if !plan.singletons.is_sorted() {
        return Err("changed singleton order");
    }
    for &v in &plan.singletons {
        if membership.get(v) != Some(&0) {
            return Err("invalid singleton");
        }
        membership[v] = 2;
    }
    if membership.contains(&0) {
        return Err("missing case");
    }
    let mut necessary = vec![false; modes.len()];
    for edge in edges {
        check_time(start)?;
        let mut hits = edge
            .iter()
            .copied()
            .filter(|&v| membership.get(v) == Some(&2));
        let first = hits.next().ok_or("uncovered conflict")?;
        if hits.next().is_none() {
            necessary[first] = true;
        }
    }
    if plan.singletons.iter().any(|&v| !necessary[v]) {
        return Err("redundant singleton");
    }
    let mut used = vec![false; modes.len()];
    for &i in &plan.disjoint {
        check_time(start)?;
        for &v in edges.get(i).ok_or("missing witness")? {
            if used.get(v) != Some(&false) {
                return Err("overlapping witnesses");
            }
            used[v] = true;
        }
    }
    check_time(start)
}

/// Solve independent bipartite pair components. Keep the greedy cover and
/// witnesses for any component containing an odd cycle or a larger conflict.
fn tighten_pair_cover(
    edges: &[Vec<usize>],
    mut degree: Vec<usize>,
    chosen: &mut [bool],
    disjoint: &mut Vec<usize>,
    start: Instant,
) -> Result<(), &'static str> {
    let n = degree.len();
    // A larger conflict links all its vertices. Mark every endpoint so
    // no adjoining pair component can replace part of its cover.
    let mut keep = vec![false; n];
    for edge in edges.iter().filter(|e| e.len() > 2) {
        check_time(start)?;
        for &v in edge {
            keep[v] = true;
            degree[v] -= 1;
        }
    }
    let mut neighbors: Vec<_> = degree.iter().map(|&d| Vec::with_capacity(d)).collect();
    for pair in edges.iter().filter(|e| e.len() == 2) {
        check_time(start)?;
        neighbors[pair[0]].push(pair[1]);
        neighbors[pair[1]].push(pair[0]);
    }
    let mut left = vec![None; n];
    let mut queue = VecDeque::with_capacity(n);
    let mut touched = Vec::with_capacity(n);
    for root in 0..n {
        if left[root].is_some() {
            continue;
        }
        left[root] = Some(false);
        let mut constrained = false;
        touched.clear();
        queue.push_back(root);
        while let Some(v) = queue.pop_front() {
            check_time(start)?;
            touched.push(v);
            constrained |= keep[v];
            for &w in &neighbors[v] {
                if left[w].is_none() {
                    left[w] = left[v].map(|side| !side);
                    queue.push_back(w);
                } else if left[w] == left[v] {
                    constrained = true;
                }
            }
        }
        if constrained {
            for &v in &touched {
                keep[v] = true;
            }
        }
    }

    // Start from the existing disjoint pairs. Each augmenting path grows the
    // matching by one. Iterative traversal also bounds stack use on long paths.
    let mut mate = vec![None; n];
    for &i in disjoint.iter() {
        let pair = &edges[i];
        if keep[pair[0]] {
            continue;
        }
        mate[pair[0]] = Some(pair[1]);
        mate[pair[1]] = Some(pair[0]);
    }
    // Search from one free left vertex at a time. A failed search reaches
    // only matched right vertices and their mates. No later augmenting path
    // can leave that set, so keep its marks for the cover. On success clear
    // just this search's marks, even when there are many unrelated components.
    let mut parent = vec![None; n];
    'augment: for root in 0..n {
        if keep[root] || left[root] != Some(true) || mate[root].is_some() {
            continue;
        }
        queue.clear();
        touched.clear();
        queue.push_back(root);
        while let Some(v) = queue.pop_front() {
            check_time(start)?;
            for &w in &neighbors[v] {
                if parent[w].is_some() || mate[v] == Some(w) {
                    continue;
                }
                parent[w] = Some(v);
                touched.push(w);
                if let Some(next) = mate[w] {
                    queue.push_back(next);
                } else {
                    let mut right = Some(w);
                    while let Some(r) = right {
                        let l = parent[r].ok_or("missing alternating path")?;
                        right = mate[l];
                        mate[l] = Some(r);
                        mate[r] = Some(l);
                    }
                    for &r in &touched {
                        parent[r] = None;
                    }
                    continue 'augment;
                }
            }
        }
    }

    // Kőnig's theorem: unreachable left and reachable right vertices cover
    // every edge. A matched left vertex is reachable exactly when its mate is.
    let mut exact_cover = 0;
    for v in 0..n {
        if keep[v] {
            continue;
        }
        chosen[v] = if left[v] == Some(true) {
            mate[v].is_some_and(|r| parent[r].is_none())
        } else {
            parent[v].is_some()
        };
        exact_cover += usize::from(chosen[v]);
    }
    disjoint.retain(|&i| keep[edges[i][0]]);
    let retained = disjoint.len();
    for (i, pair) in edges.iter().enumerate() {
        check_time(start)?;
        if !keep[pair[0]] && mate[pair[0]] == Some(pair[1]) {
            disjoint.push(i);
        }
    }
    if exact_cover != disjoint.len() - retained {
        return Err("unmatched cover bounds");
    }
    if retained != 0 {
        disjoint.sort_unstable();
    }
    check_time(start)
}

/// Remove redundant greedy choices without changing any disjoint witness.
/// Group each conflict by its last selected case in dispatch order. When
/// that bucket is reached, all earlier decisions are final and no later
/// selection can hit the conflict. Keep the case iff some conflict needs
/// it. This proves inclusion minimality, not minimum cardinality.
fn prune_cover(
    edges: &[Vec<usize>],
    chosen: &mut [bool],
    start: Instant,
) -> Result<(), &'static str> {
    // Matching scratch has been dropped. At most 65,536 links (512 KiB)
    // and 4096 bucket heads fit alongside the case tables in CASE_SCRATCH_BYTES.
    let mut heads = vec![edges.len(); chosen.len()];
    let mut next = Vec::with_capacity(edges.len());
    for (i, edge) in edges.iter().enumerate() {
        check_time(start)?;
        let &last = edge
            .iter()
            .rfind(|&&v| chosen[v])
            .ok_or("uncovered conflict")?;
        next.push(std::mem::replace(&mut heads[last], i));
    }
    chosen.fill(false);
    for (v, mut i) in heads.into_iter().enumerate() {
        while i != edges.len() {
            check_time(start)?;
            if !edges[i].iter().any(|&w| chosen[w]) {
                chosen[v] = true;
                break;
            }
            i = next[i];
        }
    }
    check_time(start)
}

/// Seed both bounds in one pass. Keep higher-order conflicts intact and
/// skip matching work when the two witnesses already certify a minimum.
/// A caller receiving Err must retain the fully isolated result.
pub fn schedule(modes: &[&str], edges: &[Vec<usize>]) -> Result<Schedule, &'static str> {
    schedule_from(modes, edges, Instant::now(), MAX_BYTES)
}

fn schedule_from(
    modes: &[&str],
    edges: &[Vec<usize>],
    start: Instant,
    max_bytes: usize,
) -> Result<Schedule, &'static str> {
    if modes.is_empty() || modes.len() > MAX_CASES || edges.len() > MAX_CONFLICTS {
        return Err("graph size");
    }
    if modes.iter().any(|m| !matches!(*m, "strict" | "hardened")) {
        return Err("unknown mode");
    }
    // Include the supplied graph's retained capacities. Reserve 1 MiB for
    // case tables, partitions, witnesses and either matching scratch or
    // pruning buckets. Charge the two neighbor entries per pair separately.
    let mut bytes = size_of_val(edges) + size_of_val(modes) + CASE_SCRATCH_BYTES;
    if bytes > max_bytes {
        return Err("graph memory");
    }
    let mut degree = vec![0usize; modes.len()];
    for (i, edge) in edges.iter().enumerate() {
        check_time(start)?;
        bytes = bytes.saturating_add(edge.capacity().saturating_mul(size_of::<usize>()));
        if bytes > max_bytes {
            return Err("graph memory");
        }
        if edge.len() < 2 || edge.len() > modes.len() || (i > 0 && edges[i - 1] >= *edge) {
            return Err("invalid or duplicate conflict");
        }
        let mode = modes.get(edge[0]).ok_or("missing case")?;
        for (j, &v) in edge.iter().enumerate() {
            if modes.get(v) != Some(mode) || (j > 0 && edge[j - 1] >= v) {
                return Err("mixed modes or invalid dispatch order");
            }
            degree[v] += 1;
        }
    }
    let mut chosen = vec![false; modes.len()];
    let mut matched = vec![false; modes.len()];
    let mut plan = Schedule {
        shared: [Vec::new(), Vec::new()],
        singletons: Vec::new(),
        disjoint: Vec::new(),
    };
    for (i, edge) in edges.iter().enumerate() {
        check_time(start)?;
        if !edge.iter().any(|&v| matched[v]) {
            plan.disjoint.push(i);
            for &v in edge {
                matched[v] = true;
            }
        }
        if !edge.iter().any(|&v| chosen[v]) {
            let &pick = edge
                .iter()
                .max_by_key(|&&v| (degree[v], v))
                .ok_or("empty conflict")?;
            chosen[pick] = true;
        }
    }
    let pairs = edges.iter().filter(|edge| edge.len() == 2).count();
    if pairs != 0 && chosen.iter().filter(|&&v| v).count() > plan.disjoint.len() {
        if pairs * 2 * size_of::<usize>() > max_bytes - bytes {
            return Err("graph memory");
        }
        tighten_pair_cover(edges, degree, &mut chosen, &mut plan.disjoint, start)?;
    }
    if chosen.iter().filter(|&&v| v).count() > plan.disjoint.len() {
        prune_cover(edges, &mut chosen, start)?;
    }
    for (v, &mode) in modes.iter().enumerate() {
        if chosen[v] {
            plan.singletons.push(v);
        } else {
            plan.shared[usize::from(mode == "hardened")].push(v);
        }
    }
    verify(modes, edges, &plan, start)?;
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_prior_reads_exhaust_the_stream_but_no_pair_does() {
        use std::io::Read;

        let mut trials = Vec::new();
        let mut budget = MAX_REDUCTION_DISPATCHES;
        let modes = ["strict"; 5];
        let edge = reduce_conflict(&modes, &[0, 1, 2, 3, 4], &mut budget, |cases| {
            trials.push(cases.to_vec());
            let mut input = &b"ab"[..];
            for &v in cases {
                if matches!(v, 0 | 2 | 4) && input.read_exact(&mut [0]).is_err() {
                    assert_eq!(v, 4);
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .unwrap();
        assert_eq!(edge, [0, 2, 4]);
        assert_eq!(&trials[trials.len() - 3..], &[[2, 4], [0, 4], [0, 2]]);
        assert_eq!(
            MAX_REDUCTION_DISPATCHES - budget,
            trials.iter().map(Vec::len).sum::<usize>()
        );
        let plan = schedule(&modes, &[edge]).unwrap();
        assert_eq!(plan.singletons, [4]);
        assert_eq!(plan.shared[0], [0, 1, 2, 3]);
    }

    #[test]
    fn deleting_a_later_case_can_make_an_earlier_one_redundant() {
        let mut budget = 32;
        let edge = reduce_conflict(&["hardened"; 4], &[0, 1, 2, 3], &mut budget, |cases| {
            Ok(cases.ends_with(&[2, 3]) && (!cases.contains(&1) || cases.contains(&0)))
        })
        .unwrap();
        assert_eq!(edge, [2, 3]);
    }

    #[test]
    fn both_mode_streams_fit_one_reduction_budget() {
        let modes = ["strict", "hardened"]
            .into_iter()
            .cycle()
            .take(99)
            .collect::<Vec<_>>();
        let mut budget = MAX_REDUCTION_DISPATCHES;
        let mut dispatched = 0;
        for first in [0, 1] {
            let prefix: Vec<_> = (first..modes.len()).step_by(2).collect();
            let last = *prefix.last().unwrap();
            let mut trials = Vec::new();
            let edge = reduce_conflict(&modes, &prefix, &mut budget, |cases| {
                assert!(cases.is_sorted_by(|a, b| a < b));
                assert!(cases.iter().all(|i| modes[*i] == modes[first]));
                dispatched += cases.len();
                trials.push(cases.to_vec());
                Ok(cases.first() == Some(&first) && cases.last() == Some(&last))
            })
            .unwrap();
            assert_eq!(edge, [first, last]);
            assert_eq!(trials[0], prefix);
            assert_eq!(&trials[trials.len() - 2..], &[[last], [first]]);
        }
        assert_eq!(dispatched, MAX_REDUCTION_DISPATCHES - budget);
        assert!(dispatched < 400);
    }

    #[test]
    fn distant_predecessors_keep_all_single_deletion_witnesses() {
        let prefix: Vec<_> = (0..99).collect();
        let required = [1, 49, 96, 98];
        let mut trials = Vec::new();
        let mut budget = MAX_REDUCTION_DISPATCHES;
        let edge = reduce_conflict(&["strict"; 99], &prefix, &mut budget, |cases| {
            trials.push(cases.to_vec());
            Ok(required.iter().all(|v| cases.contains(v)))
        })
        .unwrap();
        assert_eq!(edge, required);
        assert_eq!(
            &trials[trials.len() - 4..],
            &[[49, 96, 98], [1, 96, 98], [1, 49, 98], [1, 49, 96]]
        );
        assert_eq!(
            MAX_REDUCTION_DISPATCHES - budget,
            trials.iter().map(Vec::len).sum::<usize>()
        );
        assert!(trials.len() < 40);
    }

    #[test]
    fn dense_conflict_still_fits_at_the_exact_budget() {
        let prefix: Vec<_> = (0..64).collect();
        let mut budget = MAX_REDUCTION_DISPATCHES;
        let edge = reduce_conflict(&["strict"; 64], &prefix, &mut budget, |cases| {
            Ok(cases == prefix)
        })
        .unwrap();
        assert_eq!(edge, prefix);
        assert_eq!(budget, 0);
    }

    #[test]
    fn block_probe_errors_stop_immediately_and_charge_the_attempt() {
        let mut budget = MAX_REDUCTION_DISPATCHES;
        let prefix: Vec<_> = (0..17).collect();
        let mut trials = Vec::new();
        let result = reduce_conflict(&["strict"; 17], &prefix, &mut budget, |cases| {
            trials.push(cases.to_vec());
            if cases == prefix {
                Ok(true)
            } else {
                Err("changed predecessor".into())
            }
        });
        assert_eq!(result.unwrap_err(), "changed predecessor");
        assert_eq!(trials, [prefix, (8..17).collect()]);
        assert_eq!(MAX_REDUCTION_DISPATCHES - budget, 17 + 9);
    }

    #[test]
    fn reduction_rejects_bad_evidence_without_retries() {
        let modes = ["strict", "strict", "hardened", "unknown"];
        let mut budget = 32;
        for prefix in [&[][..], &[0], &[1, 0], &[0, 0], &[0, 2], &[0, 4], &[3, 3]] {
            assert!(reduce_conflict(&modes, prefix, &mut budget, |_| unreachable!()).is_err());
        }
        assert_eq!(budget, 32);
        let pair = [0, 1];
        for failure in [
            "grouped failure did not reproduce",
            "failing singleton",
            "failing predecessors",
            "transport",
        ] {
            let error = reduce_conflict(&modes, &pair, &mut budget, |cases| match failure {
                "grouped failure did not reproduce" => Ok(false),
                "failing singleton" => Ok(true),
                "failing predecessors" => Ok(cases != [1]),
                _ => Err("transport".into()),
            });
            assert_eq!(error.unwrap_err(), failure);
        }
        let mut remaining = 3;
        let exhausted = reduce_conflict(&modes, &pair, &mut remaining, |cases| {
            assert_ne!(cases, [0]);
            Ok(cases.len() == 2)
        });
        assert_eq!(exhausted.unwrap_err(), "reduction dispatch budget");
        assert_eq!(remaining, 0);
    }

    #[test]
    fn modes_partition_even_without_conflicts() {
        let modes = ["hardened", "strict", "hardened", "strict"];
        let plan = schedule(&modes, &[]).unwrap();
        assert_eq!(plan.shared, [vec![1, 3], vec![0, 2]]);
        assert!(plan.singletons.is_empty());
        assert!(plan.disjoint.is_empty());
        assert!(schedule(&modes, &[vec![0, 1]]).is_err());
    }

    #[test]
    fn intact_higher_order_conflicts_and_shared_predecessors() {
        let modes = ["strict"; 7];
        let edges = [vec![0, 1, 2], vec![0, 3], vec![4, 6], vec![5, 6]];
        let plan = schedule(&modes, &edges).unwrap();
        assert_eq!(plan.shared[0], [1, 2, 3, 4, 5]);
        assert_eq!(plan.singletons, [0, 6]);
        assert_eq!(plan.disjoint, [0, 2]);
        let mut reversed = plan;
        reversed.singletons.reverse();
        assert_eq!(
            verify(&modes, &edges, &reversed, Instant::now()),
            Err("changed singleton order")
        );
    }

    #[test]
    fn a_gap_between_bounds_is_not_a_minimum_claim() {
        let edges = [vec![0, 1], vec![0, 2], vec![1, 2]];
        let plan = schedule(&["hardened"; 3], &edges).unwrap();
        assert_eq!(plan.disjoint.len(), 1);
        assert_eq!(plan.singletons.len(), 2);
    }

    #[test]
    fn late_selections_make_an_earlier_triangle_choice_redundant() {
        let edges = [
            vec![0, 1],
            vec![0, 2],
            vec![0, 3],
            vec![1, 2],
            vec![1, 4],
            vec![2, 4],
            vec![3, 4],
        ];
        let plan = schedule(&["hardened"; 5], &edges).unwrap();
        // Greedy picks 1 first. Its three neighbors are all selected later.
        assert_eq!(plan.singletons, [0, 2, 4]);
        assert_eq!(plan.shared[1], [1, 3]);
        assert_eq!(plan.disjoint, [0, 5]);
    }

    #[test]
    fn whole_triples_can_share_two_singletons_without_expanding_to_pairs() {
        let edges = [vec![0, 1, 2], vec![0, 4, 5], vec![1, 3, 4], vec![2, 3, 5]];
        let plan = schedule(&["strict"; 6], &edges).unwrap();
        // Greedy picks 2, 5 and 4. Every edge containing 5 also has 2 or 4.
        assert_eq!(plan.singletons, [2, 4]);
        assert_eq!(plan.shared[0], [0, 1, 3, 5]);
        assert_eq!(plan.disjoint, [0]);
    }

    #[test]
    fn every_four_case_conflict_family_has_a_private_witness_per_singleton() {
        let mut possible: Vec<Vec<usize>> = (0u32..16)
            .filter(|mask| mask.count_ones() >= 2)
            .map(|mask| (0..4).filter(|v| mask & (1 << v) != 0).collect())
            .collect();
        possible.sort_unstable();
        assert_eq!(possible.len(), 11);
        for mask in 0..1 << possible.len() {
            let edges: Vec<_> = possible
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, edge)| edge.clone())
                .collect();
            let plan = schedule(&["strict"; 4], &edges).unwrap();
            let hits = |skip| {
                edges.iter().all(|edge| {
                    plan.singletons
                        .iter()
                        .any(|&v| Some(v) != skip && edge.contains(&v))
                })
            };
            assert!(hits(None), "{edges:?}");
            for &v in &plan.singletons {
                assert!(!hits(Some(v)), "unnecessary {v} in {edges:?}");
            }
        }
    }

    #[test]
    fn pruning_can_visit_every_link_in_one_bucket_and_honors_the_deadline() {
        let mut edges = vec![vec![0, 1]];
        for i in 2..258 {
            for j in 258..514 {
                if edges.len() < MAX_CONFLICTS {
                    edges.push(vec![0, i, j, 514]);
                }
            }
        }
        assert_eq!(edges.len(), MAX_CONFLICTS);
        let mut chosen = [false; 515];
        chosen[0] = true;
        chosen[514] = true;
        assert_eq!(
            prune_cover(&edges, &mut chosen, Instant::now() - BUDGET),
            Err("planning timeout")
        );
        prune_cover(&edges, &mut chosen, Instant::now()).unwrap();
        assert!(chosen[0]);
        assert!(!chosen[1..].contains(&true));
    }

    #[test]
    fn a_path_needs_two_isolated_cases() {
        // The frequency tie picks case 1 first. Both 0 and 3 are still
        // needed by the greedy pass, even though together they suffice.
        let edges = [vec![0, 1], vec![0, 2], vec![1, 3], vec![3, 4]];
        let plan = schedule(&["strict"; 5], &edges).unwrap();
        assert_eq!(plan.singletons, [0, 3]);
        assert_eq!(plan.shared[0], [1, 2, 4]);
        assert_eq!(plan.disjoint.len(), 2);
    }

    #[test]
    fn an_unrelated_odd_cycle_does_not_disable_matching_in_the_other_mode() {
        let modes = [
            "strict", "hardened", "strict", "hardened", "strict", "hardened", "strict", "strict",
        ];
        let edges = [
            vec![0, 2],
            vec![0, 4],
            vec![1, 3],
            vec![1, 5],
            vec![2, 6],
            vec![3, 5],
            vec![6, 7],
        ];
        let plan = schedule(&modes, &edges).unwrap();
        // The triangle still has a gap. Its witness is edge 2 in the original order.
        assert_eq!(plan.singletons, [0, 3, 5, 6]);
        assert_eq!(plan.disjoint, [0, 2, 6]);
        assert_eq!(plan.shared, [vec![2, 4, 7], vec![1]]);
    }

    #[test]
    fn a_higher_order_conflict_only_constrains_its_own_component() {
        let edges = [
            vec![0, 1],
            vec![0, 2],
            vec![1, 3],
            vec![3, 4],
            vec![5, 6, 7],
            vec![7, 8],
            vec![8, 9],
        ];
        let plan = schedule(&["strict"; 10], &edges).unwrap();
        // The triple stays intact. The minimum pair cover of 7-8-9 alone
        // would choose only 8 and leave the triple uncovered.
        assert_eq!(plan.singletons, [0, 3, 7, 8]);
        assert_eq!(plan.disjoint, [0, 3, 4, 6]);
        assert_eq!(plan.shared[0], [1, 2, 4, 5, 6, 9]);
    }

    #[test]
    fn alternating_path_can_span_the_entire_graph() {
        // First match 0-1, 2-3, ... leaving the two endpoints unmatched.
        // A perfect matching requires reversing every one of those choices.
        let n = MAX_CASES;
        let mut edges: Vec<_> = (0..n - 2).map(|v| vec![v, v + 1]).collect();
        edges.insert(1, vec![0, n - 1]);
        let plan = schedule(&["strict"; MAX_CASES], &edges).unwrap();
        assert_eq!(plan.singletons.len(), n / 2);
        assert_eq!(plan.disjoint.len(), n / 2);
        assert_eq!(plan.disjoint[0], 1);
        assert_eq!(plan.disjoint.last(), Some(&(edges.len() - 1)));
    }

    #[test]
    fn independent_paths_can_each_need_an_augmentation() {
        let mut edges = Vec::new();
        for i in (0..MAX_CASES).step_by(4) {
            edges.extend([vec![i, i + 1], vec![i, i + 3], vec![i + 1, i + 2]]);
        }
        let plan = schedule(&["strict"; MAX_CASES], &edges).unwrap();
        assert_eq!(plan.singletons.len(), MAX_CASES / 2);
        assert_eq!(plan.disjoint.len(), MAX_CASES / 2);
    }

    #[test]
    fn disconnected_pairs_keep_mode_order_and_original_witness_indices() {
        let modes = ["strict", "hardened"].repeat(4);
        let edges = [
            vec![0, 2],
            vec![0, 6],
            vec![1, 3],
            vec![1, 7],
            vec![2, 4],
            vec![3, 5],
        ];
        let plan = schedule(&modes, &edges).unwrap();
        assert_eq!(plan.disjoint, [1, 3, 4, 5]);
        assert_eq!(plan.singletons, [2, 3, 6, 7]);
        assert_eq!(plan.shared, [vec![0, 4], vec![1, 5]]);
        assert_eq!(plan, schedule(&modes, &edges).unwrap());
    }

    #[test]
    fn adjacency_must_fit_the_remaining_memory_budget() {
        let modes = ["strict"; 4];
        let edges = [vec![0, 1], vec![0, 3], vec![1, 2]];
        let entries = edges.iter().map(Vec::capacity).sum::<usize>() + edges.len() * 2;
        let bytes = size_of_val(&edges)
            + size_of_val(&modes)
            + CASE_SCRATCH_BYTES
            + entries * size_of::<usize>();
        assert_eq!(
            schedule_from(&modes, &edges, Instant::now(), bytes - 1),
            Err("graph memory")
        );
        let plan = schedule_from(&modes, &edges, Instant::now(), bytes).unwrap();
        assert_eq!(plan.disjoint, [1, 2]);
    }

    #[test]
    fn all_three_by_three_pair_graphs_match_exhaustive_search() {
        let mut pairs = Vec::new();
        for a in 0..6 {
            for b in a + 1..6 {
                if a % 2 != b % 2 {
                    pairs.push(vec![a, b]);
                }
            }
        }
        for mask in 0..(1 << pairs.len()) {
            let edges: Vec<_> = pairs
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, pair)| pair.clone())
                .collect();
            let minimum = (0u32..64)
                .filter(|bits| {
                    edges
                        .iter()
                        .all(|edge| edge.iter().any(|&v| bits & (1 << v) != 0))
                })
                .map(u32::count_ones)
                .min()
                .unwrap() as usize;
            let plan = schedule(&["hardened"; 6], &edges).unwrap();
            assert_eq!(plan.singletons.len(), minimum, "{edges:?}");
            assert_eq!(plan.disjoint.len(), minimum, "{edges:?}");

            // Neither the triangle nor the triple can affect the optimum
            // of the first six cases. Only the triangle leaves a gap.
            let mut mixed = edges;
            mixed.extend([vec![6, 7], vec![6, 8], vec![7, 8], vec![9, 10, 11]]);
            let plan = schedule(&["hardened"; 12], &mixed).unwrap();
            assert_eq!(plan.singletons.len(), minimum + 3, "{mixed:?}");
            assert_eq!(plan.disjoint.len(), minimum + 2, "{mixed:?}");
            assert!(plan.disjoint.is_sorted());
        }
    }

    #[test]
    fn reject_changed_witnesses_and_partitions() {
        let modes = ["strict", "strict", "strict", "hardened"];
        let edges = [vec![0, 2], vec![1, 2]];
        let mut plan = schedule(&modes, &edges).unwrap();
        let check = |p: &Schedule| verify(&modes, &edges, p, Instant::now());
        plan.disjoint.push(1);
        assert_eq!(check(&plan), Err("overlapping witnesses"));
        plan.disjoint[1] = 2;
        assert_eq!(check(&plan), Err("missing witness"));
        plan.disjoint.pop();
        plan.shared[0].reverse();
        assert_eq!(check(&plan), Err("changed dispatch order"));
        plan.shared[0].reverse();
        plan.shared[1].clear();
        assert_eq!(check(&plan), Err("missing case"));
        plan.shared[0].push(3);
        assert_eq!(check(&plan), Err("wrong mode or duplicate case"));
        plan.shared[0].pop();
        plan.shared[1].push(3);
        plan.shared[0].pop();
        plan.singletons.insert(0, 1);
        assert_eq!(check(&plan), Err("redundant singleton"));
        plan.shared[0].push(1);
        plan.singletons.clear();
        plan.shared[0].push(2);
        assert_eq!(check(&plan), Err("uncovered conflict"));
    }

    #[test]
    fn reject_unknown_or_unbounded_inputs() {
        let modes = ["strict"; 3];
        for edge in [vec![], vec![0], vec![1, 0], vec![1, 1], vec![0, 3]] {
            assert!(schedule(&modes, &[edge]).is_err());
        }
        assert!(schedule(&modes, &[vec![0, 1], vec![0, 1]]).is_err());
        assert!(schedule(&["both"], &[]).is_err());
        assert!(schedule(&[], &[]).is_err());
        assert!(schedule(&["strict"; MAX_CASES], &[]).is_ok());
        assert!(schedule(&["strict"; MAX_CASES + 1], &[]).is_err());
        assert!(schedule(&modes, &vec![vec![]; MAX_CONFLICTS + 1]).is_err());
        let past = Instant::now() - BUDGET;
        assert_eq!(
            schedule_from(&modes, &[], Instant::now(), 1024),
            Err("graph memory")
        );
        assert_eq!(
            schedule_from(&modes, &[], past, MAX_BYTES),
            Err("planning timeout")
        );
        assert_eq!(
            schedule_from(&modes, &[vec![0, 1]], Instant::now(), 1024),
            Err("graph memory")
        );
    }
}
