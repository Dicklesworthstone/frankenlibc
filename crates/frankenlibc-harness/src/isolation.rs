//! Offline shadow scheduling. Vertices are dispatch positions, including mode.
//! A conflict is a whole observed subsequence, never its pairwise expansion.

use std::time::{Duration, Instant};

const MAX_CASES: usize = 4096;
const MAX_CONFLICTS: usize = 65_536;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const BUDGET: Duration = Duration::from_millis(100);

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
    for &v in &plan.singletons {
        if membership.get(v) != Some(&0) {
            return Err("invalid singleton");
        }
        membership[v] = 2;
    }
    if membership.contains(&0) {
        return Err("missing case");
    }
    for edge in edges {
        check_time(start)?;
        if !edge.iter().any(|&v| membership.get(v) == Some(&2)) {
            return Err("uncovered conflict");
        }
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

/// One pass over canonical conflicts, choosing the most frequent member of
/// each uncovered conflict. On ties isolate the later case. No search/retries.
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
    // scratch and output: three case tables, three partitions, one matching
    // of at most n/2 edges, and their vector headers, all bounded by MAX_CASES.
    let mut bytes = std::mem::size_of_val(edges) + std::mem::size_of_val(modes) + 1024 * 1024;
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
    }

    #[test]
    fn a_gap_between_bounds_is_not_a_minimum_claim() {
        let edges = [vec![0, 1], vec![0, 2], vec![1, 2]];
        let plan = schedule(&["hardened"; 3], &edges).unwrap();
        assert_eq!(plan.disjoint.len(), 1);
        assert_eq!(plan.singletons.len(), 2);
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
            schedule_from(&modes, &[], past, MAX_BYTES),
            Err("planning timeout")
        );
        assert_eq!(
            schedule_from(&modes, &[vec![0, 1]], Instant::now(), 1024),
            Err("graph memory")
        );
    }
}
