//! The groups of nodes that call each other: the strongly connected components of a call graph.

/// The groups of the nodes `0..count` that `roots` reach, every group after all the groups that it
/// calls (Tarjan). `callee(node, i)` is the `i`th node that `node` calls; one of `count` or more is
/// passed over. A group has its nodes in the reverse of the order in which they were found.
///
/// The walk does not call itself, since a chain of calls can be as long as the project.
pub(crate) fn call_groups(
    count: usize,
    roots: impl IntoIterator<Item = usize>,
    callee: impl Fn(usize, usize) -> Option<usize>,
) -> Vec<Vec<usize>> {
    let mut found_at = vec![usize::MAX; count];
    let mut low = vec![0; count];
    let mut is_open = vec![false; count];
    // The nodes found whose group is not complete yet.
    let mut open = Vec::new();
    // The way from a root to the node at hand, each with how many of its callees were followed.
    let mut way: Vec<(usize, usize)> = Vec::new();
    let mut next = 0;
    let mut groups = Vec::new();
    for root in roots {
        if root >= count || found_at[root] != usize::MAX {
            continue;
        }
        way.push((root, 0));
        while let Some(&(node, followed)) = way.last() {
            if found_at[node] == usize::MAX {
                found_at[node] = next;
                low[node] = next;
                next += 1;
                open.push(node);
                is_open[node] = true;
            }
            if let Some(to) = callee(node, followed) {
                let last = way.len() - 1;
                way[last].1 += 1;
                if to >= count {
                    continue;
                }
                if found_at[to] == usize::MAX {
                    way.push((to, 0));
                } else if is_open[to] {
                    low[node] = low[node].min(found_at[to]);
                }
                continue;
            }
            way.pop();
            if let Some(&(caller, _)) = way.last() {
                low[caller] = low[caller].min(low[node]);
            }
            if low[node] == found_at[node] {
                let mut group = Vec::new();
                while let Some(member) = open.pop() {
                    is_open[member] = false;
                    group.push(member);
                    if member == node {
                        break;
                    }
                }
                groups.push(group);
            }
        }
    }
    groups
}
