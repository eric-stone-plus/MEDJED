//! Periodic probing: TCP connect RTT, semaphore-bounded concurrency (default
//! 32, no hammering).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tracing::debug;

use crate::subscription::Node;

#[derive(Debug)]
pub struct ProbeOutcome {
    pub node: Node,
    /// Some(rtt) = success; None = timeout or connection failure
    pub rtt: Option<Duration>,
    /// The failure was this host's resolver, not the node. Such an outcome
    /// must not move the node's score (NXDOMAIN is excluded: a missing name
    /// is a node-level fact).
    pub host_dns_failed: bool,
}

/// Wall-clock bound for one probe: `timeout` for the connect window plus
/// [`crate::dataplane::NODE_RESOLVE_BUDGET`] for the host resolution that
/// precedes it.
///
/// The two budgets are deliberately separate — a resolver stall must not eat
/// the node's connect window, or a host fault would look like a slow node — so
/// this sum, not `timeout` alone, is the per-probe bound callers may rely on.
/// It is a bound on one probe, not on a cycle: `probe_all` runs at most
/// `concurrency` probes at a time, so a cycle of `n` nodes is bounded by
/// `ceil(n / concurrency) × probe_budget(timeout)`.
pub(crate) fn probe_budget(timeout: Duration) -> Duration {
    timeout.saturating_add(crate::dataplane::NODE_RESOLVE_BUDGET)
}

/// Hostname resolution seam for the periodic probe.
///
/// Production uses [`HostResolver`]; tests inject a fake so the rule "a
/// resolver outage is not a node failure" is pinned through the same
/// [`probe_one`] / [`probe_all`] functions the daemon runs, without depending
/// on this host's DNS. Without the seam the only testable copy of the rule sat
/// in a private helper, and reverting the public probe to
/// `TcpStream::connect((server, port))` reintroduced the 2026-10-26 incident
/// with the suite still green.
#[async_trait::async_trait]
pub trait Resolver: Send + Sync {
    /// Resolve one node hostname, classifying failures with
    /// [`crate::dataplane::HostDnsError`]'s attribution table.
    async fn resolve(&self, host: &str)
        -> Result<std::net::IpAddr, crate::dataplane::HostDnsError>;
}

/// The production resolver: [`crate::dataplane::resolve_node_host`], which
/// keeps an authoritative "no such name" node-level and a resolver outage
/// host-level.
pub struct HostResolver;

#[async_trait::async_trait]
impl Resolver for HostResolver {
    async fn resolve(
        &self,
        host: &str,
    ) -> Result<std::net::IpAddr, crate::dataplane::HostDnsError> {
        crate::dataplane::resolve_node_host(host).await
    }
}

/// Probe a single node: ask `resolver` for its address, then TCP connect to
/// that address and measure RTT.
///
/// The resolution used to happen inside `connect((host, port))`, which meant a
/// host resolver stall looked exactly like a dead node and was written into
/// that node's score (2026-10-26). Resolving first keeps the two apart: the
/// returned flag says "this failure was the host's resolver".
///
/// Resolution is delegated to the injected [`Resolver`] (production:
/// [`HostResolver`]); this function does not bound it. [`probe_budget`] is the
/// per-probe bound only as far as the resolver honours its own budget:
/// [`HostResolver`] bounds the lookup with
/// [`crate::dataplane::NODE_RESOLVE_BUDGET`], and its blocking thread is not
/// cancellable — it is bounded by the resolver's own `resolv.conf` timeouts.
/// `probe_all` acquires its concurrency permit before calling this, so at most
/// `concurrency` resolver threads can exist at once and the blocking pool
/// cannot be flooded.
pub async fn probe_one(
    server: &str,
    port: u16,
    timeout: Duration,
    resolver: &dyn Resolver,
) -> (Option<Duration>, bool) {
    let ip = match resolver.resolve(server).await {
        Ok(ip) => ip,
        Err(e) => {
            // Not always a skip: an authoritative "no such name" is recorded
            // (and demotes) below, so the message names the failure only.
            debug!(error_kind = %e.as_str(), "probe: node hostname lookup failed");
            return (None, e.is_host_level());
        }
    };
    let addr = std::net::SocketAddr::new(ip, port);
    let t0 = Instant::now();
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => (Some(t0.elapsed()), false),
        Ok(Err(e)) => {
            // A provider endpoint is operationally sensitive even without
            // its credential. Keep it out of debug logs and report only the
            // failure class; the caller already retains node attribution.
            debug!(error_kind = ?e.kind(), "probe connect failed");
            (None, false)
        }
        Err(_) => {
            debug!("probe timed out");
            (None, false)
        }
    }
}

/// Probe all nodes concurrently, in arbitrary completion order; logs progress
/// every 50 completions. Returns (outcomes, POOL TOTAL): the JoinSet absorbs
/// a panicking task, so the outcome list can come back short — the second
/// element always counts every node, letting callers keep an honest
/// denominator. Callers consume outcomes by node name (the startup
/// and periodic cycles record EMAs per node; the `causeway probe` CLI sorts
/// the successful outcomes by RTT and counts failures). Contrast the
/// on-demand end-to-end probe (`supervisor::probe_now_inner`), whose
/// control-protocol listing is pool-ordered by contract.
pub async fn probe_all(
    nodes: Vec<Node>,
    timeout: Duration,
    concurrency: usize,
    resolver: Arc<dyn Resolver>,
) -> (Vec<ProbeOutcome>, usize) {
    let total = nodes.len();
    let done = Arc::new(AtomicUsize::new(0));
    let sem = Arc::new(Semaphore::new(concurrency.max(1)));
    let mut set: JoinSet<ProbeOutcome> = JoinSet::new();

    for node in nodes {
        let sem = Arc::clone(&sem);
        let done = Arc::clone(&done);
        let resolver = Arc::clone(&resolver);
        set.spawn(async move {
            let _permit = sem.acquire().await.expect("semaphore is never closed");
            #[cfg(test)]
            crate::supervisor::probe_panic_hook::check(node.name());
            let (rtt, host_dns_failed) =
                probe_one(node.server(), node.port(), timeout, resolver.as_ref()).await;
            let n = done.fetch_add(1, Ordering::Relaxed) + 1;
            if n.is_multiple_of(50) || n == total {
                tracing::info!(done = n, total, "probe progress");
            }
            ProbeOutcome {
                node,
                rtt,
                host_dns_failed,
            }
        });
    }

    let mut out = Vec::with_capacity(total);
    while let Some(res) = set.join_next().await {
        match res {
            Ok(outcome) => out.push(outcome),
            Err(e) => tracing::warn!(error = %e, "probe task ended abnormally"),
        }
    }
    (out, total)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic resolver failures: the host-level / node-level split is a
    /// property of [`crate::dataplane::HostDnsError`], not of this host's DNS.
    struct FailingResolver(crate::dataplane::HostDnsError);

    #[async_trait::async_trait]
    impl Resolver for FailingResolver {
        async fn resolve(
            &self,
            _host: &str,
        ) -> Result<std::net::IpAddr, crate::dataplane::HostDnsError> {
            Err(self.0)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn ip_literal_probe_failure_is_node_level() {
        // No resolver involvement: an IP literal cannot fail resolution, so a
        // timed-out connect is the node's failure and must still be scored.
        let (rtt, host_dns_failed) =
            probe_one("192.0.2.1", 9, Duration::from_millis(100), &HostResolver).await;
        assert!(rtt.is_none());
        assert!(
            !host_dns_failed,
            "a connect failure says nothing about the host resolver"
        );
    }

    #[tokio::test]
    async fn host_resolver_outage_is_flagged_for_the_caller_to_skip() {
        // The 2026-10-26 regression: a host resolver failure returned a plain
        // None and every node was scored as down. The flag is what lets
        // `apply_probe_outcomes` leave the EMA untouched.
        let (rtt, host_dns_failed) = probe_one(
            "node.example.com",
            443,
            Duration::from_millis(100),
            &FailingResolver(crate::dataplane::HostDnsError::NoAddress),
        )
        .await;
        assert!(rtt.is_none());
        assert!(
            host_dns_failed,
            "a resolver outage must be flagged, not written into the node's score"
        );
    }

    #[tokio::test]
    async fn nxdomain_is_node_level_so_the_caller_still_scores_it() {
        // The other half of the classification: an authoritative "no such
        // name" means the node is gone, so it must demote like a dead node.
        let (rtt, host_dns_failed) = probe_one(
            "node.example.com",
            443,
            Duration::from_millis(100),
            &FailingResolver(crate::dataplane::HostDnsError::UnknownHost),
        )
        .await;
        assert!(rtt.is_none());
        assert!(
            !host_dns_failed,
            "NXDOMAIN is the node's problem, not this host's resolver"
        );
    }

    #[tokio::test]
    async fn probe_all_carries_the_resolver_verdict_into_every_outcome() {
        // The batch wrapper is the daemon's path (`probe_cycle_inner` ->
        // `probe_all`): a resolver outage must reach every outcome as a skip,
        // not be flattened into a plain node failure by the task boundary.
        let test_node = |name: &str| {
            Node::Ss(crate::subscription::SsNode {
                name: name.to_string(),
                server: format!("{name}.example.com"),
                port: 443,
                cipher: "aes-128-gcm".to_string(),
                password: "test-only".to_string(),
                plugin: None,
            })
        };
        let nodes = vec![test_node("alpha"), test_node("beta")];
        let (outcomes, total) = probe_all(
            nodes,
            Duration::from_millis(100),
            1,
            Arc::new(FailingResolver(crate::dataplane::HostDnsError::NoAddress)),
        )
        .await;
        assert_eq!(total, 2);
        assert_eq!(outcomes.len(), 2);
        for outcome in outcomes {
            assert!(outcome.rtt.is_none());
            assert!(
                outcome.host_dns_failed,
                "{} must carry the resolver verdict",
                outcome.node.name()
            );
        }
    }

    #[test]
    fn probe_budget_is_the_connect_window_plus_the_resolve_budget() {
        // The per-probe bound is the SUM, not `timeout`: the resolver keeps its
        // own budget so a host DNS stall cannot consume the node's connect
        // window. Pinned so neither half can drift silently.
        assert_eq!(
            probe_budget(Duration::from_millis(5000)),
            Duration::from_millis(8000),
            "5s connect window + 3s resolve budget"
        );
        assert_eq!(
            probe_budget(Duration::MAX),
            Duration::MAX,
            "the sum must saturate, never panic"
        );
    }
}
