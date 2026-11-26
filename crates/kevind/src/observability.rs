//! Prometheus metrics registry (`OB-4`) and OpenTelemetry-ready helpers (`OB-5`).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use tokio::sync::Mutex;

/// Thread-safe Prometheus text exposition registry for `kevind`.
#[derive(Default)]
pub struct MetricsRegistry {
    boot_latency_ms: Histogram,
    acquire_latency_ms: Histogram,
    action_latency_ms: Histogram,
    screenshot_latency_ms: Histogram,
    pool_ready: AtomicU64,
    pool_warming: AtomicU64,
    sessions_active: AtomicU64,
    sessions_created: AtomicU64,
    sessions_terminated: AtomicU64,
    vm_cpu_ms: Arc<Mutex<HashMap<String, u64>>>,
    vm_memory_mib: Arc<Mutex<HashMap<String, u64>>>,
}

impl MetricsRegistry {
    /// Records a cold-boot or restore latency sample in milliseconds.
    pub fn observe_boot_ms(&self, ms: u64) {
        self.boot_latency_ms.observe(ms);
    }

    /// Records a warm-pool acquire latency sample in milliseconds.
    pub fn observe_acquire_ms(&self, ms: u64) {
        self.acquire_latency_ms.observe(ms);
    }

    /// Records a computer-use action round-trip latency sample in milliseconds.
    pub fn observe_action_ms(&self, ms: u64) {
        self.action_latency_ms.observe(ms);
    }

    /// Records a screenshot round-trip latency sample in milliseconds.
    pub fn observe_screenshot_ms(&self, ms: u64) {
        self.screenshot_latency_ms.observe(ms);
    }

    /// Updates warm-pool ready depth.
    pub fn set_pool_ready(&self, ready: u64) {
        self.pool_ready.store(ready, Ordering::Relaxed);
    }

    /// Updates warm-pool warming depth.
    pub fn set_pool_warming(&self, warming: u64) {
        self.pool_warming.store(warming, Ordering::Relaxed);
    }

    /// Sets the number of currently active sessions.
    pub fn set_sessions_active(&self, n: u64) {
        self.sessions_active.store(n, Ordering::Relaxed);
    }

    /// Increments the cumulative session creation counter.
    pub fn inc_sessions_created(&self) {
        self.sessions_created.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the cumulative session termination counter.
    pub fn inc_sessions_terminated(&self) {
        self.sessions_terminated.fetch_add(1, Ordering::Relaxed);
    }

    /// Records the latest observed guest CPU time and memory for `session_id`.
    pub async fn set_vm_usage(&self, session_id: &str, cpu_ms: u64, memory_mib: u64) {
        self.vm_cpu_ms
            .lock()
            .await
            .insert(session_id.to_owned(), cpu_ms);
        self.vm_memory_mib
            .lock()
            .await
            .insert(session_id.to_owned(), memory_mib);
    }

    /// Removes per-VM gauges after session teardown.
    pub async fn clear_vm_usage(&self, session_id: &str) {
        self.vm_cpu_ms.lock().await.remove(session_id);
        self.vm_memory_mib.lock().await.remove(session_id);
    }

    /// Renders the Prometheus text exposition format for `/metrics`.
    pub async fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(4096);
        out.push_str("# HELP kevin_boot_latency_ms Session boot/restore latency in milliseconds\n");
        out.push_str("# TYPE kevin_boot_latency_ms summary\n");
        self.boot_latency_ms
            .write_prometheus(&mut out, "kevin_boot_latency_ms");

        out.push_str("# HELP kevin_acquire_latency_ms Warm pool acquire latency in milliseconds\n");
        out.push_str("# TYPE kevin_acquire_latency_ms summary\n");
        self.acquire_latency_ms
            .write_prometheus(&mut out, "kevin_acquire_latency_ms");

        out.push_str(
            "# HELP kevin_action_latency_ms Computer-use action round trip in milliseconds\n",
        );
        out.push_str("# TYPE kevin_action_latency_ms summary\n");
        self.action_latency_ms
            .write_prometheus(&mut out, "kevin_action_latency_ms");

        out.push_str("# HELP kevin_screenshot_latency_ms Screenshot round trip in milliseconds\n");
        out.push_str("# TYPE kevin_screenshot_latency_ms summary\n");
        self.screenshot_latency_ms
            .write_prometheus(&mut out, "kevin_screenshot_latency_ms");

        out.push_str("# HELP kevin_pool_ready Warm pool ready depth\n");
        out.push_str("# TYPE kevin_pool_ready gauge\n");
        out.push_str(&format!(
            "kevin_pool_ready {}\n",
            self.pool_ready.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP kevin_pool_warming Warm pool warming depth\n");
        out.push_str("# TYPE kevin_pool_warming gauge\n");
        out.push_str(&format!(
            "kevin_pool_warming {}\n",
            self.pool_warming.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP kevin_sessions_active Active sessions\n");
        out.push_str("# TYPE kevin_sessions_active gauge\n");
        out.push_str(&format!(
            "kevin_sessions_active {}\n",
            self.sessions_active.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP kevin_sessions_created_total Sessions created\n");
        out.push_str("# TYPE kevin_sessions_created_total counter\n");
        out.push_str(&format!(
            "kevin_sessions_created_total {}\n",
            self.sessions_created.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP kevin_sessions_terminated_total Sessions terminated\n");
        out.push_str("# TYPE kevin_sessions_terminated_total counter\n");
        out.push_str(&format!(
            "kevin_sessions_terminated_total {}\n",
            self.sessions_terminated.load(Ordering::Relaxed)
        ));

        out.push_str("# HELP kevin_vm_cpu_ms Guest CPU time in milliseconds\n");
        out.push_str("# TYPE kevin_vm_cpu_ms gauge\n");
        for (sid, cpu) in self.vm_cpu_ms.lock().await.iter() {
            out.push_str(&format!("kevin_vm_cpu_ms{{session_id=\"{sid}\"}} {cpu}\n"));
        }

        out.push_str("# HELP kevin_vm_memory_mib Guest memory allocation in MiB\n");
        out.push_str("# TYPE kevin_vm_memory_mib gauge\n");
        for (sid, mem) in self.vm_memory_mib.lock().await.iter() {
            out.push_str(&format!(
                "kevin_vm_memory_mib{{session_id=\"{sid}\"}} {mem}\n"
            ));
        }

        out
    }
}

/// Lightweight fixed-bucket latency histogram rendered as a Prometheus summary.
#[derive(Default)]
struct Histogram {
    count: AtomicU64,
    sum: AtomicU64,
    buckets: [AtomicU64; 8],
}

impl Histogram {
    const BOUNDS_MS: [u64; 8] = [10, 30, 50, 100, 250, 500, 1500, 5000];

    fn observe(&self, ms: u64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum.fetch_add(ms, Ordering::Relaxed);
        for (i, bound) in Self::BOUNDS_MS.iter().enumerate() {
            if ms <= *bound {
                self.buckets[i].fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        // Values above the last bound still increment count/sum only.
    }

    fn write_prometheus(&self, out: &mut String, name: &str) {
        let mut cumulative = 0_u64;
        for (i, bound) in Self::BOUNDS_MS.iter().enumerate() {
            cumulative += self.buckets[i].load(Ordering::Relaxed);
            out.push_str(&format!("{name}_bucket{{le=\"{bound}\"}} {cumulative}\n"));
        }
        out.push_str(&format!(
            "{name}_bucket{{le=\"+Inf\"}} {}\n",
            self.count.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "{name}_sum {}\n",
            self.sum.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "{name}_count {}\n",
            self.count.load(Ordering::Relaxed)
        ));
    }
}

/// Helper that records elapsed wall time into a metrics observer on drop or finish.
pub struct LatencyTimer {
    start: Instant,
}

impl LatencyTimer {
    /// Starts a new wall-clock timer.
    #[must_use]
    pub fn start() -> Self {
        Self {
            start: Instant::now(),
        }
    }

    /// Returns elapsed milliseconds since [`LatencyTimer::start`].
    #[must_use]
    pub fn elapsed_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prometheus_render_includes_core_series() {
        let metrics = MetricsRegistry::default();
        metrics.observe_acquire_ms(42);
        metrics.observe_action_ms(12);
        metrics.set_pool_ready(3);
        metrics.inc_sessions_created();
        metrics.set_vm_usage("sess-1", 100, 2048).await;
        let text = metrics.render_prometheus().await;
        assert!(text.contains("kevin_acquire_latency_ms_count 1"));
        assert!(text.contains("kevin_pool_ready 3"));
        assert!(text.contains("kevin_sessions_created_total 1"));
        assert!(text.contains("kevin_vm_memory_mib{session_id=\"sess-1\"} 2048"));
    }
}
