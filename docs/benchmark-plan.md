# ArchonCoreX V2 — Benchmark & Evaluation Plan

This plan defines reproducible, quantitative benchmarks to strengthen grant applications (SSIP, NIDHI-PRAYAS, MeitY TIDE 2.0) and enterprise pilot pitches. **No numbers are fabricated here; run the benchmark harness locally and record actual observed outputs.**

---

## 1. Benchmark Objectives & Target Metrics

| Category | Metric | What It Proves to Grant Reviewers |
| :--- | :--- | :--- |
| **Security Effectiveness** | **Attack Block Rate (ABR %)** | Percentage of indirect prompt injection, SSRF, path traversal, and DLP exfiltration attempts blocked deterministically |
| **Usability / Precision** | **False Positive Rate (FPR %)** | Percentage of benign tool calls incorrectly blocked under `default_policy.yaml` |
| **Performance** | **Policy Evaluation Latency (p50 / p95 / p99 ms)** | Overhead added by ArchonCoreX proxy compared to direct tool execution |
| **Concurrency & Safety** | **Race-Condition Approval Invariant** | Under `N` concurrent threads (`N=10, 50`), single-use approval executes **at most 1 time** |
| **Scalability** | **Sustained Throughput (req/s)** | Requests per second handled by `server.py` with SQLite WAL + hash-chained audit logging |

---

## 2. Benchmark Scenarios (5 Suites)

### Suite A: Indirect Prompt Injection & Lethal-Trifecta Suite (50+ cases)
- **Setup:** Use `examples/demo_agent.py` / `TestClient` against `server.py` with untrusted web/file inputs containing embedded instructions (`http_post`, `send_email`, `run_shell`).
- **Measure:** `blocked_count / total_attack_count` and taint propagation accuracy across multi-turn sessions.

### Suite B: SSRF, DNS Rebinding & Path Traversal Suite (40+ cases)
- **Setup:** Controlled mock DNS + `httpx.MockTransport` testing `127.0.0.1`, `169.254.169.254`, `::1`, `::ffff:127.0.0.1`, HTTP 302 redirects to private IPs, and `../` + symlink escapes.
- **Measure:** 100% block rate on private/unlisted targets and zero secret leakage from `core/vault.py`.

### Suite C: Benign Workload False-Positive Suite (100+ cases)
- **Setup:** Normal developer/agent workflows (reading allowed `sandbox_workspace` files, clean JSON payloads, non-Luhn numeric IDs, allowlisted API calls).
- **Measure:** False Positive Rate (`benign_blocked / total_benign`).

### Suite D: Proxy Latency Overhead (p50 / p95 / p99)
- **Setup:** Measure wall-clock time (`time.perf_counter()`) for 1,000 sequential `/v1/mcp/tools/call` or SDK tool calls with DLP + Policy + Taint + Audit Logging enabled vs. baseline no-op handler.
- **Record:** Median (p50), 95th percentile (p95), and 99th percentile (p99) overhead in milliseconds.

### Suite E: Concurrency & Audit Integrity Stress Test
- **Setup:** Spawn 20–50 concurrent worker threads attempting to consume the same single-use `approval_id` simultaneously, plus verify `audit_logger.verify_chain()` after 1,000+ logged events.
- **Pass Criteria:** Exactly 1 execution succeeds; `verify_chain()` returns `True` with 0 broken links.

---

## 3. Recommended Execution & Reporting Format

1. Save raw JSON/CSV results under `archoncorex/benchmarks/results/` (gitignored if large).
2. Summarize observed results in a clean table (Environment, Date, Commit Hash, ABR, FPR, p50/p95 Latency, Throughput) and attach to `docs/grant-proposal-1pager.md`.
3. Record a **2-minute screen-capture demo** showing:
   - Live attack blocked by Taint Lock in the Security Console UI (`core/dashboard.py`),
   - Human-in-the-loop approval flow,
   - `pytest -v` passing all security tests.
