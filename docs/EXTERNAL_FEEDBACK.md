# External Engineering Feedback — Marcin Marzec

> **Attribution & Scope Notice:** This document preserves external engineering feedback received publicly on LinkedIn. Marcin Marzec has **not** endorsed, audited, certified, or partnered with ArchonCoreX; this record captures his technical recommendation for improving reproducibility and review rigor.

---

## 1. Original Feedback & Source Attribution

- **Name:** Marcin Marzec
- **Role:** Founder, CEO & CTO at Saphan Systems
- **Professional Focus:** Zero Trust, AI Agent Governance, Cloud Security, Identity and Access Management, Enterprise Security
- **Location:** Thailand
- **LinkedIn:** https://www.linkedin.com/in/marcinmarzec/
- **Channel:** Comment on LinkedIn post regarding ArchonCoreX security hardening
- **Reference Shared:** https://reviewdrivendevelopment.com/

### Verbatim Feedback

> "A second read-only pass makes sense after those changes, Surya. For the concurrency fixes, I’d give the reviewer the invariant and the change, then ask them to record which scenario they actually ran and on which revision. A result someone else can reproduce is what I want to see before accepting a hardening change.
>
> https://reviewdrivendevelopment.com/"

---

## 2. Why Reproducible Validation Matters

Security hardening—especially concurrency, locking, and atomic state-transition fixes—cannot be accepted solely on prose claims or unpinned test runs. For an independent reviewer to verify a fix, they need enough precision to re-run the exact scenario against the exact code revision and observe the same pass/fail boundary.

---

## 3. Importance of Documenting Security Invariants

An **invariant** states the property that must always hold regardless of interleaving, retries, or failure modes (for example: *"an ephemeral session ID can admit at most one tool execution"* or *"two concurrent approval consumptions cannot both succeed"*). Stating the invariant explicitly tells the reviewer *what* they are trying to break rather than leaving them to infer intent from diffs.

---

## 4. Importance of Documenting Implementation Changes

Pairing the invariant with the exact implementation change (e.g., *moving ephemeral reservation from post-execution `record_step()` into atomic `INSERT` inside `BEGIN IMMEDIATE` in `validate_and_touch()`*, or *unifying `TaintTracker._lock` with `store._lock` + `BEGIN IMMEDIATE`*) lets a reviewer inspect the synchronization primitive directly before running dynamic tests.

---

## 5. Exact Concurrency Test Scenarios

When requesting external validation of concurrency fixes, provide the exact test functions, thread counts, barriers, and contention targets—for example:
- **Ephemeral single-use race:** `tests/test_mcp_session_persistence.py::test_13_ephemeral_single_use_race_is_atomic` and `tests/test_archon_boundaries.py::test_vector_2c_parallel_taint_isolation_and_8way_ephemeral_race` (8 threads synchronized on `threading.Barrier(8)` calling `validate_and_touch(..., ephemeral=True)`).
- **Concurrent approval consumption:** `tests/test_archon_boundaries.py::test_vector_3c_concurrent_approval_consumption_race` (2 threads synchronized on `threading.Barrier(2)` calling `verify_and_consume(...)`).
- **Unified `TaintTracker` + `WorkflowSessionManager` locking:** `tests/test_archon_boundaries.py::test_vector_4_sanitized_http_errors_and_unified_taint_session_locking` (4-thread pool interleaving `validate_and_touch`, `mark_tainted`, and `record_step`).

---

## 6. Expected and Actual Test Outcomes

Every validation record should separate **expected outcome** (defined by the invariant, e.g., `1 allowed / 7 rejected` for the 8-way ephemeral race) from **actual observed outcome** (exact `pytest` counts, assertion behavior, and any warnings or failures—never fabricated or generalized).

---

## 7. Exact Git Commit SHA Used During Validation

Always pin the exact Git commit SHA (not just a moving branch name) when handing off for review and when recording results—for example, Sprint 1 (`93d6999`, `e121e17`, `0686bcc`) and Sprint 2 (`897d0af`)—so reviewers and future maintainers know the exact revision tested.

---

## 8. Test Environment and Dependencies

Record the runtime environment required to reproduce the run: Python version, OS, virtual environment / `requirements.txt`, `pytest` flags (e.g., `--basetemp=.pytest_tmp` on Windows), whether external network access is required or mocked (air-gapped stubs), and SQLite/database configuration.

---

## 9. Reviewer Identity and Validation Status

Clearly record who ran the validation (internal engineering vs. named independent reviewer), the date, whether the pass was read-only or interactive, and its current status (e.g., *Observed internally*, *Reported by external reviewer*, or *Pending external re-validation*).

---

## Actionable Engineering Checklist (For Every Future Security-Hardening Change)

For every future security-hardening change in ArchonCoreX, document all of the following before requesting review or closing a sprint:

- [ ] **Security invariant:** Explicit statement of the property that must hold under all interleavings and failure paths.
- [ ] **Vulnerability or weakness being addressed:** Exact flaw, race condition, or boundary gap (with file/line references).
- [ ] **Implementation change:** Exact code and synchronization change applied.
- [ ] **Exact regression test:** Exact `pytest` file and test function name(s) exercising the invariant.
- [ ] **Concurrency synchronization method:** Exact locking/transaction mechanism used (e.g., `store._lock` + SQLite `BEGIN IMMEDIATE`, `threading.Barrier`, conditional `UPDATE ... WHERE`).
- [ ] **Expected result:** Exact expected counts, HTTP statuses, and `rule_id`s.
- [ ] **Actual result:** Exact observed test output (passed, failed, skipped, warnings).
- [ ] **Git commit SHA:** Exact commit hash validated.
- [ ] **Test environment:** OS, Python version, dependency lock/requirements, DB backend, and offline/mocked transport notes.
- [ ] **Independent reviewer:** Named external reviewer (if applicable) and scope of their pass.
- [ ] **Reproducibility status:** Whether an independent party has reproduced the exact result on the pinned commit SHA.
