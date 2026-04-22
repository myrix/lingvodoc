# Keto verification scripts (Chunk 7.5)

Pre-rollout parity-sweep procedures that compare `check_keto()` against
`check_direct()` (and Keto-list against legacy-ORM-list) on real data.

Designed for repeated invocation: now (against current data), before
deployment-plan rollout (against latest production-data snapshot), and
after any related design change.

See plan.md Chunk 7.5 for the full design + acceptance bars.

## Procedures

| Script | What | Status |
|---|---|---|
| `exhaustive_grant_sweep.py` | Iterate every (user, basegroup, subject_id) grant in SQL; assert check_keto returns True. Includes self-test (synthetic mismatch). | TODO — skeleton in this dir |
| `no_grant_matrix.py` | Sample (user × perspective × action); for each combo NOT covered by SQL grant, assert check_keto == check_direct == False. Random sampling. | TODO |
| `object_list_parity.py` | For sampled objects: list_keto(obj) vs list_direct(obj) → same {subject → [relations]} mapping. Cross-verifies with A. | TODO |
| `user_list_parity.py` | For sampled users: list_permissions_of_user_keto vs legacy-ORM equivalent. | TODO |
| `semantic_edge_cases.py` | ~10-20 hand-curated assertions for documented quirks (anonymous Published-view, deactivated user, approve_entities bypass, wildcard precedence). | **DONE** in this batch |
| `property_fuzz.py` | Random plausible (user, action, subject, subject_id) tuples; assert parity. Runtime-bounded. | TODO |
| `write_path_check.py` | Sequence live grant operations through Chunk-9 helpers; re-run procedure A. Verify grants made through new path land in BOTH SQL and Keto. | TODO |
| `schema_health.py` | Independent of permission verification: Keto loads namespaces.ts cleanly; per-namespace synthetic insert/check/delete roundtrip. | **DONE** in this batch |

## How to invoke

All scripts follow the same shape — bootstrap pyramid, get DB session,
get keto_client, run their procedure:

```bash
python -m lingvodoc.scripts.keto_verify.<script> <config.ini> [--flag]
```

Each script supports its own runtime-bounding flag:
- A: `--limit-rows N` (sample size)
- B: `--samples N`
- C/D: `--samples N` or `--duration Ns`
- E: no flag (deterministic)
- F: `--duration Ns`
- G: relies on test-suite execution, no own flag
- H: no flag (deterministic)

## Recommended initial budgets (per plan.md Chunk 7.5 acceptance)

- A: 100% positive parity over entire grant set (~440k rows). Wall-time: depends on Keto check throughput; a few minutes expected.
- B: 1000 perspectives × 50 users × all actions = ~750K checks. Sub-hour.
- C: 5000 objects stratified across 15 namespaces.
- D: 500 users stratified by permission count.
- F: 60 minutes initial.
- G: piggyback on test_*_roles tests; no own budget.
- H: seconds.
- Cross-verification: ≥ 30% of A's sampled tuples also exercised in C.

## Self-test requirements

A and C have self-tests built in: deliberately introduce a known mismatch
(synthetic Keto tuple removed for A; synthetic extra tuple added for C);
confirm the script catches it. Run this BEFORE the real sweep on each
fresh invocation to validate the tool itself before trusting its output.

## Output convention

All scripts:
- Log to stdout/stderr via standard pyramid logging.
- Exit code 0 on clean run; non-zero on detected divergence.
- Per-namespace summary lines for batched procedures.
- Include `[keto-verify-<letter>]` prefix on log lines for grep-friendliness.
