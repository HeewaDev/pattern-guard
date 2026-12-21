# CLAUDE.md

Pattern-Guard is a self-hosted application-protection gateway in Rust: WAF, behavioural
engine, bot challenge, API security and access rules, fused into one decision per request
with its reasons. Version 0.3.0, working towards 1.0. This file is the map, the workflow
and the commands, so a session can start work without exploring the repository first.

## Sources of truth

Read only the page a task needs, not all of `docs/`.

| Page | For |
| --- | --- |
| `docs/ROADMAP.md` | The path to 1.0 (four stages), KPIs, what is not built on purpose |
| `docs/FEATURES.md` | Status of every feature by ID (1.1, 2b.20, 2c.24, ...) |
| `docs/architecture/standards.md` | The engineering plan (phases 0-8) and standing rules A-D |
| `docs/architecture/structure.md` | Product areas and the migration steps M1-M13, W1-W3 |
| `docs/architecture/extending.md` | Recipes: indicator, attack class, analyser, layer, config key, behavioural feature, intel feed, metric, admin endpoint |
| `docs/LIVE-FINDINGS.md` | The live deployment and its open findings |
| `docs/BENCHMARKS.md`, `docs/benchmarks/` | Outside results and the commands that produce them |

Work is organised as numbered work packages (WP-NN) in the owner's plan document. The
session prompt names the package and links the plan; do that package only.

## Where to look first

| To change | Code | Tests |
| --- | --- | --- |
| A WAF detection | `crates/waf/src/` (`indicators/`, `sql/`, `shell/`, `ssrf/`, `decode/`, `inspect/score/`, `lexicon/`) | `crates/waf/tests/` (`corpus.rs`, `bypass_regressions/`, grammar folders) |
| A gateway config key or its validation | `crates/gateway/src/config/<area>.rs`, `config/validate/<area>.rs` | `crates/gateway/src/config/tests/` |
| A layer in the request pipeline | `crates/gateway/src/proxy/pipeline/`, `policy/<feature>/` | `crates/gateway/tests/e2e/<feature>.rs` |
| Admin port, console | `crates/gateway/src/admin/` (UI source in `ui/`; its build is committed in `admin/ui/dist/`) | `crates/gateway/tests/e2e/admin.rs` |
| Start-up, listeners, limits | `crates/gateway/src/lib.rs`, `server/` | `tests/e2e/lifecycle.rs`, `tests/limits/` |
| Behavioural engine | `crates/engine/src/ml/` | `crates/engine/tests/`, `realworld_eval` |
| Deployment | `deploy/docker/`, `deploy/helm/pattern-guard/`, `deploy/systemd/` | `pattern-guard-gateway --check <config>` |
| Evaluations | `tools/eval/` (`gates.toml`, `src/bin/`), `scripts/` | `scripts/eval_gates.sh` |
| Docs that change with code | the feature's row in `docs/FEATURES.md`, `CHANGELOG.md`, `docs/gateway/<topic>.md` | `scripts/build_docs.sh` |

Crates: `pattern-guard` (engine, `crates/engine`), `pattern-guard-waf`,
`pattern-guard-gateway`, `pattern-guard-cli`, `pattern-guard-eval` (`tools/eval`),
`pattern-guard-redteam` (`tools/redteam`). Fuzz targets are in `fuzz/`, outside the
workspace.

## The loop for one work package

1. Read only what the package names: its entry in the plan, the files it lists (find the
   current lines with `grep`; line numbers in the plan go stale), and the matching recipe
   in `docs/architecture/extending.md`.
2. Branch `claude/wp-NN-<topic>` from `main`.
3. Write the failing test first, in the test file the map above names.
4. Make the smallest change that passes it.
5. Check fast, scoped to the crate you changed; run the full checks once, before pushing.
6. Update the docs in the same commit: the FEATURES.md row, a CHANGELOG line, the docs page.
7. Push and open a pull request with the proof (before/after numbers for detection).
8. Tick the package in the plan with the commit hash.

## Commands

Scoped, for the edit-test loop (warm build: seconds to about two minutes):

```bash
cargo test -p pattern-guard-gateway --lib config
cargo test -p pattern-guard-gateway --test e2e admin::
cargo test -p pattern-guard-waf
cargo clippy -p pattern-guard-gateway --all-targets -- -D warnings
```

`--test e2e <module>::` runs one file of `crates/gateway/tests/e2e/`. `--lib <word>` runs
the unit tests whose path contains the word.

Before every push:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
scripts/check_file_lines.sh
```

Only when detection changes (WAF or behavioural engine): `scripts/fetch_eval_data.sh` once
per machine (large download), then `scripts/eval_gates.sh` (35 gates). For WAF changes also
`oa_replay --diff` on the development half of the open-appsec set.

## How much proof each change needs

Test what you changed, with the cheapest check that proves it; never report work as done
without the output that shows it.

| Kind of change | Enough proof |
| --- | --- |
| Planning, docs, CHANGELOG | Read the code the text describes; no tests |
| Config, Docker, Helm, CI files | `--check` on each changed config, or `docker compose up` |
| Gateway code outside detection | The scoped test for that area, then the full checks once before pushing |
| Detection (WAF, behavioural engine) | `scripts/eval_gates.sh` and before/after numbers, every time |
| A security fix | A test that reproduces the problem first, then passes |

## Rules

- No new feature or layer before 1.0 unless a live finding asks for one.
- Never tune on hold-out data. Hold-out numbers are measured and reported, never used to
  choose a change. Every number in the docs carries the command and commit that made it.
- One concern per branch, one self-contained change per commit; every commit builds and
  passes its tests.
- No file over 500 lines (`scripts/check_file_lines.sh`, run in CI).
- Structure changes change no behaviour: same tests, byte-identical gate numbers.
- Speed is never bought with behaviour (standing rule D in `standards.md`).
- No new `unwrap`, `expect`, `panic!`, lock or allocation on the request path without a
  written reason in the pull request.
- Live deployment data belongs to its site owner: no addresses, identifiers or site names
  in the repository.

## Time savers

- One work package per session.
- Grep for the symbol you need; don't read whole files or folders.
- Never `cargo clean`: `target/` stays warm between runs.
- Skip the evaluation gates and their data for changes that don't touch detection.
- Use subagents only for independent reading in parallel, never for the edit itself.

## Owner decisions

Ask; don't decide: changing a default's behaviour, removing or cutting a feature, adding a
dependency, anything about the live deployment (its data, prevent mode), crate names and
publishing. Decide everything else yourself and say so in the pull request.
