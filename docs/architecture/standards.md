# Engineering standards and the plan to meet them

Pattern-Guard has about 110 features and keeps gaining more. This page sets the bar its
code is held to: the engineering of a mature security product (Cloudflare's or Imperva's
WAF teams), written as if by developers with ten years on such systems. It records where
the code stands against that bar, and the plan to meet it, step by step. Written on
2026-12-10; planned as milestone M8 in [ROADMAP.md](../ROADMAP.md), before 1.0.

No rewrite: small steps, each of which changes no behaviour and proves it, as the split
into files of at most 500 lines was done ([layout.md](layout.md)).

## Where the code stands (2026-12-10)

| Practice | Now | Plan step |
|---|---|---|
| **Every claim measured.** Data held back for testing is never tuned on; outside results are published whatever they say | **Met.** 35 gates in CI (`tools/eval/gates.toml`), development and hold-out halves, [BENCHMARKS.md](../BENCHMARKS.md) | Keep it |
| **Files a reader can hold in mind** | **Met.** No file over 500 lines, checked in CI (`scripts/check_file_lines.sh`) | Keep it |
| **Each product area owns its code behind one interface; one way to add a feature** | **Not met.** The gateway crate is about 44 000 lines of code. `crates/gateway/src/policy/` alone is 13 500: bans, BOLA, logins, money-path operations, deception, rate limits, sessions, API-schema checks, near-duplicate detection, verified bots. One feature is spread over config, the proxy pipeline, policy, observability, the admin console and the docs Proposed design: [structure.md](structure.md) | 2, 3.3–3.5 |
| **Typed data across module boundaries** | **Not met.** A WAF finding's location is a string that other code pattern-matches (`location.starts_with("json")`; [target.md](target.md) step 6) | 3.6 |
| **Dependencies point one way, and only where needed** | **Partly.** The behavioural engine depends on the WAF crate even when it doesn't use it ([target.md](target.md) step 10). `oa_replay`, an evaluation tool, lives in `tools/redteam` | 3.1, 3.2 |
| **Speed is a contract:** a time budget per request, and a change that breaks it fails CI | **Not met.** Each change measures its own cost (`crates/waf/benches/`), but nothing enforces a budget. Throughput was re-measured on 2026-12-10 (28 400–29 200 requests/s on 4 CPUs); WAF cost, memory and a profile are not yet. Known costs: one lock around the behavioural engine, IP ranges matched one by one ([target.md](target.md) step 12) | 1, 4 |
| **Nothing on the request path can crash the process; every failure has a defined behaviour** (let the request through, or block it) | **Partly.** A panic inside a request is caught, answered with 503 and counted (`crates/gateway/src/server/request.rs`); there is no `panic!` outside tests and no `unsafe` in product code. But the gateway's code outside tests has 44 `unwrap` and 32 `expect` (on literals and invariants, [structure.md](structure.md) §6), no lint stops a new one on untrusted input, and no failure is written down as pass or block. The weekly 24-hour fuzz run has not yet finished clean (M1) | 5 |
| **Detection rules managed as content:** each rule has a stable ID, its own test cases, per-rule metrics, and can be switched off or tuned per rule without a code change | **Partly.** Indicators have names that the decision log records, and `[waf]` exclusions exist (`crates/gateway/src/policy/waf_exclusions.rs`); rules are compiled into the code, with no per-rule metrics or per-rule tests | 6 |
| **Special cases kept in one place** | **At risk.** Each false-positive fix adds a rule. The shared "random text" measure (`crates/waf/src/noise.rs`), used by every analyser, is the pattern to follow | 3.6, standing rule B |
| **Dependencies under policy** | **Met.** `deny.toml`, checked by cargo-deny in CI (`.github/workflows/rust.yml`) | Keep it; SBOM in 8.3 |
| **Config validated and versioned** | **Partly.** `--check` validates the config, and a reload applies nothing until all of it is valid (`crates/gateway/src/config/validate/`, `reload/`); there is no config version or migration for breaking changes, and no test parses the 8 configs we ship, the Docker image's default among them | 5.5, 8.1 |
| **Releases:** semantic versions, signed artifacts, a minimum Rust version | **Partly.** CHANGELOG, MSRV 1.85 checked in CI; no signed binaries or images, crates not published; CHANGELOG has two unreleased sections | 8.3, 8.4 |
| **Decisions recorded with their reasons** | **Partly.** The roadmap records what we decided not to build, and commit messages carry the numbers; big design decisions have no record of their own | Standing rule A |
| **Mistakes caught by tools, not by memory** | **Partly.** fmt, clippy with warnings as errors, the 500-line check and cargo-deny run on every push. No lint forbids `unsafe` or a new `unwrap`; no test ties the 30 metric names the alerts and the dashboard use to `/metrics` (all exist today); no pull-request checklist | 5.4, 5.6, 8.4 |
| **Few features, each with evidence** | **Not met.** About 110 features, most tested by us only | 7 |

## How every step is done

Every step below goes through the same six stages, in this order:

1. **Note.** What changes, why, and how it will be proven: a few lines in the step's pull
   request or commit, and a decision record if it is a design choice (rule A).
2. **One change.** In its own branch, one concern only.
3. **Proof.**
   - Structure steps: the same tests pass, the 35 gates' numbers are byte-identical, and
     the decisions on the development halves of the open-appsec set are identical
     (`oa_replay --diff`).
   - Speed steps: before-and-after numbers from alternated runs on the same machine.
4. **Review.** The diff is read line by line against the note.
5. **Merge.** A CHANGELOG line, then push; CI must be green.
6. **Tick.** The step is marked done on this page, with its commit.

## The plan

```
Phase 0  Finish open work
   │
   ├──► Phase 1  Measure ─────────────────────────┐
   │                                              ▼
   └──► Phase 2  Design ──► Phase 3  Structure ──► Phase 4  Speed
                                │
                                ├──► Phase 5  Request-path safety
                                ├──► Phase 6  Rules as content
                                └──► Phase 7  Fewer features (stage 4)
                                                   │
                     Phases 4, 5, 6, 7 ───────────►└──► Phase 8  Release (M7)
```

Phases 1 and 2 can run side by side. Phases 5, 6 and 7 can run side by side once Phase 3
is done.

### Phase 0: Finish the open work

Needs: nothing. Done when: no branch or agent is changing the code.

- 0.1 False-positive round 2 merged, its hold-out total measured and published. **Done
  2026-12-10** (`9ca332b`): 706 of 497 064 (0.142 %).

### Phase 1: Measure

Needs: 0, and a quiet machine (no other build running). Done when:
[gateway/performance.md](../gateway/performance.md) has every number, with its commit and
machine.

- 1.1 Throughput and p99 latency through the gateway (`crates/gateway/examples/loadtest.rs`),
  three alternated runs, the same settings as the November figure. **Done 2026-12-10**
  (`b9c9032`): 28 400–29 200 req/s on 4 CPUs, p99 3.3–4.0 ms
  ([performance.md](../gateway/performance.md)).
- 1.2 WAF cost per request (`inspect_bench`) and per body size (`body_size_bench`).
- 1.3 Memory per client and per route under load.
- 1.4 A profile of the request path, naming its three largest costs. **Done 2026-12-10**
  (macOS `sample` during the load test): of the gateway's work per request, the WAF 38 %
  (spread: shell 14 %, decoding 11 %, word lists 10 %, then SSRF, regex replacements and
  SQL), HTTP parsing and socket I/O 21 %, the decision-log line 15 % (mostly masking the
  URL; the load test's traffic looks like a bot, so every request is logged), forwarding
  10 %, the behavioural engine about 5 %. Allocation and freeing: about 20 % of all busy time.

### Phase 2: Design

Needs: 0. Done when: the owner has approved the design, and [target.md](target.md) holds it.
**Status:** 2.1 to 2.4 drafted on 2026-12-10, in [structure.md](structure.md); 2.5 is next.

- 2.1 Map: lines and files per crate and module, which module uses which, and any cycles.
- 2.2 Problems ranked by what they cost a maintainer, each with evidence (file and line).
- 2.3 Target structure: product areas (for example request path and config, access rules,
  bots and challenge, accounts and money paths, API security, reputation, deception,
  observability, admin), each feature in exactly one, the interface each area gives the
  request pipeline, and which areas can become cargo features. It also names what is
  already right and must not move.
- 2.4 Migration steps: files, size, risk and proof for each.
- 2.5 Review with the owner.

### Phase 3: Structure

Needs: 2.5. One crate at a time, one commit per step; never while other work changes that
crate. Done when: every step is merged with its proof, and [layout.md](layout.md) and
[target.md](target.md) describe the result. The steps are [structure.md](structure.md) §4's:

- 3.1 `oa_replay` moves to `tools/eval` (M1), a small step to run the flow once.
- 3.2 The behavioural engine's WAF dependency becomes optional ([target.md](target.md)
  step 10; M2).
- 3.3 A shared kernel, `common/`, under every area (M3); it breaks three module cycles.
- 3.4 The gateway's `policy/` split into the product areas, one area per step: deception,
  API security, access rules, bots, accounts, the WAF glue (M4 to M9).
- 3.5 One way to add a layer (structure.md §3.5); the old paths removed, `config/` grouped
  by area, metrics rendered per area, one shared test harness (M10 to M13).
- 3.6 Last, in `crates/waf`: the special cases as one table (W1), typed locations
  ([target.md](target.md) step 6; W2), headers borrowed instead of copied (W3).

### Phase 4: Speed

Needs: 1; the fixes after 3. Done when: **50 000 requests/s on 4 CPUs given to the gateway
alone** (the 1.0 target, 100 000 per 8), with every evaluation unchanged (the attack hold-out,
the 35 gates, GoTestWAF, go-ftw), published, and the budgets checked in CI.

Why it is within reach (estimate, 2026-12-10): the gateway costs about 116 µs of CPU per
request today (28 800 req/s on 4 CPUs shared with a client and upstream that alone cost
about 23 µs); 50 000 on 4 dedicated CPUs needs 80 µs. Steps 4.3 to 4.5 aim at about 10–17
(decision log), 20–25 (WAF) and 5–10 µs (allocations). With the client on the same 4 CPUs,
about 45 000–50 000.

- 4.1 Budgets from the Phase 1 numbers. First a deterministic one, allocations per request
  through the WAF (shared CI machines are too noisy for time); CI fails a change that
  exceeds it.
- 4.2 A realistic load test: mostly allowed requests, plus a separate run under attack.
  Today's makes every request a logged "would block" (1.4).
- 4.3 The decision-log line made cheaper, the masking kept (15 % today).
- 4.4 Each WAF analyser skipped for a value that holds nothing it could match (a value with
  no shell punctuation and no command word gets no shell scan). The largest gain, and a
  bypass risk: designed and reviewed first, proven by identical attack hold-out results.
- 4.5 Allocations per request: text rewritten only when something changes, locations built
  only for findings, headers borrowed (structure.md W2, W3); then an allocator built for
  servers (mimalloc), which adds a dependency (the owner's decision).
- 4.6 IP ranges by prefix lookup instead of one by one ([target.md](target.md) step 12).
- 4.7 The behavioural engine sharded by actor, with lock-free reputation reads (M3): about
  5 % at 4 CPUs today, so after the rest, measured again on more cores.

Measured and not adopted: link-time optimisation with one code unit (`lto = "fat"`,
`codegen-units = 1`): 30 125 against 30 590 req/s in four alternated pairs (2026-12-10), no
gain for slower builds.

### Phase 5: Request-path safety

Needs: 3. Done when: no `unwrap`, `expect`, `panic!`, unchecked index or arithmetic on the
request path is unaudited, and the weekly 24-hour fuzz run finishes clean.

- 5.1 List every place on the request path that can panic.
- 5.2 Decide, for each failure, whether the request passes or is blocked, and write it down.
- 5.3 A test for each failure; fix what the fuzzers find.
- 5.4 Lints: `unsafe_code = "forbid"` and `clippy::unwrap_used` denied outside tests, so a
  new case needs a written reason.
- 5.5 A test that loads and validates every config we ship.
- 5.6 A test that every metric name the alerts and the dashboard use is in `/metrics`.

### Phase 6: Rules as content

Needs: 3.6. Done when: every WAF rule has an ID, a test and a counter, and can be tuned in
config.

- 6.1 A stable ID per rule, used in the decision log and in exclusions.
- 6.2 A test per rule: an attack that must block and a benign value that must pass.
- 6.3 A counter per rule in `/metrics`.
- 6.4 Each rule switched off or re-weighted in config, without a code change.

### Phase 7: Fewer features, each with evidence (ROADMAP stage 4)

Needs: 3. Done when: every core feature has outside or live evidence, and the
experimental ones are off by default.

- 7.1 A table of every feature: its product area and its evidence (live, outside, ours).
- 7.2 Core and experimental; experimental ones off by default in config, labelled in the
  docs (cargo features would cost more than they buy: [structure.md](structure.md) §3.6).
- 7.3 Removal candidates, for the owner to decide.

### Phase 8: Release (M7)

Needs: 4, 5, 6 and 7. Done when: 1.0 is tagged.

- 8.1 A config version key, and a migration note for every breaking change.
- 8.2 The 1.0 KPIs in [ROADMAP.md](../ROADMAP.md) met and published.
- 8.3 Signed binaries and image, an SBOM, crates published, the docs site published.
- 8.4 One unreleased section in CHANGELOG; a pull-request checklist with the proof of
  "How every step is done" and "does it add a panic, an allocation or a lock on the
  request path?".

## Standing rules, from now on

- **A.** Each design choice gets a short decision record (`docs/decisions/`): the choice,
  the alternatives, why, and what would change it.
- **B.** When a second analyser or layer needs a rule that one already has, it moves to a
  shared helper before it is copied.
- **C.** Every agent brief and every review asks for the simplest design that holds, and
  for the cost of the change.
- **D.** Speed is never bought with behaviour. A speed change does the same work more
  cheaply: every decision, WAF finding and score, decision-log line (masking included),
  metric, config key and feature stays the same, shown by byte-identical outputs on the
  development halves, the 35 gates, GoTestWAF and go-ftw, and unchanged hold-out totals. A
  shortcut must be exact (an analyser skipped only where it provably cannot score), never a
  guess. A change that cannot be proven so is not merged; one that changes behaviour or adds
  a dependency is the owner's decision.
