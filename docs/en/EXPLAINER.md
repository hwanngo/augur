**English** | [Tiếng Việt](../vi/EXPLAINER.md)

# Augur — Explained Simply (ELI5)

A friendly, plain-language tour of what Augur does, how it works, and how to add your own attack scenarios. For the deep technical references see [ARCHITECTURE.md](ARCHITECTURE.md), [ENGINE.md](ENGINE.md), [DATA_MODEL.md](DATA_MODEL.md), [API.md](API.md), and [SCENARIO_FORMAT.md](SCENARIO_FORMAT.md).

---

## The big idea

Imagine a security guard with a **book of "burglar playbooks."** Each playbook says: *"A burglar usually does these 5 things in order — first jiggle the back door, then cut the alarm wire, then open the safe…"*

Augur is that guard. It watches your computer activity (logs) and constantly asks: *"Does what's happening right now match any playbook in my book — and how many steps in is the burglar?"*

It does **not** scream "ALERT!" at every little noise. It says: *"Hey — 3 of the 5 steps of the 'Steal Passwords' playbook just happened on the HR computer. That's 60% of the way to disaster. Here's the exact query to go check."*

No AI, no guessing — just careful, trustworthy pattern-matching.

---

## Scenario vs. sample data — the two halves

People mix these up constantly, so let's nail it down. They are the two ingredients the engine combines:

- **A scenario is the *pattern you hunt for*** — the "wanted poster" / playbook. It describes what an attack *looks like* (rules, steps, timing, order). It contains **no real events**. Lives in `scenarios/<category>/*.yaml` — the library now spans **104 scenarios** across 10 ATT&CK categories.
- **Sample data is the *actual events to search through*** — the "security camera footage". It's example logs of things that *happened*. Lives in `sample_data/*.jsonl`. In production this is replaced by your **real** SIEM/EDR logs.

The engine slides each scenario over the data and asks *"how much of this playbook actually shows up in the footage?"* → a detection with a proximity %.

```
SCENARIO (rule)              +     DATA (events)                →   DETECTION
"temp .exe → rundll32              "10:00 dropper.exe ran            "SCEN-2026-001
 → unsigned DLL → LSASS"            on HR_User_PC…"                    matched 5/5 = 100%"
```

| | Scenario | Sample data |
|---|----------|-------------|
| Lives in | `scenarios/*.yaml` | `sample_data/*.jsonl` |
| Format | YAML (a definition) | JSON Lines (one event per line) |
| Contains | *rules/criteria* + time windows + order + zones | *facts*: a process ran on a host at a time |
| Answers | "**What** does this attack look like?" | "**What actually happened** on the machines?" |
| In production | a reusable library you build once | replaced by your **real** logs |
| You… | hunt **for** these | hunt **through** this |

**Concrete example.** The scenario says (abstract rule):

```yaml
- step_id: 1
  matching_criteria:
    Node_Type: "Process"
    ProcessPath: { regex: '^C:\\Users\\.*\\AppData\\Local\\Temp\\.*\.exe$' }
```

…and a line of sample data *satisfies* that rule (a concrete fact):

```json
{"timestamp": "2026-05-01T10:00:00+00:00", "event_id": 1, "host": "HR_User_PC", "process_name": "dropper.exe", "process_path": "C:\\Users\\alice\\AppData\\Local\\Temp\\dropper.exe"}
```

→ step 1 **matches**.

### Why there are several sample-data files

The files in `sample_data/` aren't one big demo — each is a **deliberately crafted test case** that proves the engine behaves correctly:

| File | What it's designed to show |
|------|----------------------------|
| `full_detection.jsonl` | a complete attack → scenario hits **100%** |
| `partial_detection.jsonl` | only the first 3 of 5 steps → **60%** |
| `no_detection_benign.jsonl` | normal office activity (Chrome, signed DLLs) → **no detection** (doesn't cry wolf) |
| `no_detection_temporal_gap.jsonl` | last step happens too late → chain **stops at 80%** (proves the time-window works) |
| `no_detection_wrong_zone.jsonl` | same attack on a wrong-zone machine → **suppressed** (proves the place-constraint works) |
| `demo_multi_os.jsonl` | a realistic mix (real attack + ransomware + benign noise) → what `make demo` shows |
| `enterprise_day.jsonl` | a realistic ~2k-event SOC day: 11 planted attacks buried in benign noise → what `make demo --logs sample_data/corpus/enterprise_day.jsonl` can show |

So **scenarios are the questions** ("is *this* attack happening?") and **sample data stands in for your real logs**, which the questions get asked against. When you deploy for real, you keep the scenarios and swap the sample data for your actual SIEM/EDR feed.

---

## How it works, step by step

Think of an assembly line. A log goes in one end; a ranked list of "uh-oh" detections comes out the other:

```
raw logs (JSONL) → tidy them up → build a "story graph" → match playbooks → score & rank → show on dashboard
   ingest           normalize        temporal graph          matcher          scoring         API + web
```

1. **Ingest** — read the log file, one event per line (a program started, a file loaded, a suspicious behavior).
2. **Normalize** — rename messy fields into tidy standard ones, so different log sources speak one language.
3. **Build the graph** — turn events into a connected *story*: this program spawned that one, which loaded this DLL, on this computer, at this time. Every connection carries a **timestamp** — that's the magic that lets us ask "did step 2 happen *within 60 seconds* of step 1?"
4. **Match** — for each playbook, walk its steps in order and count how many match the story, respecting **time** (within the window?), **place** (right kind of computer / network zone?), and **order**.
5. **Score** — `proximity = steps matched ÷ total steps`. 3 of 5 = **60%**. Then sort so the scariest, furthest-along scenarios appear first.
6. **Show** — a web dashboard and a JSON API list the matches with ready-to-copy hunting queries.

> Two engines can hold the "story graph": **NetworkX** (in memory, zero setup — the default) or **Neo4j** (a real graph database, optional via Docker). You get the same answers either way.

---

## Why a "proximity %" instead of just yes/no?

Because attacks unfold over time. Catching a burglar *after* the safe is open is too late. A scenario sitting at **40%** is an early warning — the attacker has started but hasn't finished. The percentage tells you **how far along the kill-chain they are**, so you can hunt the highest-risk, furthest-along threats first. (This is also a posture check: even with no active incident, the proximity scores show how exposed you are.)

---

## How to add a new scenario 🆕

A scenario is just **one YAML file** in the appropriate `scenarios/<category>/` subfolder. No coding — the loader picks up every `*.yaml` recursively.

**Recipe:**

1. Copy an existing one as a starting point:

   ```bash
   cp scenarios/credential_access/lsass_dump.yaml scenarios/credential_access/my_scenario.yaml
   ```

2. Edit the four parts — **WHO/WHAT**, **WHERE**, **WHEN/ORDER**, **PROOF**:

   ```yaml
   scenario_metadata:          # WHO/WHAT — the label
     scenario_id: "SCEN-2026-011"      # must be unique
     name: "My New Attack"
     description: "What this catches."
     severity: "HIGH"                  # LOW | MEDIUM | HIGH | CRITICAL
     mitre_mappings:                   # at least one
       - { tactic: "TA0002", technique: "T1059" }

   spatial_constraints:        # WHERE — which computers count
     applicable_zones: ["User_Endpoint"]   # only these network zones
     critical_assets_only: false
     required_log_sources: ["Windows_Sysmon"]

   attack_sequence_flow:       # WHEN/ORDER — the steps, in order
     steps:
       - step_id: 1                      # step 1 has NO temporal_link
         name: "Suspicious_Start"
         matching_criteria:
           Node_Type: "Process"
           ProcessName: { in: ["powershell.exe"] }
       - step_id: 2                      # steps 2+ link back to the previous step
         name: "Bad_Behavior"
         temporal_link: { previous_step: 1, link_scope: same_host, min_time_delta_seconds: 0, max_time_delta_seconds: 120 }
         matching_criteria:
           Node_Type: "Process"
           Behavior_Markers: ["credential_dump"]

   actionable_hunting_outputs: # PROOF — the query an analyst runs
     validation_queries:
       - { engine: "KQL", query: "DeviceProcessEvents | where FileName == 'powershell.exe'" }
   ```

3. Remember the few rules:
   - `step_id`s start at **1** and increase with **no gaps**.
   - **Step 1 has no `temporal_link`**; every later step needs one pointing at `previous_step: <id − 1>`.
   - `link_scope` is `same_host` (all on one machine), `cross_host` (a jump between machines, e.g. lateral movement), or `any`.
   - `max_time_delta_seconds` is the "must happen within X seconds of the previous step" window.

4. Validate it (the loader checks your YAML strictly and points at the exact field if something is off):

   ```bash
   uv run pytest tests/test_scenario_library.py
   ```

5. *(Optional, recommended)* Add a small log file in `sample_data/` that triggers your scenario, plus an assertion in `tests/test_acceptance.py`, so you **prove** it fires at the proximity you expect.

📖 Full reference — every matching operator (`{regex}`, `{in}`, `{equals}`, `{exists}`), every criterion key, and `temporal_link` semantics — is in [SCENARIO_FORMAT.md](SCENARIO_FORMAT.md).

---

## Run it (cheat sheet)

```bash
make install   # one-time setup (uv)
make test      # run all tests
make engine    # print detections for the sample data
make demo      # same + open the dashboard at http://127.0.0.1:8000
make up        # full Docker stack (app + Neo4j) at http://localhost:8000
make down      # stop it
```

---

## Common questions

- **Why no AI?** On purpose. Phase 1 is a rock-solid, predictable baseline you can debug and fully trust. Phase 2 (documented, not built) would let an LLM *invent new playbooks* as YAML — but they'd still flow through this same trustworthy engine. See [ARCHITECTURE.md](ARCHITECTURE.md).
- **What's a "behavior marker"?** A tag from your EDR like `lsass_access` or `shadow_copy_delete` — shorthand for "the security tool noticed this nasty action." You reference them with `Behavior_Markers: [...]`.
- **What's a "zone"?** A part of the network (e.g. `DMZ`, `User_Endpoint`, `Active_Directory`). Scenarios can say "only count this if it happens in these zones." See [DATA_MODEL.md](DATA_MODEL.md).
- **What log format does it read?** JSON Lines — one event per line. Field reference in [DATA_MODEL.md](DATA_MODEL.md).
- **How do I read the results from code?** Hit the REST API — see [API.md](API.md).

Back to the [project README](../../README.md).
