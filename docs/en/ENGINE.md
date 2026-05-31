**English** | [Tiếng Việt](../vi/ENGINE.md)

# Augur — Matching and Scoring Engine

This document is a deep dive into `engine/criteria.py`, `engine/matcher.py`, and `engine/scoring.py`. It covers the matched-element concept, all criterion operators, the longest-valid-prefix algorithm step-by-step, determinism guarantees, the proximity formula with a worked example, the ranking rule, and a trace of the SCEN-2026-001 true-positive match.

Related: [ARCHITECTURE.md](ARCHITECTURE.md) | [SCENARIO_FORMAT.md](SCENARIO_FORMAT.md) | [DATA_MODEL.md](DATA_MODEL.md)

---

## The Matched Element

Each step in a scenario matches exactly one graph *element*. An element is either a node or an edge, depending on the step type. Both expose two derived properties used by the engine: a `timestamp` and a resolved `host`.

| Step type | What matches | `timestamp` source | `host` source |
|-----------|-------------|--------------------|---------------|
| Process step | `ProcessNode` | `ProcessNode.timestamp` (event timestamp of the EID 1 record) | `backend.host_of(node.id)` via `RUNS_ON` edge |
| File step | `FileNode` | `FileNode.timestamp` (event timestamp of the EID 7 record) | `backend.host_of(node.id)` via incoming `LOADED` edge → process → `RUNS_ON` |
| Behavior step | `EXHIBITED` edge | `Edge.timestamp` | host of the source process of the edge |

A step is treated as a **behavior step** when its `matching_criteria` contains any of the behavior keys: `TargetProcess`, `GrantedAccess`, or `Behavior_Markers`. In this case the engine:

1. Finds candidate `ProcessNode`s whose non-behavior node attributes satisfy the criteria.
2. For each such process, iterates its `EXHIBITED` edges and checks the edge `attrs` against the behavior keys.
3. Each matching `(process, EXHIBITED_edge)` pair becomes one `Candidate` with a synthetic ID `{proc_id}|EXH|{i}`.

---

## Criteria Operators (`engine/criteria.py`)

### `match_value(criterion, actual)`

| Criterion form | Semantics |
|----------------|-----------|
| Literal scalar (`"lsass.exe"`, `false`, `42`) | `actual == criterion` |
| `{"regex": "<pattern>"}` | `re.search(pattern, str(actual)) is not None` — regex validated at scenario load time |
| `{"equals": value}` | `actual == value` |
| `{"in": [v1, v2, ...]}` | `actual in [v1, v2, ...]` |
| `{"exists": true/false}` | `(actual is not None) == bool(exists)` |

### `PROCESS_KEY_MAP` — criterion key → `ProcessNode` attribute

| Criterion key | Node attribute | Description |
|---------------|---------------|-------------|
| `ProcessName` | `name` | Filename of the process image |
| `ProcessPath` | `path` | Full executable path |
| `CommandLine` | `command_line` | Full command line string |
| `ParentProcessName` | `parent_process_name` | Parent image filename |
| `IntegrityLevel` | `integrity_level` | e.g. `High`, `System` |
| `ProcessGuid` | `id` | Internal graph node id (= `process_guid` from log) |

### `FILE_KEY_MAP` — criterion key → `FileNode` attribute

| Criterion key | Node attribute | Description |
|---------------|---------------|-------------|
| `Extension` | `extension` | Lower-cased, dot-prefixed (e.g. `.dll`) |
| `IsSigned` | `is_signed` | Boolean |
| `IsInjected` | `is_injected` | Boolean |
| `ApiHookingDetected` | `api_hooking_detected` | Boolean |
| `FileName` | `name` | Filename without path |
| `Path` | `path` | Full file path |
| `SignatureVendor` | `signature_vendor` | e.g. `Microsoft Windows` |

### `BEHAVIOR_KEYS` — criterion key → `EXHIBITED` edge attribute

| Criterion key | Edge attribute | Match logic |
|---------------|---------------|-------------|
| `TargetProcess` | `target` | `match_value(criterion, edge.attrs["target"])` |
| `GrantedAccess` | `granted_access` | `match_value(criterion, edge.attrs["granted_access"])` |
| `Behavior_Markers` | `behavior` | `edge.attrs["behavior"] in criterion` (list membership) |

`is_behavior_step(criteria)` returns `True` if any `BEHAVIOR_KEYS` key is present in the criteria dict.

### `node_matches(node, criteria)`

Iterates all criteria keys except `Node_Type` and the behavior keys. For each key, looks it up in the appropriate key map, reads the node attribute, and calls `match_value`. Returns `False` on the first failure; `True` if all pass. Keys not found in the key map cause the node to fail (return `False`).

---

## The Longest-Valid-Prefix Algorithm

Implemented in `engine/matcher.py::match_scenario(scenario, backend)`.

### Gates applied at each step

For step 1 (anchor step):
- **Node type gate:** `find_nodes(node_type, predicate)` — only nodes of the right type.
- **Criteria gate:** `node_matches(node, criteria)` — all non-behavior criteria must pass.
- **Spatial gate:** `_spatial_ok(host, spatial_constraints)`:
  - `host` must not be `None` and `host.zone` must not be `Zone.Unknown`.
  - `host.zone.value` must be in `spatial_constraints.applicable_zones`.
  - If `critical_assets_only=True`, `host.criticality` must equal `Criticality.CRITICAL`.

For steps 2..N (extending a chain):
- All three gates above apply to the candidate element.
- **Temporal gate:** `_temporal_ok(prev_ts, cand_ts, step)`:
  - `cand_ts >= prev_ts` (strict forward ordering).
  - `prev_ts + min_delta <= cand_ts <= prev_ts + max_delta`.
- **Link-scope gate:** `_link_ok(prev_candidate, cand, scope)`:
  - `same_host`: `prev.host.hostname.lower() == cand.host.hostname.lower()`.
  - `cross_host`: hostnames differ.
  - `any`: no constraint.

### Step-by-step algorithm

```
1. Pre-compute candidate sets:
   cands[step_id] = _find_candidates(scenario, step, backend)
   for each step in scenario.

   _find_candidates applies the spatial gate and returns candidates
   sorted by (timestamp, element_id).

2. If cands[step 1] is empty → return (0, []).

3. For each anchor in cands[step 1]:
   Call extend(idx=1, prev=anchor, chain=[anchor])

4. extend(idx, prev, chain):
   a. If len(chain) > best[0]: best = (len(chain), copy(chain))
   b. If idx >= len(steps): return
   c. For each cand in cands[steps[idx].step_id]:
      - if not _temporal_ok(prev.timestamp, cand.timestamp, steps[idx]): skip
      - if not _link_ok(prev, cand, steps[idx].temporal_link.link_scope): skip
      - chain.append(cand)
      - extend(idx+1, cand, chain)   # recurse
      - chain.pop()

5. Return best = (matched_len, chain).
```

**Key property:** `best` is updated inside the recursion at every depth, not just at the leaves. This means if step 3 matches but step 4 does not (for any candidate), the function correctly reports length 3 rather than 0.

**Intervening unrelated events are allowed.** The algorithm is a subsequence search, not a contiguous-window search. Events on the same host between two matched steps do not break the chain.

---

## Determinism Guarantees

1. `_find_candidates()` returns candidates sorted by `(timestamp, element_id)`. Both `NetworkXBackend.find_nodes()` and `NetworkXBackend.edges_from()` sort their outputs.
2. `extend()` iterates sorted candidate lists in a fixed order (no set/dict iteration over non-deterministic orderings).
3. `best` is updated with `>` (strict greater-than), so a tie at the same depth is won by the first-encountered candidate in sorted order.
4. No wall-clock reads, no randomness, no hash-dependent iteration order in the hot path.
5. `rank()` uses a stable sort key `(-proximity, -severity_rank, -latest_ts_epoch)` — all floats, no string comparison.

Given identical input files and identical `scenarios/*.yaml`, the output is byte-for-byte reproducible.

---

## Proximity Formula

```
proximity = round(matched_prefix_length / total_steps, 4)
```

- `matched_prefix_length` is the length of the longest contiguous valid prefix of steps starting at step 1.
- `total_steps` is `len(scenario.attack_sequence_flow.steps)`.
- The prefix must be contiguous: if step k fails, steps k+1..N cannot contribute even if matching events exist.

### Worked example: 3/5 steps matched

Scenario SCEN-2026-001 has 5 steps. Suppose `sample_data/acceptance/partial_detection.jsonl` provides steps 1, 2, 3 but not steps 4 or 5.

```
Step 1: Suspicious_Process_Spawn — Candidate found on HR_User_PC (User_Endpoint, spatial OK)
Step 2: Child_Process_From_Dropper — Candidate found within 30s on HR_User_PC (same_host, temporal OK)
Step 3: Malicious_DLL_Load — File candidate found within 60s on HR_User_PC (same_host, temporal OK)
Step 4: API_Hooking — No FileNode with api_hooking_detected=True in window → extend() finds nothing
        best stays at (3, [cand1, cand2, cand3])
Step 5: not reached (idx out of bounds already)

matched_len = 3
proximity = round(3/5, 4) = 0.6
```

This is confirmed by the acceptance test: `test_partial_scenario_proximity` asserts `proximity == 0.6`.

### Default report threshold

`min_proximity = 0.30` (configurable). A detection is included in the ranked output only if `proximity >= 0.30 and proximity > 0`.

Examples for different step counts:
- 5-step scenario: needs ≥ 2 matched steps (2/5 = 0.40 passes; 1/5 = 0.20 does not)
- 4-step scenario: needs ≥ 2 matched steps (2/4 = 0.50 passes; 1/4 = 0.25 does not)
- 3-step scenario: needs ≥ 1 matched step (1/3 ≈ 0.33 passes)

---

## Ranking Rule

```python
sorted(kept, key=lambda d: (-d.proximity, -d._severity_rank, -d._latest_ts_epoch))
```

1. **Proximity descending** — highest percentage match first.
2. **Severity descending** — CRITICAL (rank 3) > HIGH (2) > MEDIUM (1) > LOW (0). Defined in `enums.SEVERITY_RANK`.
3. **Most-recent matched event first** — `_latest_ts_epoch` is the Unix timestamp of the latest matched element's `timestamp`.

`Detection` private fields (`_latest_ts`, `_latest_ts_epoch`, `_severity_rank`) are stripped by `api/app.py::_public()` before the response is serialised to JSON.

---

## SCEN-2026-001 True-Positive Match Trace

Input: `sample_data/acceptance/demo_multi_os.jsonl` (the LSASS-dump events on `HR_User_PC`).

```
Graph after build_graph():
  HostNode  id="hr_user_pc"    zone=User_Endpoint  criticality=MEDIUM
  ProcessNode id="p1"  name="dropper.exe"  path="C:\Users\alice\AppData\Local\Temp\dropper.exe"
                        command_line="powershell -nop -w hidden -enc AAAA"  timestamp=10:00:00
  ProcessNode id="p2"  name="rundll32.exe"  path="C:\Windows\System32\rundll32.exe"  timestamp=10:00:10
  FileNode    id="p2|...|0"  extension=".dll"  is_signed=False  is_injected=True  timestamp=10:00:30
  FileNode    id="p2|...|1"  extension=".dll"  is_signed=False  is_injected=True
                              api_hooking_detected=True  timestamp=10:01:00
  EXHIBITED edge  src=p2  behavior="lsass_access"  target="lsass.exe"
                          granted_access="0x1410"  timestamp=10:02:00

Step 1: Node_Type=Process, ProcessPath={regex:...Temp...exe}, CommandLine={regex:-nop -w hidden}
  find_nodes("Process", predicate):
    p1 matches ProcessPath regex + CommandLine regex
    p1 host = hr_user_pc → zone=User_Endpoint ∈ applicable_zones → spatial OK
  cands[1] = [Candidate(id="p1", ts=10:00:00, host=hr_user_pc)]

Step 2: Node_Type=Process, ProcessName={in:["rundll32.exe","regsvr32.exe"]}
        temporal_link: same_host, max=30s
  cands[2] = [Candidate(id="p2", ts=10:00:10, host=hr_user_pc)]
  extend from p1 (ts=10:00:00):
    p2: temporal_ok? 10:00:10 - 10:00:00 = 10s ≤ 30s ✓
    p2: link_ok? same_host hr_user_pc == hr_user_pc ✓
    chain = [p1, p2]  best=(2,[p1,p2])

Step 3: Node_Type=File, Extension=".dll", IsSigned=false, IsInjected=true
        temporal_link: same_host, max=60s
  cands[3] = [Candidate(id="p2|...|0", ts=10:00:30, host=hr_user_pc)]
  extend from p2 (ts=10:00:10):
    file|0: temporal_ok? 10:00:30 - 10:00:10 = 20s ≤ 60s ✓
    file|0: link_ok? hr_user_pc == hr_user_pc ✓
    chain = [p1, p2, file|0]  best=(3,[...])

Step 4: Node_Type=File, ApiHookingDetected=true
        temporal_link: same_host, max=120s
  cands[4] = [Candidate(id="p2|...|1", ts=10:01:00, host=hr_user_pc)]
  extend from file|0 (ts=10:00:30):
    file|1: temporal_ok? 10:01:00 - 10:00:30 = 30s ≤ 120s ✓
    file|1: link_ok? same_host ✓
    chain = [p1, p2, file|0, file|1]  best=(4,[...])

Step 5: Node_Type=Process, TargetProcess="lsass.exe", GrantedAccess="0x1410"
        (behavior step) temporal_link: same_host, max=300s
  EXHIBITED edge on p2: behavior="lsass_access", target="lsass.exe", granted_access="0x1410"
  cands[5] = [Candidate(id="p2|EXH|0", ts=10:02:00, host=hr_user_pc)]
  extend from file|1 (ts=10:01:00):
    exh|0: temporal_ok? 10:02:00 - 10:01:00 = 60s ≤ 300s ✓
    exh|0: link_ok? same_host ✓
    chain = [p1, p2, file|0, file|1, exh|0]  best=(5,[...])

Result: matched_len=5, proximity = 5/5 = 1.0 (CRITICAL)
        affected_hosts = ["HR_User_PC"]
        affected_zones = ["User_Endpoint"]
```
