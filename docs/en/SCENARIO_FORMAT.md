**English** | [Tiếng Việt](../vi/SCENARIO_FORMAT.md)

# FutureScope Scenario Format

Scenarios are YAML files that live in the `scenarios/` directory. Each file is loaded and validated against a strict pydantic model (`src/futurescope/scenarios/schema.py`). This document is the authoritative reference for writing and extending the scenario library.

> **Scenario vs. data:** a *scenario* is the **pattern you hunt for** (rules — steps, timing, order, zones), not real events. The events it is matched against are your logs (or the `sample_data/*.jsonl` fixtures, which model the [data schema](DATA_MODEL.md)). For a plain-language explanation of the difference, see [EXPLAINER.md](EXPLAINER.md#scenario-vs-sample-data--the-two-halves).

---

## Full Schema

```yaml
scenario_metadata:
  scenario_id: "SCEN-2026-NNN"      # unique, string
  name: "Human-readable name"
  description: "One-paragraph attack description"
  severity: "LOW | MEDIUM | HIGH | CRITICAL"
  mitre_mappings:                    # ≥ 1 required
    - { tactic: "TA0006", technique: "T1003" }

spatial_constraints:
  applicable_zones:                  # ≥ 1 required
    - "DMZ | Internal_Server | User_Endpoint | Cloud_SaaS | Active_Directory"
  critical_assets_only: false        # bool; true = only CRITICAL-criticality hosts
  required_log_sources:              # informational, not enforced at match time
    - "Windows_Sysmon"
    - "EDR_Telemetry"

attack_sequence_flow:
  steps:                             # ≥ 1 required; step_ids must be 1..N contiguous
    - step_id: 1
      name: "Step name"
      matching_criteria:             # see Matching Criteria section
        Node_Type: "Process"
        ProcessName: "evil.exe"
    - step_id: 2
      name: "Next step"
      temporal_link:                 # required for step_id > 1
        previous_step: 1            # must equal step_id - 1
        link_scope: same_host       # same_host | cross_host | any  (default: same_host)
        min_time_delta_seconds: 0
        max_time_delta_seconds: 60
      matching_criteria:
        Node_Type: "Process"
        TargetProcess: "lsass.exe"

actionable_hunting_outputs:
  validation_queries:                # ≥ 1 required
    - engine: "KQL"
      query: "DeviceProcessEvents | where FileName == 'evil.exe'"
    - engine: "Sigma"
      query_path: "queries/sigma/my_rule.yaml"  # alternative to inline query
```

---

## Matching Criteria

Every step's `matching_criteria` dict **must** include `Node_Type` (`"Process"` or `"File"`).

### Process node keys (`Node_Type: Process`)

| Criterion key      | Node attribute         | Notes                         |
|--------------------|------------------------|-------------------------------|
| `ProcessName`      | `name`                 | Filename of the process image |
| `ProcessPath`      | `path`                 | Full image path               |
| `CommandLine`      | `command_line`         | Full command line             |
| `ParentProcessName`| `parent_process_name`  | Parent image name             |
| `IntegrityLevel`   | `integrity_level`      | e.g. `High`, `System`        |
| `ProcessGuid`      | `id`                   | Internal graph node id        |

### File node keys (`Node_Type: File`)

| Criterion key        | Node attribute         | Notes                            |
|----------------------|------------------------|----------------------------------|
| `Extension`          | `extension`            | Lower-cased, dot-prefixed `.dll` |
| `IsSigned`           | `is_signed`            | `true` / `false`                 |
| `IsInjected`         | `is_injected`          | `true` / `false`                 |
| `ApiHookingDetected` | `api_hooking_detected` | `true` / `false`                 |
| `FileName`           | `name`                 | Filename without path            |
| `Path`               | `path`                 | Full file path                   |
| `SignatureVendor`    | `signature_vendor`     | e.g. `Microsoft Windows`        |

### Behavior keys (edge attributes — apply to Process steps only)

These keys match against EXHIBITED edges on a process (produced by EDR `behavior` events):

| Criterion key      | Edge attribute   | Match logic                                              |
|--------------------|------------------|----------------------------------------------------------|
| `TargetProcess`    | `target`         | Exact match or operator (e.g. `lsass.exe`)              |
| `GrantedAccess`    | `granted_access` | Exact match or operator (e.g. `0x1410`)                 |
| `Behavior_Markers` | `behavior`       | List — matches if edge's `behavior` is **in** the list  |

A step is considered a *behavior step* when any of `TargetProcess`, `GrantedAccess`, or `Behavior_Markers` is present. The matcher then looks for matching EXHIBITED edges rather than node attributes.

---

## Operator Forms

Each criterion value can be a literal or an operator dict:

| Form                        | Example                                   | Semantics                                  |
|-----------------------------|-------------------------------------------|--------------------------------------------|
| Literal string              | `"lsass.exe"`                             | `actual == value`                          |
| Literal bool / number       | `false`                                   | `actual == value`                          |
| `{regex: "pattern"}`        | `{regex: '^C:\\Users\\.*\\.exe$'}`        | `re.search(pattern, str(actual))`          |
| `{equals: value}`           | `{equals: false}`                         | `actual == value`                          |
| `{in: [v1, v2, ...]}`       | `{in: ["rundll32.exe", "regsvr32.exe"]}`  | `actual in [v1, v2, ...]`                  |
| `{exists: true/false}`      | `{exists: true}`                          | `(actual is not None) == exists`           |

---

## `temporal_link` Fields

| Field                     | Type     | Default     | Description                                                      |
|---------------------------|----------|-------------|------------------------------------------------------------------|
| `previous_step`           | int      | required    | Must equal `step_id - 1`                                        |
| `link_scope`              | enum     | `same_host` | Spatial constraint between consecutive matched elements          |
| `min_time_delta_seconds`  | int      | `0`         | Earliest the current step may occur after the previous one       |
| `max_time_delta_seconds`  | int      | required    | Latest the current step may occur — violation breaks the chain   |

### `link_scope` values

| Value         | Meaning                                                   |
|---------------|-----------------------------------------------------------|
| `same_host`   | Both elements must be on the same host (default)         |
| `cross_host`  | Elements must be on *different* hosts (lateral movement) |
| `any`         | No host constraint                                        |

---

## Worked Example

The canonical LSASS credential-theft scenario (`scenarios/01_lsass_dump.yaml`, `SCEN-2026-001`) demonstrates all features:

```yaml
scenario_metadata:
  scenario_id: "SCEN-2026-001"
  name: "Credential Theft via Malicious DLL Injection and LSASS Access"
  severity: "CRITICAL"
  mitre_mappings:
    - { tactic: "TA0003", technique: "T1574" }
    - { tactic: "TA0006", technique: "T1003" }

spatial_constraints:
  applicable_zones: ["Internal_Server", "User_Endpoint"]
  critical_assets_only: false
  required_log_sources: ["Windows_Sysmon", "EDR_Telemetry"]

attack_sequence_flow:
  steps:
    - step_id: 1
      name: "Suspicious_Process_Spawn"
      matching_criteria:
        Node_Type: "Process"
        ProcessPath: { regex: '^C:\\Users\\.*\\AppData\\Local\\Temp\\.*\.exe$' }
        CommandLine: { regex: '.*-nop -w hidden.*' }

    - step_id: 2
      name: "Child_Process_From_Dropper"
      temporal_link: { previous_step: 1, link_scope: same_host, max_time_delta_seconds: 30 }
      matching_criteria:
        Node_Type: "Process"
        ProcessName: { in: ["rundll32.exe", "regsvr32.exe"] }

    - step_id: 3
      name: "Malicious_DLL_Load"
      temporal_link: { previous_step: 2, link_scope: same_host, max_time_delta_seconds: 60 }
      matching_criteria:
        Node_Type: "File"
        Extension: ".dll"
        IsSigned: false
        IsInjected: true

    - step_id: 4
      name: "API_Hooking"
      temporal_link: { previous_step: 3, link_scope: same_host, max_time_delta_seconds: 120 }
      matching_criteria:
        Node_Type: "File"
        ApiHookingDetected: true

    - step_id: 5
      name: "LSASS_Memory_Access"
      temporal_link: { previous_step: 4, link_scope: same_host, max_time_delta_seconds: 300 }
      matching_criteria:
        Node_Type: "Process"
        TargetProcess: "lsass.exe"
        GrantedAccess: "0x1410"

actionable_hunting_outputs:
  validation_queries:
    - engine: "KQL"
      query: "DeviceProcessEvents | where FileName in~ ('rundll32.exe','regsvr32.exe')"
    - engine: "Sigma"
      query: "title: LSASS Access\ndetection:\n  sel:\n    TargetImage|endswith: '\\lsass.exe'\n  condition: sel"
```

**Scoring:** The matcher finds the longest valid prefix. If only steps 1–3 are observed within their temporal windows, `proximity = 3/5 = 0.60`. If all 5 are observed, `proximity = 1.0`. The default report threshold is `0.30` (steps ≥ 2 of 5 matched in order).

---

## How to Add a New Scenario

1. **Copy** an existing file: `cp scenarios/01_lsass_dump.yaml scenarios/11_my_scenario.yaml`
2. **Set a unique `scenario_id`**: use the format `SCEN-YYYY-NNN` where NNN is the next number.
3. **Define ordered steps** with `matching_criteria` (include `Node_Type`) and `temporal_link` for every step after the first. Ensure step IDs are 1..N contiguous.
4. **Add at least one MITRE mapping** and one `validation_query`.
5. **Run** `uv run pytest tests/test_scenario_library.py` — the loader validates every scenario file against the strict pydantic model. Fix any reported errors.
6. **Verify** the new scenario fires on representative sample data with `make engine` or `uv run pytest tests/test_acceptance.py`.
