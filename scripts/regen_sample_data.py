import json
import os
from datetime import datetime, timezone

from augur.scenarios.loader import load_scenarios
from augur.pipeline import default_topology
from augur.simulator.inject import render_injection
from augur.simulator.config import Injection

# A representative host per os_family that exists in the standard topology and satisfies the
# common applicable_zones (User_Endpoint / Internal_Server). render_injection re-targets the
# synth trace onto this host and emits native format.
_HOST = {"windows": "HR_User_PC", "linux": "CORP-JENKINS01", "macos": "DESIGN-MBP-07"}
_BASE = datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc)


def regen_tp_fixtures(scenarios_dir: str, out_dir: str) -> list[str]:
    """Render every scenario's positive trace into a native-OS <id>_tp.jsonl under out_dir/<tactic>/."""
    scns = load_scenarios(scenarios_dir)
    topo = default_topology()
    # map scenario_id -> its source category folder (loader doesn't return the path, so re-walk)
    cat_by_id = {}
    for root, _dirs, files in os.walk(scenarios_dir):
        for f in files:
            if f.endswith(".yaml"):
                import yaml
                data = yaml.safe_load(open(os.path.join(root, f)))
                cat_by_id[data["scenario_metadata"]["scenario_id"]] = os.path.basename(root)
    written = []
    for s in scns:
        host = _HOST[s.os_family]
        inj = Injection(scenario_id=s.scenario_id, host=host, start_offset_seconds=0)
        events = render_injection(inj, scns, topo, _BASE, os_family=s.os_family)
        cat = cat_by_id[s.scenario_id]
        dest_dir = os.path.join(out_dir, cat)
        os.makedirs(dest_dir, exist_ok=True)
        dest = os.path.join(dest_dir, f"{s.scenario_id}_tp.jsonl")
        with open(dest, "w") as fh:
            for e in events:
                fh.write(json.dumps({**e, "_scenario_id": s.scenario_id}) + "\n")
        written.append(dest)
    return written


def main() -> None:
    written = regen_tp_fixtures("scenarios_v2", "sample_data_v2")
    print(f"wrote {len(written)} TP fixtures")


if __name__ == "__main__":
    main()
