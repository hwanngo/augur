"""Real-Content Wave-1: fetcher registry shape (no network) + network-guarded per-scenario 1.0-fire.

The fire tests SKIP when a dataset's tagged.jsonl is absent so the default infra-free suite
(`uv run pytest -q`) stays green. Run them after `uv run python scripts/fetch_real_datasets.py
--suite wave1` to exercise the real captures.
"""
import importlib
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]


def _load_fetcher():
    sys.path.insert(0, str(_ROOT / "scripts"))
    import fetch_real_datasets
    return importlib.reload(fetch_real_datasets)


# Expected OTRF URL bases for the 6 new Wave-1 datasets (paths verified in spec §2.1).
_EXPECTED = {
    "cmd_dumping_ntds_dit_file_ntdsutil":
        "datasets/atomic/windows/credential_access/host/cmd_dumping_ntds_dit_file_ntdsutil.zip",
    "cmd_sam_copy_esentutl":
        "datasets/atomic/windows/credential_access/host/cmd_sam_copy_esentutl.zip",
    "cmd_mshta_vbscript_execute_psh":
        "datasets/atomic/windows/defense_evasion/host/cmd_mshta_vbscript_execute_psh.zip",
    "empire_uac_shellapi_fodhelper":
        "datasets/atomic/windows/privilege_escalation/host/empire_uac_shellapi_fodhelper.zip",
    "cmd_bitsadmin_download_psh_script":
        "datasets/atomic/windows/defense_evasion/host/cmd_bitsadmin_download_psh_script.zip",
    "empire_schtasks_creation_execution_elevated_user":
        "datasets/atomic/windows/persistence/host/empire_schtasks_creation_execution_elevated_user.zip",
}


def test_registry_has_six_new_wave1_datasets():
    fetcher = _load_fetcher()
    for name, tail in _EXPECTED.items():
        assert name in fetcher.REGISTRY, f"missing REGISTRY entry {name!r}"
        url = fetcher.REGISTRY[name]
        assert url.startswith("https://raw.githubusercontent.com/OTRF/Security-Datasets/master/")
        assert url.endswith(tail), f"{name}: URL tail mismatch -> {url}"


def test_wave1_list_is_seven_tags_in_order():
    fetcher = _load_fetcher()
    assert fetcher.WAVE1 == [
        "empire_mimikatz_logonpasswords",
        "cmd_dumping_ntds_dit_file_ntdsutil",
        "cmd_sam_copy_esentutl",
        "cmd_mshta_vbscript_execute_psh",
        "empire_uac_shellapi_fodhelper",
        "cmd_bitsadmin_download_psh_script",
        "empire_schtasks_creation_execution_elevated_user",
    ]
    # every WAVE1 tag must be resolvable in the registry
    for t in fetcher.WAVE1:
        assert t in fetcher.REGISTRY


# ── Task 2: combined Wave-1 topology ────────────────────────────────────────
def test_topology_wave1_validates_and_declares_both_ws5_forms():
    from augur.topology.network import load_topology
    from augur.enums import Zone, Criticality
    topo = load_topology(_ROOT / "datasets" / "real" / "topology_wave1.yaml")
    # both short + FQDN WORKSTATION5 are distinct declared assets (lookup does NOT fold)
    assert topo.lookup("WORKSTATION5") is not None
    assert topo.lookup("WORKSTATION5.theshire.local") is not None
    # the ntdsutil DC is in pandalab, Active_Directory + CRITICAL
    z, c = topo.enrich("DC01.pandalab.com")
    assert z == Zone.Active_Directory and c == Criticality.CRITICAL
    # superset of theshire: original 3 hosts still present
    for h in ("WORKSTATION6.theshire.local", "MORDORDC.theshire.local"):
        assert topo.lookup(h) is not None
    # User_Endpoint hosts enrich correctly
    z2, _ = topo.enrich("WORKSTATION5")
    assert z2 == Zone.User_Endpoint
