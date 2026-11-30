"""1.4.3: hosts that may be off (patch_may_be_offline) are only checked when on."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from tests.conftest import _write_report

ROOT = Path(__file__).resolve().parent.parent
ANSIBLE = Path(sys.executable).with_name("ansible-playbook")


def _report_tasks() -> list[dict]:
    """The two tasks of check_updates.yml that mark an off host's report."""
    plays = yaml.safe_load((ROOT / "playbooks/check_updates.yml").read_text())
    report = next(p for p in plays if p.get("name") == "Write host reports and send summary")
    names = ("Read the last report of the hosts that are off", "Mark them offline, keeping their last data")
    return [t for t in report["tasks"] if t.get("name") in names]


@pytest.mark.skipif(not ANSIBLE.exists(), reason="ansible-playbook not installed")
def test_off_host_is_left_out_and_its_report_marked(tmp_path):
    (tmp_path / "hosts").mkdir()
    (tmp_path / "hosts" / "off1.json").write_text(json.dumps(
        {"host": "off1", "checked_at": "2026-11-20T10:00:00Z", "update_count": 3, "os": "Ubuntu 26.04"}))
    inventory = tmp_path / "inv.yml"
    inventory.write_text(yaml.safe_dump({"all": {"children": {"ubuntu_servers": {"hosts": {
        "on1": {"ansible_connection": "local", "ansible_python_interpreter": sys.executable},
        # Unreachable; the first two may be off, the third must not be skipped.
        "off1": {"ansible_host": "192.0.2.1", "patch_may_be_offline": True},
        "off2": {"ansible_host": "192.0.2.2", "patch_may_be_offline": True},
    }}}}}))
    tasks = _report_tasks()
    assert len(tasks) == 2
    play = tmp_path / "p.yml"
    play.write_text(yaml.safe_dump([
        {"name": "probe", "ansible.builtin.import_playbook": str(ROOT / "playbooks/offline_probe.yml")},
        {"name": "work", "hosts": "ubuntu_servers:&patch_online", "gather_facts": False, "tasks": [
            {"name": "touch", "ansible.builtin.copy": {
                "content": "x", "dest": str(tmp_path / "{{ inventory_hostname }}.ran"), "mode": "0600"}}]},
        {"name": "report", "hosts": "all", "gather_facts": False, "tasks": tasks},
    ]))
    run = subprocess.run(  # noqa: S603 (fixed arguments)
        [str(ANSIBLE), "-i", str(inventory), str(play),
         "-e", f"patch_report_dir={tmp_path} patch_report_enabled=true patch_offline_probe_timeout=3",
         "-e", f"ansible_playbook_python={sys.executable}"],
        capture_output=True, text=True, timeout=180)
    assert run.returncode == 0, run.stdout[-3000:]
    assert (tmp_path / "on1.ran").exists()
    assert not (tmp_path / "off1.ran").exists() and not (tmp_path / "off2.ran").exists()
    off1 = json.loads((tmp_path / "hosts" / "off1.json").read_text())
    assert off1["offline"] is True and off1["update_count"] == 3 and off1["checked_at"] == "2026-11-20T10:00:00Z"
    assert off1["offline_at"].endswith("Z")
    off2 = json.loads((tmp_path / "hosts" / "off2.json").read_text())
    assert off2 == {"host": "off2", "checked_at": None, "offline": True, "offline_at": off2["offline_at"]}
    assert not (tmp_path / "hosts" / "on1.json").exists()


@pytest.mark.skipif(not ANSIBLE.exists(), reason="ansible-playbook not installed")
def test_a_host_without_the_variable_is_not_probed(tmp_path):
    inventory = tmp_path / "inv.yml"
    inventory.write_text(yaml.safe_dump({"all": {"hosts": {"down": {"ansible_host": "192.0.2.3"}}}}))
    play = tmp_path / "p.yml"
    play.write_text(yaml.safe_dump([
        {"name": "probe", "ansible.builtin.import_playbook": str(ROOT / "playbooks/offline_probe.yml")},
        {"name": "groups", "hosts": "all", "gather_facts": False, "tasks": [
            {"name": "out", "ansible.builtin.copy": {"content": "{{ group_names | to_json }}",
                                                      "dest": str(tmp_path / "groups.json"), "mode": "0600"},
             "delegate_to": "localhost", "vars": {"ansible_python_interpreter": sys.executable}}]},
    ]))
    run = subprocess.run([str(ANSIBLE), "-i", str(inventory), str(play)],  # noqa: S603 (fixed arguments)
                         capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stdout[-3000:]
    # Not probed, so it counts as online: the plays that connect to it fail as before.
    assert json.loads((tmp_path / "groups.json").read_text()) == ["patch_online"]


def test_playbooks_import_the_probe_and_skip_off_hosts():
    for name in ("check_updates.yml", "apply_patches.yml", "reboot_if_needed.yml", "package_query.yml"):
        plays = yaml.safe_load((ROOT / "playbooks" / name).read_text())
        imports = [i for i, p in enumerate(plays) if p.get("ansible.builtin.import_playbook") == "offline_probe.yml"]
        assert len(imports) == 1, name
        for p in plays[imports[0] + 1:]:
            hosts = p.get("hosts", "")
            if hosts and hosts != "all":
                assert hosts.endswith(":&patch_online"), (name, p["name"])


# ─── Service side ────────────────────────────────────────────────────────────

def _host(env, hours_off: float, **report):
    from app.agents.state import HostInfo
    from app.tools.report_reader import ReportReader

    now = datetime.now(UTC)
    _write_report(env["reports"], "labestia", os="Ubuntu 26.04", update_count=2, offline=True,
                  checked_at=(now - timedelta(days=9)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  offline_at=(now - timedelta(hours=hours_off)).strftime("%Y-%m-%dT%H:%M:%SZ"), **report)
    host = HostInfo(hostname="labestia", ip="x", os_group="ubuntu_servers")
    ReportReader().enrich([host])
    return host


def test_off_at_a_recent_check_is_not_stale(env):
    from app.tools.risk_scorer import RiskScorer

    host = _host(env, 2)
    assert host.offline and host.offline_expected and not host.data_stale
    assert host.update_count == 2
    scored = RiskScorer().score_host(host)
    assert any(f.startswith("Off at the last check") for f in scored.risk_factors)
    assert not any("run Check Updates" in f for f in scored.risk_factors)


def test_off_long_ago_is_stale_again(env):
    host = _host(env, 24 * 30)
    assert host.offline and not host.offline_expected and host.data_stale


def test_email_does_not_count_an_off_host_as_missed(env):
    from app.agents.nodes import risk_rows
    from app.services.mailer import _notes, missed_latest_check

    host = _host(env, 2)
    rows = risk_rows([host])
    assert rows[0]["offline"] is True
    missed, newest = missed_latest_check(rows)
    assert missed == [] and newest is None
    assert _notes(rows[0], ", ")[0].startswith("off at the last check")


def test_prompt_rows_say_off_at_last_check(env):
    from app.agents.nodes import _host_summary, host_cards

    host = _host(env, 2)
    assert _host_summary([host])[0]["off_at_last_check"] is True
    assert host_cards([host])[0]["off_at_last_check"] is True


def test_a_full_report_clears_offline(env):
    from app.agents.state import HostInfo
    from app.tools.report_reader import ReportReader

    _write_report(env["reports"], "labestia", os="Ubuntu 26.04")
    host = HostInfo(hostname="labestia", ip="x", os_group="ubuntu_servers")
    ReportReader().enrich([host])
    assert not host.offline and not host.offline_expected
