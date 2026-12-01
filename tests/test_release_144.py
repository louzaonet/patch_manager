"""1.4.4: failed units to ignore in the before/after comparison; probe SSH timeout."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
ANSIBLE = Path(sys.executable).with_name("ansible-playbook")
FAILED = "console-getty.service loaded failed failed Console Getty\nnginx.service loaded failed failed nginx\n"


def _failed_units(tmp_path: Path, **extra_vars) -> list[str]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    fake = bin_dir / "systemctl"
    fake.write_text(f"#!/bin/sh\nprintf '{FAILED}'\n")
    fake.chmod(0o755)
    play = tmp_path / "p.yml"
    play.write_text(yaml.safe_dump([{
        "hosts": "localhost", "gather_facts": False,
        "environment": {"PATH": f"{bin_dir}:{os.environ['PATH']}"},
        "vars": {"failed_units_stage": "after", **extra_vars},
        "tasks": [
            {"name": "units", "ansible.builtin.include_tasks": str(ROOT / "playbooks/tasks/failed_units.yml")},
            {"name": "out", "ansible.builtin.copy": {"content": "{{ failed_units_after | to_json }}",
                                                      "dest": str(tmp_path / "out.json"), "mode": "0600"}},
        ]}]))
    run = subprocess.run([str(ANSIBLE), "-i", "localhost,", "-c", "local", str(play),  # noqa: S603 (fixed arguments)
                          "-e", f"ansible_python_interpreter={sys.executable}"],
                         capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stdout[-2000:]
    return json.loads((tmp_path / "out.json").read_text())


@pytest.mark.skipif(not ANSIBLE.exists(), reason="ansible-playbook not installed")
def test_console_getty_is_ignored_by_default(tmp_path):
    assert _failed_units(tmp_path) == ["nginx.service"]


@pytest.mark.skipif(not ANSIBLE.exists(), reason="ansible-playbook not installed")
def test_the_ignore_list_can_be_changed(tmp_path):
    assert _failed_units(tmp_path, patch_ignored_failed_units=[]) == ["console-getty.service", "nginx.service"]
    assert _failed_units(tmp_path, patch_ignored_failed_units=["nginx.service"]) == ["console-getty.service"]


@pytest.mark.skipif(not ANSIBLE.exists(), reason="ansible-playbook not installed")
def test_probe_of_a_silent_ssh_port_takes_about_its_timeout(tmp_path):
    # A port that accepts TCP and never speaks SSH: with ansible.cfg's 30 s
    # connection timeout each attempt took 30 s and the probe 32 s.
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(50)
    port = server.getsockname()[1]
    held: list[socket.socket] = []

    def accept() -> None:
        while True:
            try:
                held.append(server.accept()[0])
            except OSError:
                return

    threading.Thread(target=accept, daemon=True).start()
    inventory = tmp_path / "inv.yml"
    inventory.write_text(yaml.safe_dump({"all": {"hosts": {"off1": {
        "ansible_host": "127.0.0.1", "ansible_port": port, "patch_may_be_offline": True}}}}))
    started = time.monotonic()
    run = subprocess.run([str(ANSIBLE), "-i", str(inventory), str(ROOT / "playbooks/offline_probe.yml")],  # noqa: S603
                         capture_output=True, text=True, timeout=120,
                         env={**os.environ, "ANSIBLE_CONFIG": str(ROOT / "ansible.cfg")})
    server.close()
    assert run.returncode == 0, run.stdout[-2000:]
    assert time.monotonic() - started < 25
