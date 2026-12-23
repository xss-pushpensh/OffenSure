import signal
import subprocess

import pytest

from offensure.reachability import ebpf_reach


def _fake_probe(monkeypatch, returncode=0, stdout="", stderr=""):
    class FakeProcess:
        pid = 1234
        def __init__(self):
            self.returncode = None
            self.calls = 0
        def communicate(self, timeout=None):
            self.calls += 1
            if self.calls == 1:
                raise subprocess.TimeoutExpired("bpftrace", timeout)
            self.returncode = returncode
            return stdout, stderr
    process = FakeProcess()
    monkeypatch.setattr(ebpf_reach.shutil, "which", lambda _: "/usr/bin/bpftrace")
    monkeypatch.setattr(ebpf_reach.subprocess, "Popen", lambda *a, **k: process)
    monkeypatch.setattr(ebpf_reach.os, "killpg", lambda pid, sig: None)
    return process


def test_probe_observation_window_without_hit_is_measured_false(tmp_path, monkeypatch):
    binary = tmp_path / "target"
    binary.write_bytes(b"x")
    _fake_probe(monkeypatch)
    result = ebpf_reach.check_reachability_bpftrace(str(binary), "target_entry", 1)
    assert result["status"] == "ok"
    assert result["reachable"] is False


def test_probe_hit_is_measured_true(tmp_path, monkeypatch):
    binary = tmp_path / "target"
    binary.write_bytes(b"x")
    _fake_probe(monkeypatch, stdout="OFFENSURE_REACHED\n")
    result = ebpf_reach.check_reachability_bpftrace(str(binary), "target_entry", 1)
    assert result["reachable"] is True


@pytest.mark.parametrize("returncode", [1, -signal.SIGKILL])
def test_probe_failure_is_unknown(tmp_path, monkeypatch, returncode):
    binary = tmp_path / "target"
    binary.write_bytes(b"x")
    _fake_probe(monkeypatch, returncode=returncode, stderr="permission denied")
    result = ebpf_reach.check_reachability_bpftrace(str(binary), "target_entry", 1)
    assert result["status"] == "error"
    assert result["reachable"] is None


def test_probe_requires_noninteractive_sudo(tmp_path, monkeypatch):
    binary = tmp_path / "target"
    binary.write_bytes(b"x")
    captured = {}
    monkeypatch.setattr(ebpf_reach.shutil, "which", lambda _: "/usr/bin/bpftrace")
    def fake_popen(command, **kwargs):
        captured["command"] = command
        raise PermissionError("sudo unavailable")
    monkeypatch.setattr(ebpf_reach.subprocess, "Popen", fake_popen)
    result = ebpf_reach.check_reachability_bpftrace(str(binary), "target_entry", 1)
    assert captured["command"][:2] == ["sudo", "-n"]
    assert result["reachable"] is None
    assert result["status"] == "error"


def test_invalid_probe_symbol_is_rejected(tmp_path, monkeypatch):
    binary = tmp_path / "target"
    binary.write_bytes(b"x")
    monkeypatch.setattr(ebpf_reach.shutil, "which", lambda _: "/usr/bin/bpftrace")
    with pytest.raises(ValueError):
        ebpf_reach.check_reachability_bpftrace(str(binary), "target; system()", 1)
