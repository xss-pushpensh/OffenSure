import subprocess
import pytest
from offensure.triage.triage import classify_asan_output, triage_crash

@pytest.mark.parametrize("message,cwe", [
    ("ERROR: AddressSanitizer: stack-buffer-overflow", "CWE-121"),
    ("ERROR: AddressSanitizer: heap-use-after-free", "CWE-416"),
    ("runtime error: load of null pointer of type 'int'", "CWE-476"),
    ("runtime error: store to null pointer of type 'int'", "CWE-476"),
    ("runtime error: signed integer overflow", "CWE-190"),
    ("AddressSanitizer: attempting double-free", "CWE-415"),
])
def test_sanitizer_patterns(message, cwe):
    assert classify_asan_output(message)["cwe"] == cwe

def test_crash_replay_uses_single_libfuzzer_run(tmp_path, monkeypatch):
    binary = tmp_path / "fuzz"
    artifact = tmp_path / "crash-input"
    binary.write_text("binary")
    artifact.write_bytes(b"input")
    captured = {}
    def fake_run(command, **kwargs):
        captured["command"] = command
        return subprocess.CompletedProcess(command, 1, "", "AddressSanitizer: heap-buffer-overflow")
    monkeypatch.setattr(subprocess, "run", fake_run)
    result = triage_crash(str(binary), str(artifact))
    assert captured["command"] == [str(binary), "-runs=1", str(artifact)]
    assert result["cwe"] == "CWE-122"

def test_crash_replay_rejects_missing_artifact(tmp_path):
    binary = tmp_path / "fuzz"
    binary.write_text("binary")
    with pytest.raises(FileNotFoundError):
        triage_crash(str(binary), str(tmp_path / "missing"))
