from pathlib import Path

from offensure.cli.main import _write_crash_list


def test_crash_list_uses_real_newlines(tmp_path):
    output = tmp_path / "crashes.txt"
    _write_crash_list(output, ["/tmp/crash-a", "/tmp/crash-b"])
    assert output.read_text(encoding="utf-8") == "/tmp/crash-a\n/tmp/crash-b\n"


def test_empty_crash_list_is_empty_file(tmp_path):
    output = tmp_path / "crashes.txt"
    _write_crash_list(output, [])
    assert output.read_text(encoding="utf-8") == ""
