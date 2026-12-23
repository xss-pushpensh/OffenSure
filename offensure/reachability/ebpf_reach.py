"""Runtime reachability using bpftrace uprobes; failures are reported as unknown."""
import os
import re
import shutil
import signal
import subprocess
import tempfile
from pathlib import Path


def _result(func, binary, reachable, status, raw_output="", error=""):
    return {"function": func, "binary": binary, "reachable": reachable,
            "status": status, "raw_output": raw_output, "error": error}


def check_reachability_bpftrace(binary: str, func: str, duration: int = 10):
    """Observe a uprobe for duration seconds; setup/termination failures are unknown."""
    if duration <= 0:
        raise ValueError("duration must be positive")
    executable = shutil.which("bpftrace")
    if not executable:
        return _result(func, binary, None, "unavailable", error="bpftrace not found")
    if not Path(binary).is_file():
        return _result(func, binary, None, "error", error=f"binary not found: {binary}")
    # Keep the probe expression to a single symbol token.
    if not isinstance(func, str) or not re.fullmatch(r"[A-Za-z_.$][A-Za-z0-9_.$@]*", func):
        raise ValueError("invalid function name")

    script = f'uprobe:{Path(binary).resolve()}:{func}\n{{ printf("OFFENSURE_REACHED\\n"); }}\n'
    script_path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".bt", prefix="offensure-",
                                         encoding="utf-8", delete=False) as handle:
            handle.write(script)
            script_path = handle.name

        # -n prevents an interactive sudo prompt from hanging or being mistaken
        # for a successful observation with no hits.
        proc = subprocess.Popen(
            ["sudo", "-n", executable, script_path],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            start_new_session=True,
        )
        timed_out = False
        try:
            out, err = proc.communicate(timeout=duration)
        except subprocess.TimeoutExpired:
            timed_out = True
            # SIGINT asks bpftrace to flush output and exit normally. Signal the
            # entire sudo/bpftrace process group, not just the sudo wrapper.
            try:
                os.killpg(proc.pid, signal.SIGINT)
            except ProcessLookupError:
                pass
            try:
                out, err = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                out, err = proc.communicate()

        out, err = out or "", err or ""
        reached = "OFFENSURE_REACHED" in out
        if timed_out and proc.returncode in (0, -signal.SIGINT, 128 + signal.SIGINT):
            return _result(func, binary, reached, "ok", out, err)
        detail = err.strip() or (
            f"probe exited before observation window (return code {proc.returncode})"
            if not timed_out else
            f"probe did not stop cleanly after observation window (return code {proc.returncode})"
        )
        return _result(func, binary, None, "error", out, detail)
    except OSError as exc:
        return _result(func, binary, None, "error", error=str(exc))
    finally:
        if script_path:
            Path(script_path).unlink(missing_ok=True)


def check_multiple(binary: str, functions: list, duration: int = 5):
    return [check_reachability_bpftrace(binary, func, duration) for func in functions]
