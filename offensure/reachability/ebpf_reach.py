"""Runtime reachability using bpftrace uprobes; failures are reported as unknown."""
import shutil
import subprocess
import tempfile
from pathlib import Path

def check_reachability_bpftrace(binary: str, func: str, duration: int = 10):
    if duration <= 0:
        raise ValueError("duration must be positive")
    executable = shutil.which("bpftrace")
    if not executable:
        return {"function": func, "binary": binary, "reachable": None,
                "status": "unavailable", "raw_output": "", "error": "bpftrace not found"}
    if not Path(binary).is_file():
        return {"function": func, "binary": binary, "reachable": None,
                "status": "error", "raw_output": "", "error": f"binary not found: {binary}"}
    # Reject probe tokens that could alter the bpftrace program.
    if not func or any(ch in func for ch in "\n\r{};"):
        raise ValueError("invalid function name")
    script = f'uprobe:{Path(binary).resolve()}:{func}\n{{ printf("REACHED\\n"); }}\n'
    with tempfile.NamedTemporaryFile("w", suffix=".bt", prefix="offensure-", delete=False) as handle:
        handle.write(script)
        script_path = handle.name
    try:
        proc = subprocess.Popen(["sudo", executable, script_path], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True)
        try:
            out, err = proc.communicate(timeout=duration)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                out, err = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate()
        reached = "REACHED" in (out or "")
        status = "ok" if proc.returncode in (0, -15, 143) else "error"
        return {"function": func, "binary": binary, "reachable": reached if status == "ok" else None,
                "status": status, "raw_output": out or "", "error": err or ""}
    except OSError as exc:
        return {"function": func, "binary": binary, "reachable": None,
                "status": "error", "raw_output": "", "error": str(exc)}
    finally:
        Path(script_path).unlink(missing_ok=True)

def check_multiple(binary: str, functions: list, duration: int = 5):
    return [check_reachability_bpftrace(binary, func, duration) for func in functions]
