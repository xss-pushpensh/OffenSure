"""Crash triage for AddressSanitizer and UndefinedBehaviorSanitizer output."""
import re
import subprocess
from pathlib import Path

# Order matters: specific sanitizer reports must win over generic SIGSEGV matches.
CRASH_PATTERNS = [
    (r"stack-buffer-overflow", "Stack Buffer Overflow", "CWE-121", "Critical", 9.8),
    (r"heap-buffer-overflow", "Heap Buffer Overflow", "CWE-122", "Critical", 9.8),
    (r"use-after-free|heap-use-after-free", "Use After Free", "CWE-416", "Critical", 9.8),
    (r"double-free|attempting double-free", "Double Free", "CWE-415", "High", 8.8),
    (r"signed integer overflow|integer-overflow|unsigned integer overflow", "Integer Overflow", "CWE-190", "High", 8.1),
    (r"load of null pointer|store to null pointer|null pointer dereference|null-dereference|member access within null pointer|null pointer passed", "Null Pointer Dereference", "CWE-476", "Medium", 5.5),
    (r"out-of-memory|out of memory|allocator is trying to allocate|allocation-size-too-big", "Out Of Memory", "CWE-400", "Low", 3.1),
    (r"timeout|timed out", "Timeout", "CWE-400", "Low", 3.1),
    (r"AddressSanitizer:DEADLYSIGNAL|runtime error:.*(misaligned|null pointer)", "Sanitizer Fatal Error", "CWE-691", "Medium", 5.5),
    (r"SEGV|SIGSEGV|Segmentation fault", "Segmentation Fault", "CWE-476", "Medium", 5.5),
]

def classify_asan_output(text: str) -> dict:
    for pattern, name, cwe, severity, cvss in CRASH_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE):
            return {"type": name, "cwe": cwe, "severity": severity, "cvss": cvss, "raw": pattern}
    return {"type": "Unknown", "cwe": "CWE-000", "severity": "Info", "cvss": 0.0, "raw": None}

def _function_from_output(output: str):
    for line in output.splitlines():
        match = re.search(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+([^ (]+)", line)
        if match:
            return match.group(1)
    return None

def triage_crash(binary: str, crash_file: str, timeout: int = 20) -> dict:
    try:
        r = subprocess.run([binary, crash_file], capture_output=True, text=True,
                           timeout=timeout, check=False)
        output = (r.stdout or "") + (r.stderr or "")
        info = classify_asan_output(output)
        # A signal/abnormal exit without a sanitizer message is still a crash.
        if info["cwe"] == "CWE-000" and r.returncode < 0:
            info = {"type": "Process Crash", "cwe": "CWE-476", "severity": "Medium",
                    "cvss": 5.5, "raw": f"returncode={r.returncode}"}
        info.update({"crash_file": crash_file, "output": output[-4000:],
                     "returncode": r.returncode, "function": _function_from_output(output)})
        return info
    except subprocess.TimeoutExpired as exc:
        output = ((exc.stdout or "") + (exc.stderr or "")) if isinstance(exc.stdout, str) else ""
        return {"crash_file": crash_file, "type": "Timeout", "cwe": "CWE-400",
                "severity": "Low", "cvss": 3.1, "raw": "timeout",
                "output": output[-4000:], "returncode": None, "function": None}

def triage_all(binary: str, artifact_dir: str) -> list:
    root = Path(artifact_dir)
    if not root.is_dir():
        raise FileNotFoundError(f"Artifacts directory does not exist: {root}")
    crashes = sorted(set(root.glob("crash-*")) | set(root.glob("leak-*")))
    return [triage_crash(binary, str(crash)) for crash in crashes if crash.is_file()]
