"""Fuzzer runner. Compiles harness and runs libFuzzer with bounded execution."""
import subprocess
from pathlib import Path

def build_libfuzzer_harness(target_dir: str, harness_c: str, out_bin: str) -> bool:
    target = Path(target_dir)
    library = target / "libexample.a"
    if not Path(harness_c).is_file():
        raise FileNotFoundError(f"Harness source not found: {harness_c}")
    if not library.is_file():
        raise FileNotFoundError(f"Target library not found: {library}")
    Path(out_bin).parent.mkdir(parents=True, exist_ok=True)
    command = ["clang", "-g", "-O1", "-fno-omit-frame-pointer",
               "-fsanitize=address,undefined,fuzzer", "-fno-sanitize-recover=all",
               "-I", str(target), harness_c, str(library), "-o", out_bin]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode:
        print("[!] Build failed\n" + result.stderr)
        return False
    return True

def run_libfuzzer(binary: str, corpus_dir: str, artifact_dir: str, max_time: int = 60):
    if max_time <= 0:
        raise ValueError("max_time must be positive")
    Path(corpus_dir).mkdir(parents=True, exist_ok=True)
    Path(artifact_dir).mkdir(parents=True, exist_ok=True)
    command = [binary, f"-max_total_time={max_time}",
               f"-artifact_prefix={Path(artifact_dir).resolve()}/", corpus_dir]
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    return result.returncode, result.stdout or "", result.stderr or ""

def collect_crashes(artifact_dir: str, limit: int | None = None) -> list:
    if limit is not None and limit < 0:
        raise ValueError("limit must be non-negative")
    root = Path(artifact_dir)
    if not root.is_dir():
        return []
    paths = sorted({*root.glob("crash-*"), *root.glob("leak-*")})
    return [str(path) for path in paths if path.is_file()][:limit]
