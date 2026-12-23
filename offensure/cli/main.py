"""OffenSure CLI: bounded fuzzing, triage, reachability, scoring and policy gate."""
import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from offensure.fuzzer.harness_gen import generate_harness
from offensure.fuzzer.runner import build_libfuzzer_harness, run_libfuzzer, collect_crashes
from offensure.triage.triage import triage_all
from offensure.reachability.static_reach import is_reachable_from
from offensure.reachability.ebpf_reach import check_reachability_bpftrace
from offensure.scoring.score import score_all
from offensure.patch.patcher import suggest_patch
from offensure.gate.policy import load_policy, evaluate
from offensure.report.generate import render_html, render_json, render_sarif

app = typer.Typer(help="OffenSure — Offensive Product Security Platform")
console = Console()


def _write_crash_list(path: Path, crashes: list[str]) -> None:
    """Write one artifact path per line (portable UTF-8 text)."""
    path.write_text("\n".join(crashes) + ("\n" if crashes else ""), encoding="utf-8")


@app.command()
def fuzz(
    target_dir: str = typer.Option(..., help="Path to target library directory"),
    header: str = typer.Option("example_lib.h", help="Public header name"),
    fuzz_time: int = typer.Option(60, min=1, help="Fuzzing duration in seconds"),
    output: str = typer.Option("reports", help="Output directory"),
    max_crashes: int = typer.Option(50, min=1, help="Maximum crash files to collect"),
):
    """Generate harness, build, and run libFuzzer."""
    target, out = Path(target_dir).resolve(), Path(output).resolve()
    if not target.is_dir():
        raise typer.BadParameter(f"Target directory not found: {target}")
    out.mkdir(parents=True, exist_ok=True)
    info = generate_harness(str(target), header, str(out / "harness"))
    binary = out / "fuzz_libfuzzer"
    if not build_libfuzzer_harness(str(target), info["libfuzzer"], str(binary)):
        raise typer.Exit(1)
    corpus, artifacts = out / "corpus", out / "artifacts"
    code, stdout, stderr = run_libfuzzer(str(binary), str(corpus), str(artifacts), fuzz_time)
    crashes = collect_crashes(str(artifacts), max_crashes)
    (out / "fuzzer.stdout.txt").write_text(stdout, encoding="utf-8")
    (out / "fuzzer.stderr.txt").write_text(stderr, encoding="utf-8")
    _write_crash_list(out / "crashes.txt", crashes)
    console.print(f"[green][+] Fuzzer exit code: {code}; collected crashes: {len(crashes)}[/]")
    if code != 0 and not crashes:
        console.print("[red]Fuzzer exited unsuccessfully without a saved crash artifact.[/]")
        raise typer.Exit(1)


@app.command()
def triage(
    binary: str = typer.Option(..., help="Path to fuzz binary"),
    artifacts: str = typer.Option(..., help="Artifacts directory with crash files"),
    output: str = typer.Option("reports", help="Output directory"),
    max_crashes: int = typer.Option(50, min=1, help="Maximum crash files to triage"),
):
    """Triage saved crash artifacts."""
    crash_files = collect_crashes(artifacts, max_crashes)
    results = triage_all(binary, artifacts)
    selected = set(crash_files)
    results = [item for item in results if item["crash_file"] in selected]
    out = Path(output).resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / "triage.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    table = Table(title="Triage Results")
    for col in ["File", "Type", "CWE", "Severity", "CVSS"]:
        table.add_column(col)
    for item in results:
        table.add_row(Path(item["crash_file"]).name, item["type"], item["cwe"],
                      item["severity"], str(item["cvss"]))
    console.print(table)


@app.command()
def reach(
    binary: str = typer.Option(..., help="Path to binary"),
    function: str = typer.Option(..., help="Function name to check"),
    duration: int = typer.Option(5, min=1, help="Seconds to attach uprobe"),
):
    """Check runtime reachability; distinguish not reached from probe failure."""
    result = check_reachability_bpftrace(binary, function, duration)
    if result["reachable"] is True:
        console.print(f"[bold red][!] REACHABLE:[/] {function}")
    elif result["reachable"] is False:
        console.print(f"[green][+] Not reached during {duration}s observation window[/]")
    else:
        console.print(f"[yellow][!] Runtime reachability UNKNOWN ({result['status']}): {result['error']}[/]")


@app.command()
def score(
    triage_json: str = typer.Option(..., help="Path to triage.json"),
    binary: str = typer.Option(..., help="Binary for reachability"),
    policy_file: str = typer.Option("policies/default.yaml"),
    output: str = typer.Option("reports"),
    runtime_probe: bool = typer.Option(False, help="Run privileged bpftrace probes"),
    probe_duration: int = typer.Option(5, min=1),
):
    """Score findings using per-crash static and optional runtime evidence."""
    triage_data = json.loads(Path(triage_json).read_text(encoding="utf-8"))
    policy = load_policy(policy_file)
    exposure = policy.get("exposure", "unknown")
    reach_map = {}
    for crash in triage_data:
        function = crash.get("function")
        static, static_status = None, "no_symbol"
        runtime, runtime_status = None, "not_run"
        if function:
            try:
                static = is_reachable_from(binary, function, entry="LLVMFuzzerTestOneInput")
                static_status = "measured"
            except (OSError, RuntimeError, ValueError) as exc:
                static_status = f"error: {exc}"
            if runtime_probe:
                probe = check_reachability_bpftrace(binary, function, probe_duration)
                runtime, runtime_status = probe["reachable"], probe["status"]
        reach_map[crash.get("crash_file", crash.get("cwe", "unknown"))] = {
            "static": static, "runtime": runtime,
            "static_status": static_status, "runtime_status": runtime_status,
        }
    findings = score_all(triage_data, reach_map, exposure)
    out = Path(output).resolve()
    out.mkdir(parents=True, exist_ok=True)
    html_path = render_html(findings, str(out / "report.html"))
    json_path = render_json(findings, str(out / "report.json"))
    sarif_path = render_sarif(findings, str(out / "report.sarif"))
    result = evaluate(findings, policy)
    console.print(f"[bold]Policy result:[/] {'PASS' if result['pass'] else 'FAIL'}")
    console.print(f"[green][+] HTML: {html_path} | JSON: {json_path} | SARIF: {sarif_path}[/]")
    if not result["pass"]:
        raise typer.Exit(2)


@app.command()
def patch(cwe: str = typer.Option(..., help="CWE to patch")):
    """Show a reviewed patch suggestion (never apply automatically)."""
    suggestion = suggest_patch(cwe)
    console.print(f"[bold cyan]CWE:[/] {cwe}")
    console.print(f"[bold]Available:[/] {suggestion['available']}")
    console.print(f"[bold]Description:[/] {suggestion['description']}")
    if suggestion["available"]:
        console.print(suggestion["diff"])


@app.command()
def pipeline(
    target_dir: str = typer.Option(...),
    header: str = typer.Option("example_lib.h"),
    fuzz_time: int = typer.Option(60, min=1),
    output: str = typer.Option("reports"),
    policy_file: str = typer.Option("policies/default.yaml"),
    runtime_probe: bool = typer.Option(False, help="Enable privileged bpftrace probes"),
):
    """End-to-end pipeline: fuzz -> triage -> reachability -> report -> gate."""
    policy = load_policy(policy_file)
    max_time = policy.get("max_fuzz_time", fuzz_time)
    max_crashes = policy.get("max_crashes", 50)
    if fuzz_time > max_time:
        raise typer.BadParameter(f"fuzz_time ({fuzz_time}) exceeds policy max_fuzz_time ({max_time})")
    out = Path(output).resolve()
    out.mkdir(parents=True, exist_ok=True)
    console.rule("[bold cyan]1. FUZZ")
    fuzz(target_dir, header, fuzz_time, output, max_crashes)
    console.rule("[bold cyan]2. TRIAGE")
    binary, artifacts = out / "fuzz_libfuzzer", out / "artifacts"
    triage(str(binary), str(artifacts), output, max_crashes)
    console.rule("[bold cyan]3. SCORE + REPORT + GATE")
    score(str(out / "triage.json"), str(binary), policy_file, output,
          runtime_probe=runtime_probe, probe_duration=5)


if __name__ == "__main__":
    app()
