# OffenSure

OffenSure is an experimental C/C++ product-security workflow that combines
libFuzzer-based fuzzing, sanitizer crash triage, static call-graph reachability,
optional Linux eBPF runtime probes, risk scoring, and HTML/JSON/SARIF reporting.

> **Status:** research/portfolio project. It is not a replacement for a mature
> SAST/DAST platform or a security review. Static reachability is based on
> disassembly and can miss indirect calls, stripped symbols, inlining, tail calls,
> and compiler-specific behavior. A negative runtime probe means only that a
> function was not observed during the configured observation window.

## Requirements

- Linux (recommended; eBPF runtime probing is Linux-specific)
- Python 3.10+
- Clang/LLVM with libFuzzer and AddressSanitizer support
- GNU binutils (`objdump`, `nm`, `ar`)
- Optional: `bpftrace`, `sudo` configured for non-interactive access, and
  suitable kernel capabilities/privileges for runtime probes

## Install

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[test]"
```

Build the included demonstration target:

```bash
make -C targets/example_lib clean all
```

## Quick start

```bash
offensure --help
offensure fuzz --target-dir targets/example_lib --header example_lib.h --fuzz-time 10 --output reports
offensure triage --binary reports/fuzz_libfuzzer --artifacts reports/artifacts --output reports
offensure score --triage-json reports/triage.json --binary reports/fuzz_libfuzzer --policy-file policies/default.yaml --output reports
```

Or run the combined workflow:

```bash
offensure pipeline --target-dir targets/example_lib --header example_lib.h --fuzz-time 10 --output reports --policy-file policies/default.yaml
```

The demonstration target intentionally contains memory-safety bugs. A policy
failure (CLI exit code 2) is therefore an expected security-gate result when
the fuzzer finds and triages a finding; it does not mean report generation
failed. Review generated files under `reports/`.

## Crash replay

Triage replays each artifact with libFuzzer's bounded `-runs=1` mode. It does
not start a new open-ended fuzzing session. The replay timeout is also bounded.
The `crashes.txt` manifest contains one artifact path per line.

## Runtime reachability

Runtime probing is opt-in because it invokes `bpftrace` and requires suitable
Linux privileges:

```bash
sudo -E offensure reach --binary reports/fuzz_libfuzzer --function target_entry --duration 5
```

OffenSure uses non-interactive sudo for probes, so a missing authorization or
permission failure is reported as **unknown**, not as unreachable. The probe
observes for the requested duration and then requests a clean bpftrace shutdown.
Only a completed observation window can produce `reachable: true/false`.
Use `--runtime-probe` with `score` or `pipeline` only on a supported Linux
host. A negative result is observational evidence, not proof of unreachability.

## Development and CI

```bash
python -m pytest -q
```

GitHub Actions runs unit/regression tests, validates the CLI, builds the example
target, performs a bounded fuzz smoke test, and exercises the full pipeline
through report generation. eBPF behavior still requires validation on a
dedicated Linux host with the required kernel support and privileges.

## Current limitations

- The harness generator currently targets the example library's
  `target_entry(const uint8_t *, size_t)` interface.
- The native build helper expects `libexample.a` in the target directory.
- Static call-graph analysis is an approximation based on disassembly; indirect
  calls and optimized/stripped binaries can produce incomplete results.
- Runtime reachability is observational and depends on kernel, permissions,
  symbols, and bpftrace availability. Probe failures remain unknown.
- The bundled vulnerable target is for local testing only; do not deploy it.
