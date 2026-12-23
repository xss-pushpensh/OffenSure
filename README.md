# OffenSure

OffenSure is an experimental C/C++ product-security workflow that combines
libFuzzer-based fuzzing, sanitizer crash triage, static call-graph reachability,
optional Linux eBPF runtime probes, risk scoring, and HTML/JSON/SARIF reporting.

> **Status:** research/portfolio project. It is not a replacement for a mature
> SAST/DAST platform or a security review. Static reachability is based on
> disassembly and can miss indirect calls, stripped symbols, inlining, and
> compiler-specific behavior. A negative runtime probe means only that a
> function was not observed during the probe window.

## Requirements

- Kali Linux / Debian-based Linux (the automated installer uses `apt-get`)
- Python 3.10+
- Clang/LLVM with libFuzzer and AddressSanitizer support
- GNU binutils (`objdump`, `nm`, `ar`)
- Optional: `bpftrace` and suitable privileges for runtime probes

## Install on Kali Linux

Clone the repository, enter it, and run the installer:

```bash
git clone https://github.com/xss-pushpensh/OffenSure.git
cd OffenSure
chmod +x install.sh
./install.sh
```

The installer installs the required Kali/Debian system packages, creates
`.venv`, installs Python dependencies from `requirements.txt`, and installs
OffenSure in editable mode. It uses `sudo` when run as a normal user.

Activate the environment in each new terminal:

```bash
source .venv/bin/activate
```

To install only the Python dependencies manually (after system prerequisites
are already installed):

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -e .
```

## Quick start

Build the included demonstration target:

```bash
make -C targets/example_lib clean all
```

Check the CLI and run the combined workflow:

```bash
offensure --help
offensure pipeline --target-dir targets/example_lib --header example_lib.h --fuzz-time 10 --output reports --policy-file policies/default.yaml
```

The demonstration target intentionally contains memory-safety bugs. A policy
failure (CLI exit code 2) is therefore an expected security-gate result when
the fuzzer finds and triages a finding; it does not mean report generation
failed. Review generated files under `reports/`.

## Individual workflow commands

```bash
offensure fuzz --target-dir targets/example_lib --header example_lib.h --fuzz-time 10 --output reports
offensure triage --binary reports/fuzz_libfuzzer --artifacts reports/artifacts --output reports
offensure score --triage-json reports/triage.json --binary reports/fuzz_libfuzzer --policy-file policies/default.yaml --output reports
```

## Crash replay

Triage replays each artifact with libFuzzer's bounded `-runs=1` mode. It does
not start a new open-ended fuzzing session. The replay timeout is also bounded.

## Runtime reachability

Runtime probing is opt-in because it invokes `bpftrace` and may require
privileged access:

```bash
sudo -E offensure reach --binary reports/fuzz_libfuzzer --function target_entry --duration 5
```

Use `--runtime-probe` with `score` or `pipeline` only on a supported Linux
host. If probe setup fails, OffenSure records runtime reachability as unknown;
it must not interpret probe failure as proof that code is unreachable.

## Development and CI

```bash
python -m pytest -q
```

GitHub Actions runs unit tests, validates the CLI, builds the example target,
and performs a short bounded fuzz smoke test. eBPF behavior is not exercised
on standard hosted runners.

## Current limitations

- The harness generator currently targets the example library's
  `target_entry(const uint8_t *, size_t)` interface.
- The native build helper expects `libexample.a` in the target directory.
- Static call-graph analysis is an approximation, not whole-program proof.
- Runtime reachability is observational and depends on kernel, permissions,
  symbols, and bpftrace availability.
- The bundled vulnerable target is for local testing only; do not deploy it.
