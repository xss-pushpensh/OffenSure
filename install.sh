#!/usr/bin/env bash
set -euo pipefail

# Install OffenSure's native build and fuzzing prerequisites on Kali/Debian.
if ! command -v apt-get >/dev/null 2>&1; then
  echo "Error: this installer currently supports Kali/Debian systems with apt-get." >&2
  exit 1
fi

if [[ "${EUID}" -ne 0 ]]; then
  SUDO="sudo"
else
  SUDO=""
fi

echo "[1/4] Installing system prerequisites..."
$SUDO apt-get update
$SUDO apt-get install -y \
  git \
  python3 \
  python3-pip \
  python3-venv \
  clang \
  llvm \
  lld \
  binutils \
  make \
  build-essential

PROJECT_DIR="$(cd -- "$(dirname -- -- "$0")" && pwd)"
cd "$PROJECT_DIR"

echo "[2/4] Creating Python virtual environment..."
if [[ ! -d .venv ]]; then
  python3 -m venv .venv
fi

echo "[3/4] Installing Python dependencies..."
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

echo "[4/4] Installing OffenSure..."
.venv/bin/python -m pip install -e .

echo
echo "OffenSure installation completed."
echo "Activate the environment with: source .venv/bin/activate"
echo "Verify the CLI with: .venv/bin/offensure --help"
echo "Build the demo target with: make -C targets/example_lib clean all"
