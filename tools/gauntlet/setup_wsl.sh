#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
CANDIDATES=(
  arc jlha-utils lhasa ncompress sharutils
  mscompress nulib2 macutils bzip2 p7zip-full
  zip xz-utils zstd lz4 cpio lzip lzop
)
PKGS=()
for p in "${CANDIDATES[@]}"; do
  cand=$(apt-cache policy "$p" 2>/dev/null | awk '/Candidate:/ {print $2}')
  if [ -n "${cand:-}" ] && [ "$cand" != "(none)" ]; then
    PKGS+=("$p")
  fi
done
echo "Installing: ${PKGS[*]}"
if [ ${#PKGS[@]} -gt 0 ]; then
  apt-get install -y -qq "${PKGS[@]}"
fi
echo "=== INSTALLED TOOLS ==="
for c in arc lha jlha compress uuencode msexpand mscompress nulib2 binhex macunpack bzip2 7z zip xz zstd lz4 cpio ar lzip lzop; do
  if p=$(command -v "$c" 2>/dev/null); then
    echo "$c => $p"
  fi
done
