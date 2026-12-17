#!/usr/bin/env bash
# Downloads the pinned secret scanners for docs/M26-own-state.md §4 into $1 and checks them
# against the checksum files their projects publish. Prints SNARE_GITLEAKS and SNARE_TRUFFLEHOG
# lines for $GITHUB_ENV.
set -euo pipefail
dir=$1
mkdir -p "$dir"
cd "$dir"
GL=8.30.1
TH=3.100.1
case "$(uname -s)" in
  Linux) glos=linux_x64; thos=linux_amd64; ext= ;;
  Darwin) glos=darwin_arm64; thos=darwin_arm64; ext= ;;
  MINGW*|MSYS*) glos=windows_x64; thos=windows_amd64; ext=.exe ;;
  *) echo "unsupported OS" >&2; exit 1 ;;
esac
gl=gitleaks_${GL}_${glos}.$([ -n "$ext" ] && echo zip || echo tar.gz)
th=trufflehog_${TH}_${thos}.tar.gz
get() { curl -fsSL -o "$2" "$1"; }
get "https://github.com/gitleaks/gitleaks/releases/download/v${GL}/${gl}" "$gl"
get "https://github.com/gitleaks/gitleaks/releases/download/v${GL}/gitleaks_${GL}_checksums.txt" gl.sums
get "https://github.com/trufflesecurity/trufflehog/releases/download/v${TH}/${th}" "$th"
get "https://github.com/trufflesecurity/trufflehog/releases/download/v${TH}/trufflehog_${TH}_checksums.txt" th.sums
sum() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }
check() {
  want=$(grep " \*\?$1\$" "$2" | cut -d' ' -f1)
  got=$(sum "$1")
  [ -n "$want" ] && [ "$want" = "$got" ] || { echo "checksum mismatch for $1" >&2; exit 1; }
}
check "$gl" gl.sums
check "$th" th.sums
mkdir -p gl th
if [ -n "$ext" ]; then python -m zipfile -e "$gl" gl; else tar -xzf "$gl" -C gl; fi  # no unzip on Windows runners
tar -xzf "$th" -C th
echo "SNARE_GITLEAKS=$PWD/gl/gitleaks$ext"
echo "SNARE_TRUFFLEHOG=$PWD/th/trufflehog$ext"
