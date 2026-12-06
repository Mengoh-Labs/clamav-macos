#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
configuration="${CONFIGURATION:-release}"
swift build -c "$configuration"
output="$PWD/artifacts/Bivalva.app"
rm -rf -- "$output"
mkdir -p "$output/Contents/MacOS" "$output/Contents/Helpers" "$output/Contents/Resources"
cp ".build/$configuration/ClamAVMac" "$output/Contents/MacOS/ClamAVMac"
cp ".build/$configuration/clamav-mac" "$output/Contents/Helpers/clamav-mac"
cp ".build/$configuration/clamav-service" "$output/Contents/Helpers/clamav-service"
iconset="$(mktemp -d)/Bivalva.iconset"
mkdir -p "$iconset"
for size in 16 32 128 256 512; do
    for scale in 1 2; do
        pixels=$((size * scale))
        suffix=""
        if [ "$scale" = 2 ]; then suffix="@2x"; fi
        sips -z "$pixels" "$pixels" Sources/ClamAVMac/Resources/Bivalva.png --out "$iconset/icon_${size}x${size}${suffix}.png" >/dev/null
    done
done
iconutil -c icns "$iconset" -o "$output/Contents/Resources/Bivalva.icns"
rm -rf -- "${iconset%/*}"
cp packaging/Info.plist "$output/Contents/Info.plist"
ditto ".build/$configuration/ClamAVMacOS_ClamAVMac.bundle" "$output/Contents/Resources/ClamAVMacOS_ClamAVMac.bundle"
cp LICENSE "$output/Contents/Resources/LICENSE"
cp THIRD-PARTY-NOTICES.md "$output/Contents/Resources/THIRD-PARTY-NOTICES.md"
python3 - "$PWD" "$output" <<'BUILDINFO'
import hashlib, pathlib, plistlib, subprocess, sys
root, app = map(pathlib.Path, sys.argv[1:])
files = [root / "Package.swift", root / "packaging/Info.plist"] + sorted(p for p in (root / "Sources").rglob("*") if p.is_file())
digest = hashlib.sha256()
for path in files:
    digest.update(str(path.relative_to(root)).encode() + b"\0")
    digest.update(path.read_bytes())
    digest.update(b"\0")
revision = subprocess.check_output(["git", "rev-parse", "--short=8", "HEAD"], cwd=root, text=True).strip()
if subprocess.check_output(["git", "status", "--porcelain"], cwd=root): revision += "-dirty"
path = app / "Contents/Info.plist"
info = plistlib.loads(path.read_bytes())
info["MLSourceRevision"] = revision
info["MLBuildFingerprint"] = digest.hexdigest()[:12]
path.write_bytes(plistlib.dumps(info))
BUILDINFO
if [ -n "${ENGINE_PREFIX:-}" ]; then
    python3 scripts/bundle-engine.py --engine-prefix "$ENGINE_PREFIX" --dependency-prefix "${ENGINE_DEPENDENCY_PREFIX:?Set ENGINE_DEPENDENCY_PREFIX}" --engine-source "${ENGINE_SOURCE:?Set ENGINE_SOURCE}" --app "$output"
fi
scripts/sign-app.sh "$output"
printf 'Built %s\n' "$output"
if [ -z "${ENGINE_PREFIX:-}" ]; then printf 'Development build: engine is not bundled; a local development engine is required.\n'; fi
