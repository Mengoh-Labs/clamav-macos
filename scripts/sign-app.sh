#!/usr/bin/env bash
set -euo pipefail
output="${1:?Pass the app bundle path}"
identity="${SIGN_IDENTITY:--}"
if [ -d "$output/Contents/Frameworks" ]; then
    while IFS= read -r -d '' library; do codesign --force --options runtime --sign "$identity" "$library"; done < <(find "$output/Contents/Frameworks" -type f -name '*.dylib' -print0)
fi
for binary in clamd freshclam sigtool clamscan; do
    if [ -f "$output/Contents/Helpers/$binary" ]; then codesign --force --options runtime --identifier "com.mengohlabs.clamav.engine.$binary" --sign "$identity" "$output/Contents/Helpers/$binary"; fi
done
codesign --force --options runtime --identifier com.mengohlabs.clamav.cli --sign "$identity" "$output/Contents/Helpers/clamav-mac"
codesign --force --options runtime --identifier com.mengohlabs.clamav.service --sign "$identity" "$output/Contents/Helpers/clamav-service"
codesign --force --options runtime --sign "$identity" "$output"
codesign --verify --deep --strict "$output"
