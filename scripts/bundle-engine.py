#!/usr/bin/env python3
"""Copy and relocate an audited ClamAV runtime into a native app bundle."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def version(value):
    return tuple(int(part) for part in (value.split(".") + ["0", "0"])[:3])


def dependencies(path):
    output = run("/usr/bin/otool", "-L", str(path))
    values = []
    for line in output.splitlines()[1:]:
        match = re.match(r"\s+(.+?) \(compatibility version", line)
        if match:
            values.append(match.group(1))
    ids = run("/usr/bin/otool", "-D", str(path)).splitlines()[1:]
    return [value for value in values if value not in ids]


def rpaths(path):
    lines = run("/usr/bin/otool", "-l", str(path)).splitlines()
    values = []
    for index, line in enumerate(lines):
        if line.strip() == "cmd LC_RPATH":
            for candidate in lines[index + 1:index + 5]:
                match = re.match(r"\s+path (.+?) \(offset \d+\)", candidate)
                if match:
                    values.append(match.group(1))
                    break
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine-prefix", required=True, type=Path)
    parser.add_argument("--dependency-prefix", required=True, type=Path)
    parser.add_argument("--engine-source", required=True, type=Path)
    parser.add_argument("--app", required=True, type=Path)
    parser.add_argument("--minimum-os", default="15.0")
    options = parser.parse_args()
    prefix, dependencies_root, source = [path.resolve(strict=True) for path in (options.engine_prefix, options.dependency_prefix, options.engine_source)]
    app = options.app.resolve(strict=True)
    native_architectures = set(run("/usr/bin/lipo", "-archs", str(app / "Contents/MacOS/ClamAVMac")).split())
    if not native_architectures:
        raise SystemExit("Native app has no supported architecture")
    helpers, frameworks, notices = [app / "Contents" / part for part in ("Helpers", "Frameworks", "Resources/EngineLicenses")]
    for directory in (helpers, frameworks, notices):
        directory.mkdir(parents=True, exist_ok=True)
    library_index = {}
    for root in (prefix, dependencies_root):
        for path in root.rglob("*.dylib"):
            library_index.setdefault(path.name, []).append(path.resolve())
    queue = []
    for name in ("clamd", "freshclam", "sigtool", "clamscan"):
        candidates = [prefix / directory / name for directory in ("bin", "sbin")]
        original = next((path for path in candidates if path.is_file()), None)
        if original is None:
            raise SystemExit("Missing engine executable: " + name)
        queue.append((original.resolve(), helpers / name))
    # UnRAR is dlopened, so it does not appear in otool's dependency closure.
    for name, paths in library_index.items():
        if name.startswith("libclamunrar"):
            if len({sha(candidate) for candidate in paths}) != 1:
                raise SystemExit("Ambiguous optional UnRAR dependency: " + name)
            queue.append((paths[0], frameworks / name))
    processed = {}
    manifest = []
    while queue:
        original, destination = queue.pop(0)
        digest = sha(original)
        if destination in processed:
            if processed[destination] != digest:
                raise SystemExit("Conflicting dependency basename: " + destination.name)
            continue
        processed[destination] = digest
        build_info = run("/usr/bin/xcrun", "vtool", "-show-build", str(original))
        minimums = re.findall(r"\bminos\s+([0-9.]+)", build_info)
        platforms = set(re.findall(r"\bplatform\s+(\S+)", build_info))
        architectures = set(run("/usr/bin/lipo", "-archs", str(original)).split())
        if platforms != {"MACOS"} or not native_architectures.issubset(architectures):
            raise SystemExit("Runtime platform/architecture does not cover the native app: " + original.name)
        if not minimums or any(version(value) > version(options.minimum_os) for value in minimums):
            raise SystemExit("Unsupported deployment target for " + original.name + ": " + repr(minimums))
        links = dependencies(original)
        shutil.copy2(original, destination)
        destination.chmod(0o755)
        changes = []
        # Every non-system load command is relocated below. Build-directory
        # rpaths must not survive into a signed, redistributed runtime.
        for search_path in dict.fromkeys(rpaths(original)):
            if search_path.startswith("/") and not search_path.startswith(("/usr/lib/", "/System/Library/")):
                changes.extend(("-delete_rpath", search_path))
        for link in links:
            if link.startswith(("/usr/lib/", "/System/Library/")):
                continue
            if link.startswith("/"):
                dependency = Path(link).resolve(strict=True)
            else:
                basename = Path(link).name
                candidates = library_index.get(basename, [])
                if not candidates:
                    raise SystemExit("Cannot resolve runtime dependency: " + link)
                hashes = {sha(candidate) for candidate in candidates}
                if len(hashes) != 1:
                    raise SystemExit("Ambiguous runtime dependency: " + basename)
                dependency = candidates[0]
            target = frameworks / dependency.name
            # Keep the loader-visible filename even when the original was a symlink.
            if Path(link).name != dependency.name:
                target = frameworks / Path(link).name
            queue.append((dependency, target))
            relative = "@loader_path/" + ("../Frameworks/" if destination.parent == helpers else "") + target.name
            changes.extend(("-change", link, relative))
        if destination.parent == frameworks:
            changes.extend(("-id", "@rpath/" + destination.name))
        if changes:
            subprocess.run(["/usr/bin/install_name_tool", *changes, str(destination)], check=True)
        manifest.append({"path": str(destination.relative_to(app)), "source_sha256": digest, "minimum_os": minimums,
                         "architectures": sorted(architectures)})
    for destination in processed:
        for search_path in rpaths(destination):
            if search_path.startswith("/") and not search_path.startswith(("/usr/lib/", "/System/Library/")):
                raise SystemExit("Nonrelocatable runtime search path remains: " + search_path)
        for link in dependencies(destination):
            if not link.startswith(("/usr/lib/", "/System/Library/", "@loader_path/")):
                raise SystemExit("Nonrelocatable dependency remains: " + link)
    certificate_source = prefix / "etc/certs/clamav.crt"
    if certificate_source.is_symlink() or not certificate_source.is_file():
        raise SystemExit("Missing regular ClamAV definition certificate")
    certificates = app / "Contents/Resources/EngineCertificates"
    certificates.mkdir(parents=True, exist_ok=True)
    certificates.chmod(0o755)
    shutil.copy2(certificate_source, certificates / "clamav.crt")
    (certificates / "clamav.crt").chmod(0o644)
    shutil.copytree(source / "COPYING", notices / "ClamAV", dirs_exist_ok=True)
    shutil.copy2(source / "COPYING.txt", notices / "ClamAV-GPL-2.0.txt")
    shutil.copy2(source / "README.md", notices / "ClamAV-README.md")
    for path in dependencies_root.rglob("*"):
        if path.is_file() and path.name.lower() in ("license", "license.txt", "licence", "copying", "copying.txt"):
            relative = path.relative_to(dependencies_root)
            if len(relative.parts) < 6:
                target = notices / "Dependencies" / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)
    (app / "Contents/Resources/engine-runtime.json").write_text(json.dumps({"schema_version": 1, "minimum_os": options.minimum_os, "files": manifest}, indent=2) + "\n")
    print("Bundled and audited", len(processed), "Mach-O runtime files; sign the bundle after relocation.")


if __name__ == "__main__":
    main()
