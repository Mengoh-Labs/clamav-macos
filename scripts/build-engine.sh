#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
# Build private, pinned ClamAV dependencies and engine; never install to Homebrew.
set -euo pipefail
script_root="$(cd "$(dirname "$0")/.." && pwd)"
exec /usr/bin/python3 - "$script_root" "$@" <<'PYCODE'
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile

root = Path(sys.argv[1]).resolve()
parser = argparse.ArgumentParser(description="Build pinned ClamAV and private macOS 15 dependencies.")
parser.add_argument("--source", type=Path, default=Path.home()/".Projects/clamav")
parser.add_argument("--prefix", type=Path)
parser.add_argument("--arch", choices=("arm64", "x86_64"), default="arm64")
parser.add_argument("--build-dir", type=Path)
parser.add_argument("--jobs", type=int, default=min(os.cpu_count() or 4, 8))
parser.add_argument("--verify-only", action="store_true")
args = parser.parse_args(sys.argv[2:])
source = args.source.expanduser().resolve()
prefix = (args.prefix or root/"artifacts/engine-deps"/(args.arch+"-macos15")).expanduser().resolve()
build = (args.build_dir or source/("build-macos15" if args.arch == "arm64" else "build-macos15-x86_64")).expanduser().resolve()
manifest_path = root/"packaging/engine-dependencies.json"
manifest = json.loads(manifest_path.read_text())
target = manifest["deploymentTarget"]
if target != "15.0":
    raise SystemExit("The shipping deployment target must remain macOS 15.0.")
if args.jobs < 1:
    raise SystemExit("--jobs must be positive")
for path in (source, prefix, build):
    if any(c.isspace() for c in str(path)):
        raise SystemExit("Build paths containing whitespace are unsupported by OpenSSL make rules.")
if prefix == source or prefix in source.parents or str(prefix).startswith(("/opt/homebrew", "/usr", "/System", "/Library")):
    raise SystemExit("Refusing a shared/system/source prefix; use a private artifacts directory.")

def output(command, **kwargs):
    return subprocess.check_output([str(x) for x in command], text=True, **kwargs).strip()

def run(command, cwd=None):
    print("+", shlex.join([str(x) for x in command]), flush=True)
    subprocess.run([str(x) for x in command], cwd=cwd, env=env, check=True)

def sha(path):
    result = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024*1024), b""):
            result.update(block)
    return result.hexdigest()

def tool(name, preferred=None):
    if preferred and Path(preferred).is_file():
        return str(Path(preferred).resolve())
    result = shutil.which(name)
    if not result:
        raise SystemExit("Missing build tool: "+name)
    return result

cmake = tool("cmake", "/opt/homebrew/opt/cmake/bin/cmake")
ninja = tool("ninja", "/opt/homebrew/opt/ninja/bin/ninja")
host_rust = "aarch64" if os.uname().machine == "arm64" else "x86_64"
rustup_bin = Path.home()/".rustup/toolchains"/("stable-"+host_rust+"-apple-darwin")/"bin"
cargo = tool("cargo", str(rustup_bin/"cargo") if (rustup_bin/"cargo").is_file() else "/opt/homebrew/opt/rust/bin/cargo")
rustc = tool("rustc", str(Path(cargo).parent/"rustc"))
pkgconfig = tool("pkg-config", "/opt/homebrew/opt/pkgconf/bin/pkg-config")
sdk = output(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-path"])
commit = output(["/usr/bin/git", "-C", source, "rev-parse", "HEAD"])
source_tree = output(["/usr/bin/git", "-C", source, "rev-parse", "HEAD^{tree}"])
if source_tree != manifest["engine"]["tree"]:
    raise SystemExit("Engine source tree differs from packaging lock: "+source_tree)
if commit != manifest["engine"]["commit"]:
    print("Using byte-identical local engine tree at commit " + commit, flush=True)
if output(["/usr/bin/git", "-C", source, "status", "--porcelain", "--untracked-files=no"]):
    raise SystemExit("Engine tracked source is dirty; build a reviewed, pinned commit.")
epoch = output(["/usr/bin/git", "-C", source, "show", "-s", "--format=%ct", "HEAD"])
lock_sha = sha(source/"Cargo.lock")
inputs = {
    "schemaVersion": 1, "engineCommit": commit, "cargoLockSHA256": lock_sha,
    "manifestSHA256": sha(manifest_path), "scriptSHA256": sha(root/"scripts/build-engine.sh"),
    "arch": args.arch, "deploymentTarget": target, "prefix": str(prefix),
    "source": str(source), "buildDirectory": str(build), "sdk": sdk,
    "sdkVersion": output(["/usr/bin/xcrun", "--sdk", "macosx", "--show-sdk-version"]),
    "compiler": output(["/usr/bin/clang", "--version"]).splitlines()[0],
    "cmake": output([cmake, "--version"]).splitlines()[0],
    "ninja": output([ninja, "--version"]), "cargo": output([cargo, "--version"]),
    "pkgConfig": output([pkgconfig, "--version"]),
    "rustc": output([rustc, "--version"]),
    "sourceDateEpoch": epoch
}
report_path = prefix/"build-report.json"
previous = json.loads(report_path.read_text()) if report_path.exists() else None
if previous and previous["inputs"] != inputs and not args.verify_only:
    raise SystemExit("Reproducibility inputs changed; choose a fresh --prefix and --build-dir.")

env = dict(os.environ)
for variable in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "LIBRARY_PATH",
                 "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH", "CMAKE_PREFIX_PATH",
                 "CMAKE_LIBRARY_PATH", "CMAKE_INCLUDE_PATH", "RUSTFLAGS", "LDFLAGS", "CPPFLAGS",
                 "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS",
                 "CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS", "CARGO_TARGET_X86_64_APPLE_DARWIN_RUSTFLAGS",
                 "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
    env.pop(variable, None)
env.update({
    "PATH": str(prefix/"tools")+":"+str(Path(cargo).parent)+":/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
    "RUSTC": rustc,
    "CC": "/usr/bin/clang", "CXX": "/usr/bin/clang++",
    "SDKROOT": sdk, "MACOSX_DEPLOYMENT_TARGET": target,
    "SOURCE_DATE_EPOCH": epoch, "ZERO_AR_DATE": "1",
    "PKG_CONFIG_PATH": str(prefix/"lib/pkgconfig"),
    "PKG_CONFIG_LIBDIR": str(prefix/"lib/pkgconfig"),
    "OPENSSL_DIR": str(prefix), "OPENSSL_LIB_DIR": str(prefix/"lib"),
    "OPENSSL_INCLUDE_DIR": str(prefix/"include"),
    "OPENSSL_NO_VENDOR": "1",
    "CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER": "/usr/bin/clang",
    "CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER": "/usr/bin/clang",
    "RUSTFLAGS": "-C link-arg=-mmacosx-version-min="+target,
})
flags = "-O2 -arch "+args.arch+" -isysroot "+sdk+" -mmacosx-version-min="+target
env["CFLAGS"] = env["CXXFLAGS"] = flags
env["LDFLAGS"] = "-arch "+args.arch+" -isysroot "+sdk+" -mmacosx-version-min="+target
base = [
    "-G", "Ninja", "-DCMAKE_MAKE_PROGRAM="+ninja, "-DCMAKE_BUILD_TYPE=Release",
    "-DCMAKE_C_COMPILER=/usr/bin/clang", "-DCMAKE_CXX_COMPILER=/usr/bin/clang++",
    "-DCMAKE_OSX_ARCHITECTURES="+args.arch, "-DCMAKE_OSX_SYSROOT="+sdk,
    "-DCMAKE_OSX_DEPLOYMENT_TARGET="+target, "-DCMAKE_INSTALL_PREFIX="+str(prefix),
    "-DCMAKE_PREFIX_PATH="+str(prefix), "-DPKG_CONFIG_EXECUTABLE="+pkgconfig,
    "-DCMAKE_IGNORE_PREFIX_PATH=/opt/homebrew;/usr/local",
    "-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF", "-DCMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY=OFF"
]

def configure_cmake(src, directory, options):
    run([cmake, "-S", src, "-B", directory]+base+options)
    run([cmake, "--build", directory, "--parallel", str(args.jobs)])
    run([cmake, "--install", directory])

def dependency_sources():
    cache = prefix/"archives"
    cache.mkdir(parents=True, exist_ok=True)
    work = prefix/"work"
    work.mkdir(exist_ok=True)
    result = {}
    for dependency in manifest["dependencies"]:
        archive = cache/Path(dependency["url"]).name
        if not archive.exists():
            pending = archive.with_name(archive.name+".part")
            run(["/usr/bin/curl", "--fail", "--location", "--proto", "=https",
                 "--tlsv1.2", "--retry", "3", "--output", pending, dependency["url"]])
            if sha(pending) != dependency["sha256"]:
                raise SystemExit("SHA256 mismatch; archive was not extracted: "+str(pending))
            pending.replace(archive)
        if sha(archive) != dependency["sha256"]:
            raise SystemExit("SHA256 mismatch in cached archive: "+str(archive))
        directory = work/(dependency["name"]+"-"+dependency["version"])
        if not directory.exists():
            # Only authenticated-by-lock archives reach tar. Reject unsafe paths.
            with tarfile.open(archive) as tf:
                names = tf.getnames()
                top = names[0].split("/")[0]
                for member in tf.getmembers():
                    components = Path(member.name).parts
                    if member.name.startswith("/") or ".." in components or components[0] != top:
                        raise SystemExit("Unsafe archive member: "+member.name)
                    if member.islnk() or member.issym():
                        destination = Path(member.name).parent/str(member.linkname)
                        if member.linkname.startswith("/") or ".." in destination.parts:
                            raise SystemExit("Unsafe archive link: "+member.name)
                tf.extractall(work)
            extracted = work/top
            if extracted != directory:
                extracted.rename(directory)
        result[dependency["name"]] = directory
        licenses = prefix/"share/licenses"/dependency["name"]
        licenses.mkdir(parents=True, exist_ok=True)
        copied = 0
        for name in dependency["licenseFiles"]:
            candidate = directory/name
            if candidate.is_file():
                shutil.copy2(candidate, licenses/name)
                copied += 1
        if not copied:
            raise SystemExit("Missing source license for "+dependency["name"])
        (licenses/"source.json").write_text(json.dumps(dependency, indent=2)+"\n")
    return result

def is_macho(path):
    try:
        with path.open("rb") as stream:
            return stream.read(4) in (
                bytes.fromhex("feedface"), bytes.fromhex("cefaedfe"),
                bytes.fromhex("feedfacf"), bytes.fromhex("cffaedfe"),
                bytes.fromhex("cafebabe"), bytes.fromhex("bebafeca"),
                bytes.fromhex("cafebabf"), bytes.fromhex("bfbafeca"))
    except (OSError, IsADirectoryError):
        return False

def within(path, parent):
    return path == parent or parent in path.parents

def version(value):
    return tuple(int(x) for x in value.split("."))+(0,)*(3-len(value.split(".")))

def audit():
    seeds = set()
    for relative in ("bin", "lib", "engine/bin", "engine/sbin", "engine/lib"):
        directory = prefix/relative
        if directory.exists():
            seeds.update(path.resolve() for path in directory.rglob("*") if path.is_file() and is_macho(path))
    if not seeds or not (prefix/"engine/bin/clamscan").is_file():
        raise SystemExit("No installed engine found for audit")
    pending = list(seeds)
    checked = {}
    while pending:
        path = pending.pop().resolve()
        if str(path) in checked:
            continue
        if not within(path, prefix):
            raise SystemExit("Non-Apple dependency escaped private prefix: "+str(path))
        architectures = output(["/usr/bin/lipo", "-archs", path]).split()
        if architectures != [args.arch]:
            raise SystemExit("Unexpected architecture "+str(architectures)+" in "+str(path))
        build_commands = output(["/usr/bin/xcrun", "vtool", "-show-build", path])
        minimums = re.findall(r"\bminos\s+(\d+(?:\.\d+){1,2})", build_commands)
        if not minimums or any(version(v) > version(target) for v in minimums):
            raise SystemExit("Deployment-target violation in "+str(path)+": "+build_commands)
        load_commands = output(["/usr/bin/otool", "-l", path])
        rpaths = re.findall(r"cmd LC_RPATH\s+cmdsize \d+\s+path (.*?) \(offset", load_commands)
        dependencies = []
        # The first load-library entry may be this dylib's own install ID.
        for line in output(["/usr/bin/otool", "-L", path]).splitlines()[1:]:
            dependency = line.strip().split(" (", 1)[0]
            if dependency.startswith(("/usr/lib/", "/System/Library/")):
                continue
            candidates = []
            if dependency.startswith("@loader_path/"):
                candidates.append(path.parent/dependency[len("@loader_path/"):])
            elif dependency.startswith("@executable_path/"):
                candidates.append(prefix/"engine/bin"/dependency[len("@executable_path/"):])
            elif dependency.startswith("@rpath/"):
                name = dependency[len("@rpath/"):]
                for rpath in rpaths:
                    expanded = rpath.replace("@loader_path", str(path.parent)).replace("@executable_path", str(prefix/"engine/bin"))
                    candidates.append(Path(expanded)/name)
                candidates += [prefix/"engine/lib"/name, prefix/"lib"/name]
            elif dependency.startswith("/"):
                candidates.append(Path(dependency))
            else:
                raise SystemExit("Unresolved dependency "+dependency+" in "+str(path))
            resolved = next((p.resolve() for p in candidates if p.is_file()), None)
            if resolved is None or not within(resolved, prefix):
                raise SystemExit("Unresolved/nonprivate dependency "+dependency+" in "+str(path))
            if resolved != path:
                pending.append(resolved)
                dependencies.append(str(resolved))
        checked[str(path)] = {"sha256": sha(path), "minimumOS": minimums,
                              "architectures": architectures, "dependencies": dependencies}
    return dict(sorted(checked.items()))

if not args.verify_only:
    prefix.mkdir(parents=True, exist_ok=True)
    (prefix/"tools").mkdir(exist_ok=True)
    # The upstream FindRust helper sets its own CARGO_ARGS, so enforce --locked
    # at the executable boundary without modifying engine C/CMake/source.
    wrapper = prefix/"tools/cargo"
    wrapper.write_text("#!/bin/sh\ncase \"$1\" in build|test|check|fetch) exec "+
                       shlex.quote(cargo)+" \"$@\" --locked ;; *) exec "+
                       shlex.quote(cargo)+" \"$@\" ;; esac\n")
    wrapper.chmod(0o755)
    sources = dependency_sources()
    openssl = sources["openssl"]
    run(["/usr/bin/perl", openssl/"Configure",
         "darwin64-arm64-cc" if args.arch == "arm64" else "darwin64-x86_64-cc",
         "shared", "no-tests", "--prefix="+str(prefix), "--libdir=lib",
         "--openssldir=/private/etc/ssl"], cwd=openssl)
    run(["/usr/bin/make", "-j"+str(args.jobs)], cwd=openssl)
    run(["/usr/bin/make", "install_sw"], cwd=openssl)
    configure_cmake(sources["pcre2"], prefix/"work/pcre2-build", [
        "-DBUILD_SHARED_LIBS=ON", "-DPCRE2_BUILD_PCRE2_8=ON",
        "-DPCRE2_BUILD_PCRE2_16=OFF", "-DPCRE2_BUILD_PCRE2_32=OFF",
        "-DPCRE2_BUILD_PCRE2GREP=OFF", "-DPCRE2_BUILD_TESTS=OFF", "-DPCRE2_SUPPORT_JIT=ON"])
    configure_cmake(sources["json-c"], prefix/"work/json-c-build", [
        "-DBUILD_SHARED_LIBS=ON", "-DBUILD_STATIC_LIBS=OFF", "-DBUILD_TESTING=OFF"])
    engine_prefix = prefix/"engine"
    engine_options = [
        "-DCMAKE_INSTALL_PREFIX="+str(engine_prefix), "-DENABLE_TESTS=OFF",
        "-DENABLE_MILTER=OFF", "-DENABLE_MAN_PAGES=OFF", "-DENABLE_SYSTEMD=OFF",
        "-DENABLE_EXAMPLES=OFF", "-DENABLE_JSON_SHARED=ON",
        "-Dcargo_EXECUTABLE="+str(wrapper), "-Drustc_EXECUTABLE="+rustc,
        "-Drustdoc_EXECUTABLE="+str(Path(cargo).parent/"rustdoc"), "-DOPENSSL_ROOT_DIR="+str(prefix),
        "-DOPENSSL_INCLUDE_DIR="+str(prefix/"include"),
        "-DOPENSSL_CRYPTO_LIBRARY="+str(prefix/"lib/libcrypto.dylib"),
        "-DOPENSSL_SSL_LIBRARY="+str(prefix/"lib/libssl.dylib"),
        "-DPCRE2_INCLUDE_DIR="+str(prefix/"include"),
        "-DPCRE2_LIBRARY="+str(prefix/"lib/libpcre2-8.dylib"),
        "-DJSONC_INCLUDE_DIR="+str(prefix/"include/json-c"),
        "-DJSONC_LIBRARY="+str(prefix/"lib/libjson-c.dylib"),
        "-DLIBXML2_INCLUDE_DIR="+sdk+"/usr/include/libxml2",
        "-DLIBXML2_LIBRARY="+sdk+"/usr/lib/libxml2.tbd",
        "-DZLIB_INCLUDE_DIR="+sdk+"/usr/include",
        "-DZLIB_LIBRARY="+sdk+"/usr/lib/libz.tbd",
        "-DBZIP2_INCLUDE_DIR="+sdk+"/usr/include",
        "-UBZIP2_LIBRARIES",
        "-DBZIP2_LIBRARY_RELEASE="+sdk+"/usr/lib/libbz2.tbd",
        "-DCURL_INCLUDE_DIR="+sdk+"/usr/include",
        "-DCURL_LIBRARY="+sdk+"/usr/lib/libcurl.tbd",
        "-DIconv_INCLUDE_DIR="+sdk+"/usr/include",
        "-DIconv_LIBRARY="+sdk+"/usr/lib/libiconv.tbd",
        "-DNCURSES_INCLUDE_DIR="+sdk+"/usr/include",
        "-DCURSES_LIBRARY="+sdk+"/usr/lib/libncurses.tbd",
        "-DCMAKE_INSTALL_RPATH="+str(engine_prefix/"lib")+";"+str(prefix/"lib"),
    ]
    configure_cmake(source, build, engine_options)
    if sha(source/"Cargo.lock") != lock_sha:
        raise SystemExit("Cargo.lock changed during build; refusing unpinned dependency graph")
    (prefix/"share/licenses/clamav").mkdir(parents=True, exist_ok=True)
    shutil.copy2(source/"COPYING.txt", prefix/"share/licenses/clamav/COPYING.txt")
    shutil.copytree(source/"COPYING", prefix/"share/licenses/clamav/third-party", dirs_exist_ok=True)
    shutil.copy2(manifest_path, prefix/"engine-dependencies.json")
artifacts = audit()
if previous and not args.verify_only:
    old = {p: data["sha256"] for p,data in previous["artifacts"].items()}
    new = {p: data["sha256"] for p,data in artifacts.items()}
    if old != new:
        raise SystemExit("Reproducibility mismatch: identical recorded inputs produced different Mach-O bytes")
report = {"inputs": inputs, "artifacts": artifacts, "engineBuild": str(build),
          "engineInstall": str(prefix/"engine"), "audit": "all private Mach-O dependency closure <= macOS 15.0"}
if not args.verify_only:
    report_path.write_text(json.dumps(report, indent=2)+"\n")
else:
    print(json.dumps(report, indent=2))
print("Verified "+str(len(artifacts))+" private Mach-O files; engine: "+str(prefix/"engine"), flush=True)
PYCODE
