# Building the bundled engine for macOS 15

Run on the NAS-backed MacPro checkout:

    cd ~/.Projects/clamav-macos
    scripts/build-engine.sh --source ~/.Projects/clamav --arch arm64

The default private prefix is artifacts/engine-deps/arm64-macos15, the engine
build directory is the source checkout's build-macos15, and installed engine
files are under the private prefix's engine directory. No Homebrew package or
system installation is replaced. Homebrew CMake, Ninja, pkg-config and Rust
are build tools only; their deployment targets do not become runtime
dependencies.

Options:

- --source PATH: clean, reviewed ClamAV checkout with the manifest's exact source tree.
- --prefix PATH: private dependency/install prefix; never use a shared prefix.
- --arch arm64|x86_64: one architecture per build.
- --build-dir PATH: separate engine build directory for CI or another prefix.
- --jobs N: build parallelism.
- --verify-only: read-only architecture, minimum-OS and runtime-closure audit.

## Pinned inputs and provenance

packaging/engine-dependencies.json pins public source archive URLs, SHA-256
digests and licenses for OpenSSL 3.5.10, PCRE2 10.49 and json-c 0.19. The
metadata came from these official Homebrew formula APIs on 2026-12-05:

- https://formulae.brew.sh/api/formula/openssl@3.json
- https://formulae.brew.sh/api/formula/pcre2.json
- https://formulae.brew.sh/api/formula/json-c.json

The script checks each cached or downloaded archive before extraction or
executing its build tools. A corrupt cache is an error, not an implicit
redownload/fallback. Verified archives remain in prefix/archives; source and
build directories remain in prefix/work. Source licenses and provenance
records are copied into prefix/share/licenses, including the engine's GPLv2
and third-party notices. Include those notices and a corresponding-source
offer/access mechanism with distributions. Preserve these archives or their
verified download references in the source-release record.

The public engine commit, exact Git source tree and Cargo.lock are pinned. A local GitButler commit with different metadata is accepted only when its complete tree hash is identical; its actual commit is recorded in the build report. A cargo executable wrapper adds
--locked without editing engine sources. SOURCE_DATE_EPOCH comes from that
engine commit; ZERO_AR_DATE and fixed deployment flags are set. The report
records the source commit, lockfile, script/manifest hashes, SDK, compiler,
CMake, Ninja and Cargo versions, prefix, architecture and final Mach-O hashes.
A successful prefix cannot silently be reused with different recorded inputs.
An identical-input rebuild must produce identical recorded Mach-O bytes or
the script fails. This is an enforced check for the recorded local environment,
not a claim of byte-identical results across different SDKs, compilers or paths.
Use a new --prefix and --build-dir when intentionally changing inputs.

## Deployment target and dependency isolation

Both MACOSX_DEPLOYMENT_TARGET and CMAKE_OSX_DEPLOYMENT_TARGET are 15.0. The
script sets architecture/sysroot/minimum-version flags for C/C++, OpenSSL and
Rust linking. OpenSSL, PCRE2 and json-c are compiled from verified sources into
the private prefix. Explicit CMake library/include paths and private-only
PKG_CONFIG_PATH/PKG_CONFIG_LIBDIR prevent accidental linkage against newer
Homebrew runtime libraries. Apple's SDK provides zlib, bzip2, libxml2, curl,
iconv, ncurses and system frameworks; ClamAV retains its bundled mspack.

The shipping build disables tests to avoid linking a test-only Homebrew Check
library built for macOS 27. Tests belong in a separately configured build.
The earlier native-development CTest result does not replace validation of
this deployment-target build.

After installation, every Mach-O under the private runtime/lib directories is
checked with lipo, vtool and otool. Every non-Apple transitive runtime dependency
must resolve inside the private prefix, contain exactly the requested
architecture, and advertise minimum macOS <=15.0. Missing, unresolved,
out-of-prefix or higher-minimum dependencies fail the build. The report is
prefix/build-report.json. The app bundler must rewrite install names/rpaths,
copy the audited closure, preserve notices and repeat the audit after signing
and relocation.

A minimum-OS load command does not prove API/runtime compatibility. Run the
installed scanner and updater on a real macOS 15 runner before distribution.
Validate definition trust/update failure, clean/malicious controls, FAT64
recursion, cancellation and scan-limit/error reporting there. The artifact is
an engine build, not a signed/notarized installer or Endpoint Security client.

## Verified ARM64 result (2026-12-05)

Two builds with identical recorded inputs succeeded. All 24 audited private
Mach-O files retained identical SHA-256 values across the rebuild; every file
contains arm64 and declares minOS 15.0. The recursive closure contains no
Homebrew runtime libraries. The read-only --verify-only audit also passed.

The installed engine passed all 15 current universal-Mach-O regression methods,
including actual nested-hash detection through the installed scanner.
clamscan --version and freshclam --config-file /dev/null --version ran on the
build host. Shell syntax and ShellCheck passed. Negative controls confirmed
failure before execution for an invalid archive checksum, rejection of an
isolated Homebrew binary declaring macOS 27, and rejection of changed recorded
build inputs.

This target build has ENABLE_TESTS=OFF, so it does not have a new 8-target CTest
result. The separate earlier development build passed that suite. Runtime
verification on macOS 15 and Intel/universal builds remain untested.

The working Rust pair was the existing rustup stable cargo/rustc 1.100.1.
At this build, Homebrew cargo 1.100.0 was unusable because its libgit2 dependency
referenced an absent llhttp 9.4 install name; no shared packages were changed.
The script prefers the existing paired rustup toolchain and records versions.

## Intel and universal CI plan

Intel support is planned, not established by an ARM64-only run. Use an Intel
macOS runner with an Apple SDK and a pinned compatible Rust target:

    scripts/build-engine.sh --arch x86_64 \
      --prefix "$PWD/artifacts/engine-deps/x86_64-macos15" \
      --build-dir "$HOME/.Projects/clamav/build-macos15-x86_64"

Use the same dependency manifest and reviewed engine commit. On each
architecture, run scanner/updater smoke tests and the FAT64 regression,
then exercise the shipped binaries on macOS 15. To produce a universal
artifact, merge corresponding ARM64/Intel executables and every private dylib
with lipo -create; never merge only the top-level executable. Normalize install
names/rpaths, check both slices' minimum OS and the full dependency closure,
sign from the inside out and notarize. Test both architectures after merging.
Do not label the output universal until both slices and runtime tests pass.

## Public engine source

The pilot engine patch is available at commit `db0b0452e3effc35e283c33ac26ee894bf6b0e49` on the engine fork's `feat/macos-fat64` branch ([review](https://github.com/Mengoh-Labs/clamav/pull/1)). Its source tree is `da1142aab88415caee2cc10d3f44b1d68154b833`. The original local GitButler commit `e3bfa426f2e4a141ef896de54c984f389fc78093` has the same exact source tree; publication through GitHub's API normalized commit metadata. Existing pilot build reports retain their original inputs. A changed manifest/script requires a new private prefix for a new reproducibility record; never rewrite an earlier report to conceal changed inputs.
