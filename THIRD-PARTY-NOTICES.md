# Third-party software

This repository's original frontend/service code is GPL-2.0. See LICENSE.

ClamAV is a separate project maintained by Cisco Talos, licensed under GPLv2 with the notices and exceptions in its own COPYING.txt and README.md. The Mengoh Labs fork is https://github.com/Mengoh-Labs/clamav. Upstream is https://github.com/Cisco-Talos/clamav. Preserve its bundled third-party notices when packaging binaries, including the separately licensed UnRAR components. UnRAR has a restricted, non-free license; it is dynamically loaded and is not covered by ClamAV’s GPL grant. The complete bundle is not uniformly GPL-only or OSI-open-source when this optional component is included. This repository does not grant rights to third-party trademarks.

FreshClam consumes Talos's signed definition databases. This repository does not include their research systems, signing keys, hosted services, or an assertion that those systems are open source. Do not redistribute definitions without checking the applicable distribution terms and supported update/mirror method.

The per-user service owns a private ClamAV daemon. Source-only development can use a local engine; the ARM64 bundle recipe packages a private runtime. Shipping a combined installer requires including corresponding engine source/build instructions and every required third-party notice. No engine binary or definition database is currently committed here.

The original ClamAV logo in Sources/ClamAVMac/Resources is reproduced unchanged from Cisco’s official ClamAV website. ClamAV is a Cisco trademark; no endorsement is implied. See docs/design-reference.md for the exact source, SHA-256 and website content attribution/license link.
