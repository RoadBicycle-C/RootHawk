# Changelog

## v2.1.0

- Added `CVE-2026-145930` DirtyWrap as a native Go module (`pkg/exploits/cve2026145930`): kTLS `sk_msg_clone()` page-cache corruption ported from the upstream Python PoC, no interpreter or compiler needed on the target.
- `-backup` / `-exec` now also apply to `CVE-2026-145930`.
- Fixed `CVE-2021-3560` version detection: Ubuntu backports the fix as `0.105-26ubuntu1.2`, which sorts below Debian's `0.105-31`, so the old check always reported "vulnerable".
- `-list` output reworked: one entry per module with 漏洞名称 and 描述, ordered as DirtyWrap → act_pedit → Fragnesia → DirtyClone → PinTheft → Dirty Frag → Copy Fail → Dirty Pipe → PwnKit → Polkit D-Bus.
- `-help` output trimmed: removed the Examples block and the `-pk` / `-backup` / `-exec` description lines (`-pk`, `-backup` and `-exec` still work).

## v2.0.0

- Added `CVE-2026-43494` PinTheft.
- Added `CVE-2026-43503` DirtyClone.
- Added `CVE-2026-46300` Fragnesia.
- Added `CVE-2026-46331` act_pedit partial COW.
- Added `-version` flag.
- Updated module list, usage examples, and release documentation.
- Rebuilt Linux binaries for `amd64`, `arm64`, and `386`.

## v1.0.0

- Initial RootHawk release.
