# Phase 2 redesign (report-first design note)

Status: **design only — no implementation in this commit.** Consolidates the
R1/R2 Phase-2 findings (addon portability, trust handling, probe safety)
into three decisions for the chair. Existing portability evidence lives in
`uke-work/PHASE2-ADDONS.md`; this note does not change its verdicts.

## 1. Unified trust append chain

Today each Phase-2 artifact carries its own trust story:

- owner trust bundle (`make-owner-trust-bundle.py`, pure-Python CDHash walk)
  for the base payload trust cache;
- `NGPUADD2` addon container (`make-gpu-addon.py` / `addon-add-dir.py`) for
  the GPU addon, paired with its own trust entries;
- firmware-only BT addon (data files, no trust entries);
- Wi-Fi/BT runtime addons built over macOS inputs (`build-wifi-trust.py`,
  `build-gpu-addon-blob.py`), each re-deriving trust coverage independently.

Redesign: one **append-only chain** per boot payload.

- The base payload (kernel + trust cache + pinned Data seed) is chain
  position 0. Its head digest is `payload.json` (`trust_cache_sha256`,
  `data_ramdisk_sha256` — pinned seed `8c12ae5b…`).
- Each addon appends exactly one link: `{addon_name, container_sha256,
  prev_head_sha256, trust_bundle_sha256, files:[{path, sha256, cdhash?}]}`.
  Order is fixed: firmware-only addons first (no signed code), then Wi-Fi,
  then BT runtime, then Metal plugin. No link may be inserted below another;
  rebuilding an addon produces a new tail, never a rewritten middle.
- Firmware files remain data (no trust entries), but are still listed in the
  link with sha256 so the chain covers the whole payload byte-for-byte.
- The chain head is recorded in the final manifest
  (`SHA256SUMS` beside `payload.json`) so a flashed image self-describes its
  exact addon set. Chair decision needed: who/what signs the chain head
  (detached signature by the assembler, or hash-only chain anchored by the
  already-signed trust cache). Default proposal: hash-only chain — the
  trust cache remains the only signature root, addons only ever *append*
  CDHash entries to it.

## 2. Deep validator

A host-side validator (proposed `scripts/validate-phase2-payload.py`,
stdlib-only, Linux-runnable) runs at assemble time and in CI beside the
existing payload seed-sha assert. It proves, before anything is flashed:

1. Chain continuity: every link's `prev_head_sha256` equals the previous
   link's head; no gaps, no duplicate addon names, order matches §1.
2. Coverage: every signed Mach-O in every addon container has a CDHash entry
   in that link's trust bundle; no orphan trust entries (entries naming
   files not present), no unsigned Mach-O outside the enumerated
   firmware-data exception list.
3. Record agreement: every container/file sha256 re-computes equal to
   `payload.json` / manifest records; trust bundle sha matches the link.
4. Seed + kernel binding: `data_ramdisk_sha256` == pinned seed sha; kernel
   UUID present as uppercase text (assembler text-upper scan); kernel args
   ≤ 1000 B (987 B root form).
5. No stray mutations: addon containers carry no absolute host paths, no
   `skip-setup` seed edits (seed sha pin already excludes them).

Failure is a hard stop (same class as the payload seed assert), never a
warning. macOS-only inputs (Metal plugin, BT runtime helpers) are validated
as *inputs* (sha/CDHash coverage) on Linux; their build stays macOS-only
per `PHASE2-ADDONS.md`.

## 3. Probe-fresh-seed guard

Hazard (STATUS.md): `flash-ipados.sh` zero-fills the userdata tail after the
root image — correct for a fresh seed, **destructive over a booted
install**. A probe boot (`native-ufs-probe=10`, assembler `PROBE=1`) that
re-runs the normal flash path can therefore wipe a working Data store.

Redesign: fresh-seed treatment becomes an explicit, guarded operation.

- The flash path gains a read-only preflight: read the target userdata
  first block; if a valid SHNGROOT manifest (v1, permanent December image)
  is present **and** the Data tail is non-empty, the install is "booted".
  Zero-fill / fresh-seed formatting then requires an explicit
  `--fresh-seed` flag *in addition to* the normal confirmations; probe
  assemblies refuse it unconditionally.
- Probe images are stamped `DO-NOT-FLASH-OVER-INSTALL` in their manifest
  (`probe: true`, chain head recorded) so the guard survives slot copies.
- The assembler (`PROBE=1`) emits the stamp and refuses `--stop-after`
  combinations that would pair a probe payload with a fresh-seed flash
  command (extending the existing `ALLOW_STANDIN` scoping pattern).

Chair decision needed: source of truth for "booted install" — userdata
tail non-emptiness alone, or a kernel-written marker object in the
SHNGROOT v2 object set (note: bring-up parser accepts v1 only today, so a
v2 marker would need the verified path).

## Non-goals

- No change to the pinned-seed policy (December seed, sha `8c12ae5b…`) or
  the permanent v1 December userdata image.
- No new signing keys in this redesign; chain anchoring stays with the
  existing trust cache unless the chair directs otherwise.
- No Linux build of macOS-only addons (Metal plugin, BT runtime helpers);
  validator treats them as sha/CDHash-verified inputs.
