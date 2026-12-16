#!/usr/bin/env bash
# Fetch, hash-pin and CDHash-verify the device-accepted signed wpa_supplicant.
#
# WHY A PINNED ARTIFACT
#   The supplicant is a Mach-O userspace program built on a macOS runner
#   (.github/workflows/build-wifi-supplicant.yml). Run 42408080694 of
#   Allenwdk/UniXNU-uke produced the only supplicant the uke hardware has
#   accepted so far: CDHash 2941c69fcc5c43148546935e5cebc0f03ce9cf4b and file
#   SHA-256 27fccfded4b004cfd316604cd51d99133807ffd4c74dc92c587d442e47b51d79.
#
#   STALE VS PIN: that run built Ath12kWifi at 28de7b91d7a880682b777e0e3564245a99dbc3f5
#   (the workflow default when it was dispatched), while this board's
#   feeds.toml currently pins Ath12kWifi at 122631d048186a7a15c18421b6f7ab1e4d4ff11a.
#   The artifact therefore does not match the current pin: rebuilding from the
#   pin produces a different Mach-O and a different CDHash. That mismatch is
#   deliberate and must stay visible: the pin describes source, the artifact
#   describes the one executable the device accepted. Reconcile them by
#   rebuilding from the pin and obtaining a fresh device acceptance - never by
#   editing the pin to match a stale run.
#
#   DO NOT RE-SIGN. Device acceptance is bound to the CDHash of this exact
#   signed binary. Re-signing (even with the same identifier and entitlements),
#   stripping or patching the file changes the hash and destroys hardware
#   acceptance. This script verifies the embedded signature; it never creates
#   one.
#
#   The artifact also carries supplicant-report.json and entitlements.plist.
#   The report is cross-checked against the binary and the two pinned values,
#   and - when feeds.toml is present - against the Ath12kWifi pin.
#
# Usage: scripts/fetch-wifi-supplicant.sh [DEST]        (default: wifi-supplicant)
# Env:   WIFI_SUPPLICANT_RUN   run id  (default 42408080694)
#        WIFI_SUPPLICANT_REPO  repo    (default Allenwdk/UniXNU-uke)
# Requires: gh (authenticated; GH_TOKEN in CI) and python3.
set -euo pipefail

RUN=${WIFI_SUPPLICANT_RUN:-42408080694}
REPO=${WIFI_SUPPLICANT_REPO:-Allenwdk/UniXNU-uke}
ARTIFACT=uke-wifi-supplicant
DEST=${1:-wifi-supplicant}

command -v gh >/dev/null || { echo 'gh is required' >&2; exit 1; }
command -v python3 >/dev/null || { echo 'python3 is required' >&2; exit 1; }

mkdir -p "$DEST"
if [ -n "$(ls -A "$DEST")" ]; then
    echo "destination is not empty: $DEST" >&2
    exit 1
fi

# Public artifact, but gh still needs a token: the workflow supplies
# GH_TOKEN; locally gh auth login is enough. No file is generated here.
gh run download "$RUN" -R "$REPO" -n "$ARTIFACT" -D "$DEST"

exec python3 - "$DEST" "$(cd "$(dirname "$0")/.." && pwd)" <<'PY'
import hashlib
import json
import struct
import sys
import tomllib
from pathlib import Path

dest = Path(sys.argv[1])
root = Path(sys.argv[2])
EXPECTED_SHA256 = '27fccfded4b004cfd316604cd51d99133807ffd4c74dc92c587d442e47b51d79'
EXPECTED_CDHASH = '2941c69fcc5c43148546935e5cebc0f03ce9cf4b'

binary = dest / 'unixnu-wpa_supplicant'
report = json.loads((dest / 'supplicant-report.json').read_text())
data = binary.read_bytes()
sha256 = hashlib.sha256(data).hexdigest()
if sha256 != EXPECTED_SHA256:
    raise SystemExit(f'supplicant SHA-256 mismatch: {sha256} != {EXPECTED_SHA256}')
if (report.get('sha256') != sha256 or report.get('cdhash') != EXPECTED_CDHASH
        or report.get('bytes') != len(data)):
    raise SystemExit('supplicant-report.json disagrees with the pinned binary')

# --- embedded Mach-O signature verification, pure python ---
magic = struct.unpack_from('<I', data, 0)[0]
if magic not in (0xfeedfacf, 0xfeedface):
    raise SystemExit('not a Mach-O: ' + str(binary))
ncmds = struct.unpack_from('<I', data, 16)[0]
offset, signature, sig_offset = 32, None, None
for _ in range(ncmds):
    command, size = struct.unpack_from('<II', data, offset)
    if command == 0x1d:  # LC_CODE_SIGNATURE
        sig_offset, sig_size = struct.unpack_from('<II', data, offset + 8)
        signature = data[sig_offset:sig_offset + sig_size]
        break
    offset += size
if signature is None:
    raise SystemExit('the supplicant carries no code signature')
blob_magic, blob_length, count = struct.unpack_from('>III', signature, 0)
if blob_magic != 0xfade0cc0 or blob_length > len(signature) or count > 32:
    raise SystemExit('unexpected embedded signature container')
signature = signature[:blob_length]
blobs = {}
for index in range(count):
    slot, slot_offset = struct.unpack_from('>II', signature, 12 + index * 8)
    length = struct.unpack_from('>I', signature, slot_offset + 4)[0]
    if (slot_offset < 12 + count * 8 or length < 8
            or slot_offset + length > blob_length or slot in blobs):
        raise SystemExit('invalid signature blob range')
    blobs[slot] = signature[slot_offset:slot_offset + length]
if 0 not in blobs:
    raise SystemExit('no CodeDirectory blob in the signature')
directory = blobs[0]
(magic, size, version, flags, hashes, identifier, special, slots,
 limit) = struct.unpack_from('>9I', directory)
if magic != 0xfade0c02 or size != len(directory) or version not in (
        0x20001, 0x20100, 0x20200, 0x20300, 0x20400, 0x20500, 0x20600):
    raise SystemExit(f'unexpected CodeDirectory layout: {magic:x} {version:x}')
if directory[36:40] != bytes([32, 2, 0, 12]) or not flags & 2:
    raise SystemExit('require ad-hoc SHA256 with 4KiB signing pages')
if limit != sig_offset or slots != (limit + 4095) // 4096 or hashes + slots * 32 != size:
    raise SystemExit('signature does not cover the exact Mach-O image')
image = data[:limit]
for index in range(slots):
    if hashlib.sha256(image[index * 4096:(index + 1) * 4096]).digest() != \
            directory[hashes + index * 32:hashes + (index + 1) * 32]:
        raise SystemExit(f'signed page hash mismatch at page {index}')
for slot in range(1, special + 1):
    expected = directory[hashes - slot * 32:hashes - (slot - 1) * 32]
    observed = hashlib.sha256(blobs[slot]).digest() if slot in blobs else bytes(32)
    if expected != observed:
        raise SystemExit(f'special slot hash mismatch: {slot}')
cdhash = hashlib.sha256(directory).digest()[:20].hex()
if cdhash != EXPECTED_CDHASH:
    raise SystemExit(f'supplicant CDHash mismatch: {cdhash} != {EXPECTED_CDHASH}')

# --- pin visibility: reuse is intentional, not a silent mismatch ---
driver_commit = report.get('driver_commit')
pinned = None
feeds = root / 'feeds.toml'
if feeds.is_file():
    for source in tomllib.loads(feeds.read_text()).get('source', []):
        if source.get('name') == 'Ath12kWifi':
            pinned = source.get('commit')
print(f'unixnu-wpa_supplicant: sha256 {sha256}')
print(f'                       cdhash {cdhash} bytes {len(data)}')
print(f'                       driver_commit {driver_commit}')
if pinned:
    print(f'                       feeds.toml Ath12kWifi pin {pinned}')
    if driver_commit != pinned:
        print('note: artifact is stale relative to the pin; reuse is deliberate '
              '(device-accepted CDHash). Do not re-sign.', file=sys.stderr)
PY
