#!/usr/bin/env python3
# FIX-P0-VTABLE: runner patch for the XnuPrelink kit (pin abe98d6) applied by
# the Bootstrap step in .github/workflows/linux-kernel.yml. Kept in a file (not
# inline) so the bootstrap step's run script stays under GitHub's
# 21000-character expression limit.
#
# Evidence (run 49746227186, DIAG-MISSING): every unresolved missing target in
# the prelink report is 0xfffffe0007f06ef0 (37 kext owners, one site each).
# It is the start of the kernel's IOService virtual table:
#   * its 168-slot PAC layout (auth, key, discriminator, address diversity)
#     equals __ZTV9IOService's layout in the RELEASE fileset reference
#     (fixtures-verified, 168/168 slots) and in a local DEVELOPMENT native
#     kernel (168/168 slots);
#   * it is the only one of the 15 kernel tables with that layout that any
#     chained fixup references at all (183 kext sites; the other 14 have 0),
#     and 55 kexts reference both it and the already reviewed
#     __ZN9IOService9metaClassE, so it is the base-class table every
#     IOService-derived constructor chains through, not a subclass table.
#
# The pairing cannot name it on its own: fileset_match.reference_data() maps
# data by the nearest paired anchor plus offset, and the IOService vtable sits
# between sysctl anchors in the reference; pair_vtables() intersects per-method
# anchors, and one ambiguous same-discriminator method pair empties the
# intersection.  The kit's reviewed-data fixture is the designed mechanism for
# an exactly pinned identity, so add one record instead of guessing a layout
# rewrite (segment-delta would land 0xc into a vm_map_null_tests descriptor in
# the native, which the exact table layout proves wrong).
import json
import sys
from pathlib import Path

PINNED_INPUTS = {
    'kernelcache_sha256': '38e6d9fa5f789b8228f4617ef4c6d2a3fd8ab564abdc9b62920f1db53fc1780a',
    'entry': 'com.apple.kernel',
}
TARGET = '0xfffffe0007f06ef0'
NATIVE_SYMBOL = '__ZTV9IOService'
EVIDENCE = (
    'Complete 168-slot PAC layout equals __ZTV9IOService in the 24A446 fileset reference '
    'and in the DEVELOPMENT native kernel; the only table with that layout referenced by '
    'chained fixups (183 kext sites, 14 same-layout kernel tables unreferenced) and '
    'co-referenced with the reviewed __ZN9IOService9metaClassE by 55 kexts.'
)

fixtures = Path(sys.argv[1])
base = fixtures / 'fileset-24A446-symbols.json'
if not base.is_file():
    raise SystemExit(f'::error::{base} missing (XnuPrelink kit not linked)')
record = json.loads(base.read_text())
if record.get('inputs') != PINNED_INPUTS:
    raise SystemExit(f'::error::24A446 fixture inputs changed: {record.get("inputs")!r}')
for path in sorted(fixtures.glob('fileset-*-symbols.json')):
    other = json.loads(path.read_text())
    if any(entry.get('original') == TARGET for entry in other.get('data', [])):
        raise SystemExit(f'::error::{TARGET} already reviewed in {path}')
out = fixtures / 'fileset-24A446-p0-symbols.json'
if out.exists():
    raise SystemExit(f'::error::{out} already exists')
payload = {
    'inputs': PINNED_INPUTS,
    'functions': [],
    'data': [{'original': TARGET, 'native_symbol': NATIVE_SYMBOL, 'addend': 0, 'evidence': EVIDENCE}],
}
out.write_text(json.dumps(payload, indent=1) + '\n')
print(f'P0 vtable fix: reviewed {TARGET} as {NATIVE_SYMBOL} in {out.name}')
