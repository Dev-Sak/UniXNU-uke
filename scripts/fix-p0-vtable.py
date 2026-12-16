#!/usr/bin/env python3
# FIX-P0-PINS: runner patch for the XnuPrelink kit (pin abe98d6) applied by the
# Bootstrap step in .github/workflows/linux-kernel.yml. Kept in a file (not
# inline) so the bootstrap step's run script stays under GitHub's
# 21000-character expression limit.
#
# Every entry is an exactly pinned identity for kernelcache
# 38e6d9fa... (24A446, entry com.apple.kernel), recorded in the kit's
# reviewed-data fixture. No policy budget is raised.
#
#   * 0xfffffe0007f06ef0 -> __ZTV9IOService (data)
#     Its 168-slot PAC layout equals the reference's and the native's
#     __ZTV9IOService exactly; it is the only same-layout kernel table that
#     chained fixups reference (183 kext sites, 14 others unreferenced) and 55
#     kexts co-reference it with the reviewed __ZN9IOService9metaClassE.
#   * 0xfffffe0007e00ad8 -> _PAGE_SHIFT_CONST (data)
#     Zero-filled 8-byte kernel constant; _PAGE_SHIFT_CONST is zero-filled in
#     the reference and native too. The reference counterpart of the original
#     function that references it references _PAGE_SHIFT_CONST, and a prior
#     build of this same kernelcache paired this target to it. 68 kexts import
#     it. This is reviewed inference, not layout-exact equality.
#   * 19 kernel functions -> their native symbols (see PINS below)
#     Each has a unique PAC-checked instruction shape equal to the native
#     kernel's only function with that symbol, the reference defines the same
#     symbol, and the zlib GOT slot named in the evidence imported it.
import json
import sys
from pathlib import Path

PINNED_INPUTS = {
    'kernelcache_sha256': '38e6d9fa5f789b8228f4617ef4c6d2a3fd8ab564abdc9b62920f1db53fc1780a',
    'entry': 'com.apple.kernel',
}
DATA = [
    ('0xfffffe0007f06ef0', '__ZTV9IOService', 0,
     'Complete 168-slot PAC layout equals __ZTV9IOService in the 24A446 fileset reference '
     'and in the DEVELOPMENT native kernel; the only table with that layout referenced by '
     'chained fixups (183 kext sites, 14 same-layout kernel tables unreferenced) and '
     'co-referenced with the reviewed __ZN9IOService9metaClassE by 55 kexts.'),
    ('0xfffffe0007e00ad8', '_PAGE_SHIFT_CONST', 0,
     'Zero-filled 8-byte kernel constant, as _PAGE_SHIFT_CONST is in the reference and the '
     'native. The reference counterpart (__ZN... at 0xfffffff007c4ae6c) of the original '
     'function at 0xfffffe000b5a1b14 that references it references _PAGE_SHIFT_CONST, and a '
     'prior build of this exact kernelcache paired the target to _PAGE_SHIFT_CONST. 68 kexts '
     'import it. Reviewed inference: no exact layout equality exists for a zero object.'),
]
PINS = [
    (0xfffffe000b44abe0, 140, '52fa6f39d2ee6bbea6838409a40ad5797f7f0a6d6d3d7792d3887023e504f579',
     '__ZNK15IORegistryEntry11getLocationEPK15IORegistryPlane',
     'exact', '0xfffffff008049ff8'),
    (0xfffffe000b44ae10, 224, '20201a2729ae5f1c0108e707420637e2fd3ac093e222f31e2b806dcacc8c4406',
     '__ZNK15IORegistryEntry11compareNameEP8OSStringPS1_',
     'exact', '0xfffffff008049fe0'),
    (0xfffffe000b44f4bc, 196, 'f7dd56d43f00f78b6b49762635c3851aa2b1fa108a4e4aa7f4ebe96272f139ef',
     '__ZNK15IORegistryEntry14copyChildEntryEPK15IORegistryPlane',
     'exact', '0xfffffff008049e78'),
    (0xfffffe000b44f580, 196, 'fb16298853cd38c0c422795556e0fe7c0712ead535841727788aeb674db9914a',
     '__ZNK15IORegistryEntry15copyParentEntryEPK15IORegistryPlane',
     'exact', '0xfffffff008049e70'),
    (0xfffffe000b452e80, 140, '2cacbb1dda47f998b4beb4143e96f4b73741aedbeb5c36388668cfcd8768c7e7',
     '__ZN9IOService17applyToInterestedEPK8OSSymbolPFvP8OSObjectPvES5_',
     'checked', '0xfffffff00804a230'),
    (0xfffffe000b453268, 60, 'ba45c60e586cf8216ab20df579c29c6d845ec70ee648913fe4a6d284de1e167f',
     '__ZN9IOService14applyToClientsEPFvPS_PvES1_',
     'exact', '0xfffffff00804a228'),
    (0xfffffe000b4532a4, 60, 'bcd853d7fff94c69098ce0d89d97cc57c2211af016e3133a577698b2d454a0a8',
     '__ZN9IOService16applyToProvidersEPFvPS_PvES1_',
     'exact', '0xfffffff00804a220'),
    (0xfffffe000b453d14, 128, 'e25d1fee5caaf1fa65801bde3c1a26b7cc527a7bb9564aebb2d7b67f4938f5f7',
     '__ZN9IOService14messageClientsEjPvm',
     'exact', '0xfffffff00804a210'),
    (0xfffffe000b454ab4, 56, '80b95b8a36456ac030fef3156d02662de245ee8e0a6a2a703041760f6536509e',
     '__ZN9IOService15setDeviceMemoryEP7OSArray',
     'exact', '0xfffffff00804a1c0'),
    (0xfffffe000b454da0, 208, '7c701da0088ffab259bcaf3d8b8978b0417a1d02b64d558d2fba86bd5f219f16',
     '__ZN9IOService20callPlatformFunctionEPKcbPvS2_S2_S2_',
     'exact', '0xfffffff00804a190'),
    (0xfffffe000b455944, 60, '1b16a1f8871dabe50057cb1b64bb9858ee53e6e2abcf438f3adfa5b38ff0a9c8',
     '__ZNK9IOService17getClientIteratorEv',
     'exact', '0xfffffff00804a178'),
    (0xfffffe000b455980, 60, '39439da9a07103f049e77c527f9f542422cd29c078c31061611fdbb58a86315b',
     '__ZNK9IOService9getClientEv',
     'exact', '0xfffffff00804a170'),
    (0xfffffe000b455b14, 60, '0e1dfa4f2777233a78b34ef26e66e25792741af5d77c5b6d4c745b853de54827',
     '__ZNK9IOService19getProviderIteratorEv',
     'exact', '0xfffffff00804a160'),
    (0xfffffe000b45b838, 236, '764e04e97ec0b5ab8b40ac0ea393b22e9f2ba25caadf46e57b1368ef2642d973',
     '__ZN9IOService15comparePropertyEP12OSDictionaryPK8OSString',
     'exact', '0xfffffff00804a130'),
    (0xfffffe000b45b924, 236, '96ada0715934433ae2ed21d6e621bb0bba64ae4e18a751b19212f42869d71611',
     '__ZN9IOService15comparePropertyEP12OSDictionaryPKc',
     'exact', '0xfffffff00804a128'),
    (0xfffffe000b45bd10, 52, '703283562401abde69bf36e78c917e4b3ae557b6fb51ddd2a98177eb81dd260e',
     '__ZN9IOService18matchPropertyTableEP12OSDictionaryPi',
     'exact', '0xfffffff00804a108'),
    (0xfffffe000b45db70, 140, '4ee719a090ace803ed8e706e49f7fb52c4dd435630330d9cfb19d5a1009013f3',
     '__ZN9IOService10handleOpenEPS_jPv',
     'exact', '0xfffffff00804a0b8'),
    (0xfffffe000b45dbfc, 168, '9034588d3adfd6ca30ff11089f54abb2004210d200f89af5904388ebde4bb866',
     '__ZNK9IOService6isOpenEPKS_',
     'checked', '0xfffffff00804a0b0'),
    (0xfffffe000b465878, 164, '4c6964e6aed06fcfd0862286d2469a9721bc033ccea7ff4861d3e21fe33d552b',
     '__ZN9IOService16requestTerminateEPS_j',
     'exact', '0xfffffff00804a038'),
]

fixtures = Path(sys.argv[1])
base = fixtures / 'fileset-24A446-symbols.json'
if not base.is_file():
    raise SystemExit(f'::error::{base} missing (XnuPrelink kit not linked)')
record = json.loads(base.read_text())
if record.get('inputs') != PINNED_INPUTS:
    raise SystemExit(f'::error::24A446 fixture inputs changed: {record.get("inputs")!r}')
for path in sorted(fixtures.glob('fileset-*-symbols.json')):
    other = json.loads(path.read_text())
    for entry in other.get('data', []):
        if any(entry.get('original') == pin[0] for pin in DATA):
            raise SystemExit(f'::error::data target {entry["original"]} already reviewed in {path}')
    for entry in other.get('functions', []):
        if any(entry.get('original') == hex(pin[0]) for pin in PINS):
            raise SystemExit(f'::error::function {entry["original"]} already reviewed in {path}')
out = fixtures / 'fileset-24A446-p0-symbols.json'
if out.exists():
    raise SystemExit(f'::error::{out} already exists')
payload = {
    'inputs': PINNED_INPUTS,
    'functions': [
        {'original': hex(original), 'original_size': size, 'original_sha256': digest,
         'native_symbol': symbol,
         'evidence': f'Unique {kind} PAC-checked shape against the native kernel\'s only {symbol}; '
                     f'the 24A446 RELEASE reference defines the same symbol, and the zlib GOT slot '
                     f'at {site} imported it.'}
        for original, size, digest, symbol, kind, site in PINS],
    'data': [{'original': original, 'native_symbol': symbol, 'addend': addend, 'evidence': evidence}
             for original, symbol, addend, evidence in DATA],
}
out.write_text(json.dumps(payload, indent=1) + '\n')
print(f'P0 pins: {len(payload["functions"])} functions, {len(payload["data"])} data in {out.name}')
