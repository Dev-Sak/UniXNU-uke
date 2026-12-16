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
    ('0xfffffe0007ecbf78', '__ZTV9IOCommand', 0,
     '0x90-byte 15-slot OSObject-derived vtable: 16-zero header, 15/15 PAC '
     'discriminators equal the reference __ZTV8OSObject prefix, override set '
     '{0,1,7,13}, D0 frees 0x20 (= sizeof(IOCommand); IOPMRequest frees 0x88 '
     'and IOStateNotificationItem is not exported), init slot has the IOCommand '
     'stp x8,x8,[x0,#16] tail.'),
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
# Group B: the 11 live __auth_got stubs of zlib (REPORT.md).  Evidence is the
# anchored identity, not PAC-shape equality (the shapes differ across builds).
PINS_B = [
    (0xfffffe000b441a24, 0x4c, 'af74cbaa7ac507d0ac260b84cb61dbb41b325c3259f8fb2c4858b953681c7d67',
     '_IOMallocData',
     'Anchored to the 6-function IOMallocData/ZeroData/DataShareable/ZeroDataShareable/'
     'IOFreeData/IOFreeDataShareable run before the reviewed _IOMallocTypeVarImpl; calls '
     '_kalloc_ext with a fixed view and flags 0x31000 (0x31004 in the zero variant).'),
    (0xfffffe000b441b54, 0x50, '1506b0c579eb5cf919936bbaaa78c2041c48a8e837da6e07f322c6969d682daa',
     '_IOFreeData',
     'Same run, last-but-one before the reviewed anchor; mov x2,x1; mov x1,x0; '
     'kfree_ext(view, ptr, size) with the same view as _IOMallocData.'),
    (0xfffffe000b441c0c, 0xc, '7cdab4f304e7ec68aa125570662bb76a63f0f0bb73daa99b30e9d1abf212f615',
     '_kfree_type_var_impl',
     'Exact masked 3-instruction body (bti; orr x0,x0,#1; b) equals only the internal '
     '_kfree_type_var_impl; the exported _IOFreeTypeVarImpl has an extra feature check. '
     'The name has two native addresses, disambiguated by native_sha256 over the masked '
     'instruction words.'),
    (0xfffffe000b3d385c, 0x218, '6d642716e1f0939592e93ae74103ff5dbb4171da0d90525b08e7b41eae0285af',
     '__ZN11OSMetaClassD2Ev',
     'Gap [0x70, 0x218, ...] aligns to [OSMetaClass ctor 0x6c, OSMetaClassD2Ev 0x1cc, ...] '
     'in order; body removes self from the global metaClass array and frees through '
     '_IOFreeTypeImpl; shape ratio 0.752.'),
    (0xfffffe000b46c278, 0x2c, '4798d472050cf8cce41a8bc7e2fcb1b0e0c2fd64dbe7be4690b9078dc8d95ffc',
     '__ZN9IOServiceC2Ev',
     'Stores __ZTV9IOService+16 (original 0x7f06f00; the native ctor stores 0x7e3dae8) and '
     'retain field [x0+8]=1 like OSObject::OSObject; the C1 variant is identical.'),
    (0xfffffe000b46c2d0, 0x10, '36c614153927e889ba546ff5d63d9e12d41556108c9ba5f965a537c849f64fef',
     '__ZN15OSMetaClassBaseD2Ev',
     'mov x8,#-1; str x8,[x0]; ret is a unique masked match in the native __TEXT_EXEC.'),
    (0xfffffe000b575954, 0x94, '2f7c89a91170822daf1f3d70aaba6cbb2b967ada05b5661901cdedb5d8ab6486',
     '_mac_vnop_removexattr',
     'Identical 0xb33f tag, stp x19,x8; str #1; mov w0,#10; fsevent call, same '
     '[vnode+216]->[vt+112], w2=8 and EROFS return; shape ratio 0.786.'),
    (0xfffffe000b5ac7d0, 0xa8, '39b88939af73a485c4cbee95f92c93bcf1d2e97e27d3cca6704c52a25b76f9a1',
     '_memset',
     'Whole masked match in the reference at 0x7c537f0 = _memset,_secure_memset; classic '
     '64-byte fill body.'),
    (0xfffffe000af74208, 0x150, '4b452914c0a0600b417f62d39f40712ddb78931281822683f66919df55d7743f',
     '_register_decmpfs_decompressor',
     'str ops,[table+8*type] after lock, type<=254, flags check, snprintf '
     'com.apple.AppleFSCompression.Type%u with the same strings; gap order aligns to the '
     'reference register/unregister pair.'),
    (0xfffffe000af74358, 0x174, 'e563a99c9e240a95b2d0022156750ed8ca0bcd38c4973fc82481843df095124f',
     '_unregister_decmpfs_decompressor',
     'Same evidence as the register entry, cmp table[type], ops; str xzr.'),
    (0xfffffe000af271c4, 0x88, 'ffaea1b46d6372daacae9984617d6eed30904733a984306f1f0e7dddb8445b99',
     '_vn_getpath',
     'Identical body/argument setup to reference _vn_getpath at 0x75c71c0 (x0=arg0,x1=0,'
     'x2=arg1,x3=len,x4=&len,x5=0,x6=1,x7=ctx, same __build_path_with_parent call); shape '
     'ratio 0.899.'),
]
# native_sha256 is SHA-256 over the relocation-masked instruction words, the
# matcher's build-stable shape: raw native bytes change on every rebuild while
# the fixture is pinned to the kernelcache.
NATIVE_SHAPE = {
    '0xfffffe000b441c0c': '78a8def6cf613f949bae31d4ab27f649b0d38ec933a41cf763a9b738459d2b76',
}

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
        if any(entry.get('original') == hex(pin[0]) for pin in PINS + PINS_B):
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
        for original, size, digest, symbol, kind, site in PINS] + [
        {'original': hex(original), 'original_size': size, 'original_sha256': digest,
         'native_symbol': symbol, 'evidence': evidence,
         **({'native_sha256': NATIVE_SHAPE[hex(original)]} if hex(original) in NATIVE_SHAPE else {})}
        for original, size, digest, symbol, evidence in PINS_B],
    'data': [{'original': original, 'native_symbol': symbol, 'addend': addend, 'evidence': evidence}
             for original, symbol, addend, evidence in DATA],
}
out.write_text(json.dumps(payload, indent=1) + '\n')
print(f'P0 pins: {len(payload["functions"])} functions, {len(payload["data"])} data in {out.name}')
