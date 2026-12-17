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
#   * 11 live zlib __auth_got imports -> their native symbols (see PINS_B)
#     Anchored identities for the 949979d gate (REPORT.md); the ambiguous
#     _kfree_type_var_impl carries native_sha256 over masked words.
#   * 90 dead zlib __const vtable imports -> their native symbols (see PINS_C)
#     The inherited IOService/IORegistryEntry slots of the zlib kext's copied
#     __ZTV9IOService, proven by the unique shift-514 alignment and the
#     native vtable (90/90), and unreachable (134 ADRP sites / 0 resolving;
#     no data pointers).  No policy exemption is needed for them.
#   * 12 missing-data targets -> their native symbols (see PINS_D)
#     The hw50 dtrace __data run members (11, apfs/lifs fixup owners) and
#     _buffer_map (__common, IOHIDFamily/AppleUSBHostMergeProperties owners):
#     each is an exact section+offset translation hit in the 24A446 fileset
#     reference and a unique native symbol in the December native kernel
#     (chair122 review).  _dtrace_ecb_add.site.69's native name carries a
#     build-local linker-uniquifier suffix (.site.76), resolved by the uniform
#     run-position delta; see the entry evidence.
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

# Group C: the 90 dead __const vtable imports of zlib (chair90 REPORT.md;
# run 49847565771 still stubs 88 of them - __ZN9IOService4freeEv and
# __ZN9IOService24powerStateForDomainStateEm were already resolved by the
# 949979d pairing methods, the pins cover all 90 regardless).  Every slot
# sits inside the zlib kext's copy of the 168-slot __ZTV9IOService vtable in
# __DATA_CONST,__const (table indices 514..681) and is an inherited
# IOService/IORegistryEntry method, never a kext function.  Identity (unique
# shift, HIGH for every row): aligning table index 514 to __ZTV9IOService
# slot 0 is the only alignment that works - 51 of the 66 entries the
# reference-mode matcher has paired match an IOService slot exactly at shift
# 514 and every other shift scores at most 1; the native __ZTV9IOService
# (168 slots) holds the native address of each reference slot's symbol for
# all 90 (90/90, re-verified here: unique symbol, function start, vtable
# slot), and every native_symbol is unique, so no kit extension is needed.
# The slots are dead as well as inherited: 134 ADRP/ADR sites to the two
# slot pages exist collection-wide and none resolves into a slot
# (register-tracked), and no aligned chained-fixup word or plain 64-bit
# pointer anywhere in the 80,035,840-byte kernelcache targets a slot.
# Sizes and digests are the original kernelcache function bytes over the
# matcher's own range (start to next start / segment end), the exact range
# anchor_reviewed re-hashes.
PINS_C = [
    (0xfffffe000b42e93c, 0x2c, '3d5d53d2f301bc7c2efe8eb678db84a4906814e794755b99d6133229a9116a17',
     '__ZN9IOService8DispatchE5IORPC',
     'slot 12 (table index 526, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 12 = __ZN9IOService8DispatchE5IORPC @ 0xfffffff00b4374f0 (90/90); dead: 134 ADRP '
     'sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b465a84, 0x1e0, 'e813bf4c191efdac39e5eddc53aa65fd2930cc797f65d96c7c647bd261514b8b',
     '__ZN9IOService4freeEv',
     'slot 14 (table index 528, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 14 = __ZN9IOService4freeEv @ 0xfffffff00b45c6d4 (90/90); dead: 134 ADRP sites / 0 '
     'resolve, 0 data pointers.'),
    (0xfffffe000b44fa04, 0x1e0, 'e694014c8a09dc9346f1fa6b361f38f7409ce18cd67ee32f5a139df6fcfe8f99',
     '__ZNK15IORegistryEntry12copyPropertyEPKcPK15IORegistryPlanej',
     'slot 15 (table index 529, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 15 = __ZNK15IORegistryEntry12copyPropertyEPKcPK15IORegistryPlanej @ '
     '0xfffffff00b45404c (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44f824, 0x1e0, '1920ec0a9f8112fc171954981959143324b247dd3c979db03b2b485e720ab0bd',
     '__ZNK15IORegistryEntry12copyPropertyEPK8OSStringPK15IORegistryPlanej',
     'slot 16 (table index 530, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 16 = __ZNK15IORegistryEntry12copyPropertyEPK8OSStringPK15IORegistryPlanej @ '
     '0xfffffff00b453eb4 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44f644, 0x1e0, '602c48e2fba71dda7659fbc4da1c6bb298c6afada2e7a949f67176c512babeda',
     '__ZNK15IORegistryEntry12copyPropertyEPK8OSSymbolPK15IORegistryPlanej',
     'slot 17 (table index 531, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 17 = __ZNK15IORegistryEntry12copyPropertyEPK8OSSymbolPK15IORegistryPlanej @ '
     '0xfffffff00b453d1c (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44f3a0, 0x11c, 'dcf07c1518b658def17ffe58e678030c4359b88baca3b8f689e55fb83851657a',
     '__ZN15IORegistryEntry17runPropertyActionEPFiP8OSObjectPvS2_S2_S2_ES1_S2_S2_S2_S2_',
     'slot 20 (table index 534, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 20 = '
     '__ZN15IORegistryEntry17runPropertyActionEPFiP8OSObjectPvS2_S2_S2_ES1_S2_S2_S2_S2_ @ '
     '0xfffffff00b4549d4 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b4659d4, 0xb0, '5c4202de25b37716ed9ab9de4c115f578bb598b5d57ba018ae7ea2f745d1c0ee',
     '__ZN9IOService4initEP12OSDictionary',
     'slot 21 (table index 535, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 21 = __ZN9IOService4initEP12OSDictionary @ 0xfffffff00b45c600 (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44ef40, 0x128, 'ebd6449c763a90ef56a51dc3cc03eb36907a1b18f623877dc2e4007f4529fe0d',
     '__ZN15IORegistryEntry16setPropertyTableEP12OSDictionary',
     'slot 22 (table index 536, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 22 = __ZN15IORegistryEntry16setPropertyTableEP12OSDictionary @ 0xfffffff00b453360 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44ed14, 0x22c, '441982f31116903eaec10efe2f3322f8eeff7ff781f226733a2cbcec05ded8ac',
     '__ZN15IORegistryEntry11setPropertyEPK8OSSymbolP8OSObject',
     'slot 23 (table index 537, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 23 = __ZN15IORegistryEntry11setPropertyEPK8OSSymbolP8OSObject @ 0xfffffff00b4548c8 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44ec8c, 0x88, 'd35ba59c302c17599b50df165f83379b0f1da4d3088cb3fb66deb26e0763b909',
     '__ZN15IORegistryEntry11setPropertyEPK8OSStringP8OSObject',
     'slot 24 (table index 538, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 24 = __ZN15IORegistryEntry11setPropertyEPK8OSStringP8OSObject @ 0xfffffff00b454cd4 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44ec04, 0x88, 'a9830512bc0fb1f23d42cf252ade5fea1bafb3454d914f7466b02fccce62013c',
     '__ZN15IORegistryEntry11setPropertyEPKcP8OSObject',
     'slot 25 (table index 539, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 25 = __ZN15IORegistryEntry11setPropertyEPKcP8OSObject @ 0xfffffff00b454d5c '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44ea8c, 0xc0, 'f008e70583d429f805b5e4f440627f05a7f51de71f3a90c6cc7bdb0565413944',
     '__ZN15IORegistryEntry11setPropertyEPKcb',
     'slot 27 (table index 541, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 27 = __ZN15IORegistryEntry11setPropertyEPKcb @ 0xfffffff00b454e9c (90/90); dead: '
     '134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44e970, 0x11c, '0acff44bed167be05e96218b1bd743409d3f559238433e30fec793f4c5ec13bb',
     '__ZN15IORegistryEntry11setPropertyEPKcyj',
     'slot 28 (table index 542, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 28 = __ZN15IORegistryEntry11setPropertyEPKcyj @ 0xfffffff00b454f50 (90/90); dead: '
     '134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44e854, 0x11c, '2d8bfab68adb0219d72ff664fef07d52c87f675b0a6ac23dc632866607787232',
     '__ZN15IORegistryEntry11setPropertyEPKcPvj',
     'slot 29 (table index 543, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 29 = __ZN15IORegistryEntry11setPropertyEPKcPvj @ 0xfffffff00b45500c (90/90); dead: '
     '134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44e754, 0x100, '0611d8f5f8ce342b7596000fd3b64db13926231668ee17b547a257b9a5185254',
     '__ZN15IORegistryEntry14removePropertyEPK8OSSymbol',
     'slot 30 (table index 544, shift-514 alignment, anchor gap 4); native __ZTV9IOService '
     'slot 30 = __ZN15IORegistryEntry14removePropertyEPK8OSSymbol @ 0xfffffff00b454854 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44e6d8, 0x7c, 'bb7807fbbccd9ab558ea810fb0370c55902a3d77ab97df7c4388a0713aa2942a',
     '__ZN15IORegistryEntry14removePropertyEPK8OSString',
     'slot 31 (table index 545, shift-514 alignment, anchor gap 5); native __ZTV9IOService '
     'slot 31 = __ZN15IORegistryEntry14removePropertyEPK8OSString @ 0xfffffff00b454bc4 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44e65c, 0x7c, 'ca806ad618d855efc66d56535189ea10814b16348b5111b2835e6776be275266',
     '__ZN15IORegistryEntry14removePropertyEPKc',
     'slot 32 (table index 546, shift-514 alignment, anchor gap 6); native __ZTV9IOService '
     'slot 32 = __ZN15IORegistryEntry14removePropertyEPKc @ 0xfffffff00b454c4c (90/90); dead: '
     '134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44e55c, 0x100, '7c14d685df5c56e8ad66f169477e932d325b3dd9db84c99415bdc3b85b85590c',
     '__ZNK15IORegistryEntry11getPropertyEPK8OSSymbol',
     'slot 33 (table index 547, shift-514 alignment, anchor gap 7); native __ZTV9IOService '
     'slot 33 = __ZNK15IORegistryEntry11getPropertyEPK8OSSymbol @ 0xfffffff00b4547e4 (90/90); '
     'dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44e4dc, 0x80, 'd1009ab8c027889f5dc4b7280633d103cc332fca14b250120109785805805247',
     '__ZNK15IORegistryEntry11getPropertyEPK8OSString',
     'slot 34 (table index 548, shift-514 alignment, anchor gap 8); native __ZTV9IOService '
     'slot 34 = __ZNK15IORegistryEntry11getPropertyEPK8OSString @ 0xfffffff00b454ac4 (90/90); '
     'dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44e45c, 0x80, '69978fa9864eb094cf3a69fc05e302be27d3c2230ac2d37f2f917b7b1e7ec999',
     '__ZNK15IORegistryEntry11getPropertyEPKc',
     'slot 35 (table index 549, shift-514 alignment, anchor gap 9); native __ZTV9IOService '
     'slot 35 = __ZNK15IORegistryEntry11getPropertyEPKc @ 0xfffffff00b454b44 (90/90); dead: '
     '134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44e27c, 0x1e0, 'fd3f211565026daedd84159b8439e7f43cd79bc01d21c7e2819ac85b57e97af2',
     '__ZNK15IORegistryEntry11getPropertyEPK8OSSymbolPK15IORegistryPlanej',
     'slot 36 (table index 550, shift-514 alignment, anchor gap 10); native __ZTV9IOService '
     'slot 36 = __ZNK15IORegistryEntry11getPropertyEPK8OSSymbolPK15IORegistryPlanej @ '
     '0xfffffff00b45373c (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44e09c, 0x1e0, '43097e4ed53ac909636c6b55932ac6f186e5ff31a63f92a9f5c72361fe856553',
     '__ZNK15IORegistryEntry11getPropertyEPK8OSStringPK15IORegistryPlanej',
     'slot 37 (table index 551, shift-514 alignment, anchor gap 10); native __ZTV9IOService '
     'slot 37 = __ZNK15IORegistryEntry11getPropertyEPK8OSStringPK15IORegistryPlanej @ '
     '0xfffffff00b4539ec (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44debc, 0x1e0, 'ca73e51d7551d6ec310ad12551622ed2e9b35d2a3dcbf760aa90f66e2d51bf00',
     '__ZNK15IORegistryEntry11getPropertyEPKcPK15IORegistryPlanej',
     'slot 38 (table index 552, shift-514 alignment, anchor gap 9); native __ZTV9IOService '
     'slot 38 = __ZNK15IORegistryEntry11getPropertyEPKcPK15IORegistryPlanej @ '
     '0xfffffff00b453b84 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44dd94, 0x128, '64f64eebac06b3b991c5ec47a11542442759ee9cf82744c75c7838ddf1487b9b',
     '__ZNK15IORegistryEntry12copyPropertyEPK8OSSymbol',
     'slot 39 (table index 553, shift-514 alignment, anchor gap 8); native __ZTV9IOService '
     'slot 39 = __ZNK15IORegistryEntry12copyPropertyEPK8OSSymbol @ 0xfffffff00b453580 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44dc6c, 0x128, '6679c263fc563ad4b7523e9318e05675caee14964eeb02c62ef9f857319ae859',
     '__ZNK15IORegistryEntry12copyPropertyEPK8OSString',
     'slot 40 (table index 554, shift-514 alignment, anchor gap 7); native __ZTV9IOService '
     'slot 40 = __ZNK15IORegistryEntry12copyPropertyEPK8OSString @ 0xfffffff00b453614 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44db44, 0x128, '46c33a7a165197fe8ae812a306a0fbad6b3bb6e6978bb0dde05dfce46b347c32',
     '__ZNK15IORegistryEntry12copyPropertyEPKc',
     'slot 41 (table index 555, shift-514 alignment, anchor gap 6); native __ZTV9IOService '
     'slot 41 = __ZNK15IORegistryEntry12copyPropertyEPKc @ 0xfffffff00b4536a8 (90/90); dead: '
     '134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44d9c4, 0x180, 'fb7e7dd35aa9d68fec22f100c4b73885dd16d3e6a94e65ca403181e2f5c26dc6',
     '__ZNK15IORegistryEntry24dictionaryWithPropertiesEv',
     'slot 42 (table index 556, shift-514 alignment, anchor gap 5); native __ZTV9IOService '
     'slot 42 = __ZNK15IORegistryEntry24dictionaryWithPropertiesEv @ 0xfffffff00b453500 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b4659cc, 0x8, '91de628813f83c5900e747d0ced7dd518bf182336672b52ffa376e58c240fffa',
     '__ZNK9IOService19serializePropertiesEP11OSSerialize',
     'slot 43 (table index 557, shift-514 alignment, anchor gap 4); native __ZTV9IOService '
     'slot 43 = __ZNK9IOService19serializePropertiesEP11OSSerialize @ 0xfffffff00b46d280 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44d650, 0x218, '921e79abf17dc25a33d23b8c5d9d53c392828498939834d00993afe55af38e82',
     '__ZNK15IORegistryEntry17getParentIteratorEPK15IORegistryPlane',
     'slot 45 (table index 559, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 45 = __ZNK15IORegistryEntry17getParentIteratorEPK15IORegistryPlane @ '
     '0xfffffff00b456fa0 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44d498, 0x1b8, '33ab645bd8b27832d9ce19644f0b89e62b44064f0bd4394ae341ee5c5d5ed86c',
     '__ZNK15IORegistryEntry14applyToParentsEPFvPS_PvES1_PK15IORegistryPlane',
     'slot 46 (table index 560, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 46 = __ZNK15IORegistryEntry14applyToParentsEPFvPS_PvES1_PK15IORegistryPlane @ '
     '0xfffffff00b4575b0 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44d220, 0x218, '1b2c859d6fedba63fa051ba5378f4be6e20e89f4783627774de05a0442cecf2f',
     '__ZNK15IORegistryEntry16getChildIteratorEPK15IORegistryPlane',
     'slot 48 (table index 562, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 48 = __ZNK15IORegistryEntry16getChildIteratorEPK15IORegistryPlane @ '
     '0xfffffff00b4571b4 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44d068, 0x1b8, '308d063a823e2db382ed5f634b37e9698b77553ea48049ea1412f1945c4f7a44',
     '__ZNK15IORegistryEntry15applyToChildrenEPFvPS_PvES1_PK15IORegistryPlane',
     'slot 49 (table index 563, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 49 = __ZNK15IORegistryEntry15applyToChildrenEPFvPS_PvES1_PK15IORegistryPlane @ '
     '0xfffffff00b457464 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44ce30, 0x1d8, 'f0ad58d8c7c235d260d335efe014f1a4bc31d62685c0a2c569fc9ac60509c381',
     '__ZNK15IORegistryEntry7isChildEPS_PK15IORegistryPlaneb',
     'slot 51 (table index 565, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 51 = __ZNK15IORegistryEntry7isChildEPS_PK15IORegistryPlaneb @ 0xfffffff00b4576fc '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44cc58, 0x1d8, '56e845172e43c2bbd3fe6d2efc0d788f3a71cd06261bdbc91e4943535796dd41',
     '__ZNK15IORegistryEntry8isParentEPS_PK15IORegistryPlaneb',
     'slot 52 (table index 566, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 52 = __ZNK15IORegistryEntry8isParentEPS_PK15IORegistryPlaneb @ 0xfffffff00b457908 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44c8a8, 0x1b8, 'c2b8396db5d294474bfaa525872cb0201f48788068893c7e2278be7fd1e3dec4',
     '__ZNK15IORegistryEntry8getDepthEPK15IORegistryPlane',
     'slot 54 (table index 568, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 54 = __ZNK15IORegistryEntry8getDepthEPK15IORegistryPlane @ 0xfffffff00b458924 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44c47c, 0x42c, 'd225b27d082c985f14d3353595d0141730dbe9ea042dd83a73630447043c102b',
     '__ZN15IORegistryEntry14attachToParentEPS_PK15IORegistryPlane',
     'slot 55 (table index 569, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 55 = __ZN15IORegistryEntry14attachToParentEPS_PK15IORegistryPlane @ '
     '0xfffffff00b457c94 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44c2c0, 0x1bc, '67baecfec14a49cc3552d2762622d37bda7d0c659f58bb06f526183a121767f4',
     '__ZN15IORegistryEntry16detachFromParentEPS_PK15IORegistryPlane',
     'slot 56 (table index 570, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 56 = __ZN15IORegistryEntry16detachFromParentEPS_PK15IORegistryPlane @ '
     '0xfffffff00b4581f0 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44c128, 0x198, '3713893e42557b9781887152315cf3409fc0b6e31106f9b3cedde22406e229a9',
     '__ZN15IORegistryEntry13attachToChildEPS_PK15IORegistryPlane',
     'slot 57 (table index 571, shift-514 alignment, anchor gap 4); native __ZTV9IOService '
     'slot 57 = __ZN15IORegistryEntry13attachToChildEPS_PK15IORegistryPlane @ '
     '0xfffffff00b458018 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44bf6c, 0x1bc, 'e812bc547f3a1148c3e1e252568c9c4775d5228b7e529cc53af4dc60b6c9fd96',
     '__ZN15IORegistryEntry15detachFromChildEPS_PK15IORegistryPlane',
     'slot 58 (table index 572, shift-514 alignment, anchor gap 4); native __ZTV9IOService '
     'slot 58 = __ZN15IORegistryEntry15detachFromChildEPS_PK15IORegistryPlane @ '
     '0xfffffff00b4583f8 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44be60, 0x10c, '54974c56861bc6899a45f0c886679ef4709d548949564623d551c6cc06943134',
     '__ZN15IORegistryEntry11detachAboveEPK15IORegistryPlane',
     'slot 59 (table index 573, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 59 = __ZN15IORegistryEntry11detachAboveEPK15IORegistryPlane @ 0xfffffff00b458600 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44b330, 0x1c4, '87c17f50cd8c882bfca0850036f2bc33b34c8069e2fb11a8cc69eafcfb053563',
     '__ZN15IORegistryEntry9detachAllEPK15IORegistryPlane',
     'slot 60 (table index 574, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 60 = __ZN15IORegistryEntry9detachAllEPK15IORegistryPlane @ 0xfffffff00b458718 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44aef0, 0x1fc, '1342ca6074f1a818f1fdd39e91ed877716bc92def5ec79fada217e0b6047950d',
     '__ZNK15IORegistryEntry12compareNamesEP8OSObjectPP8OSString',
     'slot 63 (table index 577, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 63 = __ZNK15IORegistryEntry12compareNamesEP8OSObjectPP8OSString @ '
     '0xfffffff00b455ab0 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44ad14, 0xfc, 'aab150bac4fb8bd1243c40e002870d762a1a3036ec352c281f0a0b33bbc58269',
     '__ZN15IORegistryEntry7setNameEPK8OSSymbolPK15IORegistryPlane',
     'slot 65 (table index 579, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 65 = __ZN15IORegistryEntry7setNameEPK8OSSymbolPK15IORegistryPlane @ '
     '0xfffffff00b455594 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44ac6c, 0xa8, '35e25d3c6b4fdc76a12f6204a1b976b6c6ec52de65d5bd5a3de7d61847642880',
     '__ZN15IORegistryEntry7setNameEPKcPK15IORegistryPlane',
     'slot 66 (table index 580, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 66 = __ZN15IORegistryEntry7setNameEPKcPK15IORegistryPlane @ 0xfffffff00b4556e8 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44ab0c, 0xd4, '3b8f079468cdf8d4e18a34e9269046c6474e1cd894be58ce7e87fefe8f9a345e',
     '__ZNK15IORegistryEntry12copyLocationEPK15IORegistryPlane',
     'slot 68 (table index 582, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 68 = __ZNK15IORegistryEntry12copyLocationEPK15IORegistryPlane @ 0xfffffff00b455434 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44aa6c, 0xa0, 'd87e091443028261488ac1cc5e91b84cb865d6a1d3fcefc92eab9aeee241f92a',
     '__ZN15IORegistryEntry11setLocationEPK8OSSymbolPK15IORegistryPlane',
     'slot 69 (table index 583, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 69 = __ZN15IORegistryEntry11setLocationEPK8OSSymbolPK15IORegistryPlane @ '
     '0xfffffff00b455850 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b44a9c4, 0xa8, '6abf35393dd82f1bd1485a8f2b26a8ef92a00abe16d3714ffe47fd90ee4b303b',
     '__ZN15IORegistryEntry11setLocationEPKcPK15IORegistryPlane',
     'slot 70 (table index 584, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 70 = __ZN15IORegistryEntry11setLocationEPKcPK15IORegistryPlane @ '
     '0xfffffff00b45591c (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b46591c, 0xb0, '3d86af2074eb0febe1fd5df50d0fc5ddb1b9046c7ffa24019c800597cebe9199',
     '__ZN9IOService4initEP15IORegistryEntryPK15IORegistryPlane',
     'slot 74 (table index 588, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 74 = __ZN9IOService4initEP15IORegistryEntryPK15IORegistryPlane @ '
     '0xfffffff00b45c668 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b48dbe4, 0x64, 'eaa8e5077686fdd8494bd6fd57196554d2082e42f6ea475a273e0f58765c76c6',
     '__ZN9IOService15nextIdleTimeoutEyyj',
     'slot 78 (table index 592, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 78 = __ZN9IOService15nextIdleTimeoutEyyj @ 0xfffffff00b47ec8c (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b48f2c8, 0x1c, 'cba1a45d785be1d5f9ef95ff5e3f5f54603405015b35294ce4b3e47d88349952',
     '__ZN9IOService18systemWillShutdownEj',
     'slot 79 (table index 593, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 79 = __ZN9IOService18systemWillShutdownEj @ 0xfffffff00b489a10 (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b465504, 0x188, 'caa2c1e42bc849f27dd61c8d21c9bf7e133ebc49170e860f25ea5ac72238f861',
     '__ZN9IOService22copyClientWithCategoryEPK8OSSymbol',
     'slot 80 (table index 594, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 80 = __ZN9IOService22copyClientWithCategoryEPK8OSSymbol @ 0xfffffff00b4668d0 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b465244, 0x2c0, '8bbe45d4af222dd0dd52176516dc26a4051b09e218a9ee73ea71ee474a813650',
     '__ZN9IOService15configureReportEP19IOReportChannelListjPvS2_',
     'slot 81 (table index 595, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 81 = __ZN9IOService15configureReportEP19IOReportChannelListjPvS2_ @ '
     '0xfffffff00b472734 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b464f80, 0x2c4, '665001ea6194bfe287cb3447d7b878967bbbde79a0a8bb8e47d72fb0115c7b99',
     '__ZN9IOService12updateReportEP19IOReportChannelListjPvS2_',
     'slot 82 (table index 596, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 82 = __ZN9IOService12updateReportEP19IOReportChannelListjPvS2_ @ '
     '0xfffffff00b472910 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b464f74, 0xc, '13353940c94a9c1fa01f48210959a664d082701427a02794a1eb29075066c1ae',
     '__ZNK9IOService8getStateEv',
     'slot 83 (table index 597, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 83 = __ZNK9IOService8getStateEv @ 0xfffffff00b46f0e8 (90/90); dead: 134 ADRP sites '
     '/ 0 resolve, 0 data pointers.'),
    (0xfffffe000b45be80, 0x23c, '16d3d4eaa92f4af083eda58e259a7508459739606c0575bd0138a9e52e6a3916',
     '__ZN9IOService20unlockForArbitrationEv',
     'slot 97 (table index 611, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 97 = __ZN9IOService20unlockForArbitrationEv @ 0xfffffff00b460fa0 (90/90); dead: '
     '134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b45bdd8, 0xa8, 'e251dbcb4150ca40c4ddab5e45463ecba36ec555c525886dd99f1f73f5e20ba0',
     '__ZN9IOService15terminateClientEPS_j',
     'slot 98 (table index 612, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 98 = __ZN9IOService15terminateClientEPS_j @ 0xfffffff00b4660fc (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b45bd44, 0x84, '399bc64f0d05b47d214dac60b655de055abfd35b127c95f1dab4d1ac0ebd38ea',
     '__ZN9IOService10adjustBusyEi',
     'slot 100 (table index 614, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 100 = __ZN9IOService10adjustBusyEi @ 0xfffffff00b46c87c (90/90); dead: 134 ADRP '
     'sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b45bc7c, 0x88, '2bebb7e8db88090f401dfe965be4762d703db568576d1c673e67fd7e9c840043',
     '__ZN9IOService13matchLocationEPS_',
     'slot 103 (table index 617, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 103 = __ZN9IOService13matchLocationEPS_ @ 0xfffffff00b470ea8 (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b45ba10, 0x26c, '797a84219f65d5c89fb2f5fa6f381032e7cffa8f273f19bbc33659e7d727ffeb',
     '__ZN9IOService17addNeededResourceEPKc',
     'slot 104 (table index 618, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 104 = __ZN9IOService17addNeededResourceEPKc @ 0xfffffff00b46b2c4 (90/90); dead: '
     '134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b45b6b8, 0x180, 'eeb827354be2ce2e8c94751e0f44cd2d3677fbe5945b85189af09a5c985321e0',
     '__ZN9IOService17comparePropertiesEP12OSDictionaryP12OSCollection',
     'slot 107 (table index 621, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 107 = __ZN9IOService17comparePropertiesEP12OSDictionaryP12OSCollection @ '
     '0xfffffff00b470d00 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b455c48, 0x594, 'c0cc3ed46db1ac85439e334a08031d030f7728c0885ceb4036066fc215cbb359',
     '__ZN9IOService6detachEPS_',
     'slot 109 (table index 623, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 109 = __ZN9IOService6detachEPS_ @ 0xfffffff00b45d558 (90/90); dead: 134 ADRP sites '
     '/ 0 resolve, 0 data pointers.'),
    (0xfffffe000b455bc4, 0x84, '035aab8fbf121697410642de677883e8099372efb7c43c46e1e9368c8c4e7466',
     '__ZNK9IOService11getProviderEv',
     'slot 110 (table index 624, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 110 = __ZNK9IOService11getProviderEv @ 0xfffffff00b45f9e8 (90/90); dead: 134 ADRP '
     'sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b455b50, 0x74, 'bee98b92d5f11097c8205ceffef362321339e173423167aa2702975776fb258a',
     '__ZNK9IOService11getWorkLoopEv',
     'slot 111 (table index 625, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 111 = __ZNK9IOService11getWorkLoopEv @ 0xfffffff00b45fa78 (90/90); dead: 134 ADRP '
     'sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b4559bc, 0x158, 'ef80aeb988c46bfd613af4fe8b545e65a1116e191bb9eaeebb6eef110e8046da',
     '__ZNK9IOService23getOpenProviderIteratorEv',
     'slot 113 (table index 627, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 113 = __ZNK9IOService23getOpenProviderIteratorEv @ 0xfffffff00b45ff34 (90/90); '
     'dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b4554c8, 0x158, 'd0d969ee4e74e78e5698b4fd12a21ffae6eed20b9a7f036d9dc7600c13663662',
     '__ZNK9IOService21getOpenClientIteratorEv',
     'slot 116 (table index 630, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 116 = __ZNK9IOService21getOpenClientIteratorEv @ 0xfffffff00b46004c (90/90); dead: '
     '134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b454cd4, 0xc0, 'bf3be49ecb5c4e0306ecdc708e344c8b9a904bdeaebacc16c31ed1a19445a1d6',
     '__ZN9IOService20getDeviceMemoryCountEv',
     'slot 120 (table index 634, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 120 = __ZN9IOService20getDeviceMemoryCountEv @ 0xfffffff00b471690 (90/90); dead: '
     '134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b454bf8, 0xdc, '44e942eddfde605a2778b905e4e0cafd5a74816eec40159b4f27f9a582cb5851',
     '__ZN9IOService24getDeviceMemoryWithIndexEj',
     'slot 121 (table index 635, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 121 = __ZN9IOService24getDeviceMemoryWithIndexEj @ 0xfffffff00b471720 (90/90); '
     'dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b454b78, 0x80, 'cc626545fe074e66ddf3833069a125f3e9db9bcd2ccf9762348a0a917d793331',
     '__ZN9IOService24mapDeviceMemoryWithIndexEjj',
     'slot 122 (table index 636, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 122 = __ZN9IOService24mapDeviceMemoryWithIndexEjj @ 0xfffffff00b4717cc (90/90); '
     'dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b454aec, 0x8c, 'de04a413a435620ba2e1458e0440de84c26a9e3fb330cb3b3098b8bd995aa2b8',
     '__ZN9IOService15getDeviceMemoryEv',
     'slot 123 (table index 637, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 123 = __ZN9IOService15getDeviceMemoryEv @ 0xfffffff00b471858 (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b454990, 0x124, '4ec849b7662204928f42f49d7214c9d1c6bf0064a17d4690fa487c9d78ca2dde',
     '__ZN9IOService17registerInterruptEiP8OSObjectPFvS1_PvPS_iES2_',
     'slot 125 (table index 639, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 125 = __ZN9IOService17registerInterruptEiP8OSObjectPFvS1_PvPS_iES2_ @ '
     '0xfffffff00b471be4 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b4548a0, 0xf0, 'c09692a1dd8d6996f8aa493f782ce388045f8aa7c4bea8762701bc9032f33ccd',
     '__ZN9IOService19unregisterInterruptEi',
     'slot 126 (table index 640, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 126 = __ZN9IOService19unregisterInterruptEi @ 0xfffffff00b471dc8 (90/90); dead: '
     '134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b454798, 0x108, '7b97ed6066ef3cd49da251a5317b41825df889dbe40268f906733c9bdab22e8c',
     '__ZN9IOService16getInterruptTypeEiPi',
     'slot 127 (table index 641, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 127 = __ZN9IOService16getInterruptTypeEiPi @ 0xfffffff00b472420 (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b4546d8, 0xc0, 'de100831ebad3b709275768103d7e71d865398a3817f3b40f3bb1fede464b10f',
     '__ZN9IOService15enableInterruptEi',
     'slot 128 (table index 642, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 128 = __ZN9IOService15enableInterruptEi @ 0xfffffff00b47250c (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b454618, 0xc0, 'd913c138dbd410c0c6601f0d904e6f6354b2c3a31c41f50046f16457cd4c2c3f',
     '__ZN9IOService16disableInterruptEi',
     'slot 129 (table index 643, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 129 = __ZN9IOService16disableInterruptEi @ 0xfffffff00b4725c4 (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b45423c, 0xc0, 'a87cdf95b40be58b8d0dad408ae24aa00c05dd42dde964970fd2000c7aa69b5d',
     '__ZN9IOService14causeInterruptEi',
     'slot 130 (table index 644, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 130 = __ZN9IOService14causeInterruptEi @ 0xfffffff00b47267c (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b453df0, 0x42c, '1452aee711d0198bf19e3989989eb55f013a47b0de35526be2f88a385893f581',
     '__ZN9IOService13messageClientEjP8OSObjectPvm',
     'slot 133 (table index 647, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 133 = __ZN9IOService13messageClientEjP8OSObjectPvm @ 0xfffffff00b4612a0 (90/90); '
     'dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b4532e0, 0x144, '94bee153a6d044a077a39a98a1c20527ce11ed89e55dbb824cc2f8fd486b2a1f',
     '__ZN9IOService16registerInterestEPK8OSSymbolPFiPvS3_jPS_S3_mES3_S3_',
     'slot 135 (table index 649, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 135 = __ZN9IOService16registerInterestEPK8OSSymbolPFiPvS3_jPS_S3_mES3_S3_ @ '
     '0xfffffff00b461854 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b452aec, 0x384, 'd2945a18f27898079588fd90023d410c4ecae68e7aceaa11ec1c32b101fc5b0f',
     '__ZN9IOService13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient',
     'slot 140 (table index 654, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 140 = __ZN9IOService13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient @ '
     '0xfffffff00b47100c (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b452868, 0x130, '513fd041b8aa5ef3cb4ded4f1b6525a5529d034f5c72e906280ae98489025d3d',
     '__ZN9IOService15errnoFromReturnEi',
     'slot 143 (table index 657, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 143 = __ZN9IOService15errnoFromReturnEi @ 0xfffffff00b47148c (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b48ac84, 0x1b8, '47a2e07febe5d28077b1ee3322086270601b3bad65b6f4bf561aed173797b006',
     '__ZN9IOService6PMstopEv',
     'slot 145 (table index 659, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 145 = __ZN9IOService6PMstopEv @ 0xfffffff00b476244 (90/90); dead: 134 ADRP sites / '
     '0 resolve, 0 data pointers.'),
    (0xfffffe000b48ac40, 0x44, 'bc2c9e2d367fbf0c00049bb2fde42d8468d4d8c2a57b5c3f9152fd22aa91cdce',
     '__ZN9IOService10joinPMtreeEPS_',
     'slot 146 (table index 660, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 146 = __ZN9IOService10joinPMtreeEPS_ @ 0xfffffff00b4761cc (90/90); dead: 134 ADRP '
     'sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b48bd84, 0x4dc, '28df6910a722d4d48557626596729d0da4f5ab59abbd3fc10d6667b78052a3e3',
     '__ZN9IOService19registerPowerDriverEPS_P14IOPMPowerStatem',
     'slot 147 (table index 661, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 147 = __ZN9IOService19registerPowerDriverEPS_P14IOPMPowerStatem @ '
     '0xfffffff00b478be8 (90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b48dc54, 0x4c, '5e9af1ae33664b20427a3b51a0be7f756798d20d960de2b3ceb38d8405353909',
     '__ZN9IOService17getAggressivenessEmPm',
     'slot 151 (table index 665, shift-514 alignment, anchor gap 2); native __ZTV9IOService '
     'slot 151 = __ZN9IOService17getAggressivenessEmPm @ 0xfffffff00b47f034 (90/90); dead: '
     '134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b48b010, 0x6e0, '2060a2928d1538c9e4e8e1c5f8445dfd07c6006da88fa28bc1c250f81282025c',
     '__ZN9IOService13addPowerChildEPS_',
     'slot 152 (table index 666, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 152 = __ZN9IOService13addPowerChildEPS_ @ 0xfffffff00b477094 (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b48bb44, 0x240, '20dfb50540702101ea6ef94ebd454c17e0170530a994617d4eb052e7f9cfaeb7',
     '__ZN9IOService16removePowerChildEP17IOPowerConnection',
     'slot 153 (table index 667, shift-514 alignment, anchor gap 4); native __ZTV9IOService '
     'slot 153 = __ZN9IOService16removePowerChildEP17IOPowerConnection @ 0xfffffff00b478560 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b48da10, 0xec, 'b1d69f03f3bd66846548667313acd86128cb39cc19bd389c421bf969c9a4b252',
     '__ZN9IOService18setIdleTimerPeriodEm',
     'slot 154 (table index 668, shift-514 alignment, anchor gap 5); native __ZTV9IOService '
     'slot 154 = __ZN9IOService18setIdleTimerPeriodEm @ 0xfffffff00b47ea98 (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b48f11c, 0x80, 'a8bde0dda355f6d1b9088693fbdc81cf302ba6967d00c6d63864e51e30dd22aa',
     '__ZN9IOService27maxCapabilityForDomainStateEm',
     'slot 156 (table index 670, shift-514 alignment, anchor gap 5); native __ZTV9IOService '
     'slot 156 = __ZN9IOService27maxCapabilityForDomainStateEm @ 0xfffffff00b489604 (90/90); '
     'dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b48f19c, 0x8c, 'a0e424db5157ab24b9c9357269221fd16c0c652617234b289c95b64d0d1acc3b',
     '__ZN9IOService31initialPowerStateForDomainStateEm',
     'slot 157 (table index 671, shift-514 alignment, anchor gap 4); native __ZTV9IOService '
     'slot 157 = __ZN9IOService31initialPowerStateForDomainStateEm @ 0xfffffff00b489914 '
     '(90/90); dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b48f228, 0x80, 'a8bde0dda355f6d1b9088693fbdc81cf302ba6967d00c6d63864e51e30dd22aa',
     '__ZN9IOService24powerStateForDomainStateEm',
     'slot 158 (table index 672, shift-514 alignment, anchor gap 3); native __ZTV9IOService '
     'slot 158 = __ZN9IOService24powerStateForDomainStateEm @ 0xfffffff00b489988 (90/90); '
     'dead: 134 ADRP sites / 0 resolve, 0 data pointers.'),
    (0xfffffe000b48e408, 0x94, 'b484d72a4af16cedd2fb5c91eb1ed22f751cf412b52ad20d9ed615c9d3a610fb',
     '__ZN9IOService16allowPowerChangeEm',
     'slot 165 (table index 679, shift-514 alignment, anchor gap 1); native __ZTV9IOService '
     'slot 165 = __ZN9IOService16allowPowerChangeEm @ 0xfffffff00b4889c0 (90/90); dead: 134 '
     'ADRP sites / 0 resolve, 0 data pointers.'),
]

# Group D: the 12 PINNABLE-EXACT missing-data targets of the hw50 report
# (chair122 review: 122 unique targets, 433 owner/target pairs).  Data pins
# use the kit's reviewed-data schema (original, native_symbol, addend,
# evidence); the mechanism requires recorded evidence and a native symbol
# resolving to exactly one address, and recomputes no size/digest for data
# entries (only function pins carry original_sha256, re-hashed by
# anchor_reviewed).  Every identity was re-verified programmatically before
# pinning: the section+offset translation into the 24A446 fileset reference
# lands on the symbol exactly (unique in the reference symtab), the original
# VA sits in the claimed section of the com.apple.kernel entry, and the
# December native kernel (kernel.macho, 56a76f...) defines the symbol exactly
# once with a kit-compatible N_SECT kind.  The 11 dtrace run members share a
# uniform native delta (native = original + 0x1effffac000) across the run.
PINS_D = [
    ('0xfffffe000b891468', '_dtrace_statvar_maxsize_max', 0,
     '__DATA,__data dtrace kext-facing target of the 0x40-spaced run '
     '0xfffffe000b891468..0x768 (apfs/lifs fixup owners). Section+offset '
     'translation into the 24A446 fileset reference lands on '
     '_dtrace_statvar_maxsize_max as the sole symbol at the translated VA '
     '(re-verified); the December native kernel defines it exactly once at '
     'the run-consistent address (native = original + 0x1effffac000, uniform '
     'across all 11 proven run members; re-verified in the kernel.macho '
     'entry symtabs). dtrace tunable content differs across builds as '
     'expected.'),
    ('0xfffffe000b8914a8', '_dtrace_strsize_max', 0,
     '__DATA,__data dtrace kext-facing target of the 0x40-spaced run '
     '0xfffffe000b891468..0x768 (apfs/lifs fixup owners). Section+offset '
     'translation into the 24A446 fileset reference lands on '
     '_dtrace_strsize_max as the sole symbol at the translated VA '
     '(re-verified); the December native kernel defines it exactly once at '
     'the run-consistent address (native = original + 0x1effffac000, uniform '
     'across all 11 proven run members). dtrace tunable content differs '
     'across builds as expected.'),
    ('0xfffffe000b891528', '_dtrace_buflimit_max', 0,
     '__DATA,__data dtrace kext-facing target of the 0x40-spaced run '
     '0xfffffe000b891468..0x768 (apfs/lifs fixup owners). Section+offset '
     'translation into the 24A446 fileset reference lands on '
     '_dtrace_buflimit_max as the sole symbol at the translated VA '
     '(re-verified); the December native kernel defines it exactly once at '
     'the run-consistent address (native = original + 0x1effffac000, uniform '
     'across all 11 proven run members). dtrace tunable content differs '
     'across builds as expected.'),
    ('0xfffffe000b891568', '_dtrace_deadman_user', 0,
     '__DATA,__data dtrace kext-facing target of the 0x40-spaced run '
     '0xfffffe000b891468..0x768 (apfs/lifs fixup owners). Section+offset '
     'translation into the 24A446 fileset reference lands on '
     '_dtrace_deadman_user as the sole symbol at the translated VA '
     '(re-verified); the December native kernel defines it exactly once at '
     'the run-consistent address (native = original + 0x1effffac000, uniform '
     'across all 11 proven run members). dtrace tunable content differs '
     'across builds as expected.'),
    ('0xfffffe000b8915e8', '_dtrace_probe_create.site', 0,
     '__DATA,__data dtrace kext-facing target of the 0x40-spaced run '
     '0xfffffe000b891468..0x768 (apfs/lifs fixup owners). Section+offset '
     'translation into the 24A446 fileset reference lands on '
     '_dtrace_probe_create.site as the sole symbol at the translated VA '
     '(re-verified); the December native kernel defines it exactly once at '
     'the run-consistent address (native = original + 0x1effffac000, uniform '
     'across all 11 proven run members). Probe-site descriptor content '
     'differs across builds as expected.'),
    ('0xfffffe000b891628', '_dtrace_init.site', 0,
     '__DATA,__data dtrace kext-facing target of the 0x40-spaced run '
     '0xfffffe000b891468..0x768 (apfs/lifs fixup owners). Section+offset '
     'translation into the 24A446 fileset reference lands on '
     '_dtrace_init.site as the sole symbol at the translated VA '
     '(re-verified); the December native kernel defines it exactly once at '
     'the run-consistent address (native = original + 0x1effffac000, uniform '
     'across all 11 proven run members). Probe-site descriptor content '
     'differs across builds as expected.'),
    ('0xfffffe000b891668', '_dtrace_strref.site', 0,
     '__DATA,__data dtrace kext-facing target of the 0x40-spaced run '
     '0xfffffe000b891468..0x768 (apfs/lifs fixup owners). Section+offset '
     'translation into the 24A446 fileset reference lands on '
     '_dtrace_strref.site as the sole symbol at the translated VA '
     '(re-verified); the December native kernel defines it exactly once at '
     'the run-consistent address (native = original + 0x1effffac000, uniform '
     'across all 11 proven run members). Probe-site descriptor content '
     'differs across builds as expected.'),
    ('0xfffffe000b8916a8', '_dtrace_hash_resize.site', 0,
     '__DATA,__data dtrace kext-facing target of the 0x40-spaced run '
     '0xfffffe000b891468..0x768 (apfs/lifs fixup owners). Section+offset '
     'translation into the 24A446 fileset reference lands on '
     '_dtrace_hash_resize.site as the sole symbol at the translated VA '
     '(re-verified); the December native kernel defines it exactly once at '
     'the run-consistent address (native = original + 0x1effffac000, uniform '
     'across all 11 proven run members). Probe-site descriptor content '
     'differs across builds as expected.'),
    ('0xfffffe000b8916e8', '_dtrace_ecb_add.site.76', 0,
     '__DATA,__data dtrace kext-facing target, run slot 10 of the 0x40-spaced '
     'run 0xfffffe000b891468..0x768 (apfs/lifs fixup owners). Section+offset '
     'translation into the 24A446 fileset reference lands on '
     '_dtrace_ecb_add.site.69 as the sole symbol at the translated VA '
     '(re-verified). The .NN suffix is a build-local linker-uniquifier, not '
     'part of the identity: the reference and the December native each carry '
     'two _dtrace_ecb_add.site symbols with different suffixes (.69 vs .76), '
     'the same pattern recurs for _dtrace_init.site (.46/.53) and '
     '_dtrace_ecb_aggregation_create.site (.70/.77), and the two runs align '
     '1:1 across all 16 window symbols, so position is the identity. The '
     'uniform native delta 0x1effffac000 (verified across all 11 proven run '
     'members) predicts the native slot __DATA base 0xfffffff00b834000 + '
     'original offset 0x96e8 = 0xfffffff00b83d6e8, whose sole defined symbol '
     '(N_SECT, unique natively) is _dtrace_ecb_add.site.76. The kit binds '
     'only on an exact unique native name, so a future renumbering can '
     'degrade this pin to a skip, never misbind it.'),
    ('0xfffffe000b891728', '_dtrace_ecb_aggregation_create.site', 0,
     '__DATA,__data dtrace kext-facing target of the 0x40-spaced run '
     '0xfffffe000b891468..0x768 (apfs/lifs fixup owners). Section+offset '
     'translation into the 24A446 fileset reference lands on '
     '_dtrace_ecb_aggregation_create.site as the sole symbol at the '
     'translated VA (re-verified); the December native kernel defines it '
     'exactly once at the run-consistent address (native = original + '
     '0x1effffac000, uniform across all 11 proven run members). Probe-site '
     'descriptor content differs across builds as expected.'),
    ('0xfffffe000b891768', '_dtrace_format_add.site', 0,
     '__DATA,__data dtrace kext-facing target of the 0x40-spaced run '
     '0xfffffe000b891468..0x768 (apfs/lifs fixup owners). Section+offset '
     'translation into the 24A446 fileset reference lands on '
     '_dtrace_format_add.site as the sole symbol at the translated VA '
     '(re-verified); the December native kernel defines it exactly once at '
     'the run-consistent address (native = original + 0x1effffac000, uniform '
     'across all 11 proven run members). Probe-site descriptor content '
     'differs across builds as expected.'),
    ('0xfffffe000b92afa8', '_buffer_map', 0,
     '__DATA,__common kext-facing target (IOHIDFamily/'
     'AppleUSBHostMergeProperties fixup owners). Section+offset translation '
     'into the 24A446 fileset reference lands on _buffer_map as the sole '
     'symbol at the translated VA inside the reference __common (re-verified)'
     '; the December native kernel defines _buffer_map exactly once, in its '
     'own __DATA,__common. Zero-filled common object: no content fingerprint '
     'exists on either side (the original address carries no file-backed '
     'bytes), so the reference name identity is the proof.'),
]

# Group E: the INFERRED-16 candidates of the chair122 re-run (2026-12-17), verdicts in
# inferred16-verdicts.md. Same reviewed-data schema as group D. Fifteen PIN-READY rows:
# 12 vtable/metaClass identities (addend 0) and 3 dtrace run members with an addend
# (the kit accepts integer addends, fileset_emit.py:677-680). The 16th candidate
# (0xfffffe0007f02a80) is HOLD: the imported object sits at __ZTV20RootDomainUserClient
# - 0x20 and has no defined native symbol to bind, so it is deliberately absent.
# Every native symbol is unique and none overlaps group D.
PINS_E = [
    ('0xfffffe0007ed8178', '__ZTV12IOUserClient', 0,
     '__DATA_CONST,__const 187-slot vtable: slot-kind pattern + PAC diversity words equal the 24A446 fileset reference and the December native __ZTV12IOUserClient exactly (recomputed); 53 paired slot targets agree by name, the single mismatch is the proven slot-142 refmode pairing artifact (shared IOService::stringFromReturn slot mispaired to _lt_test_locks by a string heuristic whose native field resolves to no defined symbol); runner-up layout 52/2. Original VA is the vtable header (7 native kext GOT imports resolve to the symbol exactly).'),
    ('0xfffffe0007f03118', '__ZTV16IOUserClient2022', 0,
     '__DATA_CONST,__const 189-slot vtable: kinds + PAC diversity words equal the reference and December native __ZTV16IOUserClient2022 over the 188-slot overlap (recomputed); 54 paired slot targets agree by name, single mismatch is the proven slot-142 pairing artifact; runner-up 53/2. Original VA is the vtable header (AppleARMPlatform and IOAccessoryManager GOT entries resolve to the symbol exactly).'),
    ('0xfffffe0007ece208', '__ZTV15IORegistryEntry', 0,
     '__DATA_CONST,__const 76-slot vtable: kinds + PAC diversity words equal the reference and December native __ZTV15IORegistryEntry exactly (recomputed); 16 paired slot targets agree with zero mismatches; the kinds pattern is unique among all reference __ZTV tables. Original VA is the vtable header (AppleARMPlatform and IODARTFamily GOT entries resolve to the symbol exactly).'),
    ('0xfffffe0007ecc1f8', '__ZN8IOMapper9metaClassE', 0,
     '__DATA_CONST,__const gMetaClass pointer object at __ZTV8IOMapper - 0x10 (the adjacent 175-slot vtable 0xfffffe0007ecc208 is layout-identical to the reference and native __ZTV8IOMapper, 58/1); both the reference and the December native define __ZN8IOMapper9metaClassE exactly 0x10 before the vtable (sole native definition) and the object content points at the IOMapper and IOService OSMetaClass instances, the pattern proven by the owner-import-resolved f06128/ec9f88 cases.'),
    ('0xfffffe0007ed4ba8', '__ZTV21IOInterruptController', 0,
     '__DATA_CONST,__const 187-slot vtable: kinds + PAC diversity words equal the reference and December native __ZTV21IOInterruptController over the 186-slot overlap (recomputed); 53 paired slot targets agree by name, single mismatch is the proven slot-142 pairing artifact; the kinds pattern is unique among all reference __ZTV tables. Original VA is the vtable header (AppleARMPlatform GOT entry resolves to the symbol exactly).'),
    ('0xfffffe000b8913e8', '_arm64_backtrace_test_fault_handler.site', -16,
     '__DATA,__data dtrace run member (apfs/lifs fixup owners, 2 sites). The uniform run delta 0x1effffac000 is verified across all 11 pinned run members; it predicts the native slot 0xfffffff00b83d3e8, which carries no defined symbol. The nearest unique native symbol _arm64_backtrace_test_fault_handler.site sits 0x10 above with the identical gap on the reference side, so the bind is symbol + (-0x10).'),
    ('0xfffffe000b891428', '_llc_dropped_events', 16,
     '__DATA,__data dtrace run member (apfs/lifs fixup owners, 5 sites). Uniform run delta 0x1effffac000 verified on all 11 pinned run members predicts the native slot 0xfffffff00b83d428, which carries no defined symbol; the nearest unique native symbol _llc_dropped_events sits 0x10 below with the identical reference-side gap, so the bind is symbol + 0x10.'),
    ('0xfffffe000b8915a8', '_dtrace_provider_ops', 16,
     '__DATA,__data dtrace run member (apfs/lifs fixup owners, 6 sites). Uniform run delta 0x1effffac000 predicts the native slot 0xfffffff00b83d5a8, which carries no defined symbol; _dtrace_provider_ops is the sole kit-compatible N_SECT definition 0x10 below with the identical reference-side gap, so the bind is symbol + 0x10 (a same-name private-external nlist at 0xfffffff007c55598 is not a competing definition).'),
    ('0xfffffe0007ec49d8', '__ZTV12OSCollection', 0,
     '__DATA_CONST,__const 27-slot vtable: exact length, kinds + PAC diversity words full match; 13 paired slot targets agree by name with zero mismatches; the layout is unique among reference __ZTV tables (runner-up OSNumber 2/11); native name unique.'),
    ('0xfffffe0007ecc208', '__ZTV8IOMapper', 0,
     '__DATA_CONST,__const 175-slot vtable header: kinds + PAC diversity words equal the 24A446 reference and December native __ZTV8IOMapper exactly (three-way content identical, recomputed); 58 paired slot targets agree by name, the single mismatch is the proven slot-142 refmode pairing artifact; runner-up IOPMrootDomain 46/13. Companion object 0xfffffe0007ecc1f8 is the gMetaClass pointer at -0x10, pinned separately.'),
    ('0xfffffe0007ece498', '__ZTV18IODTPlatformExpert', 0,
     '__DATA_CONST,__const 216-slot vtable: kinds + PAC diversity words match; 59 paired slot targets agree by name, single mismatch is the proven slot-142 pairing artifact; runner-up ArmDTPlatform 57/3 with three real mismatches. Original VA is the vtable header (vstart 0).'),
    ('0xfffffe0007ecff08', '__ZTV12IOPlatformIO', 0,
     '__DATA_CONST,__const 170-slot vtable: 52 paired slot targets agree by name vs IOPlatformIO (runner-up IOPMPowerSource 51/2 carries a real second mismatch at slot 168: original ___cxa_pure_virtual vs ref-IPS updateStatus); the single mismatch is the proven slot-142 pairing artifact. The neighbouring 0xfffffe0007ec9f88 object was independently adjudicated as IOPMPowerSource gMetaClass, leaving this as the only IPS/IOP-layout table.'),
    ('0xfffffe0007ed0500', '__ZTV5IOCPU', 0,
     '__DATA_CONST,__const 185-slot vtable: 63 paired slot targets agree by name, single mismatch is the proven slot-142 pairing artifact; runner-up ArmCpu 58/6 with six real mismatches. Original VA is the vtable header (vstart 0).'),
    ('0xfffffe0007f056e0', '__ZTV17IONVRAMController', 0,
     '__DATA_CONST,__const 174-slot vtable: the only reference __ZTV candidate matching the slot-kind pattern; 52 paired slot targets agree by name, single mismatch is the proven slot-142 pairing artifact. Original VA is the vtable header (vstart 0).'),
    ('0xfffffe0007f06128', '__ZN14IOPMrootDomain9metaClassE', 0,
     '__DATA_CONST,__const gMetaClass pointer object at __ZTV14IOPMrootDomain - 0x10 (vstart 16: the adjacent 175-slot table scores 59/1 vs ref __ZTV14IOPMrootDomain). Reference and native both name __ZN<c>9metaClassE at __ZTV<c> - 0x10; the object content follows the gMetaClass-pointer pattern corroborated by the f06128/ec9f88 owner-import cases.'),
]

# Interior-kext-load target: ml_get_timebase() is referenced by 25 retained
# kexts but was not paired (the map has no entry for it), so every call went to
# the unmapped-function stub (hardware panic 0xac1536c, x1 slot target
# 0xfffffff00aecef24). Verified: the 48-byte reference function starts at
# 0xfffffe000aecef24 with sha256 abb7c19e..., and its code is exactly
# getCpuDatap()->cpu_base_timebase + CNTVCTSS_EL0 with the retry loop.
PINS_B += [
    (0xfffffe000aecef24, 48, 'abb7c19ec8e64fd9442b0ac63d517c44dd947f80781419e9cf943ce14161035b',
     '_ml_get_timebase',
     'Exact 48-byte reference function at an LC_FUNCTION_STARTS entry: mrs getCpuData, '
     'reads cpu_base_timebase and CNTVCTSS_EL0 with the S2R retry loop, returns clock+timebase. '
     '25 retained kexts reference it and every call was redirected to the unmapped-function stub.'),
]
assert len(PINS) == 19 and len(PINS_B) == 12 and len(PINS_C) == 90, \
    (len(PINS), len(PINS_B), len(PINS_C))
assert len({pin[0] for pin in PINS + PINS_B + PINS_C}) == 121
assert len({pin[3] for pin in PINS_C}) == 90, 'PINS_C native symbols must be unique'
assert len(DATA) == 3 and len(PINS_D) == 12, (len(DATA), len(PINS_D))
assert len(PINS_E) == 15, len(PINS_E)
assert len({pin[0] for pin in DATA + PINS_D + PINS_E}) == 30, 'data targets must be unique'
assert len({pin[1] for pin in PINS_D + PINS_E}) == 27, 'PINS_D/PINS_E native symbols must be unique'
assert not ({pin[1] for pin in PINS_D + PINS_E} & {pin[1] for pin in DATA}), \
    'PINS_D/PINS_E and DATA native symbols must not overlap'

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
        if any(entry.get('original') == pin[0] for pin in DATA + PINS_D + PINS_E):
            raise SystemExit(f'::error::data target {entry["original"]} already reviewed in {path}')
    for entry in other.get('functions', []):
        if any(entry.get('original') == hex(pin[0]) for pin in PINS + PINS_B + PINS_C):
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
        for original, size, digest, symbol, evidence in PINS_B] + [
        {'original': hex(original), 'original_size': size, 'original_sha256': digest,
         'native_symbol': symbol, 'evidence': evidence}
        for original, size, digest, symbol, evidence in PINS_C],
    'data': [{'original': original, 'native_symbol': symbol, 'addend': addend, 'evidence': evidence}
             for original, symbol, addend, evidence in DATA + PINS_D + PINS_E],
}
assert len(payload['functions']) == 121 and len(payload['data']) == 30, \
    (len(payload['functions']), len(payload['data']))
out.write_text(json.dumps(payload, indent=1) + '\n')
print(f'P0 pins: {len(payload["functions"])} functions, {len(payload["data"])} data in {out.name}')
