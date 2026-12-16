#!/usr/bin/env python3
"""Relocate writable data of the kernel's extra archives into __UNIXNU_RW.

Native __DATA is pinned at the collection __DATA va and the first retained kext
segment (com.apple.kec.Libm,__DATA) sits at +0x1e8000, so the native __DATA
vmsize must stay <= 0x1e8000 (kits/XnuPrelink/fileset_layout.py:244 refuses the
placement otherwise, run 49887636486). __UNIXNU_RW is the contract-legal
overflow storage: the kit allocates it (fileset_layout.py:139-148, RW is exempt
from the size==filesize rule) and arm_vm_init maps it RWNX
(patches/xnu-12377/uke-iris-kernel-segments.patch).

This pass walks the tree's top-level build/ archive directories (never
build/xnu or build/xnu-prelink, whose objects are the kernel itself) and, for
every ARM64 Mach-O object, renames the segment of its __DATA __data/__bss/
__common sections to __UNIXNU_RW. Only the 16-byte segment-name field changes:
section ordinals, relocations, alignment and contents are untouched, so every
relocated byte stays identical. Already-relocated objects are skipped, so the
pass is idempotent and composes with the per-builder surgeries.

Usage: relocate-native-data.py <tree-root>
"""
import struct
import sys
from pathlib import Path

root = Path(sys.argv[1] if len(sys.argv) > 1 else '.').resolve()
build = root / 'build'
if not build.is_dir():
    raise SystemExit(f'::error::{build} missing')
EXCLUDED = {'xnu', 'xnu-prelink'}
objects = sorted(p for d in build.iterdir() if d.is_dir() and d.name not in EXCLUDED
                 for p in d.rglob('*.o'))
total_moved = total_bytes = 0
touched = []
for obj_path in objects:
    try:
        raw = bytearray(obj_path.read_bytes())
        if len(raw) < 32:
            continue
        magic, cpu, _, kind, count = struct.unpack_from('<5I', raw, 0)
        if (magic, cpu) != (0xfeedfacf, 0x0100000c):
            continue
        at, moved, freed = 32, 0, 0
        for _ in range(count):
            command, length = struct.unpack_from('<2I', raw, at)
            if command == 0x19:  # LC_SEGMENT_64
                sections, = struct.unpack_from('<I', raw, at + 64)
                for section in range(at + 72, at + 72 + 80 * sections, 80):
                    name = raw[section:section + 16].rstrip(b'\0')
                    segment = raw[section + 16:section + 32].rstrip(b'\0')
                    if segment == b'__DATA' and name in (b'__data', b'__bss', b'__common'):
                        raw[section + 16:section + 32] = b'__UNIXNU_RW'.ljust(16, b'\0')
                        moved += 1
                        freed += struct.unpack_from('<Q', raw, section + 40)[0]
            at += length
        if moved:
            obj_path.write_bytes(raw)
            total_moved += moved
            total_bytes += freed
            touched.append((obj_path.relative_to(root), moved, freed))
    except (OSError, struct.error) as error:
        raise SystemExit(f'::error::{obj_path}: {error}')
for path, moved, freed in touched:
    print(f'{path}: {moved} sections, {freed:#x} bytes -> __UNIXNU_RW')
print(f'TOTAL: {len(touched)} objects, {total_moved} sections, {total_bytes:#x} bytes moved out of native __DATA')
