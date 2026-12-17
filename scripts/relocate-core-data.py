#!/usr/bin/env python3
"""Relocate selected XNU-core __DATA sections into __UNIXNU_RW.

The native-fit check pins native __DATA at the collection __DATA va and the
first retained kext segment (com.apple.kec.Libm,__DATA) sits at +0x1e8000, so
native __DATA vmsize must stay <= 0x1e8000 (fileset_layout.py:244). After the
tree-wide archive relocation the remainder is XNU core itself; this pass moves
ONLY the explicitly allowed sections (default: the non-bss writable ones,
which are plain zeroed/initialised storage) into __UNIXNU_RW, which the kit
allocates (fileset_layout.py:139-148) and arm_vm_init maps RWNX
(patches/xnu-12377/uke-iris-kernel-segments.patch).

Never moves __bss/__common (real kernel state such as zone and vm structures)
unless named explicitly with --sections.

Usage: relocate-core-data.py <tree-root> [--sections __lock_grp,__refgrps,...]
"""
import argparse
import struct
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('root', type=Path)
parser.add_argument('--sections', default='__lock_grp,__refgrps,__data',
                    help='comma-separated __DATA section names to relocate')
parser.add_argument('--exclude-path', default='',
                    help='comma-separated path fragments whose objects are left untouched '
                         '(early arch boot state stays in __DATA)')
args = parser.parse_args()
root = args.root.resolve()
allowed = {name.encode() for name in args.sections.split(',') if name}
excluded = tuple(fragment for fragment in args.exclude_path.split(',') if fragment)
xnu = root / 'build/xnu/ios-obj'
if not xnu.is_dir():
    raise SystemExit(f'::error::{xnu} missing')
objects = sorted(xnu.rglob('*.o'))
total_sections = total_bytes = 0
by_section = {}
for obj_path in objects:
    if excluded and any(fragment in str(obj_path.relative_to(root)) for fragment in excluded):
        continue
    try:
        raw = bytearray(obj_path.read_bytes())
        if len(raw) < 32:
            continue
        magic, cpu, _, kind, count = struct.unpack_from('<5I', raw, 0)
        if (magic, cpu) != (0xfeedfacf, 0x0100000c):
            continue
        at, changed = 32, False
        for _ in range(count):
            command, length = struct.unpack_from('<2I', raw, at)
            if command == 0x19:
                sections, = struct.unpack_from('<I', raw, at + 64)
                for section in range(at + 72, at + 72 + 80 * sections, 80):
                    name = bytes(raw[section:section + 16]).rstrip(b'\0')
                    segment = bytes(raw[section + 16:section + 32]).rstrip(b'\0')
                    if segment == b'__DATA' and name in allowed:
                        size, = struct.unpack_from('<Q', raw, section + 40)
                        raw[section + 16:section + 32] = b'__UNIXNU_RW'.ljust(16, b'\0')
                        total_sections += 1
                        total_bytes += size
                        by_section[name.decode()] = by_section.get(name.decode(), 0) + size
                        changed = True
            at += length
        if changed:
            obj_path.write_bytes(raw)
    except (OSError, struct.error) as error:
        raise SystemExit(f'::error::{obj_path}: {error}')
for name, size in sorted(by_section.items()):
    print(f'{name}: {size:#x}')
print(f'TOTAL: {total_sections} sections, {total_bytes:#x} bytes moved from XNU core __DATA into __UNIXNU_RW')
