#!/usr/bin/env python3
"""Relocate writable data of the kernel's extra archives into __UNIXNU_RW.

Native __DATA is pinned at the collection __DATA va and the first retained kext
segment (com.apple.kec.Libm,__DATA) sits at +0x1e8000, so the native __DATA
vmsize must stay <= 0x1e8000 (kits/XnuPrelink/fileset_layout.py:244 refuses the
placement otherwise). __UNIXNU_RW is the contract-legal overflow storage: the
kit allocates it (fileset_layout.py:139-148, RW is exempt from the
size==filesize rule) and arm_vm_init maps it RWNX
(patches/xnu-12377/uke-iris-kernel-segments.patch).

Every ARM64 Mach-O object under the tree's top-level build/ archive
directories - as a loose .o file AND as a member inside every .a archive - has
the segment of its __DATA __data/__bss/__common sections renamed to
__UNIXNU_RW. build/xnu and build/xnu-prelink are excluded: those objects are
the kernel itself and are handled by relocate-core-data.py.

Only the 16-byte segment-name field changes: section ordinals, relocations,
alignment and contents are untouched, so every relocated byte stays identical
and archive member sizes (and therefore headers and the symbol index) stay
valid. Already-relocated objects are skipped, so the pass is idempotent and
composes with the per-builder surgeries.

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
directories = [d for d in build.iterdir() if d.is_dir() and d.name not in EXCLUDED]
# The kernel links its core from intermediate archives under build/xnu: those
# members need the pass too or the kernel __bss never moves. Only __bss is
# relocated there; __common (zone/vm state) stays in __DATA.
archive_directories = [d for d in build.iterdir() if d.is_dir() and d.name != 'xnu-prelink']
CORE_SECTIONS = {b'__bss'}


def relocate_macho(raw, allowed=(b'__data', b'__bss', b'__common')):
    """Rename allowed __DATA sections to __UNIXNU_RW, in place."""
    if len(raw) < 32:
        return 0, 0
    magic, cpu, _, kind, count = struct.unpack_from('<5I', raw, 0)
    if (magic, cpu) != (0xfeedfacf, 0x0100000c):
        return 0, 0
    at, moved, freed = 32, 0, 0
    for _ in range(count):
        command, length = struct.unpack_from('<2I', raw, at)
        if command == 0x19:  # LC_SEGMENT_64
            sections, = struct.unpack_from('<I', raw, at + 64)
            for section in range(at + 72, at + 72 + 80 * sections, 80):
                name = bytes(raw[section:section + 16]).rstrip(b'\0')
                segment = bytes(raw[section + 16:section + 32]).rstrip(b'\0')
                if segment == b'__DATA' and name in allowed:
                    raw[section + 16:section + 32] = b'__UNIXNU_RW'.ljust(16, b'\0')
                    moved += 1
                    freed += struct.unpack_from('<Q', raw, section + 40)[0]
        at += length
    return moved, freed


def relocate_archive(path, allowed=(b'__data', b'__bss', b'__common')):
    """Patch every Mach-O member of a static archive in place.

    Member sizes never change (only segname bytes), so headers, offsets and
    the symbol index stay valid untouched.
    """
    data = bytearray(path.read_bytes())
    if data[:8] != b'!<arch>\n':
        return 0, 0
    at, moved, freed, changed, members, machos = 8, 0, 0, False, 0, 0
    while at + 60 <= len(data):
        header = data[at:at + 60]
        if header[58:60] != b'`\n':
            break
        try:
            size = int(bytes(header[48:58]).decode().strip())
        except ValueError:
            break
        member = at + 60
        # BSD ar extended names: the name field is '#1/<len>' and the real name
        # is prepended to the member payload, so the Mach-O starts at +len.
        name_field = bytes(header[:16])
        payload = member
        if name_field.startswith(b'#1/'):
            try:
                payload = member + int(name_field[3:].strip())
            except ValueError:
                payload = member
        chunk = bytearray(data[payload:member + size])
        members += 1
        if len(chunk) >= 8 and chunk[:4] in (b'\xcf\xfa\xed\xfe', b'\xca\xfe\xba\xbe'):
            machos += 1
        m, f = relocate_macho(chunk, allowed)
        if m:
            data[payload:member + size] = chunk
            moved += m
            freed += f
            changed = True
        at = member + size + (size & 1)
    if members:
        print(f'  {path.name}: {members} members, {machos} mach-o, {moved} sections moved')
    if changed:
        path.write_bytes(data)
    return moved, freed


total_moved = total_bytes = 0
loose = archives = scanned = 0
for directory in directories:
    for obj_path in sorted(directory.rglob('*.o')):
        try:
            raw = bytearray(obj_path.read_bytes())
        except OSError as error:
            raise SystemExit(f'::error::{obj_path}: {error}')
        moved, freed = relocate_macho(raw)
        if moved:
            obj_path.write_bytes(raw)
            total_moved += moved
            total_bytes += freed
            loose += 1
for directory in archive_directories:
    found = sorted(directory.rglob('*.a'))
    if found:
        print(f'scan {directory.relative_to(root)}: {len(found)} archive(s)')
    for archive_path in found:
        scanned += 1
        allowed = CORE_SECTIONS if directory.name == 'xnu' else (b'__data', b'__bss', b'__common')
        moved, freed = relocate_archive(archive_path, allowed)
        if moved:
            total_moved += moved
            total_bytes += freed
            archives += 1
            print(f'{archive_path.relative_to(root)}: {moved} sections, {freed:#x} bytes -> __UNIXNU_RW')
summary = (f'TOTAL: {loose} loose objects + {archives}/{scanned} archives moved, {total_moved} sections, '
           f'{total_bytes:#x} bytes moved out of native __DATA')
print(summary)
(build / 'native-data-relocation.txt').write_text(summary + '\n')
