#!/usr/bin/env python3
"""Dump the largest symbols in the native __DATA and __UNIXNU_RW segments.

Failure diagnostics for the XnuPrelink native-fit check: native __DATA is
pinned at the collection __DATA va and must stay <= 0x1e8000 (the first
retained kext segment), so knowing which sections/symbols make up the excess
is what decides the next legal shrink. Reads the unstripped kernel's symtab;
prints nothing but a note when no image or no symtab exists.

Usage: dump-native-data-symbols.py <ios-obj dir>
"""
import struct
import sys
from pathlib import Path

base = Path(sys.argv[1])
img = next((p for p in (base / 'mach.development.bcm2837.unstripped',
                        base / 'mach.development.bcm2837.unstripped.noctf',
                        base / 'mach.development.bcm2837') if p.is_file()), None)
if img is None:
    print('no kernel image for symbol dump')
    raise SystemExit(0)
data = img.read_bytes()
ncmds, = struct.unpack_from('<I', data, 16)
at, sections, symtab = 32, [], None
for _ in range(ncmds):
    cmd, size = struct.unpack_from('<2I', data, at)
    if cmd == 0x19:
        nsects, = struct.unpack_from('<I', data, at + 64)
        for s in range(nsects):
            sec = at + 72 + s * 80
            sn = data[sec:sec + 16].rstrip(b'\0').decode(errors='replace')
            sg = data[sec + 16:sec + 32].rstrip(b'\0').decode(errors='replace')
            addr, sz = struct.unpack_from('<QQ', data, sec + 32)
            sections.append((sg, sn, addr, sz))
    elif cmd == 2:
        symtab = struct.unpack_from('<4I', data, at + 8)
    at += size
print('symbol source:', img.name, 'symtab:', bool(symtab))
if symtab:
    sy, count, st, _ = symtab
    rows = []
    for i in range(count):
        ix, kind, sec, desc, val = struct.unpack_from('<IBBHQ', data, sy + i * 16)
        if kind & 0x0e == 0x0e and sec and sec <= len(sections):
            sg, sn, addr, sz = sections[sec - 1]
            if sg in ('__DATA', '__UNIXNU_RW') and addr <= val < addr + sz:
                rows.append((val, data[st + ix:data.index(b'\0', st + ix)].decode(errors='replace'), f'{sg},{sn}'))
    rows.sort()
    sized = []
    for i, (val, name, sn) in enumerate(rows):
        nxt = rows[i + 1][0] if i + 1 < len(rows) and rows[i + 1][2] == sn else val
        sized.append((nxt - val, name, sn, val))
    sized.sort(reverse=True)
    for sz, name, sn, val in sized[:30]:
        print(f'TOP {sn:16s} {sz:#08x} {name[:64]} @ {val:#x}')
