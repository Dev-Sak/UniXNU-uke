#!/usr/bin/env python3
"""Assert dts/qemu.dts is internally consistent for Apple's IODT.

Apple's IODT resolves interrupt-parent only through an "AAPL,phandle"
property (AddPHandle/FindPHandle in IODeviceTreeSupport.cpp). dtc assigns
the plain "phandle" values itself, so the AAPL,phandle mirror must equal
the phandle dtc gives the node - otherwise IODTFindInterruptParent
returns NULL and XNU dereferences it in IODTGetICellCounts.

Usage: check-qemu-dts.py [dts/qemu.dts]
"""
import re
import subprocess
import sys
from pathlib import Path

dts = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / 'dts/qemu.dts')
out = subprocess.run(['dtc', '-I', 'dts', '-O', 'dts', str(dts)],
                     capture_output=True, text=True, check=True).stdout
# group properties per node block
nodes, current = {}, None
for line in out.splitlines():
    m = re.match(r'\s*(\w[\w,.-]*)\s*:\s*([\w,.-]+)\s*\{', line)
    if m:
        current = m.group(2); nodes.setdefault(current, {})
        continue
    if current and line.strip() == '};':
        current = None; continue
    if current:
        m = re.match(r'\s*(phandle|AAPL,phandle)\s*=\s*<(0x[0-9a-fA-F]+)>', line)
        if m:
            nodes[current].setdefault(m.group(1), []).append(int(m.group(2), 16))
bad = False
for name, props in nodes.items():
    ph, aapl = props.get('phandle', []), props.get('AAPL,phandle', [])
    if not aapl:
        continue
    ok = len(aapl) == 1 and ph and ph[-1] == aapl[0]
    print(('PASS' if ok else 'FAIL'), name, 'phandle=', [hex(v) for v in ph], 'AAPL,phandle=', [hex(v) for v in aapl])
    bad |= not ok
raise SystemExit(1 if bad else 0)
