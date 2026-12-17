#!/usr/bin/env python3
"""QEMU bring-up: compile IOStorageFamily's IOBlockStorageDevice base class.

The QEMU kernel links NativeVirtioBlock and NativeRamBlock, which subclass
IOBlockStorageDevice, but the raw XNU link has no kext base class and the QEMU
branch selects no storage kext. This replays the iokit compile record for
IOBlockStorageDevice.cpp with a distinct metaclass registration (the same
late-registration pattern the hardware bring-up builder uses) and archives it
to build/qemu-storage-base/libQemuStorageBase.a, force-loaded through
CONFIG_XNU_EXTRA_LD_ARCHIVES.
"""
import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'build/qemu-storage-base'
OUT.mkdir(parents=True, exist_ok=True)
storage = ROOT / 'refer/IOStorageFamily'
base_source = storage / 'IOBlockStorageDevice.cpp'
if not base_source.is_file():
    raise SystemExit(f'::error::{base_source} missing (IOStorageFamily fetch)')
REC = 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
record = json.loads((ROOT / REC).read_text().strip().rstrip(','))
macro = 'OSDefineMetaClassAndAbstractStructors(IOBlockStorageDevice,IOService)'
base_text = base_source.read_text()
if base_text.count(macro) != 1:
    raise SystemExit('pinned IOBlockStorageDevice registration macro changed')
base_local = OUT / 'IOBlockStorageDevice.cpp'
base_local.write_text(base_text.replace(macro, '\n'
    'OSDefineMetaClassWithInit(IOBlockStorageDevice, IOService, )\n'
    'IOBlockStorageDevice::MetaClass::MetaClass()\n'
    '    : OSMetaClass("UniXNUBlockStorageDevice", IOService::metaClass, sizeof(IOBlockStorageDevice)) {}\n'
    'OSDefineAbstractStructors(IOBlockStorageDevice, IOService)\n'
    'OSDefineOperatorMethods(IOBlockStorageDevice)\n'))
command = []
args = record['arguments']
i = 0
while i < len(args):
    arg = args[i]
    if arg == record['file']:
        command.append(str(base_local))
    elif arg in ('-o', '-MF', '-MT', '-MJ'):
        if arg == '-o':
            command += ['-o', str(OUT / 'IOBlockStorageDevice.o')]
        i += 1
    elif arg == '-Xclang' and args[i + 1].startswith('-W'):
        i += 1
    elif not arg.startswith('-W'):
        command.append(arg)
    i += 1
command += ['-I', str(ROOT / 'build/storage-abi/include'),
            '-I', str(ROOT / '.cache/xnu-work/osfmk'),
            '-I', str(storage)]
tc = os.environ.get('UNIXNU_TOOLCHAIN', '/opt/unixnu-linux')
if not Path(command[0]).exists():
    command[0] = str(Path(tc) / 'llvm/bin/clang++')
variants = [
    [],
    ['-O1', '-w', '-fno-sanitize=signed-integer-overflow', '-fno-sanitize-minimal-runtime'],
    ['-O0', '-w', '-fno-sanitize=signed-integer-overflow', '-fno-sanitize-minimal-runtime'],
]
result = None
for extra in variants:
    result = subprocess.run(command + extra, cwd=record['directory'], capture_output=True, text=True, timeout=300)
    if result.returncode == 0:
        break
if result is None or result.returncode:
    print(((result.stderr or '') + (result.stdout or ''))[-3500:] if result else '')
    raise SystemExit('IOBlockStorageDevice compile failed')
archive = OUT / 'libQemuStorageBase.a'
archive.unlink(missing_ok=True)
ar = Path(tc) / 'CommandLineTools/usr/bin/ar'
if not ar.exists():
    ar = Path(tc) / 'llvm/bin/llvm-ar'
if not ar.exists():
    ar = Path('ar')
subprocess.run([str(ar), 'rcs', str(archive), str(OUT / 'IOBlockStorageDevice.o')], check=True)
print('qemu storage base archive:', archive)
