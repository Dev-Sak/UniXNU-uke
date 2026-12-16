#!/usr/bin/env python3
"""Exercise build-wifi-launchd-cache-linux.py, or write its synthetic inputs.

No OS launchd cache is stored in this repository, so the Linux cache builder is
validated against a synthetic iPadOS-27-shaped input:

  launchd.plist      VersionNumber 7; LaunchDaemons with the icon service job
                     (an original EnvironmentVariables entry) and an unrelated
                     job, both preserved by the merge;
  launchd.plist.sig  a detached signature in the original CodeDirectory layout
                     (version 0x20500, identifier at 96, two special slots),
                     valid over launchd.plist - exactly what the builder expects
                     a real OS cache signature to look like;
  base.trustcache    one v2 module unrelated to the owner hashes, for
                     build-wifi-trust.py.

These fixtures prove the merge/serialize/sign/verify path only. They are not
Apple-accepted: apple_libxpc_verified and apple_codesign_verified stay False,
and the real cache + signature must still be supplied from the device image.

Modes:
  check-wifi-launchd-cache-linux.py --core CORE [--device DEVICE]
      build the fixtures in a temporary directory, run the Linux builder and
      assert the report and output.
  check-wifi-launchd-cache-linux.py --write-fixtures DIR
      write the three fixture files into DIR (used by wifi-addon.yml when no
      real OS inputs are supplied) and print their hashes.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import plistlib
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ICON_LABEL = 'com.apple.iconservices.iconservicesagent'
SUPPLICANT_JOB = '/System/Library/LaunchDaemons/org.unixnu.wifi.supplicant.plist'
SUPPLICANT_PROGRAM = '/usr/libexec/unixnu-wpa_supplicant'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def superblob(directory, requirements):
    count = 2
    directory_offset = 12 + 8 * count
    requirements_offset = directory_offset + len(directory)
    return (struct.pack('>III', 0xfade0cc0,
                        requirements_offset + len(requirements), count)
            + struct.pack('>II', 0, directory_offset)
            + struct.pack('>II', 2, requirements_offset)
            + directory + requirements)


def fixtures(cache):
    launchd = {
        'VersionNumber': 7,
        'LaunchDaemons': {
            '/System/Library/LaunchDaemons/com.apple.iconservices.iconservicesagent.plist': {
                'Label': ICON_LABEL,
                'ProgramArguments': ['/usr/libexec/iconservicesagent'],
                'RunAtLoad': False,
                'EnvironmentVariables': {'FORCE_SOFTWARE_RENDERER': '1'},
            },
            '/System/Library/LaunchDaemons/com.apple.unrelated.probe.plist': {
                'Label': 'com.apple.unrelated.probe',
                'ProgramArguments': ['/usr/libexec/unrelated-probe'],
                'RunAtLoad': False,
            },
        },
    }
    source = plistlib.dumps(launchd, fmt=plistlib.FMT_BINARY, sort_keys=False)

    # Bootstrap the CodeDirectory template: header in the layout a real OS
    # cache detached signature has, with special slot 2 hashing the
    # requirements blob and slot 1 empty. sign_data then produces a valid
    # signature over the source plist - the fixture's "OS signature".
    requirements = struct.pack('>II', 0xfade0c01, 8)
    header = bytearray(96)
    ident = b'com.apple.xpc.launchd\0'
    struct.pack_into('>9I', header, 0, 0xfade0c02, 0, 0x20500, 0,
                     96 + len(ident) + 64, 96, 2, 0, 0)
    header[36:40] = bytes([32, 2, 0, 12])  # SHA256, no platform, 4 KiB pages
    directory = bytearray(header + ident
                        + hashlib.sha256(requirements).digest() + bytes(32))
    struct.pack_into('>I', directory, 4, len(directory))
    template = cache.sign_data(source, superblob(directory, requirements),
                               'com.apple.xpc.launchd')
    cache.verify_signature(source, template)

    # One v2 module with one entry - never the owner service/cache hashes.
    module = (struct.pack('<I16sI', 2, bytes(range(16)), 1)
              + bytes.fromhex('11' * 20) + bytes(4))
    base = struct.pack('<II', 1, 8) + module

    daemon = {
        'Label': 'org.unixnu.wifi.supplicant',
        'ProgramArguments': [SUPPLICANT_PROGRAM, '-Dsheng', '-ien0',
                             '-c/private/var/ngpu/etc/wifi/wpa_supplicant.conf', '-q'],
        'RunAtLoad': True, 'KeepAlive': True, 'ThrottleInterval': 3,
        'UserName': 'root', 'Umask': 0o77, 'ProcessType': 'Interactive',
        'StandardOutPath': '/var/log/unixnu-wifi.log',
        'StandardErrorPath': '/var/log/unixnu-wifi.log',
    }
    return {
        'launchd.plist': source,
        'launchd.plist.sig': template,
        'base.trustcache': base,
        'daemons/org.unixnu.wifi.supplicant.plist': plistlib.dumps(daemon),
    }


def write(directory, files):
    for name, data in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', type=Path,
                        help='UniXNU core checkout (required unless --write-fixtures)')
    parser.add_argument('--device', type=Path, default=ROOT)
    parser.add_argument('--write-fixtures', type=Path,
                        help='write the synthetic inputs into DIR and exit')
    args = parser.parse_args()
    device = args.device.resolve()
    cache = load('icon_cache', device / 'scripts/build-icon-service-cache.py')
    files = fixtures(cache)

    if args.write_fixtures:
        args.write_fixtures.mkdir(parents=True, exist_ok=True)
        write(args.write_fixtures, files)
        for name in sorted(files):
            print(f'{name}: {hashlib.sha256(files[name]).hexdigest()}')
        return
    if not args.core:
        parser.error('--core is required unless --write-fixtures is used')

    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        inputs = work / 'os-inputs'
        write(inputs, files)
        output = work / 'wifi-cache'
        subprocess.run([sys.executable, ROOT / 'scripts/build-wifi-launchd-cache-linux.py',
                        '--core', args.core.resolve(), '--device', device,
                        '--source', inputs / 'launchd.plist',
                        '--signature', inputs / 'launchd.plist.sig',
                        '--daemons', inputs / 'daemons',
                        '--output', output], check=True)
        report = json.loads((output / 'cache-report.json').read_text())
        source = (inputs / 'launchd.plist').read_bytes()
        original = plistlib.loads(source)
        data = (output / 'launchd.plist').read_bytes()
        signed = (output / 'launchd.plist.sig').read_bytes()
        merged = plistlib.loads(data)
        if report['original_sha256'] != hashlib.sha256(source).hexdigest():
            raise SystemExit('source hash changed')
        if report['cdhash'] != cache.verify_signature(data, signed):
            raise SystemExit('reported cdhash does not verify')
        if report['added_jobs'] != [SUPPLICANT_JOB]:
            raise SystemExit('unexpected added jobs: ' + repr(report['added_jobs']))
        if report['apple_libxpc_verified'] or report['apple_codesign_verified']:
            raise SystemExit('the Linux path must not claim Apple acceptance')
        if report['hardware_accepted']:
            raise SystemExit('the Linux path must not claim hardware acceptance')
        if merged['LaunchDaemons'][SUPPLICANT_JOB]['ProgramArguments'][0] != SUPPLICANT_PROGRAM:
            raise SystemExit('supplicant job missing from the merged cache')
        restored = plistlib.loads(data)
        del restored['LaunchDaemons'][SUPPLICANT_JOB]
        icon = next(key for key in restored['LaunchDaemons']
                    if restored['LaunchDaemons'][key].get('Label') == ICON_LABEL)
        restored['LaunchDaemons'][icon]['EnvironmentVariables'] = \
            original['LaunchDaemons'][icon]['EnvironmentVariables']
        if restored != original:
            raise SystemExit('merge changed entries outside the owner job and icon environment')
        print('ok: synthetic cache built, signed, verified; '
              f"cdhash {report['cdhash']}")


if __name__ == '__main__':
    main()
