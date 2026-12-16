#!/usr/bin/env python3
"""Build the Wi-Fi launchd cache on Linux: merge owner jobs, serialize, sign, verify.

Linux port of build-wifi-launchd-cache-macos.py. The macOS builder proves the
cache with Apple's /usr/bin/plutil, libxpc and codesign. None of those exist
here, so this port cannot claim that acceptance: it reports
apple_libxpc_verified=False and apple_codesign_verified=False, and
hardware_accepted stays False until launchd accepts it on the device.

What it does:
  * merge is the core merge_launchd_cache (build-boot-runtime.py) - the same
    owner-job and environment logic as the macOS path - except that its final
    `plutil -convert binary1` is replaced by
    plistlib.dumps(..., fmt=FMT_BINARY, sort_keys=False), so keys keep the order
    of the input plist instead of depending on a plutil shim;
  * the OS cache's original detached signature supplies the CodeDirectory
    layout for an owner ad-hoc signature (build-icon-service-cache.py
    sign_data), and every page and special-slot hash of the result is then
    checked by verify_signature.

The macOS script remains the cross-check on a macOS host (Apple serializer,
libxpc parse and codesign acceptance).
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import plistlib
import sys
import tomllib

ICON_LABEL = 'com.apple.iconservices.iconservicesagent'
ICON_POLICY = {'FORCE_SOFTWARE_RENDERER': '0', 'CI_ENABLE_METAL_GPU': '0'}
SUPPLICANT_JOB = '/System/Library/LaunchDaemons/org.unixnu.wifi.supplicant.plist'
SUPPLICANT_PROGRAM = '/usr/libexec/unixnu-wpa_supplicant'


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def binary_serializer(runtime):
    """Let merge_launchd_cache write FMT_BINARY with sort_keys=False, not plutil.

    merge_launchd_cache mirrors Apple's merge semantics and ends with
    `plutil -convert binary1`. Replacing only that command keeps the merge and
    its validations identical while removing the dependency on a plutil shim
    (whose serializer sorts keys).
    """
    original = runtime.run

    def run(*command, **kwargs):
        if (len(command) == 4 and command[0] == 'plutil'
                and command[1] == '-convert' and command[2] == 'binary1'):
            destination = Path(command[3])
            merged = plistlib.loads(destination.read_bytes())
            destination.write_bytes(plistlib.dumps(
                merged, fmt=plistlib.FMT_BINARY, sort_keys=False))
            return
        original(*command, **kwargs)

    runtime.run = run


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', type=Path, required=True,
                        help='UniXNU core checkout (build-boot-runtime.py merge logic)')
    parser.add_argument('--device', type=Path, required=True)
    parser.add_argument('--source', type=Path, required=True,
                        help='OS launchd cache (System/Library/xpc/launchd.plist)')
    parser.add_argument('--signature', type=Path, required=True,
                        help='OS detached signature (launchd.plist.sig)')
    parser.add_argument('--daemons', type=Path, required=True,
                        help='owner launchd jobs (org.unixnu.*) to add')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()

    device = args.device.resolve()
    cache = load('icon_cache', device / 'scripts/build-icon-service-cache.py')
    sys.path.insert(0, str(args.core.resolve() / 'scripts'))
    runtime = load('boot_runtime', args.core.resolve() / 'scripts/build-boot-runtime.py')

    policy = tomllib.loads((device / 'board.toml').read_text())[
        'payload']['runtime']['launchd_job_environment']
    if policy != {ICON_LABEL: ICON_POLICY}:
        raise ValueError('unexpected icon service policy')

    source = args.source.resolve()
    daemons = args.daemons.resolve()
    output = args.output.resolve()
    original_data = source.read_bytes()
    template = args.signature.read_bytes()
    original_cdhash = cache.verify_signature(original_data, template)
    original = plistlib.loads(original_data)
    if original['VersionNumber'] != 7:
        raise ValueError('require the selected iPadOS 27 launchd cache')

    output.mkdir(parents=True, exist_ok=False)
    cache_plist = output / 'launchd.plist'
    binary_serializer(runtime)
    runtime.merge_launchd_cache(source, daemons, cache_plist, policy)
    merged = plistlib.loads(cache_plist.read_bytes())

    # The checks below mirror build-icon-service-cache.py: exactly the staged
    # owner jobs are added and nothing else changes except the icon environment.
    keys = [key for key, job in original['LaunchDaemons'].items()
            if job.get('Label') == ICON_LABEL]
    if len(keys) != 1:
        raise ValueError('require exactly one original icon service job')
    added = [key for key in merged['LaunchDaemons'] if key not in original['LaunchDaemons']]
    wanted = sorted('/System/Library/LaunchDaemons/' + path.name
                    for path in daemons.glob('*.plist'))
    if sorted(added) != wanted:
        raise ValueError('cache gained keys outside the owner job list: '
                         + ', '.join(sorted(added)))
    for path in daemons.glob('*.plist'):
        if merged['LaunchDaemons']['/System/Library/LaunchDaemons/' + path.name] != \
                plistlib.loads(path.read_bytes()):
            raise ValueError('cache owner job differs from the staged service: ' + path.name)
    reverted = plistlib.loads(cache_plist.read_bytes())
    for key in added:
        del reverted['LaunchDaemons'][key]
    reverted['LaunchDaemons'][keys[0]]['EnvironmentVariables'] = \
        original['LaunchDaemons'][keys[0]]['EnvironmentVariables']
    if (reverted != original
            or merged['LaunchDaemons'][keys[0]]['EnvironmentVariables'] != policy[ICON_LABEL]):
        raise ValueError('cache changed outside the two selected environment variables')
    job = merged['LaunchDaemons'][SUPPLICANT_JOB]
    if job['ProgramArguments'][0] != SUPPLICANT_PROGRAM or added != [SUPPLICANT_JOB]:
        raise ValueError('exactly one direct supplicant job is required')

    data = cache_plist.read_bytes()
    if plistlib.loads(data) != merged:
        raise ValueError('binary serialization changed the plist')
    signed = cache.sign_data(data, template, 'org.unixnu.wifi.launchd-cache')
    (output / 'launchd.plist.sig').write_bytes(signed)
    cdhash = cache.verify_signature(data, signed)
    report = dict(
        original_sha256=hashlib.sha256(original_data).hexdigest(),
        original_cdhash=original_cdhash,
        output_sha256=hashlib.sha256(data).hexdigest(), output_bytes=len(data),
        cdhash=cdhash, job=keys[0], environment=policy[ICON_LABEL],
        original_jobs=len(original['LaunchDaemons']),
        new_jobs=len(merged['LaunchDaemons']), added_jobs=added,
        other_entries_unchanged=True, hardware_accepted=False,
        serializer='python plistlib FMT_BINARY sort_keys=False',
        apple_libxpc_verified=False, apple_codesign_verified=False,
        template_sha256=hashlib.sha256(template).hexdigest(),
        detached_signature_sha256=hashlib.sha256(signed).hexdigest())
    (output / 'cache-report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
