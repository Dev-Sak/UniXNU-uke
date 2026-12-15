#!/usr/bin/env python3
"""Pre-link audit: strong-def count must be 1 per audited symbol in the loaded archive set."""
import subprocess, sys
from collections import defaultdict
SYMBOLS = (
    'uke_bt_firmware_read', 'uke_bt_firmware_release', 'native_source_storage_start',
    'boot_diag_shot_tick', 'boot_diag_scan', 'boot_diag_stream', 'boot_log_rounds',
    'native_gpu_addon_stage', 'native_gpu_addon_status', 'native_gpu_addon2_stage', 'native_gpu_addon2_status',
    'native_gpu_addon_files', 'native_gpu_addon_written', 'native_gpu_addon_same',
    'native_gpu_addon_failed', 'native_gpu_addon_error',
    'native_data_io_reads', 'native_data_io_writes', 'native_data_flushes', 'native_data_persist_errors',
    'native_ufs_part_find', 'native_ufs_part_read', 'native_ufs_query_desc', 'native_ufs_rpmb_scsi',
    'native_ufs_msi_iova', 'native_ufs_extra_fault', 'native_ufs_extra_va', 'native_ufs_extra_iova',
    'native_ufs_extra_bytes', 'native_ufs_extra_uncached', 'uke_ufs_dpu_map_external',
    'native_verified_block_root_authorized', 'native_verified_block_volume_device',
    'uke_gunyah_wdt_sleep_tick',
)
archives = []
for token in sys.argv[1:]:
    for part in token.split(','):
        if part.endswith('.a'):
            archives.append(part)
defs = defaultdict(list)
seen = set()
for archive in archives:
    if archive in seen:
        continue
    seen.add(archive)
    try:
        out = subprocess.run(['nm', '-g', archive], capture_output=True, text=True).stdout
    except OSError:
        continue
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1] in ('T', 'D', 'B', 'S') and parts[2] in SYMBOLS:
            defs[parts[2]].append(archive)
bad = 0
for symbol in SYMBOLS:
    count = len(defs[symbol])
    print(f'{symbol}: strong defs={count}' + ('' if count <= 1 else ' :: ' + ' '.join(defs[symbol])))
    if count > 1:
        bad += 1
print(f'pre-link audit: {len(archives)} archives, {len(SYMBOLS)} symbols, {bad} duplicate(s)')
sys.exit(1 if bad else 0)
