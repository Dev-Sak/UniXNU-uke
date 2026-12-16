#!/usr/bin/env python3
"""Print every prelink regression-policy violation in a kit report (diagnostic only).

`unixnu prelink` writes the complete kit record as kernel.failed.json in the
prelink finally block before check_prelink_regressions() raises on the first
violation (scripts/unixnu/kernel.py:408-429). This script applies the same
policy comparison to the whole record, so one run reports the complete
remaining set instead of one target per run. It never changes the raise and
always exits 0.
"""
import json
import sys
from pathlib import Path


def main():
    record_path, policy_path = Path(sys.argv[1]), Path(sys.argv[2])
    if not record_path.is_file():
        print(f'VIOLATION-REPORT no record: {record_path}')
        return 0
    if not policy_path.is_file():
        print(f'VIOLATION-REPORT no policy: {policy_path}')
        return 0
    record = json.loads(record_path.read_text())
    policy = json.loads(policy_path.read_text())
    cache_sha = record.get('inputs', {}).get('kernelcache_sha256')
    if cache_sha and policy.get('kernelcache_sha256') != cache_sha:
        print(f'VIOLATION-REPORT policy is for another kernelcache '
              f'({policy.get("kernelcache_sha256")} != {cache_sha})')
    slide = int(record['collection_slide'], 16)
    mask = (1 << 64) - 1
    totals = {'m': 0, 's': 0}
    for kind, short in (('missing', 'm'), ('stubbed', 's')):
        for owner, targets in sorted(record.get(kind, {}).items()):
            for target, count in sorted(targets.items()):
                original = hex((int(target, 16) - slide) & mask)
                allowed = policy.get(kind, {}).get(owner, {}).get(original, 0)
                if count > allowed:
                    totals[short] += 1
                    print(f'VIOLATION kind={short} owner={owner} original={original} '
                          f'count={count} allowed={allowed}')
    print(f'VIOLATION total={sum(totals.values())} missing={totals["m"]} stubbed={totals["s"]}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
