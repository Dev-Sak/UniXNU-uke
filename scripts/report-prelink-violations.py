#!/usr/bin/env python3
"""Print every prelink regression-policy violation in a kit report (diagnostic only).

`unixnu prelink` writes the complete kit record as kernel.failed.json in the
prelink finally block before check_prelink_regressions() raises on the first
violation (scripts/unixnu/kernel.py:408-429). This script applies the same
policy comparison to the whole record, so one run reports the complete
remaining set instead of one target per run. It never changes the raise and
always exits 0.

The policy argument is optional. Under the bring-up waiver (board.toml
kernel.prelink.regression_policy = "", edd505e) the gate is off and the
policy file may be absent: the script then runs in a "no policy: counts only"
mode that prints the record's missing/stubbed target counts and the top
owners, so ratchet drift stays observable without the allowed-comparison.
Both modes end with one VIOLATION-SUMMARY line (total/missing/stubbed counts
+ top 3 owners) for the CI run log; counts and owner ranking are per
(owner, target) pair, violations only in policy mode, every target otherwise.
"""
import json
import sys
from pathlib import Path


def summary_line(counts, owner_totals):
    """One CI-visible summary line: totals + top 3 owners (deterministic)."""
    ranked = sorted(owner_totals.items(), key=lambda item: (-item[1], item[0]))
    top = ', '.join(f'{owner}={value}' for owner, value in ranked[:3])
    return (f'VIOLATION-SUMMARY total={sum(counts.values())} '
            f'missing={counts["m"]} stubbed={counts["s"]} '
            f'top-owners={top or "none"}')


def main():
    record_path = Path(sys.argv[1])
    policy_path = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    if not record_path.is_file():
        print(f'VIOLATION-REPORT no record: {record_path}')
        return 0
    record = json.loads(record_path.read_text())
    counts = {'m': 0, 's': 0}
    owners = {}
    if policy_path is None or not policy_path.is_file():
        # Waiver mode (edd505e): no policy to compare against. Count every
        # missing/stubbed target so the ratchet metric stays visible without
        # the allowed-comparison (which would crash on a missing policy).
        detail = 'no policy argument' if policy_path is None else f'{policy_path} absent'
        print(f'VIOLATION-REPORT no policy: counts only ({detail})')
        for kind, short in (('missing', 'm'), ('stubbed', 's')):
            for owner, targets in record.get(kind, {}).items():
                counts[short] += len(targets)
                owners[owner] = owners.get(owner, 0) + len(targets)
        print(summary_line(counts, owners))
        return 0
    policy = json.loads(policy_path.read_text())
    cache_sha = record.get('inputs', {}).get('kernelcache_sha256')
    if cache_sha and policy.get('kernelcache_sha256') != cache_sha:
        print(f'VIOLATION-REPORT policy is for another kernelcache '
              f'({policy.get("kernelcache_sha256")} != {cache_sha})')
    slide = int(record['collection_slide'], 16)
    mask = (1 << 64) - 1
    for kind, short in (('missing', 'm'), ('stubbed', 's')):
        for owner, targets in sorted(record.get(kind, {}).items()):
            for target, count in sorted(targets.items()):
                original = hex((int(target, 16) - slide) & mask)
                allowed = policy.get(kind, {}).get(owner, {}).get(original, 0)
                if count > allowed:
                    counts[short] += 1
                    owners[owner] = owners.get(owner, 0) + 1
                    print(f'VIOLATION kind={short} owner={owner} original={original} '
                          f'count={count} allowed={allowed}')
    print(f'VIOLATION total={sum(counts.values())} missing={counts["m"]} stubbed={counts["s"]}')
    print(summary_line(counts, owners))
    return 0


if __name__ == '__main__':
    sys.exit(main())
