#!/usr/bin/env python3
# FIX-P0-PAIRING: runner patch for the XnuPrelink kit (pin abe98d6) applied by
# the Bootstrap step in .github/workflows/linux-kernel.yml. Kept in a file (not
# inline) so the bootstrap step's run script stays under GitHub's
# 21000-character expression limit.
#
# Two conservative pairing improvements for the 120 stubbed
# AppleFSCompressionTypeZlib targets of run 49805544177:
#
#  1. fileset_match.Matcher.pair_orders_between_anchors: an unpaired original
#     function start becomes the single unpaired native start between two
#     paired, in-order neighbour anchors, with a size sanity bound. This is a
#     bijection argument, not a shape guess: one gap element on each side.
#  2. fileset_segmented.SegmentedEmit exact translated native function starts:
#     the output layout is only known at emit time, so when an unpaired target
#     is exactly a native function start's translated address, bind that
#     start (the same evidence the DIAG-MISSING native_section_sym_exact
#     field reports, e.g. __Znwm). Uniqueness is required.
#
# Count-asserted anchors; reviewed-data pins are untouched.
import sys
from pathlib import Path

METHOD = '''    def pair_orders_between_anchors(self):
        """One unpaired function between two ordered anchors is the one native in the gap.

        Both neighbours must be paired and in native order, the gap must hold
        exactly one unpaired start on each side, and the native size must stay
        within a quarter of the original's (and at least half of it) so an
        inlined or removed function cannot be replaced by a neighbour.
        """
        bound = 0
        reverse = {native: orig for orig, native in self.pairs.items()}
        proposals = []
        anchors = sorted(self.pairs)
        for left, right in zip(anchors, anchors[1:]):
            if self.pairs[right] <= self.pairs[left]:
                continue
            gap = [o for o in self.original.starts if left < o < right and o not in self.pairs]
            fill = [n for n in self.native.starts
                    if self.pairs[left] < n < self.pairs[right] and n not in reverse]
            if len(gap) != 1 or len(fill) != 1:
                continue
            orig, native = gap[0], fill[0]
            if orig not in self.original.functions or native not in self.native.functions:
                continue
            size = self.original.functions[orig]['end'] - orig
            target = self.native.functions[native]['end'] - native
            if target > size * 5 // 4 or target < size // 2:
                continue
            proposals.append((orig, native))
        claimed = Counter(native for _, native in proposals)
        for orig, native in proposals:
            if claimed[native] == 1:
                bound += self.bind(orig, native, 'order-between')
        return bound

'''

MATCH_ANCHOR_METHOD = "    def pair_vtables(self, known):\n"
MATCH_ANCHOR_CALL = "        bound += matcher.pair_reference_shapes(data)\n"
MATCH_CALL = "        bound += matcher.pair_orders_between_anchors()\n"

SEG_ANCHOR_INIT = "        self.table_cursor = self.layout.table_begin\n"
SEG_INIT = '''        self.exact_native_targets = {}
        for address in self.native.function_starts():
            try:
                translated = self.layout.translate(address)
            except ValueError:
                continue
            self.exact_native_targets.setdefault(translated, []).append(address)
        self.exact_native_targets = {target: addresses[0] for target, addresses in
                                     self.exact_native_targets.items() if len(addresses) == 1}
'''
SEG_ANCHOR_USE = "        if native is None:\n            native = self.pairs.get(target)\n"
SEG_USE = SEG_ANCHOR_USE + '''        if native is None:
            native = self.exact_native_targets.get(target)
            if native is not None:
                self.report['exact_native_symbols'] += 1
'''

match_path, seg_path = Path(sys.argv[1]), Path(sys.argv[2])
for path in (match_path, seg_path):
    if not path.is_file():
        raise SystemExit(f'::error::{path} missing (XnuPrelink kit not linked)')

match = match_path.read_text()
assert match.count(MATCH_ANCHOR_METHOD) == 1, ('pair_vtables def', match.count(MATCH_ANCHOR_METHOD))
assert match.count(MATCH_ANCHOR_CALL) == 1, ('reference shapes call', match.count(MATCH_ANCHOR_CALL))
match = match.replace(MATCH_ANCHOR_METHOD, METHOD + MATCH_ANCHOR_METHOD)
match = match.replace(MATCH_ANCHOR_CALL, MATCH_ANCHOR_CALL + MATCH_CALL)
assert match.count('pair_orders_between_anchors') == 2, match.count('pair_orders_between_anchors')
match_path.write_text(match)

seg = seg_path.read_text()
assert seg.count(SEG_ANCHOR_INIT) == 1, ('place_kernel tail', seg.count(SEG_ANCHOR_INIT))
assert seg.count(SEG_ANCHOR_USE) == 1, ('rebind pair lookup', seg.count(SEG_ANCHOR_USE))
seg = seg.replace(SEG_ANCHOR_INIT, SEG_ANCHOR_INIT + SEG_INIT)
seg = seg.replace(SEG_ANCHOR_USE, SEG_USE)
assert seg.count('exact_native_targets') == 5, seg.count('exact_native_targets')
assert seg.count('exact_native_symbols') == 1, seg.count('exact_native_symbols')
seg_path.write_text(seg)
print('P0 pairing patched: fileset_match.py fileset_segmented.py')
