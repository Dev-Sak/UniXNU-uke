#!/usr/bin/env python3
# DIAG-P0 (diagnostic only): runner patch for the XnuPrelink kit applied by
# the Bootstrap step in .github/workflows/linux-kernel.yml. Kept in a file
# (not inline) so the bootstrap step's run script stays under GitHub's
# 21000-character expression limit. Patches fileset_segmented.py,
# fileset_emit.py and emit_prelink.py (kit pin abe98d6, count-asserted
# anchors) to print one DIAG-MISSING JSON line for the single
# AppleFSCompressionTypeZlib prelink-regression site
# (missing ... original 0xfffffe0007f06ef0). Print-only: emit bytes and
# missing/stubbed accounting are unchanged.
import sys
from pathlib import Path

# argv: fileset_segmented.py fileset_emit.py emit_prelink.py (XnuPrelink kit, pin abe98d6)
seg_p, emit_p, pre_p = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
for p in (seg_p, emit_p, pre_p):
    if not p.is_file():
        raise SystemExit(f'::error::{p} missing (XnuPrelink kit not linked)')

HELPER = '''    def _diag_missing(self, site, target, kind):
        # DIAG-P0 runner-injected diagnostic (chair dispatch): explain one
        # prelink-regression missing site. Print-only; never alters emit state.
        slide = getattr(self, 'collection_slide', None)
        original = (target - slide) & ((1 << 64) - 1) if slide is not None else None
        owner = self.owner(site)
        if owner != 'com.apple.AppleFSCompression.AppleFSCompressionTypeZlib' \\
                and original != 0xfffffe0007f06ef0:
            return
        info = {'kind': kind, 'owner': owner, 'site': hex(site),
                'target_collection': hex(target),
                'collection_slide': hex(slide) if slide is not None else None,
                'target_original': hex(original) if original is not None else None,
                'target_owner_guess': self.owner(target),
                'target_in_pairs': target in self.pairs,
                'site_in_site_pairs': site in getattr(self, 'site_pairs', {}),
                'target_in_old_starts': target in getattr(self, 'old_starts', set()),
                'emit_stub_native': hex(self.stub) if getattr(self, 'stub', None) else None}
        try:
            entry = self.cache.entries.get(owner)
            if entry is not None:
                img = Image(self.cache.data, entry[1])
                sec = img.section(site)
                info['site_section'] = ({'segment': sec['segment'], 'name': sec['name'],
                                         'va': hex(sec['va']), 'size': hex(sec['size'])}
                                        if sec else None)
                seg = next((s for s in img.segments if s['va'] <= site < s['va'] + s['size']), None)
                info['site_segment'] = ({'name': seg['name'], 'va': hex(seg['va']),
                                         'size': hex(seg['size']), 'filesize': hex(seg['filesize'])}
                                        if seg else None)
                ranges = [(hex(b), hex(e), n) for b, e, n in self.owner_ranges
                          if n == owner and b <= site < e]
                info['owner_ranges_containing_site'] = ranges
        except Exception as exc:
            info['site_section_error'] = repr(exc)
        try:
            at = self.cache.offset(site, 4)
            info['site_fileoff'] = hex(at)
            info['cache_word32'] = hex(struct.unpack_from('<I', self.cache.data, at)[0])
            if at + 4 <= len(self.data):
                info['emitted_word32_at_diag'] = hex(struct.unpack_from('<I', self.data, at)[0])
            try:
                at8 = self.cache.offset(site, 8)
                info['cache_word64'] = hex(struct.unpack_from('<Q', self.cache.data, at8)[0])
                if at8 + 8 <= len(self.data):
                    info['emitted_word64_at_diag'] = hex(struct.unpack_from('<Q', self.data, at8)[0])
            except Exception as exc:
                info['word64_error'] = repr(exc)
        except Exception as exc:
            info['word_error'] = repr(exc)
        try:
            below = [s for s in getattr(self, 'old_starts', ()) if s <= target]
            if below:
                nearest = max(below)
                info['nearest_old_start_below'] = {'va': hex(nearest), 'delta': hex(target - nearest)}
        except Exception as exc:
            info['old_start_error'] = repr(exc)
        layout = getattr(self, 'layout', None)
        if layout is not None:
            try:
                info['retained_code_containing_target'] = [
                    {'begin': hex(b), 'end': hex(e), 'owner': o}
                    for b, e, o in layout.retained_code if b <= target < e]
                def _dist(iv):
                    b, e, _o = iv
                    return b - target if target < b else (target - e + 1 if target >= e else 0)
                if layout.retained_code:
                    iv = min(layout.retained_code, key=_dist)
                    info['retained_code_nearest'] = {'begin': hex(iv[0]), 'end': hex(iv[1]),
                                                     'owner': iv[2], 'distance': hex(_dist(iv))}
                info['segment_layout'] = layout.describe()
            except Exception as exc:
                info['layout_error'] = repr(exc)
        try:
            native_names = {}
            for addr, names in self.native.symbols().items():
                for nm in names:
                    native_names.setdefault(nm, set()).add(addr)
            absolute = self.native.absolute_symbols()
            info['native_abs_exact'] = [nm for nm, v in absolute.items() if v == target]
            info['native_original_match'] = [
                {'name': nm, 'value': hex(v),
                 'stub_native_addrs': sorted(hex(a) for a in native_names.get(nm[:-len('.original')], ()))}
                for nm, v in sorted(absolute.items())
                if nm.endswith('.original') and v == target]
            abs_below = [(v, nm) for nm, v in absolute.items() if v <= target]
            if abs_below:
                v, nm = max(abs_below)
                info['native_abs_nearest_below'] = {'name': nm, 'va': hex(v), 'delta': hex(target - v)}
            hits = []
            for addr, names in self.native.symbols().items():
                picked = [n for n in names if 'FSCompression' in n or 'Zlib' in n or 'zlib' in n]
                if picked:
                    hits.append({'addr': hex(addr), 'names': picked})
            info['native_sym_name_hits'] = hits
            info['native_abs_name_hits'] = [
                {'name': nm, 'value': hex(v)} for nm, v in sorted(absolute.items())
                if 'FSCompression' in nm or 'Zlib' in nm or 'zlib' in nm]
            if layout is not None:
                translated = []
                for addr, names in self.native.symbols().items():
                    try:
                        translated.append((layout.translate(addr), names))
                    except Exception:
                        continue
                info['native_section_sym_exact_translated'] = [
                    {'va': hex(c), 'names': ns} for c, ns in translated if c == target]
                below_t = [(c, ns) for c, ns in translated if c <= target]
                if below_t:
                    c, ns = max(below_t, key=lambda t: t[0])
                    info['native_section_sym_nearest_below_translated'] = {
                        'va': hex(c), 'delta': hex(target - c), 'names': ns}
        except Exception as exc:
            info['native_sym_error'] = repr(exc)
        try:
            fx = self.native.fixups()
            info['native_fixups_total'] = len(fx)
            info['native_fixups_target_zero_count'] = sum(1 for v in fx.values() if v[0] == 0)
            info['native_fixups_to_target'] = [
                {'site': hex(s), 'target': hex(v[0])} for s, v in sorted(fx.items()) if v[0] == target][:5]
        except Exception as exc:
            info['native_fixups_error'] = repr(exc)
        try:
            ref_path = os.environ.get('UNIXNU_DIAG_REFERENCE') or ''
            if ref_path and os.path.isfile(ref_path):
                cached = getattr(self, '_diag_ref_symbols', None)
                if cached is None:
                    ref_data = open(ref_path, 'rb').read()
                    ref_root = Image(ref_data, 0)
                    # The comparison kernel is normally a plain MH_EXECUTE kernel
                    # (RELEASE, symbol-bearing), not an MH_FILESET: only a fileset
                    # root has named entries.  Both forms name the kernel image.
                    if 'com.apple.kernel' in ref_root.entries:
                        _va, ref_at = ref_root.entries['com.apple.kernel']
                        ref_kernel = Image(ref_data, ref_at)
                        info['reference_layout'] = 'fileset'
                    else:
                        ref_kernel = ref_root
                        info['reference_layout'] = 'mh_execute'
                    cached = (ref_kernel.base, ref_kernel.symbols())
                    self._diag_ref_symbols = cached
                ref_base, ref_symbols = cached
                mapped = []
                for addr, names in ref_symbols.items():
                    mapped.append((addr - ref_base + self.old.base, names))
                info['reference_exact'] = [{'va': hex(c), 'names': ns} for c, ns in mapped if c == target]
                below_r = [(c, ns) for c, ns in mapped if c <= target]
                if below_r:
                    c, ns = max(below_r, key=lambda t: t[0])
                    info['reference_nearest_below'] = {'va': hex(c), 'delta': hex(target - c), 'names': ns}
                hits = [{'addr': hex(a), 'names': [n for n in ns if 'FSCompression' in n or 'Zlib' in n or 'zlib' in n]}
                        for a, ns in ref_symbols.items()
                        if any('FSCompression' in n or 'Zlib' in n or 'zlib' in n for n in ns)]
                info['reference_sym_name_hits'] = hits[:20]
        except Exception as exc:
            info['reference_error'] = repr(exc)
        print('DIAG-MISSING ' + json.dumps(info, sort_keys=True), flush=True)

'''

seg = seg_p.read_text()
a_missing = ("        if native is None:\n"
             "            self.missing[self.owner(site)][target] += 1\n"
             "            return None\n")
a_stubbed = ("            # A kernel function this kernel does not have: the stub reports the call site.\n"
             "            self.stubbed[self.owner(site)][target] += 1\n")
a_adrp = ("                    if self.mapped(page):\n"
          "                        self.missing[name][page] += 1\n")
for label, anchor in (('seg missing branch', a_missing), ('seg stubbed branch', a_stubbed),
                      ('seg adrp missing', a_adrp)):
    assert seg.count(anchor) == 1, (label, seg.count(anchor))
seg = seg.replace(a_missing,
                  "        if native is None:\n"
                  "            try:\n"
                  "                self._diag_missing(site, target, 'missing')\n"
                  "            except Exception:\n"
                  "                pass\n"
                  "            self.missing[self.owner(site)][target] += 1\n"
                  "            return None\n")
seg = seg.replace(a_stubbed,
                  "            # A kernel function this kernel does not have: the stub reports the call site.\n"
                  "            try:\n"
                  "                self._diag_missing(site, target, 'stubbed')\n"
                  "            except Exception:\n"
                  "                pass\n"
                  "            self.stubbed[self.owner(site)][target] += 1\n")
seg = seg.replace(a_adrp,
                  "                    if self.mapped(page):\n"
                  "                        try:\n"
                  "                            self._diag_missing(pc, page, 'missing')\n"
                  "                        except Exception:\n"
                  "                            pass\n"
                  "                        self.missing[name][page] += 1\n")
seg_p.write_text(seg)

emit = emit_p.read_text()
a_emit_rebind = "    def rebind(self, target, site):\n"
a_emit_missing = ("        native = self.pairs.get(target)\n"
                  "        if native is None:\n"
                  "            self.missing[self.owner(site)][target] += 1\n"
                  "            return None\n")
a_emit = "    emit = SegmentedEmit(cache, native, pairs, closure)\n"
for label, anchor in (('emit rebind def', a_emit_rebind), ('emit missing branch', a_emit_missing),
                      ('emit SegmentedEmit(', a_emit)):
    assert emit.count(anchor) == 1, (label, emit.count(anchor))
emit = emit.replace(a_emit_rebind, HELPER + a_emit_rebind)
emit = emit.replace(a_emit_missing,
                    "        native = self.pairs.get(target)\n"
                    "        if native is None:\n"
                    "            try:\n"
                    "                self._diag_missing(site, target, 'missing')\n"
                    "            except Exception:\n"
                    "                pass\n"
                    "            self.missing[self.owner(site)][target] += 1\n"
                    "            return None\n")
emit = emit.replace(a_emit, a_emit + "    emit.collection_slide = collection_slide\n")
emit_p.write_text(emit)

pre = pre_p.read_text()
a_pre_import = "import json\n"
a_pre_call = ("        image, report = emit_images(original_data, native_data, pairing, args.root,\n"
              "                                    stub_symbol=stub_symbol, early_security_init=initializers or None)\n")
assert pre.count(a_pre_import) == 1, pre.count(a_pre_import)
assert pre.count(a_pre_call) == 1, pre.count(a_pre_call)
pre = pre.replace(a_pre_import, "import json\nimport os\n")
pre = pre.replace(a_pre_call,
                  "        os.environ['UNIXNU_DIAG_REFERENCE'] = str(args.fileset_reference) if args.fileset_reference else ''\n"
                  + a_pre_call)
pre_p.write_text(pre)
print('P0 diagnostic patched: fileset_segmented.py fileset_emit.py emit_prelink.py')
