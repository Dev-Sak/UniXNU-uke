#!/usr/bin/env python3
"""Inject LC_SEGMENT_SPLIT_INFO into a thin 64-bit ARM Mach-O image.

The injected payload is a split-segment v2 blob with zero records::

    0x7f            split-segment v2 magic
    0x00            ULEB128 record count == 0
    0x00 ...        zero padding up to --blob-size bytes

Surgery performed:

* A 16-byte LC_SEGMENT_SPLIT_INFO (0x1e) is added after the existing load
  commands.  Header padding (space between the end of the load commands and
  the first file-backed section) is used when it can hold the command.
  Otherwise one page of zero padding is inserted and every file offset in
  the load commands is shifted forward (standalone images only).
* The blob is appended to __LINKEDIT and the segment's filesize/vmsize are
  updated when that is safe.  In packed kernelcache filesets __LINKEDIT is
  immediately followed by the next segment in both file and virtual
  address space, so growing it would overlap that segment; in that case the
  blob is placed in the free tail of __LINKEDIT and the segment sizes are
  left untouched (--require-grow turns this into an error instead).
* ncmds/sizeofcmds are updated.
* Existing load commands (symtab, strtab, dysymtab, UUID, code signature,
  chained fixups, ...) are preserved; any offset that points after an
  inserted page is shifted by the same amount.

The tool verifies its own output (new command present, zero-record blob
parses, blob inside __LINKEDIT, no other load command overlaps it) before
the result is written.
"""
import argparse
import os
import struct
import sys

MH_MAGIC_64 = 0xfeedfacf
CPU_TYPE_ARM64 = 0x0100000c
MH_EXECUTE = 2
MH_FILESET = 12

LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xb
LC_LOAD_DYLIB = 0xc
LC_ID_DYLIB = 0xd
LC_MAIN = 0x28
LC_NOTE = 0x31
LC_UUID = 0x1b
LC_CODE_SIGNATURE = 0x1d
LC_SEGMENT_SPLIT_INFO = 0x1e
LC_ENCRYPTION_INFO_64 = 0x2c
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_DYLIB_CODE_SIGN_DRS = 0x2b
LC_LINKER_OPTIMIZATION_HINT = 0x2e
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_FILESET_ENTRY = 0x80000035
LC_ATOM_INFO = 0x36

LINKEDIT_DATA_COMMANDS = {
    LC_CODE_SIGNATURE, LC_SEGMENT_SPLIT_INFO, LC_FUNCTION_STARTS,
    LC_DATA_IN_CODE, LC_DYLIB_CODE_SIGN_DRS, LC_LINKER_OPTIMIZATION_HINT,
    LC_DYLD_EXPORTS_TRIE, LC_DYLD_CHAINED_FIXUPS, LC_ATOM_INFO,
}

PAGE = 0x4000
SPLIT_MAGIC = 0x7f
MASK64 = (1 << 64) - 1


class MachOError(Exception):
    pass


def align_up(value, alignment):
    return (value + alignment - 1) & -alignment


def uleb(data, at):
    """Decode one ULEB128 value; returns (value, next_offset)."""
    result = 0
    for shift in range(0, 70, 7):
        if at >= len(data):
            raise MachOError('truncated ULEB128')
        byte = data[at]
        at += 1
        result |= (byte & 127) << shift
        if not byte & 128:
            if result > MASK64:
                raise MachOError('overflowing ULEB128')
            return result, at
    raise MachOError('overflowing ULEB128')


def split_records(blob):
    """Reference parser for split-segment v2 blobs (same grammar as dyld).

    Returns the list of (kind, source, source_offset, target, target_offset)
    records.  Raises MachOError when the blob is malformed.
    """
    if not blob or blob[0] != SPLIT_MAGIC:
        raise MachOError('expected split-segment v2 magic 0x7f')
    at = 1
    count, at = uleb(blob, at)
    records = []
    for _ in range(count):
        source, at = uleb(blob, at)
        target, at = uleb(blob, at)
        pairs, at = uleb(blob, at)
        target_offset = 0
        for _ in range(pairs):
            delta, at = uleb(blob, at)
            target_offset += delta
            groups, at = uleb(blob, at)
            for _ in range(groups):
                kind, at = uleb(blob, at)
                if not 1 <= kind <= 13:
                    raise MachOError(f'invalid split-segment kind {kind}')
                sources, at = uleb(blob, at)
                source_offset = 0
                for _ in range(sources):
                    delta, at = uleb(blob, at)
                    source_offset += delta
                    records.append((kind, source, source_offset, target, target_offset))
    if any(blob[at:]):
        raise MachOError('unexpected bytes after split-segment records')
    return records


def zero_record_blob(size):
    if size < 2:
        raise MachOError('blob size must be at least 2 bytes')
    return bytes([SPLIT_MAGIC, 0]) + bytes(size - 2)


class MachO:
    """A thin 64-bit little-endian Mach-O image at `at` inside `data`."""

    def __init__(self, data, at=0):
        self.data, self.at = data, at
        if len(data) < at + 32:
            raise MachOError('file is smaller than a Mach-O header')
        (self.magic, self.cputype, self.cpusubtype, self.filetype,
         self.ncmds, self.sizeofcmds, self.flags, self.reserved) = \
            struct.unpack_from('<8I', data, at)
        if self.magic != MH_MAGIC_64:
            raise MachOError(f'not a 64-bit little-endian Mach-O (magic {self.magic:#x})')
        self.commands = []
        off = at + 32
        for _ in range(self.ncmds):
            if off + 8 > at + 32 + self.sizeofcmds:
                raise MachOError('load command runs past sizeofcmds')
            cmd, size = struct.unpack_from('<II', data, off)
            if size < 8 or off + size > at + 32 + self.sizeofcmds:
                raise MachOError(f'bad load command size {size} at {off:#x}')
            self.commands.append((cmd, off, size))
            off += size
        if off != at + 32 + self.sizeofcmds:
            raise MachOError('sizeofcmds does not match the load commands')

    @property
    def header_end(self):
        return self.at + 32 + self.sizeofcmds

    def command(self, kind):
        return next(((off, size) for cmd, off, size in self.commands if cmd == kind), None)

    def segments(self):
        result = []
        for cmd, off, size in self.commands:
            if cmd != LC_SEGMENT_64:
                continue
            name, va, vmsize, fileoff, filesize = struct.unpack_from('<16s4Q', self.data, off + 8)
            nsects, = struct.unpack_from('<I', self.data, off + 64)
            result.append({'name': name.rstrip(b'\0').decode('latin-1'),
                           'va': va, 'vmsize': vmsize, 'fileoff': fileoff,
                           'filesize': filesize, 'command': off,
                           'nsects': nsects})
        return result

    def segment(self, name):
        found = [s for s in self.segments() if s['name'] == name]
        if not found:
            raise MachOError(f'no {name} segment')
        if len(found) > 1:
            raise MachOError(f'multiple {name} segments')
        return found[0]

    def sections(self):
        result = []
        for cmd, off, size in self.commands:
            if cmd != LC_SEGMENT_64:
                continue
            nsects, = struct.unpack_from('<I', self.data, off + 64)
            for index in range(nsects):
                s = off + 72 + 80 * index
                sect = self.data[s:s + 16].rstrip(b'\0').decode('latin-1')
                seg = self.data[s + 16:s + 32].rstrip(b'\0').decode('latin-1')
                addr, secsize = struct.unpack_from('<QQ', self.data, s + 32)
                fileoff, = struct.unpack_from('<I', self.data, s + 48)
                result.append({'segment': seg, 'name': sect, 'va': addr,
                               'size': secsize, 'fileoff': fileoff,
                               'field': s + 48})
        return result


def offset_fields(image):
    """Every file-offset field in the load commands as (pos, width, value, label)."""
    data = image.data
    out = []
    for cmd, off, size in image.commands:
        if cmd == LC_SEGMENT_64:
            # The segment fileoff is handled together with filesize growth in
            # shift_file_offsets(); sections are handled here.
            nsects, = struct.unpack_from('<I', data, off + 64)
            for index in range(nsects):
                s = off + 72 + 80 * index
                sectoff, = struct.unpack_from('<I', data, s + 48)
                reloff, = struct.unpack_from('<I', data, s + 56)
                if sectoff:
                    out.append((s + 48, 4, sectoff, 'section offset'))
                if reloff:
                    out.append((s + 56, 4, reloff, 'section reloff'))
        elif cmd == LC_SYMTAB:
            symoff, _, stroff, _ = struct.unpack_from('<4I', data, off + 8)
            if symoff:
                out.append((off + 8, 4, symoff, 'symtab symoff'))
            if stroff:
                out.append((off + 16, 4, stroff, 'symtab stroff'))
        elif cmd == LC_DYSYMTAB:
            values = struct.unpack_from('<18I', data, off + 8)
            for index, label in ((6, 'toc'), (8, 'modtab'), (10, 'extrefsym'),
                                 (12, 'indirectsym'), (14, 'extrel'), (16, 'locrel')):
                if values[index]:
                    out.append((off + 8 + 4 * index, 4, values[index], 'dysymtab ' + label))
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            values = struct.unpack_from('<10I', data, off + 8)
            for index, label in ((0, 'rebase'), (2, 'bind'), (4, 'weak_bind'),
                                 (6, 'lazy_bind'), (8, 'export')):
                if values[index]:
                    out.append((off + 8 + 4 * index, 4, values[index], 'dyld_info ' + label))
        elif cmd in LINKEDIT_DATA_COMMANDS:
            dataoff, _ = struct.unpack_from('<II', data, off + 8)
            if dataoff:
                out.append((off + 8, 4, dataoff, f'linkedit data ({cmd:#x})'))
        elif cmd == LC_ENCRYPTION_INFO_64:
            cryptoff, = struct.unpack_from('<I', data, off + 8)
            if cryptoff:
                out.append((off + 8, 4, cryptoff, 'encryption cryptoff'))
        elif cmd == LC_MAIN:
            entryoff, = struct.unpack_from('<Q', data, off + 8)
            if entryoff:
                out.append((off + 8, 8, entryoff, 'main entryoff'))
        elif cmd == LC_NOTE:
            noteoff, = struct.unpack_from('<Q', data, off + 24)
            if noteoff:
                out.append((off + 24, 8, noteoff, 'note offset'))
        elif cmd == LC_FILESET_ENTRY:
            _, fileoff, _, _ = struct.unpack_from('<QQII', data, off + 8)
            if fileoff:
                out.append((off + 16, 8, fileoff, 'fileset entry fileoff'))
    return out


def referenced_ranges(image, skip_split=False):
    """File ranges used by load commands, as (start, end, label)."""
    data = image.data
    ranges = []
    for cmd, off, size in image.commands:
        if skip_split and cmd == LC_SEGMENT_SPLIT_INFO:
            continue
        if cmd == LC_SEGMENT_64:
            name, _, _, fileoff, filesize = struct.unpack_from('<16s4Q', data, off + 8)
            label = name.rstrip(b'\0').decode('latin-1') or 'segment'
            if filesize:
                ranges.append((fileoff, fileoff + filesize, 'segment ' + label))
            nsects, = struct.unpack_from('<I', data, off + 64)
            for index in range(nsects):
                s = off + 72 + 80 * index
                sect = data[s:s + 16].rstrip(b'\0').decode('latin-1')
                secsize, = struct.unpack_from('<Q', data, s + 40)
                sectoff, = struct.unpack_from('<I', data, s + 48)
                if sectoff and secsize:
                    ranges.append((sectoff, sectoff + secsize,
                                   f'section {label},{sect}'))
        elif cmd == LC_SYMTAB:
            symoff, nsyms, stroff, strsize = struct.unpack_from('<4I', data, off + 8)
            if nsyms:
                ranges.append((symoff, symoff + 16 * nsyms, 'symtab symbols'))
            if strsize:
                ranges.append((stroff, stroff + strsize, 'symtab strings'))
        elif cmd == LC_DYSYMTAB:
            values = struct.unpack_from('<18I', data, off + 8)
            for index, count_index, entry, label in (
                    (6, 7, 8, 'toc'), (8, 9, 56, 'modtab'), (10, 11, 4, 'extrefsym'),
                    (12, 13, 4, 'indirectsym'), (14, 15, 8, 'extrel'), (16, 17, 8, 'locrel')):
                if values[index] and values[count_index]:
                    ranges.append((values[index],
                                   values[index] + entry * values[count_index],
                                   'dysymtab ' + label))
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            values = struct.unpack_from('<10I', data, off + 8)
            for index, label in ((0, 'rebase'), (2, 'bind'), (4, 'weak_bind'),
                                 (6, 'lazy_bind'), (8, 'export')):
                if values[index + 1]:
                    ranges.append((values[index], values[index] + values[index + 1],
                                   'dyld_info ' + label))
        elif cmd in LINKEDIT_DATA_COMMANDS:
            dataoff, datasize = struct.unpack_from('<II', data, off + 8)
            if datasize:
                ranges.append((dataoff, dataoff + datasize, f'linkedit data ({cmd:#x})'))
        elif cmd == LC_ENCRYPTION_INFO_64:
            cryptoff, cryptsize = struct.unpack_from('<II', data, off + 8)
            if cryptsize:
                ranges.append((cryptoff, cryptoff + cryptsize, 'encrypted range'))
        elif cmd == LC_MAIN:
            entryoff, = struct.unpack_from('<Q', data, off + 8)
            ranges.append((entryoff, entryoff + 1, 'main entry'))
        elif cmd == LC_NOTE:
            noteoff, notesize = struct.unpack_from('<QQ', data, off + 24)
            if notesize:
                ranges.append((noteoff, noteoff + notesize, 'note'))
    return ranges


def overlaps(ranges, start, end, skip_containing=False):
    hits = []
    for begin, finish, label in ranges:
        if finish <= begin:
            continue
        if skip_containing and begin <= start and end <= finish:
            continue
        if begin < end and finish > start:
            hits.append((begin, finish, label))
    return hits


def header_padding(image):
    """Bytes between the end of the load commands and the first used file offset."""
    header_end = image.header_end
    starts = [begin for begin, _, _ in referenced_ranges(image) if begin >= header_end]
    return (min(starts) - header_end) if starts else None


def update_header(data, at, ncmds, sizeofcmds):
    struct.pack_into('<II', data, at + 16, ncmds, sizeofcmds)


def shift_file_offsets(data, image, insertion, delta):
    """Add delta to every file offset at/after insertion; grow the containing segment."""
    segments = image.segments()
    for pos, width, value, label in offset_fields(image):
        if value >= insertion:
            if width == 8:
                struct.pack_into('<Q', data, pos, value + delta)
            else:
                struct.pack_into('<I', data, pos, value + delta)
    # A segment that starts after the insertion point moves; a segment that
    # straddles it keeps its file offset but grows by delta.
    for seg in segments:
        fileoff, filesize, vmsize = seg['fileoff'], seg['filesize'], seg['vmsize']
        if not filesize:
            continue
        if fileoff >= insertion:
            struct.pack_into('<Q', data, seg['command'] + 40, fileoff + delta)
        elif fileoff + filesize > insertion:
            filesize += delta
            vmsize = max(vmsize, align_up(filesize, PAGE))
            for other in segments:
                if other['command'] == seg['command'] or not other['vmsize']:
                    continue
                if other['va'] < seg['va'] + vmsize and \
                        other['va'] + other['vmsize'] > seg['va']:
                    raise MachOError(
                        f'growing {seg["name"]} to {vmsize:#x} would overlap '
                        f'{other["name"]} at {other["va"]:#x}')
            struct.pack_into('<Q', data, seg['command'] + 48, filesize)
            struct.pack_into('<Q', data, seg['command'] + 32, vmsize)


def insert_load_command(data, image, force_shift):
    """Insert the 16-byte LC_SEGMENT_SPLIT_INFO; returns (data, command_offset, strategy)."""
    at = image.at
    header_end = image.header_end
    padding = header_padding(image)
    room = padding if padding is not None else 0
    if not force_shift and room >= 16:
        command_at = header_end
        strategy = f'header padding ({room:#x} bytes available)'
    else:
        if at != 0:
            raise MachOError('cannot shift section data of an embedded image: '
                             'other fileset entries would move too')
        if image.command(LC_FILESET_ENTRY) is not None:
            raise MachOError('cannot shift a fileset container: embedded images '
                             'would move without their offsets being updated')
        delta = PAGE
        data[header_end:header_end] = bytes(delta)
        shift_file_offsets(data, image, header_end, delta)
        command_at = header_end
        strategy = f'shifted file content by {delta:#x} (no header padding)'
    struct.pack_into('<IIII', data, command_at, LC_SEGMENT_SPLIT_INFO, 16, 0, 0)
    update_header(data, at, image.ncmds + 1, image.sizeofcmds + 16)
    return data, command_at, strategy


def place_blob(data, image, blob, require_grow):
    """Write the blob into __LINKEDIT; returns (strategy, dataoff)."""
    linkedit = image.segment('__LINKEDIT')
    start, end = linkedit['fileoff'], linkedit['fileoff'] + linkedit['filesize']
    if not linkedit['filesize']:
        raise MachOError('__LINKEDIT is empty')
    ranges = referenced_ranges(image, skip_split=True)
    segments = image.segments()
    # An embedded image shares the file with a fileset container: the
    # container's load commands describe data the embedded image cannot see.
    if image.at:
        try:
            container = MachO(data, 0)
        except MachOError:
            container = None
        if container is not None:
            ranges += referenced_ranges(container, skip_split=True)
            segments += container.segments()
    blob_size = len(blob)

    # Growing is only safe when nothing follows __LINKEDIT in the file and
    # the enlarged virtual range does not collide with another segment.
    grow_blockers = overlaps(ranges, end, end + blob_size)
    new_filesize = linkedit['filesize'] + blob_size
    new_vmsize = max(linkedit['vmsize'], align_up(new_filesize, PAGE))
    if new_vmsize > linkedit['vmsize']:
        for seg in segments:
            if not seg['vmsize']:
                continue
            # The segment that already contains this __LINKEDIT (its parent
            # fileset segment) is not a collision.
            if seg['va'] <= linkedit['va'] and \
                    linkedit['va'] + linkedit['vmsize'] <= seg['va'] + seg['vmsize']:
                continue
            if seg['va'] < linkedit['va'] + new_vmsize and \
                    seg['va'] + seg['vmsize'] > linkedit['va'] + linkedit['vmsize']:
                grow_blockers.append((seg['va'], seg['va'] + seg['vmsize'],
                                      'virtual address of ' + seg['name']))
    if grow_blockers and require_grow:
        raise MachOError('__LINKEDIT cannot grow: ' + ', '.join(
            f'{label} at {begin:#x}' for begin, _, label in grow_blockers[:3]))
    if not grow_blockers:
        if end + blob_size > len(data):
            data.extend(bytes(end + blob_size - len(data)))
        data[end:end + blob_size] = blob
        struct.pack_into('<Q', data, linkedit['command'] + 48, new_filesize)
        struct.pack_into('<Q', data, linkedit['command'] + 32, new_vmsize)
        return f'appended to __LINKEDIT (filesize {linkedit["filesize"]:#x} -> {new_filesize:#x}, vmsize {linkedit["vmsize"]:#x} -> {new_vmsize:#x})', end

    # Packed image: use the free tail inside __LINKEDIT instead.
    pos = (end - blob_size) & ~15
    while pos >= start:
        if not overlaps(ranges, pos, pos + blob_size, skip_containing=True):
            data[pos:pos + blob_size] = blob
            return (f'placed in free tail of __LINKEDIT at {pos:#x} '
                    f'(growing would overlap {grow_blockers[0][2]} at {grow_blockers[0][0]:#x})', pos)
        pos -= 16
    raise MachOError('no free space in __LINKEDIT for the blob')


def verify(data, at, command_at, blob_size):
    """Reparse the result and return a list of problems."""
    problems = []
    try:
        image = MachO(data, at)
    except MachOError as error:
        return [str(error)]
    found = image.command(LC_SEGMENT_SPLIT_INFO)
    if found is None:
        return ['LC_SEGMENT_SPLIT_INFO missing after injection']
    dataoff, datasize = struct.unpack_from('<II', data, found[0] + 8)
    blob = data[dataoff:dataoff + datasize]
    if len(blob) != datasize or datasize != blob_size:
        problems.append(f'split info dataoff/size do not match the blob ({dataoff:#x}/{datasize:#x})')
    try:
        records = split_records(blob)
        if records:
            problems.append(f'split blob has {len(records)} records, expected none')
    except MachOError as error:
        problems.append('split blob does not parse: ' + str(error))
    linkedit = image.segment('__LINKEDIT')
    if not (linkedit['fileoff'] <= dataoff and dataoff + datasize <=
            linkedit['fileoff'] + linkedit['filesize']):
        problems.append('split blob is outside __LINKEDIT')
    ranges = referenced_ranges(image, skip_split=True)
    hits = overlaps(ranges, dataoff, dataoff + datasize)
    hits = [hit for hit in hits if hit[2] != 'segment __LINKEDIT']
    if hits:
        problems.append('split blob overlaps ' + ', '.join(
            f'{label} [{begin:#x},{finish:#x})' for begin, finish, label in hits))
    if image.command(LC_SEGMENT_SPLIT_INFO)[0] != command_at:
        problems.append('split info command moved unexpectedly')
    return problems


def image_summary(image):
    linkedit = image.segment('__LINKEDIT')
    padding = header_padding(image)
    lines = [
        f'image at {image.at:#x}: {image.ncmds} load commands, sizeofcmds {image.sizeofcmds:#x}',
        f'header ends {image.header_end:#x}, first used offset after it: '
        f'{image.header_end + padding:#x} ({padding:#x} bytes of padding)' if padding is not None
        else f'header ends {image.header_end:#x}, nothing referenced after it',
        f'__LINKEDIT file [{linkedit["fileoff"]:#x}, {linkedit["fileoff"] + linkedit["filesize"]:#x}) '
        f'va {linkedit["va"]:#x} vmsize {linkedit["vmsize"]:#x}',
    ]
    found = image.command(LC_SEGMENT_SPLIT_INFO)
    if found:
        dataoff, datasize = struct.unpack_from('<II', image.data, found[0] + 8)
        lines.append(f'LC_SEGMENT_SPLIT_INFO at {dataoff:#x} size {datasize:#x}')
    else:
        lines.append('LC_SEGMENT_SPLIT_INFO absent')
    return '\n'.join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Inject LC_SEGMENT_SPLIT_INFO with a zero-record split-segment v2 blob.')
    parser.add_argument('file', help='Mach-O file to modify')
    parser.add_argument('--at', type=lambda v: int(v, 0), default=0,
                        help='offset of the image inside the file (default 0)')
    parser.add_argument('--blob-size', type=int, default=16,
                        help='size of the split-segment blob (default 16)')
    parser.add_argument('--output', help='write the result here instead of modifying the file')
    parser.add_argument('--replace', action='store_true',
                        help='replace an existing LC_SEGMENT_SPLIT_INFO')
    parser.add_argument('--force-shift', action='store_true',
                        help='exercise the shift path even if header padding is available')
    parser.add_argument('--require-grow', action='store_true',
                        help='fail instead of using __LINKEDIT tail slack')
    parser.add_argument('--allow-filetype', action='store_true',
                        help='do not require MH_EXECUTE')
    parser.add_argument('--info', action='store_true', help='print image information and exit')
    parser.add_argument('--dry-run', action='store_true', help='do everything except write the file')
    parser.add_argument('-q', '--quiet', action='store_true')
    args = parser.parse_args(argv)

    def note(message):
        if not args.quiet:
            print(message)

    try:
        with open(args.file, 'rb') as handle:
            data = bytearray(handle.read())
        image = MachO(data, args.at)
        if args.info:
            print(image_summary(image))
            return 0
        if image.cputype != CPU_TYPE_ARM64:
            raise MachOError(f'expected an arm64 image, cputype is {image.cputype:#x}')
        if image.filetype != MH_EXECUTE and not args.allow_filetype:
            raise MachOError(f'expected MH_EXECUTE, filetype is {image.filetype} '
                             '(use --allow-filetype)')
        existing = image.command(LC_SEGMENT_SPLIT_INFO)
        if existing and not args.replace:
            print('already has LC_SEGMENT_SPLIT_INFO', file=sys.stderr)
            return 2
        if args.replace and not existing:
            note('no existing LC_SEGMENT_SPLIT_INFO, injecting one')

        blob = zero_record_blob(args.blob_size)
        note(image_summary(image))
        if existing and args.replace:
            command_at = existing[0]
            if existing[1] < 16:
                raise MachOError('existing split info command is too small')
            note('load command: reusing LC_SEGMENT_SPLIT_INFO at '
                 f'{command_at:#x} (ncmds unchanged)')
        else:
            data, command_at, insert_strategy = insert_load_command(
                data, image, args.force_shift)
            note('load command: ' + insert_strategy)
            image = MachO(data, args.at)
        strategy, dataoff = place_blob(data, image, blob, args.require_grow)
        note('blob: ' + strategy)
        struct.pack_into('<II', data, command_at + 8, dataoff, len(blob))
        problems = verify(data, args.at, command_at, len(blob))
        if problems:
            raise MachOError('self-check failed: ' + '; '.join(problems))
        note(f'ok: ncmds {image.ncmds}, sizeofcmds {image.sizeofcmds:#x}, '
             f'split info {dataoff:#x}/{len(blob):#x}')
        if not args.dry_run:
            if args.output:
                with open(args.output, 'wb') as handle:
                    handle.write(data)
            else:
                temporary = args.file + '.tmp'
                with open(temporary, 'wb') as handle:
                    handle.write(data)
                os.replace(temporary, args.file)
        return 0
    except (MachOError, OSError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
