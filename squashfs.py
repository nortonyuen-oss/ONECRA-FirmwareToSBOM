#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
squashfs - read-only SquashFS 4.0 and 3.x reader, standard library only.

SquashFS is what almost every Linux-based router, gateway and NVR keeps its
root filesystem in, and everything worth putting in an SBOM lives inside it:
the binaries, and - far more valuable - the package manager's status file,
which lists every installed package with an exact version. Without a reader,
those images yield nothing at all; with one, a 14 MB router image yields
several hundred components with versions good enough to match against a CVE
feed.

Read-only and deliberately small: enough to walk the directory tree and read
files out of it, nothing about writing, permissions or xattrs.

**Hostile input.** Firmware arrives from customers and vendors and is not
trusted. Every limit below exists because a malformed or deliberately crafted
image must not be able to hang the analyser, exhaust its memory, or walk it
off the end of a buffer. Nothing here raises on bad data: a damaged image
yields what could be read plus a list of what could not, because "this image
is partly unreadable" is a finding worth reporting, and a traceback is not.

Compression: gzip, xz and lzma come from the standard library and cover
OpenWrt and the vast majority of vendor images. lzo, lz4 and zstd have no
stdlib implementation; an image using one is reported as unreadable with the
compressor named, rather than silently producing an empty file list.
"""

import collections
import lzma
import struct
import zlib

MAGIC = b"hsqs"                       # little-endian; 'sqsh' is big-endian
SUPERBLOCK_FMT = "<IIIIIHHHHHHQQQQQQQQ"
SUPERBLOCK_SIZE = struct.calcsize(SUPERBLOCK_FMT)
METADATA_MAX = 8192

COMPRESSORS = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}
SUPPORTED_COMPRESSORS = {"gzip", "lzma", "xz"}

# Inode types. 1-7 are the basic forms, 8-14 the extended ones.
INODE_DIR, INODE_FILE, INODE_SYMLINK = 1, 2, 3
INODE_LDIR, INODE_LFILE, INODE_LSYMLINK = 8, 9, 10
DIR_TYPES = (INODE_DIR, INODE_LDIR)
FILE_TYPES = (INODE_FILE, INODE_LFILE)
SYMLINK_TYPES = (INODE_SYMLINK, INODE_LSYMLINK)

NO_FRAGMENT = 0xFFFFFFFF
UNCOMPRESSED_BIT = 0x1000000
SIZE_MASK = 0xFFFFFF

# Guards against malformed or hostile images.
MAX_DEPTH = 64                  # deeper than any real rootfs
MAX_ENTRIES = 200_000           # a big rootfs has a few thousand
MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_BLOCKS = 1 << 18             # a listing entry; the file itself may be refused
MAX_TOTAL_READ = 512 * 1024 * 1024

# Decompressed fragment blocks held for reuse. Each is at most one block, so
# the default bounds this at block_size x 16 - a few MB at the usual 256 KiB.
FRAGMENT_CACHE_BLOCKS = 16


class SquashFSError(Exception):
    """The image cannot be opened at all (bad magic, version, compressor)."""


def _decompress(compressor, blob, limit):
    """Decompress one block, refusing to produce more than `limit` bytes.

    The limit is the decompression-bomb guard: a few KB of crafted input can
    otherwise expand to gigabytes. A block that does not decompress is this
    module's own error, like every other kind of damage: a decompressor's
    exception escaping from here once cost a whole SBOM.
    """
    try:
        if compressor == "gzip":
            return zlib.decompressobj().decompress(blob, limit)
        if compressor == "xz":
            return lzma.LZMADecompressor(lzma.FORMAT_XZ).decompress(blob, limit)
        if compressor == "lzma":
            return lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(blob, limit)
    except (zlib.error, lzma.LZMAError, EOFError) as e:
        name = "zlib" if compressor == "gzip" else compressor
        raise SquashFSError(f"a block does not decompress as {name}: {e}")
    raise SquashFSError(f"unsupported compressor: {compressor}")


class SquashFS:
    """A SquashFS 4.0 image sitting at `offset` inside `data`."""

    def __init__(self, data, offset=0):
        self.data = data
        self.offset = offset
        self.warnings = []
        self._meta_cache = {}
        # Small files are packed together into shared fragment blocks, so
        # reading a rootfs file by file decompresses the same block over and
        # over - on a real router image that was most of the analysis time.
        self._fragment_cache = collections.OrderedDict()
        self._bytes_read = 0

        if data[offset:offset + 4] != MAGIC:
            raise SquashFSError("not a little-endian SquashFS superblock")
        if offset + SUPERBLOCK_SIZE > len(data):
            raise SquashFSError("truncated superblock")

        (_magic, self.inode_count, self.mtime, self.block_size,
         self.fragment_count, compressor_id, self.block_log, self.flags,
         self.id_count, self.version_major, self.version_minor,
         self.root_ref, self.bytes_used, self.id_table, self.xattr_table,
         self.inode_table, self.directory_table, self.fragment_table,
         self.export_table) = struct.unpack_from(SUPERBLOCK_FMT, data, offset)

        if self.version_major != 4:
            raise SquashFSError(
                f"SquashFS {self.version_major}.{self.version_minor} is not "
                "supported; only 4.0 is")
        self.compressor = COMPRESSORS.get(compressor_id, f"unknown-{compressor_id}")
        if self.compressor not in SUPPORTED_COMPRESSORS:
            raise SquashFSError(
                f"SquashFS compressed with {self.compressor}, which has no "
                "standard-library decompressor")
        if not 0 < self.block_size <= 1024 * 1024:
            raise SquashFSError(f"implausible block size {self.block_size}")

    # ----------------------------------------------------------------- #
    # Metadata stream: a chain of blocks, each a u16 header then payload
    # ----------------------------------------------------------------- #
    def _metadata_block(self, position):
        cached = self._meta_cache.get(position)
        if cached:
            return cached
        at = self.offset + position
        if at + 2 > len(self.data):
            raise SquashFSError(f"metadata block past end of image at {position}")
        (header,) = struct.unpack_from("<H", self.data, at)
        size = header & 0x7FFF
        if size == 0 or at + 2 + size > len(self.data):
            raise SquashFSError(f"bad metadata block size {size} at {position}")
        blob = self.data[at + 2: at + 2 + size]
        block = blob if header & 0x8000 else _decompress(
            self.compressor, blob, METADATA_MAX)
        self._bytes_read += len(block)
        if self._bytes_read > MAX_TOTAL_READ:
            raise SquashFSError("image expands to more data than we will read")
        result = (block, position + 2 + size)
        self._meta_cache[position] = result
        return result

    def _read_metadata(self, start, offset, length):
        """Exactly `length` bytes from the metadata stream at (start, offset).

        Truncating to `length` is not cosmetic: a metadata block holds up to
        8 KiB and usually spans several directories, so returning the whole
        block lets a directory listing run on into its neighbour's entries.
        """
        out = b""
        position, first = start, True
        while len(out) < length:
            block, nxt = self._metadata_block(position)
            out += block[offset:] if first else block
            if not block:
                break
            first, position = False, nxt
        return out[:length]

    # ----------------------------------------------------------------- #
    # Inodes
    # ----------------------------------------------------------------- #
    @staticmethod
    def _split_ref(ref):
        """An inode reference packs (metadata block, offset within it)."""
        return (ref >> 16) & 0xFFFFFFFFFFFF, ref & 0xFFFF

    def read_inode(self, ref):
        block, offset = self._split_ref(ref)
        start = self.inode_table + block
        head = self._read_metadata(start, offset, 64)
        if len(head) < 16:
            raise SquashFSError("truncated inode")
        inode_type, mode, _uid, _gid, _mtime, number = \
            struct.unpack_from("<HHHHII", head, 0)
        node = {"type": inode_type, "mode": mode, "inode": number, "ref": ref}

        if inode_type == INODE_DIR:
            start_block, _nlink, size, off, _parent = \
                struct.unpack_from("<IIHHI", head, 16)
            node.update(start_block=start_block, size=size, offset=off)
        elif inode_type == INODE_LDIR:
            _nlink, size, start_block, _parent, _icount, off, _xattr = \
                struct.unpack_from("<IIIIHHI", head, 16)
            node.update(start_block=start_block, size=size, offset=off)
        elif inode_type in FILE_TYPES:
            if inode_type == INODE_FILE:
                start_block, fragment, off, size = \
                    struct.unpack_from("<IIII", head, 16)
                header_len = 32
            else:
                start_block, size, _sparse, _nlink, fragment, off, _xattr = \
                    struct.unpack_from("<QQQIIII", head, 16)
                header_len = 56
            node.update(start_block=start_block, fragment=fragment,
                        offset=off, size=size)
            count = (size // self.block_size if fragment != NO_FRAGMENT
                     else (size + self.block_size - 1) // self.block_size)
            if count < 0 or count > MAX_BLOCKS:
                raise SquashFSError(f"implausible block count {count}")
            raw = self._read_metadata(start, offset, header_len + 4 * count)
            node["block_sizes"] = list(
                struct.unpack_from(f"<{count}I", raw, header_len)) if count else []
        elif inode_type in SYMLINK_TYPES:
            _nlink, target_size = struct.unpack_from("<II", head, 16)
            if target_size > 4096:
                raise SquashFSError("implausible symlink length")
            raw = self._read_metadata(start, offset, 24 + target_size)
            node["target"] = raw[24:24 + target_size].decode("utf-8", "replace")
        return node

    # ----------------------------------------------------------------- #
    # Directories
    # ----------------------------------------------------------------- #
    def listdir(self, node):
        """Entries of a directory inode as [{name, type, ref}]."""
        size = node.get("size", 0)
        if node["type"] not in DIR_TYPES or size <= 3:
            return []                     # 3 is the empty-listing sentinel
        raw = self._read_metadata(self.directory_table + node["start_block"],
                                  node["offset"], size - 3)
        entries, i = [], 0
        while i + 12 <= len(raw):
            count, start_block, _base = struct.unpack_from("<IIi", raw, i)
            i += 12
            if count > MAX_ENTRIES:
                self.warnings.append(
                    f"directory header claims {count + 1} entries; truncated")
                break
            for _ in range(count + 1):
                if i + 8 > len(raw):
                    break
                offset, _inode_offset, entry_type, name_size = \
                    struct.unpack_from("<HhHH", raw, i)
                i += 8
                name = raw[i:i + name_size + 1].decode("utf-8", "replace")
                i += name_size + 1
                if name in (".", "..") or "/" in name or not name:
                    continue          # squashfs does not store these; be safe
                entries.append({"name": name, "type": entry_type,
                                "ref": (start_block << 16) | offset})
        return entries

    # ----------------------------------------------------------------- #
    # File contents
    # ----------------------------------------------------------------- #
    def _fragment(self, index):
        per_block = METADATA_MAX // 16
        pointer_at = self.offset + self.fragment_table + 8 * (index // per_block)
        if pointer_at + 8 > len(self.data):
            raise SquashFSError("fragment table past end of image")
        (block_start,) = struct.unpack_from("<Q", self.data, pointer_at)
        within = index % per_block
        raw = self._read_metadata(block_start, 0, 16 * (within + 1))
        start, size, _unused = struct.unpack_from("<QII", raw, 16 * within)
        return start, size

    def read_file(self, node):
        """The contents of a regular-file inode."""
        if node["type"] not in FILE_TYPES:
            raise SquashFSError(f"inode type {node['type']} is not a file")
        if node["size"] > MAX_FILE_BYTES:
            raise SquashFSError(f"file is {node['size']} bytes; refusing to read")

        chunks, position = [], node["start_block"]
        for encoded in node["block_sizes"]:
            size = encoded & SIZE_MASK
            if size == 0:                      # a hole
                chunks.append(b"\x00" * self.block_size)
                continue
            at = self.offset + position
            if at + size > len(self.data):
                raise SquashFSError("data block past end of image")
            blob = self.data[at:at + size]
            chunks.append(blob if encoded & UNCOMPRESSED_BIT
                          else _decompress(self.compressor, blob, self.block_size))
            position += size

        if node["fragment"] != NO_FRAGMENT:
            start, encoded = self._fragment(node["fragment"])
            size = encoded & SIZE_MASK
            at = self.offset + start
            if at + size > len(self.data):
                raise SquashFSError("fragment past end of image")
            fragment = self._fragment_cache.get(start)
            if fragment is None:
                blob = self.data[at:at + size]
                fragment = (blob if encoded & UNCOMPRESSED_BIT
                            else _decompress(self.compressor, blob,
                                             self.block_size))
                self._fragment_cache[start] = fragment
                while len(self._fragment_cache) > FRAGMENT_CACHE_BLOCKS:
                    self._fragment_cache.popitem(last=False)
            chunks.append(fragment[node["offset"]:])

        return b"".join(chunks)[:node["size"]]

    # ----------------------------------------------------------------- #
    # Walking
    # ----------------------------------------------------------------- #
    def walk(self):
        """Yield (path, inode) for every non-directory entry in the image.

        Iterative, with a visited set: a crafted image can point a directory
        at one of its own ancestors, and a recursive walk over that never
        returns. Real images have hit this too - an early version of this
        reader ran 1000 frames deep on an ordinary OpenWrt rootfs before the
        underlying bug was found.
        """
        try:
            root = self.read_inode(self.root_ref)
        except SquashFSError as e:
            self.warnings.append(f"cannot read root inode: {e}")
            return

        stack = [(self.root_ref, "", 0)]
        visited = {self.root_ref}
        yielded = 0

        while stack:
            ref, path, depth = stack.pop()
            try:
                node = self.read_inode(ref)
                entries = self.listdir(node)
            except SquashFSError as e:
                self.warnings.append(f"{path or '/'}: {e}")
                continue

            for entry in entries:
                child_path = f"{path}/{entry['name']}"
                if yielded >= MAX_ENTRIES:
                    self.warnings.append(
                        f"stopped after {MAX_ENTRIES} entries")
                    return
                try:
                    child = self.read_inode(entry["ref"])
                except SquashFSError as e:
                    self.warnings.append(f"{child_path}: {e}")
                    continue

                if child["type"] in DIR_TYPES:
                    if entry["ref"] in visited:
                        self.warnings.append(
                            f"{child_path}: directory loop, not followed")
                        continue
                    if depth + 1 > MAX_DEPTH:
                        self.warnings.append(
                            f"{child_path}: deeper than {MAX_DEPTH}, not followed")
                        continue
                    visited.add(entry["ref"])
                    stack.append((entry["ref"], child_path, depth + 1))
                else:
                    yielded += 1
                    yield child_path, child

    def files(self):
        """{path: inode} for every regular file, for lookup by path."""
        return {path: node for path, node in self.walk()
                if node["type"] in FILE_TYPES}


def find_offsets(data, start=0):
    """Offsets of every little-endian SquashFS superblock in `data`."""
    found, at = [], data.find(MAGIC, start)
    while at != -1:
        found.append(at)
        at = data.find(MAGIC, at + 4)
    return found


# SquashFS before 4.0 was written in the byte order of the machine that made
# it, so a big-endian device carries 'sqsh'. Its layout differs from 4.0 from
# the superblock down. 3.x is read by SquashFS3 below; 1.x and 2.x are not, but
# the superblock is enough to say what the region is and how long it is, which
# is the difference between "a SquashFS 2.1 image we cannot list" and
# "unidentified, probably encrypted".
LEGACY_MAGICS = ((b"sqsh", ">", "big-endian"), (b"hsqs", "<", "little-endian"))
LEGACY_SUPERBLOCK_SIZE = 119
LEGACY_BLOCK_LOG = range(12, 21)        # 4 KiB to 1 MiB


def read_legacy_superblock(data, offset):
    """Describe a SquashFS 1.x-3.x superblock at `offset`, or return None.

    A 4-byte magic turns up by chance in megabytes of compressed data, so
    every field that can be checked is: the version, the block size against
    its own logarithm, and a length that fits inside the image.
    """
    if offset + LEGACY_SUPERBLOCK_SIZE > len(data):
        return None
    order = next((o for magic, o, _ in LEGACY_MAGICS
                  if data[offset:offset + 4] == magic), None)
    if order is None:
        return None
    inodes, bytes_used_32 = struct.unpack_from(order + "II", data, offset + 4)
    major, minor, _block_size_16, block_log = struct.unpack_from(
        order + "HHHH", data, offset + 28)
    if major not in (1, 2, 3) or minor > 9 or block_log not in LEGACY_BLOCK_LOG:
        return None
    if major == 3:
        (block_size,) = struct.unpack_from(order + "I", data, offset + 51)
        (bytes_used,) = struct.unpack_from(order + "q", data, offset + 63)
    else:
        block_size, bytes_used = _block_size_16, bytes_used_32
    if block_size != 1 << block_log or not inodes:
        return None
    if not LEGACY_SUPERBLOCK_SIZE < bytes_used <= len(data) - offset:
        return None
    return {"version_major": major, "version_minor": minor,
            "byte_order": next(name for _m, o, name in LEGACY_MAGICS
                               if o == order),
            "inode_count": inodes, "block_size": block_size,
            "bytes_used": bytes_used}


def find_legacy_offsets(data, start=0):
    """Offsets of every candidate pre-4.0 superblock, either byte order."""
    found = []
    for magic, _order, _name in LEGACY_MAGICS:
        at = data.find(magic, start)
        while at != -1:
            found.append(at)
            at = data.find(magic, at + 4)
    return sorted(found)


class SquashFS3(SquashFS):
    """A SquashFS 3.x image, in either byte order. Same surface as SquashFS.

    3.x is the format before SquashFS entered the mainline kernel, and what
    devices built on older vendor SDKs still carry: TV and monitor
    controllers, DVRs, early routers. It differs from 4.0 in three ways that
    matter to a reader:

      * It is written in the byte order of the machine it is for, so a
        big-endian MIPS device carries a big-endian image.
      * Inodes and directory entries are packed bitfields. The compiler laid
        them out, so a big-endian image packs from the most significant bit
        and a little-endian one from the least - the same fields sit at
        different bit positions, not merely in different byte order.
      * There is no compressor field: a 3.x image is zlib. Vendors did ship
        LZMA variants, with nothing in the superblock to say so; those fail
        to decompress here and are reported as unread, not guessed at.

    The root directory is read before the image is accepted. The superblock
    alone proves a filesystem is there, not that this reader understands it.
    """

    _BASE = 12                                  # the common inode header
    _FLAG_CHECK = 1 << 2                        # metadata blocks carry a marker

    def __init__(self, data, offset=0):
        described = read_legacy_superblock(data, offset)
        if described is None:
            raise SquashFSError("no SquashFS 1.x-3.x superblock")
        if described["version_major"] != 3:
            raise SquashFSError(
                f"SquashFS {described['version_major']}."
                f"{described['version_minor']} is not supported; 3.x and 4.0 are")
        self.data = data
        self.offset = offset
        self.warnings = []
        self._meta_cache = {}
        self._fragment_cache = collections.OrderedDict()
        self._bytes_read = 0

        self.byte_order = described["byte_order"]
        self._order = ">" if self.byte_order == "big-endian" else "<"
        self.version_major = 3
        self.version_minor = described["version_minor"]
        self.inode_count = described["inode_count"]
        self.block_size = described["block_size"]
        self.bytes_used = described["bytes_used"]
        self.compressor = "gzip"
        self.flags = data[offset + 36]
        (self.mtime, self.root_ref) = struct.unpack_from(
            self._order + "IQ", data, offset + 39)
        (self.fragment_count,) = struct.unpack_from(
            self._order + "I", data, offset + 55)
        (self.inode_table, self.directory_table, self.fragment_table) = \
            struct.unpack_from(self._order + "3Q", data, offset + 87)
        for name in ("inode_table", "directory_table"):
            if not LEGACY_SUPERBLOCK_SIZE <= getattr(self, name) < self.bytes_used:
                raise SquashFSError(f"the {name.replace('_', ' ')} lies outside "
                                    "the filesystem")
        root = self.read_inode(self.root_ref)
        if root["type"] not in DIR_TYPES:
            raise SquashFSError("the root inode is not a directory")
        self.listdir(root)

    def _bits(self, raw, *widths):
        """Unpack consecutive bitfields, in the order this image packs them."""
        total = sum(widths)
        value = int.from_bytes(raw[:(total + 7) // 8],
                               "big" if self._order == ">" else "little")
        out, used = [], 0
        for width in widths:
            shift = (((total + 7) // 8) * 8 - used - width
                     if self._order == ">" else used)
            out.append((value >> shift) & ((1 << width) - 1))
            used += width
        return out

    def _metadata_block(self, position):
        cached = self._meta_cache.get(position)
        if cached:
            return cached
        at = self.offset + position
        if position < 0 or at + 2 > len(self.data):
            raise SquashFSError(f"metadata block past end of image at {position}")
        (header,) = struct.unpack_from(self._order + "H", self.data, at)
        size = header & 0x7FFF or 0x8000
        start = at + (3 if self.flags & self._FLAG_CHECK else 2)
        if start + size > len(self.data):
            raise SquashFSError(f"bad metadata block size {size} at {position}")
        blob = self.data[start:start + size]
        block = blob if header & 0x8000 else _decompress(
            self.compressor, blob, METADATA_MAX)
        self._bytes_read += len(block)
        if self._bytes_read > MAX_TOTAL_READ:
            raise SquashFSError("image expands to more data than we will read")
        result = (block, start + size - self.offset)
        self._meta_cache[position] = result
        return result

    def read_inode(self, ref):
        block, offset = self._split_ref(ref)
        start = self.inode_table + block
        # The last inode in the table may be shorter than the longest header,
        # so read what is there and check each form against its own length.
        head = self._available(start, offset, 40)
        if len(head) < self._BASE:
            raise SquashFSError("truncated inode")
        inode_type, mode = self._bits(head, 4, 12)
        (number,) = struct.unpack_from(self._order + "I", head, 8)
        node = {"type": inode_type, "mode": mode, "inode": number, "ref": ref}

        def need(length):
            if len(head) < length:
                raise SquashFSError("truncated inode")

        if inode_type == INODE_DIR:
            need(28)
            size, off = self._bits(head[16:20], 19, 13)
            (start_block,) = struct.unpack_from(self._order + "I", head, 20)
            node.update(start_block=start_block, size=size, offset=off)
        elif inode_type == INODE_LDIR:
            need(31)
            size, off = self._bits(head[16:21], 27, 13)
            (start_block,) = struct.unpack_from(self._order + "I", head, 21)
            node.update(start_block=start_block, size=size, offset=off)
        elif inode_type in FILE_TYPES:
            if inode_type == INODE_FILE:
                need(32)
                start_block, fragment, off, size = struct.unpack_from(
                    self._order + "QIII", head, 12)
                header_len = 32
            else:
                need(40)
                _nlink, start_block, fragment, off, size = struct.unpack_from(
                    self._order + "IQIIQ", head, 12)
                header_len = 40
            node.update(start_block=start_block, fragment=fragment,
                        offset=off, size=size)
            count = (size // self.block_size if fragment != NO_FRAGMENT
                     else (size + self.block_size - 1) // self.block_size)
            if count > MAX_BLOCKS:
                raise SquashFSError(f"implausible block count {count}")
            raw = self._read_metadata(start, offset, header_len + 4 * count)
            if len(raw) < header_len + 4 * count:
                raise SquashFSError("truncated block list")
            node["block_sizes"] = list(struct.unpack_from(
                f"{self._order}{count}I", raw, header_len))
        elif inode_type == INODE_SYMLINK:
            need(18)
            (target_size,) = struct.unpack_from(self._order + "H", head, 16)
            if target_size > 4096:
                raise SquashFSError("implausible symlink length")
            raw = self._read_metadata(start, offset, 18 + target_size)
            node["target"] = raw[18:].decode("utf-8", "replace")
        return node

    def _available(self, start, offset, length):
        """Up to `length` metadata bytes: fewer at the end of the table."""
        block, following = self._metadata_block(start)
        out = block[offset:offset + length]
        if len(out) < length and following < self.directory_table:
            out += self._metadata_block(following)[0][:length - len(out)]
        return out

    def listdir(self, node):
        size = node.get("size", 0)
        if node["type"] not in DIR_TYPES or size <= 3:
            return []
        raw = self._read_metadata(self.directory_table + node["start_block"],
                                  node["offset"], size - 3)
        entries, i = [], 0
        while i + 9 <= len(raw):
            count = raw[i]
            (start_block,) = struct.unpack_from(self._order + "I", raw, i + 1)
            i += 9
            for _ in range(count + 1):
                if i + 5 > len(raw):
                    break
                offset, entry_type = self._bits(raw[i:i + 2], 13, 3)
                name_size = raw[i + 2] + 1
                name = raw[i + 5:i + 5 + name_size].decode("utf-8", "replace")
                i += 5 + name_size
                if name in (".", "..") or "/" in name or not name:
                    continue
                entries.append({"name": name, "type": entry_type,
                                "ref": (start_block << 16) | offset})
        return entries

    def _fragment(self, index):
        if index >= self.fragment_count:
            raise SquashFSError(f"fragment {index} does not exist")
        per_block = METADATA_MAX // 16
        pointer_at = self.offset + self.fragment_table + 8 * (index // per_block)
        if pointer_at + 8 > len(self.data):
            raise SquashFSError("fragment table past end of image")
        (block_start,) = struct.unpack_from(self._order + "Q", self.data, pointer_at)
        within = index % per_block
        raw = self._read_metadata(block_start, 0, 16 * (within + 1))
        if len(raw) < 16 * (within + 1):
            raise SquashFSError("truncated fragment table")
        start, size, _unused = struct.unpack_from(self._order + "QII", raw,
                                                  16 * within)
        return start, size
