#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
sparse - Android sparse images, read without being expanded.

Fastboot and most Android-derived update packages ship partitions as sparse
images: the blocks that hold something, and a list saying where they go. The
device's `simg2img` writes them out; everything between is left as it was.
Televisions, set-top boxes and signage built on an Android bootloader use the
format even when what runs on them is plain Linux.

Read as they arrive, their contents are at the wrong offsets, so a filesystem
inside is never found and the image looks like data with nothing in it.
Written out they are large - a 14 MB file for a 512 MB partition is ordinary -
and almost all of that is holes.

So the image is presented as the partition it describes, without building it:
SparseImage answers `len()` and slices, which is all a filesystem reader needs.

The format, from AOSP's libsparse: a header, then chunks. A chunk is raw
blocks, one 32-bit value repeated, blocks to skip, or a checksum. Skipped
blocks read as zeros here. The device keeps whatever was there before, which
nothing in the image can say.
"""

import bisect
import struct

MAGIC = b"\x3a\xff\x26\xed"
HEADER = "<4sHHHHIIII"
HEADER_SIZE = struct.calcsize(HEADER)
CHUNK_HEADER_SIZE = 12
RAW, FILL, SKIP, CRC32 = 0xCAC1, 0xCAC2, 0xCAC3, 0xCAC4

# Hostile-input caps.
MAX_CHUNKS = 1 << 20
MAX_EXPANDED = 64 * 1024 * 1024 * 1024          # described, never allocated


class SparseError(ValueError):
    """Not an Android sparse image, or one whose chunks do not add up."""


class SparseImage:
    """The partition a sparse image describes, as a read-only byte string."""

    def __init__(self, data):
        if data[:4] != MAGIC or len(data) < HEADER_SIZE:
            raise SparseError("not an Android sparse image")
        (_magic, major, _minor, header_size, chunk_size, self.block_size,
         self.total_blocks, chunks, _checksum) = struct.unpack_from(HEADER, data)
        if major != 1 or header_size < HEADER_SIZE \
                or chunk_size < CHUNK_HEADER_SIZE:
            raise SparseError(f"sparse image version {major} is not supported")
        if not self.block_size or self.block_size % 4 \
                or self.block_size > 1 << 24 or chunks > MAX_CHUNKS:
            raise SparseError("implausible block size or chunk count")
        self._length = self.total_blocks * self.block_size
        if not 0 < self._length <= MAX_EXPANDED:
            raise SparseError(f"implausible expanded size {self._length}")
        self._data = data
        self._starts, self._chunks = [], []     # only the chunks with content
        self.stored = 0
        at, block = header_size, 0
        for index in range(chunks):
            if at + chunk_size > len(data):
                raise SparseError(f"chunk {index} lies past the end of the file")
            kind, _reserved, blocks, size = struct.unpack_from("<HHII", data, at)
            body, length = at + chunk_size, blocks * self.block_size
            if size < chunk_size or at + size > len(data):
                raise SparseError(f"chunk {index} runs past the end of the file")
            if kind == RAW:
                if size - chunk_size != length:
                    raise SparseError(f"chunk {index} holds the wrong number of bytes")
                self._add(block, ("raw", body, length))
            elif kind == FILL:
                if size - chunk_size < 4:
                    raise SparseError(f"chunk {index} has no fill value")
                self._add(block, ("fill", data[body:body + 4], length))
            elif kind == CRC32:
                blocks = 0
            elif kind != SKIP:
                raise SparseError(f"chunk {index} has unknown type 0x{kind:x}")
            at += size
            block += blocks
        if block > self.total_blocks:
            raise SparseError("the chunks describe more blocks than the image has")
        self.end = at

    def _add(self, block, chunk):
        if chunk[2]:
            self._starts.append(block * self.block_size)
            self._chunks.append(chunk)
            self.stored += chunk[2]

    def __len__(self):
        return self._length

    def __getitem__(self, key):
        if not isinstance(key, slice):
            at = key + self._length if key < 0 else key
            if not 0 <= at < self._length:
                raise IndexError("sparse image index out of range")
            return self[at:at + 1][0]
        start, stop, step = key.indices(self._length)
        if step != 1:
            raise ValueError("a sparse image is read in order")
        if stop <= start:
            return b""
        out = bytearray(stop - start)
        index = max(0, bisect.bisect_right(self._starts, start) - 1)
        while index < len(self._starts) and self._starts[index] < stop:
            base = self._starts[index]
            kind, where, length = self._chunks[index]
            low, high = max(start, base), min(stop, base + length)
            if low < high:
                if kind == "raw":
                    piece = self._data[where + low - base:where + high - base]
                else:
                    phase = (low - base) % 4
                    repeats = (high - low + phase) // 4 + 1
                    piece = (where * repeats)[phase:phase + high - low]
                out[low - start:high - start] = piece
            index += 1
        return bytes(out)
