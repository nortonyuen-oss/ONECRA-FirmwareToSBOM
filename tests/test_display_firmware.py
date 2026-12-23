#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Display and scaler firmware: SquashFS 3.x, several compressed streams in one
image, the Linux USB stack in firmware that is not Linux, and Keil C51.

Written against two customers' display controllers. Those images are not in
the repository and nothing here is copied from them: every image below is
synthesised, and the values that came from the real ones are the published
layouts and the strings of open source code.

    python tests/test_display_firmware.py
"""

import gzip
import io
import os
import random
import struct
import sys
import unittest
import zlib
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import build_map                                        # noqa: E402
import container                                        # noqa: E402
import fw2sbom as core                                  # noqa: E402
import image_input                                      # noqa: E402
import squashfs                                         # noqa: E402


def setUpModule():
    core.load_signatures()


def run(data, name="image.bin", **kwargs):
    return core.run_analysis(data, image_input.detect_and_load(data), name, **kwargs)


def components(result):
    return {c["name"]: c for c in result["bom"]["components"]}


def properties(component):
    return {p["name"]: p["value"] for p in component.get("properties", [])}


# --------------------------------------------------------------------------- #
# A SquashFS 3.0 writer, independent of the reader
# --------------------------------------------------------------------------- #

BLOCK = 4096


def pack_bits(order, *fields):
    """Bitfields as a C compiler lays them out: from the most significant bit
    on a big-endian target, from the least on a little-endian one."""
    bits = "".join if order == ">" else None
    total = sum(width for _v, width in fields)
    if bits:
        text = "".join(f"{value:0{width}b}" for value, width in fields)
        return int(text, 2).to_bytes(total // 8, "big")
    value = shift = 0
    for field, width in fields:
        value |= field << shift
        shift += width
    return value.to_bytes(total // 8, "little")


class SquashFS3Writer:
    """One directory tree. Files longer than a block get data blocks; the
    tail of each goes into a shared fragment, as mksquashfs does."""

    def __init__(self, order, check_marker=False):
        self.o = order
        self.marker = check_marker
        self.data = bytearray(b"\0" * squashfs.LEGACY_SUPERBLOCK_SIZE)
        self.inodes = bytearray()
        self.dirs = bytearray()
        self.fragment = bytearray()
        self.count = 0
        self.pending = []

    def metadata(self, raw):
        """One compressed metadata block (the table must fit in 8 KiB)."""
        assert len(raw) <= 8192
        packed = zlib.compress(bytes(raw), 9)
        head = len(packed)
        if len(packed) >= len(raw):
            packed, head = bytes(raw), len(raw) | 0x8000
        return (struct.pack(self.o + "H", head)
                + (b"\xff" if self.marker else b"") + packed)

    def base(self, kind, mode):
        self.count += 1
        return (pack_bits(self.o, (kind, 4), (mode, 12)) + b"\0\0"
                + struct.pack(self.o + "II", 1700000000, self.count))

    def add_inode(self, raw):
        at = len(self.inodes)
        self.inodes += raw
        return at

    def file(self, content):
        start, sizes = len(self.data), []
        whole = len(content) // BLOCK
        for i in range(whole):
            block = content[i * BLOCK:(i + 1) * BLOCK]
            packed = zlib.compress(block, 9)
            if len(packed) < len(block):
                sizes.append(len(packed))
            else:
                packed = block
                sizes.append(len(block) | 1 << 24)      # stored as it is
            self.data += packed
        tail = content[whole * BLOCK:]
        fragment, offset = (0, len(self.fragment)) if tail else (0xFFFFFFFF, 0)
        self.fragment += tail
        assert len(self.fragment) <= BLOCK
        return self.add_inode(
            self.base(2, 0o644)
            + struct.pack(self.o + "QIII", start, fragment, offset, len(content))
            + struct.pack(f"{self.o}{len(sizes)}I", *sizes))

    def symlink(self, target):
        raw = target.encode()
        return self.add_inode(self.base(3, 0o777)
                              + struct.pack(self.o + "IH", 1, len(raw)) + raw)

    def directory(self, tree, long_form=False):
        entries = []
        for name in sorted(tree):
            item = tree[name]
            if isinstance(item, dict):
                entries.append((name, 1, self.directory(item)))
            elif isinstance(item, str):
                entries.append((name, 3, self.symlink(item)))
            else:
                entries.append((name, 2, self.file(item)))
        offset = len(self.dirs)
        listing = b""
        if entries:
            listing = struct.pack(self.o + "BII", len(entries) - 1, 0, 1)
            for name, kind, inode in entries:
                raw = name.encode()
                listing += (pack_bits(self.o, (inode, 13), (kind, 3))
                            + struct.pack(self.o + "Bh", len(raw) - 1, 0) + raw)
        self.dirs += listing
        size = len(listing) + 3
        if long_form:
            return self.add_inode(
                self.base(8, 0o755) + struct.pack(self.o + "I", 2)
                + pack_bits(self.o, (size, 27), (offset, 13))
                + struct.pack(self.o + "IHI", 0, 0, 0))
        return self.add_inode(
            self.base(1, 0o755) + struct.pack(self.o + "I", 2)
            + pack_bits(self.o, (size, 19), (offset, 13))
            + struct.pack(self.o + "II", 0, 0))

    def image(self, tree, long_root=False, version=(3, 0)):
        root = self.directory(tree, long_root)
        fragment_at = len(self.data)
        packed = zlib.compress(bytes(self.fragment), 9)
        self.data += packed
        inode_table = len(self.data)
        self.data += self.metadata(self.inodes)
        directory_table = len(self.data)
        self.data += self.metadata(self.dirs)
        entries_at = len(self.data)
        self.data += self.metadata(
            struct.pack(self.o + "QII", fragment_at, len(packed), 0))
        fragment_table = len(self.data)
        self.data += struct.pack(self.o + "Q", entries_at)
        used = len(self.data)

        o, sb = self.o, self.data
        sb[0:4] = b"sqsh" if o == ">" else b"hsqs"
        struct.pack_into(o + "I", sb, 4, self.count)
        struct.pack_into(o + "HHHH", sb, 28, version[0], version[1], BLOCK, 12)
        sb[36] = 4 if self.marker else 0
        struct.pack_into(o + "IQ", sb, 39, 1700000000, root)
        struct.pack_into(o + "II", sb, 51, BLOCK, 1)
        struct.pack_into(o + "q", sb, 63, used)
        struct.pack_into(o + "3Q", sb, 87, inode_table, directory_table,
                         fragment_table)
        return bytes(sb)


ELF_HEAD = (b"\x7fELF\x01\x02\x01" + b"\0" * 9 + struct.pack(">HH", 2, 8))
NOISE = random.Random(9).randbytes(BLOCK * 2 + 700)     # incompressible blocks
TREE = {
    "etc": {"os-release": b'NAME="PanelOS"\nVERSION="1.4"\nID=panelos\n'},
    "bin": {"busybox": ELF_HEAD + b"BusyBox v1.12.4 (2010-03-01)\0" + bytes(200),
            "sh": "busybox"},
    "img": {"logo.bin": b"\x55" * (BLOCK * 3 + 17), "noise.bin": NOISE,
            "empty.txt": b""},
}


def tree_files(tree, path=""):
    for name, item in tree.items():
        if isinstance(item, dict):
            yield from tree_files(item, f"{path}/{name}")
        elif isinstance(item, bytes):
            yield f"{path}/{name}", item


class SquashFS3Test(unittest.TestCase):
    """The format before SquashFS entered the kernel, in both byte orders."""

    def read(self, blob, offset=0):
        fs = squashfs.SquashFS3(blob, offset)
        return fs, {p: fs.read_file(n) for p, n in fs.files().items()}

    def test_a_file_too_big_to_read_is_still_listed(self):
        tree = {"voice.dat": b"\1" * (BLOCK * 40), "note": b"hello"}
        blob = SquashFS3Writer(">").image(tree)
        with mock.patch.object(squashfs, "MAX_FILE_BYTES", BLOCK * 4):
            image = squashfs.SquashFS3(blob, 0)
            files = image.files()
            self.assertEqual(files["/voice.dat"]["size"], BLOCK * 40)
            self.assertEqual(image.warnings, [])
            with self.assertRaises(squashfs.SquashFSError):
                image.read_file(files["/voice.dat"])

    def test_every_file_reads_back_in_both_byte_orders(self):
        for order, name in ((">", "big-endian"), ("<", "little-endian")):
            for marker in (False, True):
                for long_root in (False, True):
                    with self.subTest(order=name, marker=marker, long=long_root):
                        blob = SquashFS3Writer(order, marker).image(TREE, long_root)
                        fs, read = self.read(blob)
                        self.assertEqual(read, dict(tree_files(TREE)))
                        self.assertEqual(fs.byte_order, name)
                        self.assertEqual([], fs.warnings)

    def test_symlinks_keep_their_target(self):
        fs = squashfs.SquashFS3(SquashFS3Writer(">").image(TREE), 0)
        links = {p: n["target"] for p, n in fs.walk() if "target" in n}
        self.assertEqual(links, {"/bin/sh": "busybox"})

    def test_it_reads_at_an_offset(self):
        blob = b"\xaa" * 777 + SquashFS3Writer(">").image(TREE)
        self.assertEqual(self.read(blob, 777)[1], dict(tree_files(TREE)))

    def test_the_whole_pipeline_reads_it_as_a_rootfs(self):
        result = run(SquashFS3Writer(">").image(TREE) + b"\xff" * 2048)
        self.assertEqual(result["rootfs"]["os_release"]["version"], "1.4")
        found = components(result)
        self.assertEqual(found["busybox"]["version"], "1.12.4")
        self.assertFalse([c for c in found.values()
                          if properties(c).get("fw2sbom:opaque") == "true"])
        self.assertIn("SquashFS 3.0 (gzip, big-endian)",
                      properties(result["bom"]["metadata"]["component"])
                      ["fw2sbom:detected_format"])

    def test_version_2_is_still_reported_unread(self):
        blob = bytearray(SquashFS3Writer(">").image(TREE, version=(2, 1)))
        struct.pack_into(">I", blob, 8, len(blob))          # its 32-bit length
        segments, warnings = container.walk(bytes(blob))
        self.assertIn("unread-filesystem", [s["kind"] for s in segments])
        self.assertTrue(any("2.1" in w for w in warnings))

    def test_a_vendor_lzma_variant_is_reported_not_guessed_at(self):
        """Nothing in a 3.x superblock says LZMA. The data simply is not zlib,
        and the region is recorded as a filesystem that was not read."""
        blob = bytearray(SquashFS3Writer(">").image(TREE))
        table = struct.unpack_from(">Q", blob, 87)[0]
        blob[table + 2:table + 40] = b"\x5d" * 38
        with self.assertRaisesRegex(squashfs.SquashFSError, "zlib"):
            squashfs.SquashFS3(bytes(blob), 0)
        segments, _warnings = container.walk(bytes(blob))
        unread = [s for s in segments if s["kind"] == "unread-filesystem"]
        self.assertEqual(len(unread), 1)
        self.assertIn("could not be read", unread[0]["unread_reason"])

    def test_a_4_0_block_that_does_not_decompress_is_a_handled_error(self):
        for compressor in ("gzip", "xz", "lzma"):
            with self.subTest(compressor):
                with self.assertRaises(squashfs.SquashFSError):
                    squashfs._decompress(compressor, b"\xff" * 64, 8192)

    def test_damage_never_raises_anything_else(self):
        """Firmware is untrusted: damaged, it may fail only in the one way the
        callers handle."""
        for order in "<>":
            good = SquashFS3Writer(order).image(TREE)
            rng = random.Random(21)
            for _ in range(300):
                blob = bytearray(good)
                for _ in range(rng.randrange(1, 8)):
                    blob[rng.randrange(4, len(blob))] = rng.randrange(256)
                if rng.random() < 0.2:
                    del blob[rng.randrange(120, len(blob)):]
                try:
                    fs = squashfs.SquashFS3(bytes(blob), 0)
                    for node in fs.files().values():
                        try:
                            fs.read_file(node)
                        except squashfs.SquashFSError:
                            pass
                except squashfs.SquashFSError:
                    pass


class CompressedStreamTest(unittest.TestCase):
    """A stream ends where it says it does; what follows is somebody else's."""

    @staticmethod
    def named(name, content):
        out = io.BytesIO()
        with gzip.GzipFile(name, "wb", 9, out, mtime=0) as f:
            f.write(content)
        return out.getvalue()

    def image(self):
        core_part = b"\0inflate 1.2.3 Copyright 1995-2005 Mark Adler \0" * 60
        second = b"\0OpenSSL 1.0.2k  26 Jan 2017\0" * 80
        first = self.named("core.img", core_part)
        return (b"\x11" * 600 + first + b"\0\0\0"
                + self.named("extra.bin", second) + b"\xff" * 4096), len(first)

    def test_the_stream_after_the_first_is_read_too(self):
        data, first_length = self.image()
        segments, _warnings = container.walk(data)
        packed = [s for s in segments if s["kind"] == "compressed"]
        self.assertEqual([s["label"] for s in packed],
                         ["gzip region 'core.img'", "gzip region 'extra.bin'"])
        self.assertEqual((packed[0]["offset"], packed[0]["length"]),
                         (600, first_length))
        found = components(run(data))
        self.assertIn("zlib", found)
        self.assertIn("openssl", found)              # only in the second stream

    def test_padding_behind_a_stream_is_not_part_of_it(self):
        data, _length = self.image()
        blank = [s for s in run(data)["segments"] if s.get("blank")]
        self.assertTrue(blank)

    def test_a_superblock_inside_a_compressed_image_is_not_a_filesystem(self):
        """The published OpenWrt x86 image, gzipped, carries its SquashFS
        superblock verbatim in the compressed bytes. It was read there as a
        second filesystem, and the failure to do so cost the whole SBOM."""
        inner = SquashFS3Writer(">").image(TREE) + b"\xff" * 4096
        stored = zlib.compressobj(0, zlib.DEFLATED, 31)       # level 0: as it is
        blob = stored.compress(inner) + stored.flush()
        self.assertIn(b"sqsh", blob)
        result = run(blob)
        self.assertEqual([s["kind"] for s in result["segments"]].count("filesystem"), 1)
        self.assertEqual(result["rootfs"]["os_release"]["version"], "1.4")

    def test_a_stream_cut_short_still_fills_the_image(self):
        packed = self.named("cut.img", random.Random(2).randbytes(60000))[:40000]
        segments, _warnings = container.walk(b"\x11" * 600 + packed)
        region = next(s for s in segments if s["kind"] == "compressed")
        self.assertEqual(region["length"], len(packed))

    def test_only_a_sane_stored_name_is_used(self):
        self.assertEqual(container._gzip_name(self.named("a.img", b"x")), "a.img")
        self.assertIsNone(container._gzip_name(gzip.compress(b"x", mtime=0)))
        self.assertIsNone(container._gzip_name(
            b"\x1f\x8b\x08\x08" + bytes(6) + b"a\x1bb\0rest"))


USB = (b"\0ehci_hcd\0\0\0ohci_hcd\0usb-storage\0   Please send a copy of this "
       b"message to <linux-usb-devel@lists.sourceforge.net>\0")


class LinuxUsbTest(unittest.TestCase):
    """The kernel's USB stack in firmware that is not Linux."""

    def test_named_when_there_is_no_linux(self):
        component = components(run(b"\x11" * 512 + USB * 4))["linux-usb-host"]
        self.assertNotIn("version", component)
        self.assertEqual(component["purl"], "pkg:generic/linux")
        self.assertIn("fw2sbom:version_unavailable_reason", properties(component))

    def test_not_a_second_component_beside_the_kernel_it_is_part_of(self):
        found = components(run(
            b"\x11" * 512 + USB + b"\0Linux version 5.10.176 (b@h) #0\0"))
        self.assertIn("linux-kernel", found)
        self.assertNotIn("linux-usb-host", found)

    def test_nor_in_a_linux_userland_whose_kernel_was_unreadable(self):
        tree = dict(TREE, lib={"usb.bin": USB})
        found = components(run(SquashFS3Writer(">").image(tree)))
        self.assertIn("busybox", found)
        self.assertNotIn("linux-usb-host", found)

    def test_the_map_and_the_strings_name_the_same_component(self):
        self.assertIn("linux-usb-host", build_map.LIBRARIES)


# Keil's STARTUP.A51 as it assembles: IDATA loop, XDATA loop, MOV SP.
STARTUP = bytes.fromhex("78ffe4f6d8fd" "9000007f007e20e4f0a3dffcdefa" "758151")


def keil_image(startup=STARTUP, target=0x26FB, size=0x10000):
    rng = random.Random(4)
    code = bytearray(rng.choice((0x12, 0x02, 0x90, 0xE0, 0xF0, 0x22, 0x74, 0x54))
                     if rng.random() < 0.5 else rng.randrange(256)
                     for _ in range(size))
    code[0:3] = b"\x02" + target.to_bytes(2, "big")
    for k in range(6):
        code[3 + 8 * k:6 + 8 * k] = b"\x02" + (0x100 + 64 * k).to_bytes(2, "big")
    code[target:target + len(startup)] = startup
    return bytes(code)


class KeilRuntimeTest(unittest.TestCase):
    """An 8051 image prints no toolchain banner, but its reset vector lands on
    the startup code the toolchain ships."""

    def test_identified_from_the_reset_vector(self):
        for name, startup in (
                ("xdata cleared", STARTUP),
                ("idata only", bytes.fromhex("787fe4f6d8fd758121"))):
            with self.subTest(name):
                component = components(run(keil_image(startup)))["keil-c51-runtime"]
                self.assertNotIn("version", component)
                evidence = component["evidence"]["identity"][0]["methods"][0]["value"]
                self.assertIn("0x26fb", evidence)
                self.assertIn("fw2sbom:version_unavailable_reason",
                              properties(component))

    def test_the_same_bytes_elsewhere_are_not_evidence(self):
        image = bytearray(keil_image(startup=b"\x75\x81\x51\x02\x30\x00"))
        image[0x4000:0x4000 + len(STARTUP)] = STARTUP
        self.assertNotIn("keil-c51-runtime", components(run(bytes(image))))

    def test_only_an_8051_image_can_have_it(self):
        image = keil_image()
        self.assertIsNone(core.keil_c51_hit(image, {"mcs51": {}}))
        self.assertIsNone(core.keil_c51_hit(b"", {"mcs51": {"looks_like_mcs51": True}}))

    def test_the_name_is_the_one_a_linker_map_uses(self):
        self.assertIn("keil-c51-runtime", [n for _p, n, _m in build_map.TOOLCHAIN])


class DlmallocMapTest(unittest.TestCase):

    def test_named_from_its_object(self):
        found, _rest = build_map.identify(
            {"units": [(None, "dlmalloc_target"), (None, "main")]})
        self.assertEqual(list(found), ["dlmalloc"])
        self.assertIsNone(found["dlmalloc"]["version"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
