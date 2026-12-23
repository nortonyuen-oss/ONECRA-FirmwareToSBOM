#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Update packages: many partitions in one zip, Android sparse images, Android
and Trident boot headers, 16-bit x86, and two releases of one library in one
device.

Written against two customers' display firmware. Those files are not in the
repository and nothing here is copied from them: every image below is
synthesised from the published layouts.

    python tests/test_update_packages.py
"""

import functools
import gzip
import io
import os
import random
import struct
import sys
import unittest
import zipfile
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import archive_input                                    # noqa: E402
import container                                        # noqa: E402
import fw2sbom as core                                  # noqa: E402
import image_input                                      # noqa: E402
import make_fixtures                                    # noqa: E402
import service                                          # noqa: E402
import sparse                                           # noqa: E402
import spdx_report                                      # noqa: E402
import vendor_container                                 # noqa: E402
import vendor_sbom                                      # noqa: E402


def setUpModule():
    core.load_signatures()


@functools.lru_cache(maxsize=None)
def fixture(name):
    # Built here: tests/fixtures is generated output, absent from a checkout.
    return make_fixtures.FIXTURES[name]()


def deliver(data, name="delivery.bin", member=None):
    """The whole path a delivered file takes, archive and all."""
    name, data, archive = core.open_delivery(name, data, member)
    source = image_input.detect_and_load(data)
    source["archive"] = archive
    return core.run_analysis(data, source, name)


def found(result):
    return sorted((c["name"], c.get("version") or "")
                  for c in result["bom"].get("components", []))


def root_properties(result):
    return [(p["name"], p["value"])
            for p in result["bom"]["metadata"]["component"]["properties"]]


def properties(result, name, version=None):
    for c in result["bom"]["components"]:
        if c["name"] == name and c.get("version") == version:
            return {p["name"]: p["value"] for p in c["properties"]}
    raise AssertionError(f"{name} {version} not in {found(result)}")


def make_zip(members):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, body in members.items():
            z.writestr(name, body)
    return out.getvalue()


def sparse_image(chunks, block=1024, tail=b"", major=1, total=None, lead=0):
    """[(kind, blocks, body)] -> an Android sparse image."""
    body, blocks = b"", 0
    for kind, count, data in chunks:
        body += struct.pack("<HHII", kind, 0, count, 12 + lead + len(data)) \
            + b"\0" * lead + data
        blocks += 0 if kind == sparse.CRC32 else count
    return struct.pack("<4sHHHHIIII", sparse.MAGIC, major, 0, 28, 12 + lead, block,
                       blocks if total is None else total, len(chunks), 0) \
        + body + tail


def make_sparse(data, block=1024):
    """What img2simg does: blocks of zeros are left out."""
    data += b"\0" * (-len(data) % block)
    chunks = []
    for at in range(0, len(data), block):
        piece = data[at:at + block]
        kind = sparse.RAW if piece.strip(b"\0") else sparse.SKIP
        if chunks and chunks[-1][0] == kind:
            chunks[-1][1] += 1
            chunks[-1][2] += piece if kind == sparse.RAW else b""
        else:
            chunks.append([kind, 1, piece if kind == sparse.RAW else b""])
    return sparse_image(chunks, block)


ELF = b"\x7fELF\x01\x01\x01" + b"\0" * 9 + struct.pack("<HH", 2, 40) + b"\0" * 44


def initramfs(files):
    """{path: bytes} -> a gzip-compressed newc cpio archive."""
    out = b""
    for index, (path, body) in enumerate(list(files.items())
                                         + [("TRAILER!!!", b"")], 1):
        name = path.encode() + b"\0"
        out += (b"070701" + b"".join(b"%08X" % v for v in (
            index, 0o100755 if body else 0, 0, 0, 1, 0, len(body), 0, 0, 0, 0,
            len(name), 0)))
        out += name + b"\0" * (-(110 + len(name)) % 4)
        out += body + b"\0" * (-len(body) % 4)
    return gzip.compress(out + b"\0" * (-len(out) % 512), mtime=0)


def program(text):
    return ELF + b"\0" + text + b"\0" + random.Random(len(text)).randbytes(900)


ZLIB = " inflate {0} Copyright 1995-2013 Mark Adler "


def zlib_program(version):
    return program(ZLIB.format(version).encode())


# --------------------------------------------------------------------------- #

class SparseImageTest(unittest.TestCase):
    CONTENT = bytes(range(256)) * 4

    def view(self):
        return sparse.SparseImage(sparse_image([
            (sparse.SKIP, 2, b""), (sparse.RAW, 1, self.CONTENT),
            (sparse.FILL, 1, b"abcd"), (sparse.CRC32, 0, b"\1\2\3\4"),
            (sparse.SKIP, 1, b""), (sparse.RAW, 2, self.CONTENT[::-1] * 2)],
            tail=b"after"))

    def test_every_slice_matches_the_written_out_partition(self):
        view = self.view()
        whole = (b"\0" * 2048 + self.CONTENT + b"abcd" * 256 + b"\0" * 1024
                 + self.CONTENT[::-1] * 2)
        self.assertEqual(len(view), len(whole))
        self.assertEqual(view[:], whole)
        r = random.Random(4)
        for _ in range(400):
            a, b = r.randrange(-10, len(whole) + 10), r.randrange(-10, len(whole) + 10)
            self.assertEqual(view[a:b], whole[a:b], (a, b))
        self.assertEqual(view[-1], whole[-1])
        self.assertEqual(view[2049], 1)
        with self.assertRaises(IndexError):
            view[len(whole)]

    def test_the_end_is_where_the_chunks_end(self):
        image = sparse_image([(sparse.RAW, 1, self.CONTENT)])
        self.assertEqual(sparse.SparseImage(image + b"tail").end, len(image))

    def test_longer_chunk_headers_are_honoured(self):
        image = sparse_image([(sparse.RAW, 1, self.CONTENT)], lead=4)
        self.assertEqual(sparse.SparseImage(image)[:], self.CONTENT)

    def test_damage_is_refused_by_its_own_error(self):
        good = sparse_image([(sparse.RAW, 1, self.CONTENT)])
        for bad in (good[:-1], good[:20], b"\0" + good[1:],
                    sparse_image([(sparse.RAW, 1, self.CONTENT)], major=2),
                    sparse_image([(sparse.RAW, 2, self.CONTENT)]),
                    sparse_image([(sparse.RAW, 1, self.CONTENT)], total=0),
                    sparse_image([(sparse.RAW, 1, self.CONTENT),
                                  (sparse.SKIP, 9, b"")], total=2),
                    sparse_image([(0x1234, 1, b"")]),
                    sparse_image([(sparse.FILL, 1, b"")])):
            with self.assertRaises(sparse.SparseError):
                sparse.SparseImage(bad)
        r = random.Random(6)
        for _ in range(300):
            broken = bytearray(good)
            for _ in range(3):
                broken[r.randrange(4, 60)] = r.randrange(256)
            try:
                sparse.SparseImage(bytes(broken))[:4096]
            except sparse.SparseError:
                pass


class SparseFilesystemTest(unittest.TestCase):
    def test_the_filesystem_inside_reads_as_if_it_were_not_sparse(self):
        plain = fixture("ext2_rootfs.bin")
        packed = make_sparse(plain)
        self.assertLess(len(packed), len(plain))
        whole, holed = deliver(plain), deliver(packed)
        self.assertTrue(found(whole))
        self.assertEqual(found(holed), found(whole))
        self.assertIn("Android sparse image", holed["segments"][0]["label"])

    def test_a_partition_far_larger_than_memory_allows_costs_nothing(self):
        plain = fixture("ext2_rootfs.bin")
        blocks = -(-len(plain) // 1024)
        image = sparse_image([
            (sparse.RAW, blocks, plain.ljust(blocks * 1024, b"\0")),
            (sparse.SKIP, 8 * 1024 * 1024, b"")])           # 8 GiB of hole
        result = deliver(image)
        self.assertEqual(found(result), found(deliver(plain)))

    def test_something_else_inside_is_written_out_and_scanned(self):
        body = zlib_program("1.2.7") * 3
        self.assertIn(("zlib", "1.2.7"), found(deliver(make_sparse(body))))

    def test_too_large_to_write_out_is_unread_not_empty(self):
        image = sparse_image([(sparse.RAW, 1, b"\x5a" * 1024),
                              (sparse.SKIP, 1024 * 1024, b"")])
        segments, warnings = container.walk(image)
        self.assertEqual(segments[0]["kind"], "unread-filesystem")
        self.assertTrue(warnings)
        opaque = [c for c in deliver(image)["bom"]["components"]
                  if {"name": "fw2sbom:opaque", "value": "true"} in c["properties"]]
        self.assertEqual(len(opaque), 1)

    def test_a_damaged_one_does_not_stop_the_analysis(self):
        image = make_sparse(fixture("ext2_rootfs.bin"))[:-900]
        result = deliver(image)
        self.assertEqual(result["bom"]["bomFormat"], "CycloneDX")


# --------------------------------------------------------------------------- #

def android_boot(kernel, ramdisk, page=2048):
    def pad(b):
        return b + b"\0" * (-len(b) % page)
    head = b"ANDROID!" + struct.pack("<10I", len(kernel), 0x10008000,
                                     len(ramdisk), 0x11000000, 0, 0x10F00000,
                                     0x10000100, page, 0, 0)
    return pad(head.ljust(640, b"\0")) + pad(kernel) + pad(ramdisk)


def trident_kernel(body, command=b"console=ttyS0 root=/dev/ram"):
    head = b"\0\0\1\3demo" + b"\1\2\3\4" + struct.pack("<I", 544 + len(body)) \
        + b"trident\0" + b"\0" * 8 + command
    return head.ljust(544, b"\0") + body


def mipsimg(names, body):
    table = b"MIPSIMG!" + b"\1" * 12
    for name in names:
        table += name.ljust(32, b"\0") + b"\1\2\3\4" + b"\0" * 8
    return table + b"\0" * 44 + body


class BootHeaderTest(unittest.TestCase):
    RAMDISK = initramfs({"init": zlib_program("1.2.3"), "bin/sh": program(b"sh")})

    def test_android_boot_image(self):
        image = android_boot(random.Random(1).randbytes(5000), self.RAMDISK)
        header = vendor_container.detect(image)
        self.assertEqual(header["format"], "android-boot")
        self.assertEqual([p["name"] for p in header["parts"]], ["kernel", "ramdisk"])
        ramdisk = header["parts"][1]
        self.assertEqual(image[ramdisk["offset"]:][:ramdisk["length"]], self.RAMDISK)
        self.assertIn(("zlib", "1.2.3"), found(deliver(image)))

    def test_trident_kernel(self):
        image = trident_kernel(b"\x1f\x20" * 700 + self.RAMDISK)
        header = vendor_container.detect(image)
        self.assertEqual(header["format"], "trident-kernel")
        self.assertIn("console=ttyS0", header["notes"][0])
        self.assertIn(("zlib", "1.2.3"), found(deliver(image)))

    def test_mipsimg_names_its_modules(self):
        image = mipsimg([b"videodecoder.bin", b"display.bin"], b"\x11" * 400)
        self.assertIn("videodecoder.bin, display.bin",
                      vendor_container.detect(image)["notes"][0])

    def test_lookalikes_are_not_claimed(self):
        boot = android_boot(b"k" * 5000, self.RAMDISK)
        trident = trident_kernel(b"\1" * 900)
        for data in (boot[:4000],                               # cut short
                     boot[:36] + struct.pack("<I", 1000) + boot[40:],   # page size
                     trident + b"\0",                           # length disagrees
                     trident[:32] + b"\0" * 512 + trident[544:],
                     b"MIPSIMG!" + b"\0" * 300, b"ANDROID!", b"MIPSIMG!"):
            self.assertIsNone(vendor_container.detect(data))


# --------------------------------------------------------------------------- #

def x86_16_code(functions=60, far=True):
    r = random.Random(8)
    body = b""
    for _ in range(functions):
        body += (b"\x55\x8b\xec\x83\xec\x08" + r.randbytes(70)
                 + b"\x8b\xe5\x5d" + (b"\xcb" if far else b"\xc3"))
    return b"\xbc\xb8\x0f\x90" + body


class RealModeTest(unittest.TestCase):
    def test_far_returns_identify_it(self):
        info = core.analyze_architecture(x86_16_code())
        self.assertEqual(info["architecture"], "x86-16")
        self.assertTrue(any(d.startswith("x86-16:") for d in info["details"]))

    def test_32_bit_code_programs_and_noise_are_not(self):
        for data in (x86_16_code(far=False), x86_16_code(functions=6),
                     b"MZ" + x86_16_code(), ELF + x86_16_code(),
                     x86_16_code() + b"\0" * 2_000_000,
                     random.Random(3).randbytes(4_000_000)):
            self.assertNotEqual(core.analyze_architecture(data)["architecture"],
                                "x86-16")

    def test_it_reaches_the_document_through_a_zip(self):
        result = deliver(make_zip({"panel.bin": x86_16_code()}))
        self.assertEqual(result["arm_info"]["label"], "x86 (16-bit, real mode)")
        self.assertFalse(result["opacity"]["opaque"])


# --------------------------------------------------------------------------- #

class SeveralVersionsTest(unittest.TestCase):
    """One device, two releases of a library: both are reported."""

    def test_two_files_in_one_filesystem(self):
        result = deliver(initramfs({
            "bin/sh": program(b"sh"), "bin/gpg": zlib_program("1.1.4"),
            "lib/libz.so.1": zlib_program("1.2.8"),
            "lib/also": zlib_program("1.2.8")}))
        zlibs = [f for f in found(result) if f[0] == "zlib"]
        self.assertEqual(zlibs, [("zlib", "1.1.4"), ("zlib", "1.2.8")])
        self.assertEqual(properties(result, "zlib", "1.2.8")["fw2sbom:found_in_files"], "2")
        refs = [c["bom-ref"] for c in result["bom"]["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        purls = {c["purl"] for c in result["bom"]["components"] if c["name"] == "zlib"}
        self.assertEqual(len(purls), 2)

    def test_the_same_version_twice_is_one_component(self):
        result = deliver(initramfs({"bin/sh": zlib_program("1.2.8"),
                                    "bin/b": zlib_program("1.2.8")}))
        self.assertEqual([f for f in found(result) if f[0] == "zlib"],
                         [("zlib", "1.2.8")])

    def test_a_note_in_a_text_file_is_not_a_second_version(self):
        result = deliver(initramfs({
            "bin/sh": zlib_program("1.2.8"),
            "etc/notes": ZLIB.format("1.1.3").encode() * 3}))
        self.assertEqual([f for f in found(result) if f[0] == "zlib"],
                         [("zlib", "1.2.8")])

    def test_a_sighting_without_a_version_is_noted_not_assigned(self):
        def hit(version, name, **more):
            return dict({"sig": {"name": "zlib"}, "version": version,
                         "confidence": 0.9, "files": [name]}, **more)
        hits = core.merge_hit_lists([hit("1.1.4", "a"), hit(None, "c")],
                                    [hit("1.2.8", "b")])
        self.assertEqual({h["version"]: h["files"] for h in hits},
                         {"1.1.4": ["a"], "1.2.8": ["b"]})
        self.assertEqual(hits[0]["version_unclear_in"], ["c"])

    def test_openssl_letters_past_z(self):
        for text, version in ((b"OpenSSL 0.9.8zc 15 Oct 2014", "0.9.8zc"),
                              (b"OpenSSL 1.0.2h  3 May 2016", "1.0.2h"),
                              (b"OpenSSL 1.0.1e-fips 11 Feb 2013", "1.0.1e"),
                              (b"OpenSSL 1.1.1 11 Sep 2018", "1.1.1")):
            hits = core.match_signatures(core.extract_strings(text + b"\0", 6))
            self.assertEqual([h["version"] for h in hits
                              if h["sig"]["name"] == "openssl"], [version])

    def test_libpng(self):
        for text, version in ((b" libpng version 1.6.23 - June 9, 2016", "1.6.23"),
                              (b" libpng version 1.7.0beta90 - ", "1.7.0beta90"),
                              (b"Application built with libpng-", None)):
            hits = core.match_signatures(core.extract_strings(text + b"\0", 6))
            self.assertEqual([(h["sig"]["name"], h["version"]) for h in hits],
                             [("libpng", version)])

    def test_another_vendor_s_hal_is_not_stm32(self):
        names = lambda text: [h["sig"]["name"] for h in core.match_signatures(
            core.extract_strings(text + b"\0", 6))]
        self.assertNotIn("stm32-hal", names(b"HAL_InitCrypto\0HAL_Init\0"))
        self.assertIn("stm32-hal", names(b"HAL_RCC_OscConfig"))

    def test_a_vendor_naming_either_version_agrees(self):
        ours = [{"name": "zlib", "version": v, "purl": f"pkg:generic/zlib@{v}"}
                for v in ("1.1.4", "1.2.8")]
        for version, agrees in (("1.2.8", True), ("1.1.4", True), ("1.2.11", False)):
            agreed, conflicts, only, _ = vendor_sbom.compare(
                ours, [{"name": "zlib", "version": version, "purl": None}])
            self.assertEqual((len(agreed), len(conflicts), len(only)),
                             (1, 0, 0) if agrees else (0, 1, 0))


# --------------------------------------------------------------------------- #

INSTALLER = b"""#!/bin/sh
echo "updating"
./burn images/APP.img /dev/mmcblk0p9
dd if=images/recoveryA.img of=/dev/mmcblk0p4
dd if=./images/recoveryB.img of=/dev/mmcblk0p5
cat images/etc.img images/missing.img
cat model
"""


def update_package(**extra):
    recovery = trident_kernel(b"\1\2" * 500 + initramfs({
        "init": zlib_program("1.2.3"), "bin/sh": program(b"sh")}))
    members = {
        "board/do_update.sh": INSTALLER,
        "board/burn": ELF * 9,
        "board/model": b"DEMO-1\n",
        "board/readme.txt": b"see images/APP.img",
        "board/images/APP.img": initramfs({
            "bin/busybox": program(b"BusyBox v1.17.1 (2016-01-01 00:00:00 UTC)"),
            "lib/libz.so": zlib_program("1.2.8")}),
        "board/images/recoveryA.img": recovery,
        "board/images/recoveryB.img": recovery,
        "board/images/etc.img": make_sparse(fixture("ext2_rootfs.bin")),
        "board/images/leftover.img": b"\1\2\3" * 400,
    }
    members.update(extra)
    return make_zip(members)


class UpdatePackageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.package = update_package(**{"board/tools.zip": make_zip({"a": b"b"})})
        cls.loose = trident_kernel(b"\3\4" * 600)
        cls.nested = make_zip({"out/update.zip": cls.package,
                               "out/loose.img": cls.loose})
        cls.result = deliver(cls.nested, "delivery.zip")

    def test_the_images_are_the_ones_the_installer_writes(self):
        picked = archive_input.resolve("p.zip", self.package)
        self.assertEqual([n.rsplit("/", 1)[-1] for n in picked["images"]],
                         ["APP.img", "etc.img", "recoveryA.img", "recoveryB.img"])
        self.assertTrue(picked["package"])

    def test_every_image_contributes(self):
        names = found(self.result)
        self.assertIn(("busybox", "1.17.1"), names)
        for version in ("1.2.3", "1.2.8"):
            self.assertIn(("zlib", version), names)
        plain = found(deliver(fixture("ext2_rootfs.bin")))
        # Its package database and release file too, though another image is
        # the one read as the root filesystem.
        self.assertIn(("openssh-server", "9.2p1-2"), plain)
        self.assertTrue({n for n, _v in plain} <= {n for n, _v in names})
        self.assertIn("etc.img", properties(self.result, "openssh-server", "9.2p1-2")
                      ["fw2sbom:found_in_segments"])

    def test_components_say_which_image(self):
        self.assertEqual(properties(self.result, "zlib", "1.2.3")
                         ["fw2sbom:found_in_images"], "board/images/recoveryA.img")

    def test_identical_images_are_read_once_and_recorded(self):
        records = [v for n, v in root_properties(self.result)
                   if n == "fw2sbom:package_image"]
        self.assertEqual(len(records), 4)
        copies = [v for v in records if "identical to" in v]
        self.assertEqual(len(copies), 1)
        self.assertTrue(copies[0].startswith("board/images/recoveryB.img"))

    def test_what_was_not_analysed_is_named(self):
        notes = dict(root_properties(self.result))
        self.assertIn("out/loose.img", notes["fw2sbom:firmware_beside_the_package"])
        self.assertIn("board/tools.zip", notes["fw2sbom:archives_not_opened"])

    def test_a_loose_copy_of_a_package_image_says_so(self):
        with zipfile.ZipFile(io.BytesIO(self.package)) as z:
            copy = z.read("board/images/recoveryA.img")
        picked = archive_input.resolve(
            "d.zip", make_zip({"u.zip": self.package, "safe.img1": copy}),
            recognise=core.recognised_firmware)
        self.assertIn("identical to board/images/recoveryA.img", picked["beside"][0])

    def test_the_verdict_is_not_the_zip_s(self):
        self.assertFalse(self.result["opacity"]["opaque"])
        self.assertIsNone(self.result["arm_info"]["label"])
        self.assertIsNone(self.result["container"])
        names = {n for n, _v in root_properties(self.result)}
        self.assertIn("fw2sbom:payload_verdict", names)
        self.assertNotIn("fw2sbom:payload_entropy_bits_per_byte", names)
        context = core.build_evidence_context(
            "u.zip", self.result["data"], self.result["payload"],
            self.result["arm_info"], None, self.result["opacity"],
            self.result["hits"], self.result["standards"], "s.json")
        self.assertEqual((context["magics"], context["banks"]), ([], []))
        self.assertNotIn("ARM Cortex-M vector table",
                         [label for label, _ok in context["structural_checks"]])

    def test_spdx_evidence_and_the_service(self):
        spdx = spdx_report.build_spdx(self.result["bom"], "update.zip", "t", "0")
        zlibs = [p for p in spdx["packages"] if p["name"] == "zlib"]
        self.assertGreaterEqual(len(zlibs), 2)
        ids = [p["SPDXID"] for p in spdx["packages"]]
        self.assertEqual(len(ids), len(set(ids)))
        shown = service.analyze_bytes("delivery.zip", self.nested)
        self.assertEqual(shown["archive"]["images"], 4)
        self.assertEqual(len(shown["archive"]["not_analysed"]), 2)

    def test_an_unreadable_member_costs_only_itself(self):
        at = self.package.index(b"board/images/APP.img") + 20
        broken = bytearray(self.package)
        broken[at + 40:at + 80] = b"\xff" * 40
        result = deliver(bytes(broken), "p.zip")
        self.assertIn(("zlib", "1.2.3"), found(result))
        self.assertTrue(any("APP.img" in s["label"] and s.get("unread_reason")
                            for s in result["segments"]))

    def test_a_source_tree_is_not_a_package(self):
        tree = make_zip({
            "src/build.sh": b"gcc main.c -o app\nobjcopy app out.bin\n",
            "src/out.bin": b"\1\2\3" * 400, "src/other.bin": b"\4\5" * 400})
        with self.assertRaises(archive_input.ArchiveChoice):
            archive_input.resolve("src.zip", tree)

    def test_a_single_image_beside_a_script_is_just_that_image(self):
        picked = archive_input.resolve("one.zip", make_zip({
            "flash.sh": b"dd if=fw.bin of=/dev/mtd0\n", "fw.bin": b"\1\2" * 400}))
        self.assertEqual(picked["member"], "fw.bin")
        self.assertFalse(picked["package"])

    def test_two_packages_are_a_choice(self):
        both = make_zip({"a.zip": self.package, "b.zip": self.package})
        with self.assertRaises(archive_input.ArchiveChoice) as caught:
            archive_input.resolve("both.zip", both)
        self.assertEqual([o["name"] for o in caught.exception.options],
                         ["a.zip", "b.zip"])
        picked = archive_input.resolve("both.zip", both, member="b.zip")
        self.assertEqual(len(picked["images"]), 4)


class FullyReadTest(unittest.TestCase):
    """Read from end to end with nothing known in it is not 'opaque'."""

    def test_a_compressed_filesystem_of_unknown_files(self):
        noise = random.Random(2).randbytes(60000)
        result = deliver(initramfs({"data/clip.bin": noise, "data/b.bin": noise[::-1]}))
        self.assertFalse(result["opacity"]["opaque"])
        self.assertEqual(result["bom"].get("components", []), [])

    def test_files_past_the_scan_limits_are_named(self):
        image = initramfs({"bin/sh": program(b"sh"), "data/huge": b"\1\0" * 4000,
                           "lib/libz.so": zlib_program("1.2.8")})
        with mock.patch.object(container, "MAX_SCAN_FILE_BYTES", 5000):
            result = deliver(image)
        note = dict(root_properties(result))["fw2sbom:files_not_scanned"]
        self.assertIn("1 file(s), 8000 bytes", note)
        self.assertIn("/data/huge", note)
        self.assertIn(("zlib", "1.2.8"), found(result))
        with mock.patch.object(container, "MAX_SCAN_FILES", 1):
            note = dict(root_properties(deliver(image)))["fw2sbom:files_not_scanned"]
        self.assertIn("2 file(s)", note)
        self.assertNotIn("fw2sbom:files_not_scanned", dict(root_properties(deliver(image))))

    def test_an_encrypted_region_still_is(self):
        self.assertTrue(deliver(fixture("opaque_encrypted.bin"))["opacity"]["opaque"])


if __name__ == "__main__":
    unittest.main()
