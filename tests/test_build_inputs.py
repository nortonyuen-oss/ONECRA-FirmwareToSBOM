#!/usr/bin/env python3
"""
Tests for what arrives beside or around a firmware image: linker maps, zip
archives - and for the bare-metal MIPS / legacy SquashFS recognition that the
same customer images needed.

Everything here is synthetic. The behaviour was developed against two real
display-controller images (a Realtek MIPS big-endian build and a banked 8051
build) with their real maps; those cannot be redistributed, so each test
builds the smallest image and map that exercise the same code path.

    python -m unittest discover -s tests -v
"""

import io
import os
import random
import struct
import sys
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import archive_input                                    # noqa: E402
import build_map                                        # noqa: E402
import container                                        # noqa: E402
import fw2sbom as core                                  # noqa: E402
import image_input                                      # noqa: E402
import service                                          # noqa: E402
import squashfs                                         # noqa: E402

JR_RA = struct.pack(">I", 0x03E00008)
NOP = b"\x00\x00\x00\x00"


def setUpModule():
    core.load_signatures()


def run(data, name="image.bin", **kwargs):
    return core.run_analysis(data, image_input.detect_and_load(data), name,
                             **kwargs)


def properties(component):
    return {p["name"]: p["value"] for p in component.get("properties", [])}


def root_properties(bom):
    """Document and root-component properties as {name: [values]}."""
    found = {}
    for p in (bom["metadata"]["component"].get("properties", [])
              + bom["metadata"].get("properties", [])):
        found.setdefault(p["name"], []).append(p["value"])
    return found


def mips_code(functions=8, size=4096):
    """Plausible big-endian MIPS: `functions` returns among other words."""
    body = bytearray()
    for index in range(functions):
        body += struct.pack(">I", 0x27BDFFE8 + index) * 6 + JR_RA + NOP
    return bytes(body) + b"\x24\x02\x00\x01" * ((size - len(body)) // 4)


def mcs51_image(banks=1):
    """A flat 8051 image: LJMP vectors and a dense core-opcode body."""
    image = bytearray(b"\x12\x34\x56\x90\x12\x34\xE0\xF0\x22\x74\x01\x02\x30\x00"
                      * (0x10000 * banks // 14 + 1))[:0x10000 * banks]
    for slot in [0x0000] + [3 + 8 * k for k in range(5)]:
        image[slot:slot + 3] = b"\x02\x01\x00"
    return bytes(image)


# --------------------------------------------------------------------------- #

class MipsBigEndianTest(unittest.TestCase):
    def test_function_returns_identify_the_instruction_set(self):
        info = core.analyze_architecture(mips_code())
        self.assertEqual(info["architecture"], "mips-be")
        self.assertEqual(info["label"], "MIPS (big-endian)")
        self.assertTrue(any(d.startswith("mips-be:") for d in info["details"]))

    def test_too_few_returns_is_not_an_identification(self):
        info = core.analyze_architecture(mips_code(functions=3))
        self.assertIsNone(info["architecture"])

    def test_little_endian_and_random_data_are_not_claimed(self):
        swapped = b"".join(mips_code()[i:i + 4][::-1] for i in range(0, 4096, 4))
        self.assertIsNone(core.analyze_architecture(swapped)["architecture"])
        noise = random.Random(7).randbytes(256 * 1024)
        self.assertFalse(core.analyze_mips_be(noise)["looks_like_mips_be"])

    def test_returns_must_be_word_aligned(self):
        shifted = b"\x00" + mips_code()
        self.assertFalse(core.analyze_mips_be(shifted)["looks_like_mips_be"])

    def test_a_plain_loader_does_not_vouch_for_what_follows_it(self):
        """A vector table speaks for a whole flat image; a MIPS loader in
        front of an encrypted body does not, and must not turn it plaintext."""
        image = mips_code() + random.Random(1).randbytes(512 * 1024)
        result = run(image)
        self.assertEqual(result["arm_info"]["architecture"], "mips-be")
        self.assertTrue(result["opacity"]["opaque"])

    def test_architecture_reaches_the_document(self):
        bom = run(mips_code(size=64 * 1024))["bom"]
        self.assertEqual(root_properties(bom)["fw2sbom:architecture"],
                         ["MIPS (big-endian)"])


class UnidentifiedCodeTest(unittest.TestCase):
    """Code that was read but not named must not look like an empty device."""

    CAPABILITY = (b"\x00type(LCD)\x00vcp(02 04 10 12 14(01 05 08) 16 18 1A)\x00"
                  b"asset_eep(40)\x00mccs_ver(2.0)\x00")

    def placeholders(self, bom):
        return [c for c in bom["components"] if core.is_placeholder(c)]

    def test_unattributed_code_is_recorded(self):
        image = mips_code() + b"\x00Panel F/W V1.0 RC0\x00level %d\x00"
        bom = run(image)["bom"]
        found, = self.placeholders(bom)
        self.assertIn("unidentified-code", found["name"])
        texts = [p["value"] for p in found["properties"]
                 if p["name"] == "fw2sbom:unattributed_version_text"]
        self.assertEqual(texts, ["Panel F/W V1.0 RC0"])
        self.assertNotIn("version", found)
        self.assertIn(found["bom-ref"], bom["dependencies"][0]["dependsOn"])

    def test_standard_data_does_not_account_for_the_code(self):
        bom = run(mips_code() + self.CAPABILITY)["bom"]
        self.assertEqual(len(bom["components"]), 2)
        self.assertEqual(len(self.placeholders(bom)), 1)

    def test_a_named_component_or_no_code_leaves_it_out(self):
        named = mips_code() + b"\x00deflate 1.2.8 Copyright 1995-2013 Jean-loup Gailly\x00"
        self.assertEqual(self.placeholders(run(named)["bom"]), [])
        self.assertEqual(self.placeholders(run(b"plain words only\n" * 300)["bom"]), [])

    def test_the_page_shows_a_notice_not_a_component(self):
        result = service.analyze_bytes("a.bin", mips_code() + b"\x00App V2.10\x00")
        self.assertEqual(result["components"], [])
        self.assertEqual(result["unidentified_code"], {"versions": ["App V2.10"]})

    def test_mccs_capability_kept_in_pieces(self):
        found, = core.detect_mccs(bytes(64) + self.CAPABILITY)
        self.assertEqual((found["version"], found["display_type"]), ("2.0", "LCD"))

    def test_half_a_capability_is_not_one(self):
        self.assertEqual(core.detect_mccs(b"\x00mccs_ver(2.0)\x00"), [])
        self.assertEqual(core.detect_mccs(b"\x00vcp(02 04 10 12 14)\x00"), [])


class Mcs51BankTest(unittest.TestCase):
    def test_a_banked_image_says_how_many_banks(self):
        info = core.analyze_mcs51(mcs51_image(banks=3))
        self.assertTrue(info["looks_like_mcs51"])
        self.assertEqual(info["banks"], 3)

    def test_a_single_bank_is_not_called_banked(self):
        self.assertEqual(core.analyze_mcs51(mcs51_image())["banks"], 0)


class NewSignatureTest(unittest.TestCase):
    def match(self, *strings):
        hits = core.match_signatures(list(enumerate(strings)))
        return {h["sig"]["name"]: h for h in hits}

    def test_libjpeg_version_string(self):
        hit = self.match("Copyright (C) 1998, Thomas G. Lane",
                         "6b  27-Mar-1998")["libjpeg"]
        self.assertEqual(hit["version"], "6b")
        self.assertGreaterEqual(hit["confidence"], 0.85)

    def test_libjpeg_version_must_be_the_whole_string(self):
        """JVERSION is a string of its own; a date inside a sentence is not."""
        self.assertNotIn("libjpeg",
                         self.match("built 6b  27-Mar-1998 by release team",
                                    "rev 12  3-Jan-2020 notes"))

    def test_unsquashfs_reader(self):
        hit = self.match("I only support Squashfs 3.0 filesystems!  Later "
                         "releases will support older Squashfs filesystems"
                         )["squashfs-tools"]
        self.assertEqual(hit["version"], "3.0")


class LegacySquashFSTest(unittest.TestCase):
    @staticmethod
    def superblock(order=">", major=3, minor=0, block_log=14, used=4096,
                   inodes=235):
        magic = b"sqsh" if order == ">" else b"hsqs"
        block = bytearray(squashfs.LEGACY_SUPERBLOCK_SIZE)
        block[0:4] = magic
        struct.pack_into(order + "II", block, 4, inodes,
                         used if major < 3 else 0)
        struct.pack_into(order + "HHHH", block, 28, major, minor,
                         (1 << block_log) & 0xFFFF if major < 3 else 0,
                         block_log)
        struct.pack_into(order + "I", block, 51, 1 << block_log)
        struct.pack_into(order + "q", block, 63, used)
        return bytes(block)

    def image(self, **kwargs):
        body = self.superblock(**kwargs)
        body += random.Random(3).randbytes(4096 - len(body))
        return mips_code(size=2048) + body + b"\xff" * 1024

    def test_superblock_is_described(self):
        found = squashfs.read_legacy_superblock(self.image(), 2048)
        self.assertEqual((found["version_major"], found["version_minor"]), (3, 0))
        self.assertEqual(found["byte_order"], "big-endian")
        self.assertEqual(found["bytes_used"], 4096)

    def test_little_endian_and_version_2(self):
        found = squashfs.read_legacy_superblock(
            self.image(order="<", major=2, block_log=15), 2048)
        self.assertEqual(found["byte_order"], "little-endian")
        self.assertEqual(found["version_major"], 2)

    def test_a_chance_magic_is_rejected(self):
        for bad in (self.superblock(major=7), self.superblock(block_log=3),
                    self.superblock(used=10 ** 9), self.superblock(inodes=0)):
            self.assertIsNone(squashfs.read_legacy_superblock(
                bad + bytes(4096), 0))
        self.assertIsNone(squashfs.read_legacy_superblock(b"sqsh" + bytes(40), 0))

    def test_the_walk_records_it_as_recognised_but_unread(self):
        segments, warnings = container.walk(self.image())
        unread = [s for s in segments if s["kind"] == "unread-filesystem"]
        self.assertEqual(len(unread), 1)
        self.assertEqual((unread[0]["offset"], unread[0]["length"]), (2048, 4096))
        self.assertIn("SquashFS 3.0 (big-endian)", unread[0]["label"])
        self.assertTrue(any("could not be read" in w for w in warnings))

    def test_it_is_an_opaque_component_that_says_why(self):
        """Not 'unidentified, probably encrypted': a known format we do not
        read, with the reason in the document."""
        bom = run(self.image())["bom"]
        opaque = [c for c in bom["components"]
                  if properties(c).get("fw2sbom:opaque") == "true"]
        self.assertEqual(len(opaque), 1)
        self.assertIn("SquashFS 3.0", opaque[0]["name"])
        reasons = " ".join(m["value"] for m in
                           opaque[0]["evidence"]["identity"][0]["methods"])
        self.assertIn("235 inodes", reasons)


# --------------------------------------------------------------------------- #

GNU_MAP = """\
Archive member included because of file (symbol)

Memory Configuration

Linker script and memory map

.text           0x80100000     0x1000
 .text          0x80100000      0x400 obj/main.o
                0x80100000                main
                0x80100040                helper
 .text          0x80100400      0x100 /src/zlib/libz.a(inflate.o)
                0x80100400                inflate
 .text          0x80100500      0x100 /src/zlib/libz.a(inftrees.o)
                0x80100500                inflate_table
 .text          0x80100600      0x100 /src/zlib/libz.a(adler32.o)
                0x80100600                adler32
 .text          0x80100700      0x040 /src/app/libapp.a(crc32.o)
                0x80100700                app_crc
 .text          0x80100800      0x080 /opt/lib/gcc-lib/mips-elf/3.2.3/libgcc.a(_divdi3.o)
                0x80100800                __divdi3
 .text          0x80100900      0x080 /src/drv/libappDrv.a(panel.o)
                0x80100900                panel_init

.data           0x80101000      0x100
 .data          0x80101000      0x100 obj/main.o

.bss            0x80101100      0x200
 .bss           0x80101100      0x200 obj/main.o
OUTPUT(av_core.elf elf32-TARGET)
"""

MIPS_FUNCTIONS = (0x80100000, 0x80100040, 0x80100400, 0x80100500, 0x80100600,
                  0x80100800, 0x80100900)


def gnu_map(target="bigmips"):
    return GNU_MAP.replace("TARGET", target).encode()


def mips_image_for_map(shift=0):
    """Code whose calls land on the map's functions (or, shifted, miss)."""
    body = bytearray()
    for index in range(96):
        target = MIPS_FUNCTIONS[index % len(MIPS_FUNCTIONS)] + shift
        body += struct.pack(">I", (3 << 26) | ((target & 0x0FFFFFFF) >> 2))
        body += NOP
        if index % 12 == 0:
            body += JR_RA + NOP
    return bytes(body).ljust(0x1000, b"\x00") + b"inflate 1.2.3 Copyright 1995-2005 Mark Adler \x00" + bytes(64)


M51 = """\
BL51 BANKED LINKER/LOCATER V6.00                                                        11/10/2026  10:00:00  PAGE 1


BL51 BANKED LINKER/LOCATER V6.00, INVOKED BY:
C:\\KEIL\\C51\\BIN\\BL51.EXE

INPUT MODULES INCLUDED:
  .\\Output\\main.obj (MAIN)
  .\\Output\\osd.obj (OSD)
  C:\\KEIL\\C51\\LIB\\C51L.LIB (?C_STARTUP)
  C:\\KEIL\\C51\\LIB\\C51L.LIB (?C?CLDPTR)


LINK MAP OF MODULE:  .\\Output\\Project (MAIN)


            TYPE    BASE      LENGTH    RELOCATION   SEGMENT NAME
            -----------------------------------------------------
            CODE    0100H     0200H     UNIT         ?PR?MAIN?MAIN
            CODE    0300H     0100H     UNIT         ?PR?OSD_DRAW?OSD

SYMBOL TABLE OF MODULE:  .\\Output\\Project (MAIN)

  VALUE           TYPE          NAME
  ----------------------------------
  C:0100H         PUBLIC        main
  C:0180H         PUBLIC        helper
  C:0300H         PUBLIC        osd_draw
"""


def mcs51_image_for_map(targets=(0x0180, 0x0300, 0x0100)):
    image = bytearray(mcs51_image())
    calls = b"".join(b"\x12" + struct.pack(">H", targets[i % len(targets)])
                     for i in range(100))
    image[0x100:0x100 + len(calls)] = calls
    return bytes(image)


class BuildMapParsingTest(unittest.TestCase):
    def test_gnu_map(self):
        parsed = build_map.loads(gnu_map(), "av_core.map")
        self.assertEqual(parsed["format"], "GNU ld map")
        self.assertIn("bigmips", parsed["target"])
        self.assertIn(("/src/zlib/libz.a", "inflate"), parsed["units"])
        self.assertIn((None, "main"), parsed["units"])
        self.assertEqual(parsed["code"], [(0, 0x1000)])
        self.assertTrue(set(MIPS_FUNCTIONS) <= parsed["functions"])

    def test_sections_that_are_not_loaded_name_no_objects(self):
        text = GNU_MAP.replace("TARGET", "bigmips").replace(
            " .bss           0x80101100      0x200 obj/main.o",
            " .bss           0x80101100      0x200 obj/only_bss.o")
        parsed = build_map.loads(text.encode(), "x.map")
        self.assertNotIn((None, "only_bss"), parsed["units"])

    def test_keil_listing(self):
        parsed = build_map.loads(M51.encode(), "Project.m51")
        self.assertEqual(parsed["format"], "Keil BL51 listing")
        self.assertEqual(parsed["linker"], "BL51 V6.00")
        self.assertIn((None, "MAIN"), parsed["units"])
        self.assertIn(("C:\\KEIL\\C51\\LIB\\C51L.LIB", "?C_STARTUP"),
                      parsed["units"])
        self.assertEqual(parsed["functions"][None], {0x100, 0x180, 0x300})

    def test_anything_else_is_refused_by_name(self):
        for blob in (b'{"bomFormat": "CycloneDX"}', b"", b"BL51 nothing here",
                     b"Linker script and memory map\n\nnothing\n"):
            with self.assertRaises(build_map.BuildMapError) as caught:
                build_map.loads(blob, "notes.txt")
            self.assertIn("notes.txt", str(caught.exception))


class BuildMapIdentificationTest(unittest.TestCase):
    def setUp(self):
        self.found, self.rest = build_map.identify(
            build_map.loads(gnu_map(), "av_core.map"))

    def test_a_library_needs_enough_of_its_own_objects(self):
        self.assertEqual(sorted(self.found["zlib"]["objects"]),
                         ["adler32", "inflate", "inftrees"])

    def test_one_shared_file_name_is_not_a_library(self):
        """crc32.o in the application's own archive is not zlib."""
        self.assertNotIn("crc32", self.found["zlib"]["objects"])
        self.assertEqual(self.rest["libapp.a"], 1)

    def test_toolchain_runtime_takes_its_version_from_its_path(self):
        self.assertEqual(self.found["libgcc"]["version"], "3.2.3")

    def test_everything_unnamed_is_counted_not_dropped(self):
        self.assertEqual(self.rest["libappDrv.a"], 1)
        self.assertEqual(self.rest["(project objects)"], 1)

    def test_keil_runtime(self):
        found, rest = build_map.identify(build_map.loads(M51.encode(), "p.m51"))
        self.assertEqual(sorted(found), ["keil-c51-runtime"])
        self.assertIsNone(found["keil-c51-runtime"]["version"])
        self.assertEqual(rest["(project objects)"], 2)


class BuildMapVerificationTest(unittest.TestCase):
    def check(self, blob, image, name="x.map"):
        return build_map.check_build(build_map.loads(blob, name), [image])

    def test_mips_same_build(self):
        verdict = self.check(gnu_map(), mips_image_for_map())
        self.assertEqual(verdict["status"], "match")
        self.assertEqual(verdict["hit_ratio"], 1.0)

    def test_mips_other_build(self):
        verdict = self.check(gnu_map(), mips_image_for_map(shift=0x20))
        self.assertEqual(verdict["status"], "mismatch")

    def test_8051_same_and_other_build(self):
        self.assertEqual(self.check(M51.encode(), mcs51_image_for_map())
                         ["status"], "match")
        self.assertEqual(self.check(M51.encode(), mcs51_image_for_map(
            (0x0111, 0x0222, 0x0333)))["status"], "mismatch")

    def test_the_map_is_checked_against_expanded_payloads_too(self):
        parsed = build_map.loads(gnu_map(), "x.map")
        verdict = build_map.check_build(
            parsed, [bytes(0x2000), mips_image_for_map()])
        self.assertEqual(verdict["status"], "match")

    def test_no_decoder_means_unverified_not_trusted(self):
        verdict = self.check(gnu_map("littlearm"), mips_image_for_map())
        self.assertEqual(verdict["status"], "unverified")
        self.assertIn("littlearm", verdict["reason"])

    def test_too_few_calls_proves_nothing(self):
        verdict = self.check(gnu_map(), bytes(0x1000))
        self.assertEqual(verdict["status"], "unverified")


class BuildMapInSbomTest(unittest.TestCase):
    def analyse(self, image, blob, name):
        result = run(image, build_maps=[build_map.loads(blob, name)])
        return result, {c["name"]: c for c in result["bom"]["components"]}

    def test_a_verified_map_adds_what_only_it_knows(self):
        result, components = self.analyse(mips_image_for_map(), gnu_map(),
                                          "av_core.map")
        libgcc = components["libgcc"]
        self.assertEqual(libgcc["version"], "3.2.3")
        self.assertEqual(libgcc["purl"], "pkg:generic/gcc@3.2.3")
        self.assertEqual(properties(libgcc)["fw2sbom:evidence_class"],
                         "build-map")
        self.assertEqual(properties(libgcc)["fw2sbom:build_map_status"], "match")
        method = libgcc["evidence"]["identity"][0]["methods"][0]
        self.assertEqual(method["technique"], "manifest-analysis")
        self.assertIn("_divdi3", method["value"])
        self.assertEqual(result["build"][0]["status"], "match")

    def test_a_library_seen_both_ways_is_one_component_with_two_witnesses(self):
        _result, components = self.analyse(mips_image_for_map(), gnu_map(),
                                           "av_core.map")
        names = [c["name"] for c in _result["bom"]["components"]]
        self.assertEqual(names.count("zlib"), 1)
        zlib = components["zlib"]
        self.assertEqual(zlib["version"], "1.2.3")
        self.assertEqual(properties(zlib)["fw2sbom:evidence_class"], "signature")
        self.assertEqual(properties(zlib)["fw2sbom:build_map_objects"], "3")
        techniques = {m["technique"] for identity in zlib["evidence"]["identity"]
                      for m in identity["methods"]}
        self.assertEqual(techniques, {"binary-analysis", "manifest-analysis"})

    def test_the_document_says_what_the_map_could_not_name(self):
        result, _components = self.analyse(mips_image_for_map(), gnu_map(),
                                           "av_core.map")
        root = root_properties(result["bom"])
        self.assertIn("match", root["fw2sbom:build_map"][0])
        self.assertIn("libappDrv.a (1)",
                      root["fw2sbom:build_map_unattributed_objects"][0])

    def test_a_map_from_another_build_adds_nothing_and_says_so(self):
        result, components = self.analyse(mips_image_for_map(shift=0x20),
                                          gnu_map(), "av_core.map")
        self.assertNotIn("libgcc", components)
        self.assertNotIn("fw2sbom:build_map_status",
                         properties(components["zlib"]))
        root = root_properties(result["bom"])
        self.assertIn("mismatch", root["fw2sbom:build_map"][0])
        self.assertIn("different build", root["fw2sbom:build_map"][0])
        self.assertNotIn("fw2sbom:build_map_unattributed_objects", root)

    def test_an_unverifiable_map_is_used_at_reduced_confidence(self):
        _result, components = self.analyse(mips_image_for_map(),
                                           gnu_map("littlearm"), "arm.map")
        libgcc = components["libgcc"]
        self.assertEqual(properties(libgcc)["fw2sbom:confidence"], "0.6")
        self.assertEqual(properties(libgcc)["fw2sbom:build_map_status"],
                         "unverified")
        self.assertIn("NOT verified",
                      libgcc["evidence"]["identity"][0]["methods"][0]["value"])

    def test_8051_runtime_has_no_version_and_says_why(self):
        _result, components = self.analyse(mcs51_image_for_map(), M51.encode(),
                                           "Project.m51")
        runtime = components["keil-c51-runtime"]
        self.assertNotIn("version", runtime)
        self.assertNotIn("@", runtime["purl"])
        self.assertIn("fw2sbom:version_unavailable_reason", properties(runtime))

    def test_without_a_map_nothing_changes(self):
        result = run(mips_image_for_map())
        self.assertEqual(result["build"], [])
        self.assertNotIn("fw2sbom:build_map", root_properties(result["bom"]))

    def test_spdx_carries_the_map_components(self):
        import spdx_report
        result, _components = self.analyse(mips_image_for_map(), gnu_map(),
                                           "av_core.map")
        spdx = spdx_report.build_spdx(result["bom"], "x", core.TOOL_NAME,
                                      core.TOOL_VERSION)
        self.assertIn("libgcc", {p["name"] for p in spdx["packages"]})


# --------------------------------------------------------------------------- #

def make_zip(members, compression=zipfile.ZIP_DEFLATED):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression) as archive:
        for name, blob in members:
            archive.writestr(name, blob)
    return out.getvalue()


WINDOWS_TOOL = b"MZ" + mips_code()          # looks like code, is a flasher


class ArchiveInputTest(unittest.TestCase):
    def resolve(self, members, member=None, name="delivery.zip"):
        return archive_input.resolve(name, make_zip(members), member,
                                     recognise=core.recognised_firmware)

    def test_ordinary_files_are_not_archives(self):
        self.assertIsNone(archive_input.resolve("fw.bin", mips_code()))
        self.assertEqual(core.open_delivery("fw.bin", b"abc"),
                         ("fw.bin", b"abc", None))

    def test_the_one_firmware_is_picked_from_among_the_paperwork(self):
        picked = self.resolve([
            ("SVN_1/flash_SBOM.cdx.json", b"{}" * 90000),
            ("SVN_1/flash.img", mips_code()),
            ("SVN_1/source.zip", b"PK\x03\x04" + bytes(90000)),
            ("SVN_1/tools/flasher.bin", WINDOWS_TOOL),
            ("SVN_1/readme.txt", b"hello")])
        self.assertEqual(picked["name"], "flash.img")
        self.assertEqual(picked["member"], "SVN_1/flash.img")
        self.assertEqual(picked["data"], mips_code())
        self.assertEqual(picked["members"], 5)
        self.assertEqual(picked["recognised"], "MIPS (big-endian) code")

    def test_a_single_unrecognised_candidate_is_still_the_firmware(self):
        """Opaque firmware is still firmware; the analysis says it is opaque."""
        blob = random.Random(5).randbytes(8192)
        picked = self.resolve([("fw/update.bin", blob), ("notes.pdf", b"x")])
        self.assertEqual(picked["data"], blob)
        self.assertIsNone(picked["recognised"])

    def test_several_images_are_listed_never_guessed(self):
        with self.assertRaises(archive_input.ArchiveChoice) as caught:
            self.resolve([("a/main.bin", mips_code()),
                          ("b/scaler.bin", mcs51_image())])
        choice = caught.exception
        self.assertTrue(choice.recognised)
        self.assertEqual({o["name"] for o in choice.options},
                         {"a/main.bin", "b/scaler.bin"})
        self.assertIn("--member", str(choice))
        self.assertIn("MCS-51", str(choice))

    def test_the_chosen_member_is_used(self):
        picked = self.resolve([("a/main.bin", mips_code()),
                               ("b/scaler.bin", mcs51_image())],
                              member="b/scaler.bin")
        self.assertEqual(picked["name"], "scaler.bin")

    def test_an_archive_of_documents_says_so(self):
        with self.assertRaises(archive_input.ArchiveChoice) as caught:
            self.resolve([("a.pdf", b"x"), ("src.7z", b"y"), ("t.exe", b"MZ")])
        self.assertEqual(caught.exception.options, [])
        self.assertIn("no file in it that could be firmware",
                      str(caught.exception))

    def test_errors_name_the_problem(self):
        for kwargs, expected in (
                ({"member": "nope.bin"}, "no member named"),
                ({"member": "dir/"}, "directory")):
            with self.assertRaises(archive_input.ArchiveError) as caught:
                self.resolve([("dir/", b""), ("fw.bin", mips_code())], **kwargs)
            self.assertIn(expected, str(caught.exception))
        with self.assertRaises(archive_input.ArchiveError) as caught:
            archive_input.resolve("src.7z", b"7z\xbc\xaf\x27\x1c" + bytes(64))
        self.assertIn("7z", str(caught.exception))
        with self.assertRaises(archive_input.ArchiveError):
            archive_input.resolve("bad.zip", b"PK\x03\x04" + bytes(64))
        with self.assertRaises(archive_input.ArchiveError):
            archive_input.resolve("fw.bin", mips_code(), member="x")

    def test_paths_inside_an_archive_are_never_trusted(self):
        picked = self.resolve([("../../etc/evil.bin", mips_code())])
        self.assertEqual(picked["name"], "evil.bin")

    def test_a_member_that_expands_past_the_limit_is_refused(self):
        bomb = make_zip([("fw.bin", bytes(1 << 20))])
        with self.assertRaises(archive_input.ArchiveError):
            archive_input.resolve("b.zip", bomb, member="fw.bin", limit=4096)
        with self.assertRaises(archive_input.ArchiveChoice):
            archive_input.resolve("b.zip", bomb, limit=4096)

    def test_host_programs(self):
        self.assertTrue(archive_input.is_host_program(b"MZ\x90\x00"))
        x86_elf = b"\x7fELF\x02\x01\x01" + bytes(11) + struct.pack("<H", 62)
        arm_elf = b"\x7fELF\x01\x01\x01" + bytes(11) + struct.pack("<H", 40)
        self.assertTrue(archive_input.is_host_program(x86_elf + bytes(8)))
        self.assertFalse(archive_input.is_host_program(arm_elf + bytes(8)))


class ArchiveAnalysisTest(unittest.TestCase):
    """The same archive through the CLI's path and the page's."""

    def setUp(self):
        self.firmware = mips_image_for_map()
        self.archive = make_zip([("SVN_1/flash.img", self.firmware),
                                 ("SVN_1/flash_SBOM.cdx.json", b"{}")])

    def test_the_document_describes_the_member_and_names_the_archive(self):
        import hashlib
        name, delivered, archive = core.open_delivery("/tmp/d.zip", self.archive)
        source = image_input.detect_and_load(delivered)
        source["archive"] = archive
        bom = core.run_analysis(delivered, source, name)["bom"]
        root = bom["metadata"]["component"]
        self.assertEqual(root["name"], "flash.img")
        self.assertIn(hashlib.sha256(self.firmware).hexdigest(),
                      {h["content"] for h in root["hashes"]})
        note = root_properties(bom)["fw2sbom:delivered_in_archive"][0]
        self.assertIn("d.zip", note)
        self.assertIn("SVN_1/flash.img", note)
        self.assertIn("other 1 file(s)", note)

    def test_the_service_analyses_the_firmware_not_the_zip(self):
        result = service.analyze_bytes("d.zip", self.archive)
        self.assertEqual(result["firmware_filename"], "flash.img")
        self.assertEqual(result["architecture"], "MIPS (big-endian)")
        self.assertEqual(result["archive"]["member"], "SVN_1/flash.img")
        self.assertIn("zlib", {c["name"] for c in result["components"]})

    def test_the_service_reports_an_ambiguous_archive(self):
        both = make_zip([("a.bin", mips_code()), ("b.bin", mcs51_image())])
        with self.assertRaises(ValueError) as caught:
            service.analyze_bytes("two.zip", both)
        self.assertIn("a.bin", str(caught.exception))
        self.assertIn("b.bin", str(caught.exception))

    def test_the_service_takes_a_map_through_the_supporting_files(self):
        result = service.analyze_bytes(
            "flash.img", self.firmware,
            [("av_core.map", gnu_map()), ("broken.m51", b"BL51 nothing")])
        self.assertEqual(result["build_maps"][0]["status"], "match")
        self.assertIn("libgcc", result["build_maps"][0]["components"])
        tagged = {c["name"]: c["evidence_class"] for c in result["components"]}
        self.assertEqual(tagged["libgcc"], "build-map")
        self.assertTrue(any("broken.m51" in e for e in result["vendor_errors"]))

    def test_vendor_sboms_still_go_to_the_vendor_reader(self):
        vendor, maps, errors = service.split_supporting_uploads(
            [("v.cdx.json", b'{"bomFormat": "CycloneDX"}'),
             ("p.m51", M51.encode())])
        self.assertEqual([name for name, _blob in vendor], ["v.cdx.json"])
        self.assertEqual([m["file"] for m in maps], ["p.m51"])
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
