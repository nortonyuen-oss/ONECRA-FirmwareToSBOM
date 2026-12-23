#!/usr/bin/env python3
"""
build_map - components read from the linker's own record of a build.

A linker map lists every object file that went into an image. For firmware
with no package database and almost no strings - a bank-switched 8051 image,
a bare-metal MIPS build - it is the only complete inventory there is: version
banners cover the few libraries that print one, and a scan of the source tree
reports code that was never linked.

Two formats are read: GNU ld `-Map` output and Keil BL51 `.m51` listings.

A map is a claim about one particular build, and a map from a neighbouring
build would assert components this image may not contain. So before a map is
believed, the image's own call instructions are decoded and checked against
the function addresses the map records. A map that fails the check adds
nothing to the SBOM; one that cannot be checked (no decoder for its
instruction set) is used at reduced confidence and says so.

Pure standard library.
"""

import collections
import re
import struct

MAX_MAP_BYTES = 64 * 1024 * 1024

# Fewer decoded calls than this proves nothing either way.
MIN_CALLS = 50
# Share of decoded calls that must land on a function the map records.
# Measured on real firmware: the map of the same build scores 0.83 (8051) and
# 0.93 (MIPS); the map of a neighbouring build of the same project, 0.05.
MIN_HIT_RATIO = 0.5

CONFIDENCE = {"match": 0.95, "unverified": 0.6}

# Libraries recognised by the object files only they ship, and how many of
# those must be linked before the library is claimed. One file called crc32.o
# is not zlib; three of zlib's own translation units are.
LIBRARIES = {
    "zlib": {
        "objects": {"adler32", "crc32", "deflate", "inffast", "inflate",
                    "inftrees", "trees", "zutil"},
        "required": 3, "type": "library", "supplier": "zlib",
        "purl": "pkg:generic/zlib",
        "description": "zlib compression library"},
    "libjpeg": {
        "objects": {"jcapimin", "jcomapi", "jdapimin", "jdhuff", "jdinput",
                    "jdmarker", "jerror", "jmemmgr", "jutils"},
        "required": 3, "type": "library",
        "supplier": "Independent JPEG Group", "purl": "pkg:generic/libjpeg",
        "description": "IJG libjpeg JPEG codec"},
    "fdlibm": {
        "objects": {"e_rem_pio2", "k_cos", "k_rem_pio2", "k_sin", "s_scalbn"},
        "required": 3, "type": "library", "supplier": "Sun Microsystems",
        "purl": "pkg:generic/fdlibm",
        "description": "FDLIBM, the freely distributable C math library",
        "version_note": "FDLIBM objects carry no release number, and a linker "
                        "map records file names only; the version comes from "
                        "the C library that supplied them."},
    "squashfs-tools": {
        "objects": {"unsquashfs"},
        "required": 1, "type": "library", "supplier": "Phillip Lougher",
        "purl": "pkg:generic/squashfs-tools",
        "description": "unsquashfs reader from squashfs-tools, built into the "
                       "firmware"},
    "dlmalloc": {
        "objects": {"dlmalloc", "dlmalloc_target"},
        "required": 1, "type": "library", "supplier": "Doug Lea",
        "purl": "pkg:generic/dlmalloc",
        "description": "Doug Lea's memory allocator",
        "version_note": "dlmalloc states its release only in a source "
                        "comment; neither the map nor the image carries it."},
    "linux-usb-host": {
        "objects": {"ehci-hcd", "ohci-hcd"},
        "required": 1, "type": "device-driver", "supplier": "Linux",
        "purl": "pkg:generic/linux",
        "description": "USB host controller drivers (EHCI / OHCI) taken from "
                       "the Linux kernel",
        "version_note": "The drivers were lifted out of a kernel tree; the "
                        "map records their file names, not which kernel "
                        "release they came from. Ask the vendor."},
}

# Toolchain runtimes, recognised from the path of the library itself.
TOOLCHAIN = [
    (re.compile(r"gcc(?:-lib)?/[^/]+/(\d[^/]*)/+libgcc\.a$"), "libgcc", {
        "type": "library", "supplier": "GNU Project",
        "purl": "pkg:generic/gcc",
        "description": "libgcc, the GCC low-level runtime library"}),
    (re.compile(r"[\\/]C51\w*\.LIB$", re.I), "keil-c51-runtime", {
        "type": "library", "supplier": "Arm Keil",
        "purl": "pkg:generic/keil-c51-runtime",
        "description": "Keil C51 compiler runtime library",
        "version_note": "The runtime is named by the path of its .LIB file, "
                        "which carries a memory model, not a release. Its "
                        "version is that of the C51 toolchain used for the "
                        "build."}),
]

_NOT_LOADED = re.compile(
    r"\.(bss|sbss|comment|debug|stab|pdr|mdebug|reginfo|note|gnu|ARM)|COMMON")
_GNU_INPUT = re.compile(
    r"^ (\.\S+|COMMON)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S.*)$", re.M)
_GNU_OUTPUT = re.compile(r"^(\.\S+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s*$", re.M)
_GNU_SYMBOL = re.compile(r"^\s+0x([0-9a-f]+)\s+[A-Za-z_][\w.$]*\s*$", re.M)
_GNU_MEMBER = re.compile(r"^(.*)\(([^()]+)\)$")
_M51_MODULE = re.compile(r"^  (\S.*?\.(?:obj|lib))\s+\(([^)]+)\)\s*$",
                         re.M | re.I)
_M51_LABEL = re.compile(r"^\s+C(\d*):([0-9A-F]{4})H\s+(?:PUBLIC|SYMBOL)\s", re.M)
_M51_PROC = re.compile(
    r"^\s+(?:CODE|BANK(\d+))\s+([0-9A-F]{4})H\s+([0-9A-F]{4})H\s+\w+\s+\?PR\?",
    re.M)
_M51_THUNKS = re.compile(
    r"^\s+CODE\s+([0-9A-F]{4})H\s+([0-9A-F]{4})H\s+\w+\s+\?BANK\?S", re.M)


class BuildMapError(ValueError):
    """The file is not a linker map this module reads."""


def _stem(path):
    return re.sub(r"\.(o|obj)$", "", re.split(r"[\\/]", path)[-1], flags=re.I)


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

def parse_gnu(text):
    """A GNU ld -Map file: linked objects, function addresses, code sections."""
    body = text.split("Linker script and memory map", 1)[1]
    units, functions = set(), set()
    for section, address, size, source in _GNU_INPUT.findall(body):
        if _NOT_LOADED.match(section) or not int(size, 16):
            continue
        member = _GNU_MEMBER.match(source.strip())
        units.add((member.group(1), _stem(member.group(2))) if member
                  else (None, _stem(source.strip())))
        if "text" in section:
            functions.add(int(address, 16))
    functions.update(int(a, 16) for a in _GNU_SYMBOL.findall(body))
    sections = [(name, int(address, 16), int(size, 16))
                for name, address, size in _GNU_OUTPUT.findall(body)
                if int(size, 16) and not _NOT_LOADED.match(name)]
    if not sections or not units:
        raise BuildMapError("the map lists no loaded sections or no input "
                            "objects")
    base = min(address for _name, address, _size in sections)
    output = re.search(r"^OUTPUT\(\S+ (\S+)\)", body, re.M)
    return {"format": "GNU ld map", "target": output.group(1) if output else "",
            "linker": "GNU ld", "units": sorted(units, key=str),
            "functions": functions,
            "code": [(address - base, size) for name, address, size in sections
                     if "text" in name]}


def parse_m51(text):
    """A Keil BL51 .m51 listing: modules, labels per bank, code segments."""
    head, _, rest = text.partition("LINK MAP OF MODULE")
    if "INPUT MODULES INCLUDED" not in head:
        raise BuildMapError("the listing has no INPUT MODULES INCLUDED section")
    units = set()
    for path, module in _M51_MODULE.findall(
            head.split("INPUT MODULES INCLUDED", 1)[1]):
        units.add((path, module) if path.lower().endswith(".lib")
                  else (None, module))
    if not units:
        raise BuildMapError("the listing names no input modules")
    # Labels count as well as procedures: C51 at -O9 calls shared L?nnnn
    # blocks, which are not procedures in the listing.
    functions = collections.defaultdict(set)
    for bank, address in _M51_LABEL.findall(rest):
        functions[int(bank) if bank else None].add(int(address, 16))
    code = []
    for bank, address, size in _M51_PROC.findall(rest):
        bank = int(bank) if bank else None
        functions[bank].add(int(address, 16))
        code.append((bank, int(address, 16), int(size, 16)))
    linker = re.match(r"(BL51) BANKED LINKER/LOCATER (V[\d.]+)", text.lstrip())
    return {"format": "Keil BL51 listing", "target": "mcs-51",
            "linker": " ".join(linker.groups()) if linker else "Keil BL51",
            "units": sorted(units, key=str), "functions": dict(functions),
            "code": code,
            "thunks": [(int(a, 16), int(s, 16))
                       for a, s in _M51_THUNKS.findall(rest)]}


def loads(blob, name="build map"):
    """Parse an uploaded or read map. Raises BuildMapError if it is not one."""
    if len(blob) > MAX_MAP_BYTES:
        raise BuildMapError(f"{name}: {len(blob)} bytes is over the "
                            f"{MAX_MAP_BYTES}-byte limit for a linker map")
    text = blob.decode("utf-8", errors="replace") if isinstance(blob, bytes) \
        else blob
    try:
        if text.lstrip().startswith("BL51"):
            parsed = parse_m51(text)
        elif "Linker script and memory map" in text:
            parsed = parse_gnu(text)
        else:
            raise BuildMapError("not a GNU ld map or a Keil BL51 .m51 listing")
    except BuildMapError as e:
        raise BuildMapError(f"{name}: {e}")
    parsed["file"] = name
    return parsed


def load(path):
    try:
        with open(path, "rb") as f:
            blob = f.read(MAX_MAP_BYTES + 1)
    except OSError as e:
        raise BuildMapError(f"{path}: cannot read build map: {e}")
    return loads(blob, re.split(r"[\\/]", path)[-1])


# --------------------------------------------------------------------------- #
# Is this the map of this image?
# --------------------------------------------------------------------------- #

def _score_mips_be(image, parsed):
    known = {address & 0x0FFFFFFF for address in parsed["functions"]}
    hits = calls = 0
    for offset, size in parsed["code"]:
        chunk = image[offset:offset + size]
        for (word,) in struct.iter_unpack(">I", chunk[:len(chunk) & ~3]):
            if word >> 26 == 3:                         # jal
                calls += 1
                hits += ((word & 0x03FFFFFF) << 2) in known
    return hits, calls


def _score_mcs51(image, parsed):
    common = parsed["functions"].get(None, set())
    hits = calls = 0
    for bank, address, size in parsed["code"]:
        known = common | parsed["functions"].get(bank, set())
        offset = ((bank or 0) << 16) + address
        for match in re.finditer(rb"\x12(..)", image[offset:offset + size],
                                 re.S):                 # lcall addr16
            target = int.from_bytes(match.group(1), "big")
            # The inter-bank call stubs look alike in every build of a
            # project, so a call into them proves nothing about this one.
            if not any(a <= target < a + s for a, s in parsed["thunks"]):
                calls += 1
                hits += target in known
    return hits, calls


def check_build(parsed, payloads):
    """Does this map describe one of `payloads`?

    `payloads` is the image and everything it expands to: a map describes the
    program as loaded, which in a compressed image is the expanded payload.
    Returns {"status": "match" | "mismatch" | "unverified", "reason", ...}.
    """
    if parsed["format"].startswith("Keil"):
        score = _score_mcs51
    elif "bigmips" in parsed["target"]:
        score = _score_mips_be
    else:
        return {"status": "unverified",
                "reason": "no call decoder for "
                          + (parsed["target"] or "this map's target")
                          + ", so the map could not be checked against the "
                            "image"}
    scored = [result for result in (score(p, parsed) for p in payloads)
              if result[1] >= MIN_CALLS]
    if not scored:
        return {"status": "unverified",
                "reason": "too few call instructions decoded at the addresses "
                          "the map gives to compare"}
    hits, calls = max(scored, key=lambda r: r[0] / r[1])
    ratio = round(hits / calls, 3)
    return {"status": "match" if ratio >= MIN_HIT_RATIO else "mismatch",
            "reason": f"{hits} of {calls} call instructions in the image land "
                      f"on a function the map records ({ratio:.1%}; "
                      f"{MIN_HIT_RATIO:.0%} required)",
            "hit_ratio": ratio}


# --------------------------------------------------------------------------- #
# What the map says was linked
# --------------------------------------------------------------------------- #

def identify(parsed):
    """Libraries the map shows were linked, and everything it could not name.

    Returns (found, unclassified): found maps a library name to its metadata
    plus the objects that identified it; unclassified counts the remaining
    objects by the archive they came from.
    """
    # Claims are kept per archive. Object names are short and reused - an
    # application's own crc32.o is not part of zlib - so a library is only
    # believed when enough of its objects arrive together, from one archive
    # or all as loose objects.
    claimed = collections.defaultdict(list)
    found, rest = {}, []
    for archive, stem in parsed["units"]:
        for pattern, name, metadata in TOOLCHAIN:
            match = pattern.search(archive or "")
            if match:
                entry = found.setdefault(name, dict(metadata, objects=[],
                                                    version=None))
                entry["objects"].append(stem)
                if pattern.groups:
                    entry["version"] = match.group(1)
                break
        else:
            name = next((n for n, lib in LIBRARIES.items()
                         if stem in lib["objects"]), None)
            if name:
                claimed[(name, archive)].append(stem)
            else:
                rest.append((archive, stem))
    for (name, archive), stems in sorted(claimed.items(), key=str):
        library = LIBRARIES[name]
        if len(stems) < library["required"]:
            rest += [(archive, stem) for stem in stems]
            continue
        entry = found.setdefault(name, dict(
            {k: v for k, v in library.items()
             if k not in ("objects", "required")}, objects=[], version=None))
        entry["objects"] += stems
    unclassified = collections.Counter(
        _stem(archive) if archive else "(project objects)"
        for archive, _stem_name in rest)
    return found, unclassified


def reconcile(maps, payloads, log=None):
    """Check each map against the image and list what it adds.

    One report per map. A mismatched map contributes no components: its
    report says why, so the SBOM can record that a map was offered and
    refused rather than quietly ignoring it.
    """
    say = log or (lambda *_a, **_k: None)
    reports = []
    for parsed in maps or []:
        check = check_build(parsed, payloads)
        report = {"file": parsed["file"], "format": parsed["format"],
                  "linker": parsed["linker"], "status": check["status"],
                  "reason": check["reason"],
                  "hit_ratio": check.get("hit_ratio"),
                  "objects": len(parsed["units"]),
                  "components": [], "unclassified": {}}
        say(f"build map {parsed['file']} ({parsed['format']}, "
            f"{parsed['linker']}): {check['status']} - {check['reason']}")
        if check["status"] != "mismatch":
            found, unclassified = identify(parsed)
            confidence = CONFIDENCE[check["status"]]
            for name in sorted(found):
                report["components"].append(dict(
                    found[name], name=name, confidence=confidence,
                    objects=sorted(found[name]["objects"])))
            report["unclassified"] = dict(unclassified.most_common())
        reports.append(report)
    return reports


def components(reports):
    """Every component the accepted maps name, one entry per name."""
    merged = {}
    for report in reports or []:
        for component in report["components"]:
            merged.setdefault(component["name"],
                              dict(component, map=report["file"],
                                   status=report["status"],
                                   linker=report["linker"]))
    return list(merged.values())
