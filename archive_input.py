#!/usr/bin/env python3
"""
archive_input - find the firmware inside a delivered archive.

Vendors hand firmware over as a .zip with the SBOMs, release notes, build
logs and sometimes the whole source package beside it. Analysed as it
arrives, a zip is one deflated blob: "opaque (compressed)", which is true and
useless. Unpacking all of it and scanning everything is worse - that reports
the build tools and the source tree, neither of which is in the device.

So the one file that is the firmware is picked out and analysed as if it had
been delivered alone, and the SBOM records which archive it came from. When
the archive does not identify exactly one such file, nothing is guessed: the
candidates are listed and the caller is asked to choose.

Only zip is opened. tar needs no help - it is not compressed, so the walk
already sees through it, and a compressed tar is expanded like any other
gzip region. 7z has no reader in the standard library, so a 7z archive is
named for what it is and the user is asked to extract it.

An **update package** is the exception to picking one file: the partitions
of a television or a gateway, and the script that writes them. There the
firmware is all of them. The evidence is the package's own installer - a shell
script in the archive naming two or more of the files beside it as the images
it burns - and the images it names are the ones analysed. A source tree has no
such script, so it still asks which file is the firmware.

An archive inside the archive is opened only to see whether it is such a
package, which is how they are often delivered. Any other is left alone -
usually it is the source - and is named in the result, because leaving 300 MB
unopened without a word would pass for having looked.

Pure standard library.
"""

import hashlib
import io
import re
import struct
import zipfile
import zlib

ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06")
SEVENZIP_MAGIC = b"7z\xbc\xaf\x27\x1c"

MAX_PROBED = 64                 # largest files first; a source tree has thousands
MAX_LISTED = 20

# Files that travel with firmware and are never the firmware.
NOT_FIRMWARE = re.compile(
    r"\.(json|xml|ya?ml|xlsx?|docx?|pptx?|pdf|txt|md|csv|html?|log|png|jpe?g"
    r"|gif|bmp|svg|c|h|cpp|s|asm|a51|py|sh|pl|o|obj|a|lib|so|dll|exe|map|m51"
    r"|lst|nm|sig|md5|sha\d*|asc|zip|7z|rar|tar|tgz|tbz2?|txz)$", re.I)


class ArchiveError(ValueError):
    """The archive cannot be used as delivered; the message says what to do."""


class ArchiveChoice(ArchiveError):
    """The archive does not identify one firmware, so someone has to pick."""

    def __init__(self, archive, options, recognised):
        self.archive, self.recognised = archive, recognised
        self.options = options[:MAX_LISTED]
        if not options:
            message = (f"{archive} is a zip archive with no file in it that "
                       "could be firmware (documents, source and nested "
                       "archives are not opened); extract the firmware image "
                       "and submit it directly")
        else:
            listed = "; ".join(f"{o['name']} ({o['size']} bytes"
                               + (f", {o['reason']}" if o.get("reason") else "")
                               + ")" for o in self.options)
            more = len(options) - len(self.options)
            message = (
                f"{archive} is a zip archive holding "
                + (f"{len(options)} firmware images" if recognised
                   else f"{len(options)} files, none recognised as firmware")
                + " - choose one (--member NAME on the command line, or "
                  "submit that file on its own): " + listed
                + (f"; and {more} more" if more > 0 else ""))
        super().__init__(message)


INSTALLER = re.compile(r"\.sh$|(^|/)(updater|update)-script$", re.I)
MAX_SCRIPT = 256 * 1024
NESTED = re.compile(r"\.(zip|7z|rar|tgz|tar|tbz2?|txz)$", re.I)
_TEXT = bytes(range(32, 127)) + b"\t\r\n"
_NAMED = re.compile(r"[\w.+-]+(?:/[\w.+-]+)*")


def package_images(archive):
    """The images an update package's own installer writes, or [].

    `archive` is an open ZipFile. A member counts when a script in the same
    package names its path, relative to the script, and the member is neither
    a program the script runs nor a document. One is not a package.
    """
    members = {i.filename: i for i in archive.infolist()
               if not i.is_dir() and i.file_size and not i.flag_bits & 1}
    named = set()
    for name, info in members.items():
        if not INSTALLER.search(name) or info.file_size > MAX_SCRIPT:
            continue
        base = name.rpartition("/")[0]
        try:
            text = archive.read(info).decode("utf-8", "replace")
        except (zipfile.BadZipFile, zlib.error, OSError, RuntimeError, EOFError,
                NotImplementedError, ValueError):
            continue
        for token in _NAMED.findall(text):
            token = token[2:] if token.startswith("./") else token
            path = f"{base}/{token}" if base else token
            if path in members and not NOT_FIRMWARE.search(path):
                named.add(path)
    images = []
    for path in sorted(named):
        try:
            with archive.open(members[path]) as member:
                head = member.read(512)
        except (zipfile.BadZipFile, zlib.error, OSError, RuntimeError,
                EOFError, NotImplementedError, ValueError):
            images.append(members[path])    # damaged: for the walk to report
            continue
        text = not head.translate(None, _TEXT)      # a model name, a version
        if head[:4] != b"\x7fELF" and head[:2] not in (b"#!", b"MZ") \
                and not text:
            images.append(members[path])
    return images if len(images) >= 2 else []


def _closed(archive):
    """The archives inside an archive, which are named and not opened."""
    return [f"{i.filename} ({i.file_size} bytes)" for i in archive.infolist()
            if not i.is_dir() and NESTED.search(i.filename)]


def _beside(archive, inner, images, limit, recognise):
    """Firmware delivered next to a package, for the record.

    Usually a loose copy of an image the package already holds, which is
    worth saying; when it is not, it is firmware nobody has looked at, which
    is worth saying more.
    """
    known = {}
    for name in images:
        with inner.open(name) as member:
            known.setdefault(hashlib.file_digest(member, "sha256").hexdigest()
                             if hasattr(hashlib, "file_digest") else
                             hashlib.sha256(member.read()).hexdigest(), name)
    notes = []
    for item in _classify(archive, limit, recognise)[0]:
        same = known.get(hashlib.sha256(archive.read(item["name"])).hexdigest())
        notes.append(f"{item['name']} ({item['size']} bytes, {item['reason']}"
                     + (f"; identical to {same} in the package" if same else "")
                     + ")")
    return notes


def open_zip(data):
    """A ZipFile over bytes, or None."""
    try:
        return zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError):
        return None


def _nested_packages(archive, limit):
    """(member info, bytes) of each zip inside that is an update package."""
    found = []
    for info in archive.infolist():
        if info.is_dir() or not info.filename.lower().endswith(".zip") \
                or not 0 < info.file_size <= limit or info.flag_bits & 1:
            continue
        try:
            blob = _read(archive, info, limit)
        except (ArchiveError, zipfile.BadZipFile, zlib.error, OSError, RuntimeError,
                NotImplementedError, EOFError, ValueError):
            continue
        inner = open_zip(blob)
        if inner is None:
            continue
        with inner:
            if package_images(inner):
                found.append((info, blob))
    return found


def kind(data):
    """'zip', '7z', or None when `data` is not an archive this module names."""
    if data[:4] in ZIP_MAGICS:
        return "zip"
    if data[:6] == SEVENZIP_MAGIC:
        return "7z"
    return None


def is_host_program(data):
    """A Windows or x86 program: a build tool, never the firmware.

    Flashing utilities embed filesystem magics and compressed blobs, so they
    would otherwise score as plausible images.
    """
    if data[:2] == b"MZ":
        return True
    if data[:4] == b"\x7fELF" and len(data) >= 20:
        order = "<" if data[5] == 1 else ">"
        return struct.unpack_from(order + "H", data, 18)[0] in (3, 62)
    return False


def _read(archive, info, limit):
    """One member, refusing anything that expands past `limit`."""
    with archive.open(info) as member:
        blob = member.read(limit + 1)
    if len(blob) > limit:
        raise ArchiveError(f"{info.filename} expands to more than {limit} "
                           "bytes")
    return blob


def _classify(archive, limit, recognise):
    """-> (recognised firmware, other plausible files), most likely first."""
    plausible = sorted(
        (info for info in archive.infolist()
         if not info.is_dir() and 0 < info.file_size <= limit
         and not info.flag_bits & 1                     # encrypted member
         and not NOT_FIRMWARE.search(info.filename)),
        key=lambda info: -info.file_size)
    found, other = [], []
    for info in plausible[:MAX_PROBED]:
        try:
            blob = _read(archive, info, limit)
        except (ArchiveError, zipfile.BadZipFile, zlib.error, OSError, RuntimeError,
                NotImplementedError, EOFError, ValueError):
            continue                                    # corrupt or unreadable
        if is_host_program(blob):
            continue
        reason = recognise(blob) if recognise else None
        (found if reason else other).append(
            {"name": info.filename, "size": info.file_size, "reason": reason})
    return found, other


def resolve(name, data, member=None, limit=512 * 1024 * 1024, recognise=None):
    """The firmware to analyse from archive `data`, or None if it is no archive.

    Returns {"name", "data", "archive", "member", "kind", "members",
    "recognised"}: the member's own basename and bytes, and where it came
    from. `recognise(bytes)` returns a short reason when the bytes look like
    firmware. Raises ArchiveChoice when the caller has to pick (pass the pick
    back as `member`) and ArchiveError when the archive cannot be used.
    """
    found_kind = kind(data)
    if found_kind is None:
        if member:
            raise ArchiveError(f"{name} is not a zip archive, so it has no "
                               f"member '{member}'")
        return None
    if found_kind == "7z":
        raise ArchiveError(
            f"{name} is a 7z archive, which this tool cannot open; extract it "
            "and submit the firmware image itself")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError) as e:
        raise ArchiveError(f"{name} looks like a zip archive but cannot be "
                           f"opened: {e}")
    with archive:
        files = [info for info in archive.infolist() if not info.is_dir()]
        reason = None
        unopened = _closed(archive)
        outer = re.split(r"[\\/]", name)[-1]
        if member is None:
            images = package_images(archive)
            if images:
                return {"name": outer, "data": data, "archive": outer,
                        "member": None, "kind": "zip update package",
                        "members": len(files), "package": True,
                        "images": [i.filename for i in images],
                        "recognised": f"update package of {len(images)} images",
                        "unopened": unopened}
            packages = _nested_packages(archive, limit)
            if len(packages) == 1:
                info, blob = packages[0]
                with open_zip(blob) as inner:
                    images = package_images(inner)
                    names = [i.filename for i in images]
                    unopened = [u for u in unopened
                                if not u.startswith(info.filename + " (")]
                    unopened += [f"{info.filename}: {u}" for u in _closed(inner)]
                    beside = _beside(archive, inner, names, limit, recognise)
                return {"name": re.split(r"[\\/]", info.filename)[-1],
                        "data": blob, "archive": outer,
                        "member": info.filename, "kind": found_kind,
                        "members": len(files), "package": True,
                        "images": names, "beside": beside,
                        "recognised": f"update package of {len(images)} images",
                        "unopened": unopened}
            if packages:
                raise ArchiveChoice(name, [
                    {"name": i.filename, "size": i.file_size,
                     "reason": "update package"} for i, _b in packages], True)
            found, other = _classify(archive, limit, recognise)
            if len(found) == 1:
                member, reason = found[0]["name"], found[0]["reason"]
            elif not found and len(other) == 1:
                member = other[0]["name"]
            else:
                raise ArchiveChoice(name, found or other, bool(found))
        try:
            info = archive.getinfo(member)
        except KeyError:
            raise ArchiveError(f"{name} has no member named '{member}'")
        if info.is_dir():
            raise ArchiveError(f"'{member}' in {name} is a directory")
        if info.flag_bits & 1:
            raise ArchiveError(f"'{member}' in {name} is password-protected")
        try:
            blob = _read(archive, info, limit)
        except (zipfile.BadZipFile, zlib.error, OSError, RuntimeError, EOFError,
                NotImplementedError) as e:
            raise ArchiveError(f"'{member}' in {name} cannot be extracted: {e}")
        if not blob:
            raise ArchiveError(f"'{member}' in {name} is empty")
    # Never trust a path from inside an archive: only its last component.
    base = re.split(r"[\\/]", member)[-1]
    inner = open_zip(blob) if kind(blob) == "zip" else None
    images = []
    if inner is not None:                       # asked for by name
        with inner:
            images = [i.filename for i in package_images(inner)]
    return {"name": base if base not in ("", ".", "..") else "firmware.bin",
            "data": blob, "archive": re.split(r"[\\/]", name)[-1],
            "member": member, "kind": found_kind, "members": len(files),
            "recognised": reason if not images
            else f"update package of {len(images)} images",
            "package": bool(images), "images": images,
            "unopened": [u for u in unopened
                         if not u.startswith(member + " (")]}
