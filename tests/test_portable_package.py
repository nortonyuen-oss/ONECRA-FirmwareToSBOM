#!/usr/bin/env python3
"""
Tests for the launcher a customer double-clicks.

    python -m unittest discover -s tests -v
"""

import os
import re
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAUNCHER = os.path.join(ROOT, "scripts", "Start-fw2sbom.bat")


class LauncherTextTest(unittest.TestCase):
    def setUp(self):
        with open(LAUNCHER, "rb") as f:
            self.raw = f.read()
        self.lines = self.raw.decode("utf-8").splitlines()

    def test_line_endings_are_crlf(self):
        self.assertEqual(self.raw.count(b"\n"), self.raw.count(b"\r\n"))

    def test_only_message_lines_hold_non_ascii_text(self):
        """cmd.exe misreads a UTF-8 batch file and runs the tail of a line, so
        such text may only sit where cmd never executes it."""
        first = next(i for i, l in enumerate(self.lines) if l.startswith("::"))
        self.assertTrue("\n".join(self.lines[:first]).isascii())
        self.assertTrue(all(l.startswith("::") for l in self.lines[first:]))
        self.assertEqual([l for l in self.lines[:first] if l][-1], "exit /b")

    def test_every_message_shown_exists(self):
        shown = set(re.findall(r"call :say (\w+)", "\n".join(self.lines)))
        written = {l[2:].split("|")[0] for l in self.lines if l.startswith("::")}
        self.assertEqual(shown, written)


@unittest.skipUnless(os.name == "nt", "the launcher is a Windows batch file")
class LauncherRunTest(unittest.TestCase):
    def test_run_from_inside_the_zip_it_says_to_extract_first(self):
        # Explorer copies out only the file that was double-clicked.
        folder = tempfile.mkdtemp(prefix="fw2sbom (1) & ")
        self.addCleanup(shutil.rmtree, folder, ignore_errors=True)
        bat = shutil.copy(LAUNCHER, folder)
        done = subprocess.run(f'cmd.exe /d /c ""{bat}""', cwd=folder, timeout=60,
                              stdin=subprocess.DEVNULL, capture_output=True)
        self.assertIn("解壓縮全部", done.stdout.decode("utf-8", "replace"))
        self.assertEqual(done.stderr.strip(), b"")


if __name__ == "__main__":
    unittest.main()
