"""Tests for the parts of the release script that need no build."""

import io
from pathlib import Path
import tarfile
import tempfile
import unittest

from scripts import build_release as release


def package(name, kind="lib", source="registry", **more):
    return {"id": name, "name": name, "version": "1.0.0", "source": source, "license": "MIT",
            "targets": [{"kind": [kind]}], **more}


def node(name, **dependencies):
    """A crate with its dependencies, each with the kind cargo gives it (None: a normal one)."""
    return {"id": name, "deps": [{"pkg": pkg, "dep_kinds": [{"kind": kind}]} for pkg, kind in dependencies.items()]}


class LinkedCratesTests(unittest.TestCase):
    def test_what_only_runs_while_compiling_is_not_linked(self):
        metadata = {
            "packages": [package("octo-cli", source=None), package("octo-core", source=None), package("used"),
                         package("below"), package("macro", kind="proc-macro"), package("of-macro"),
                         package("builder"), package("tester")],
            "resolve": {"nodes": [
                node("octo-cli", **{"octo-core": None, "tester": "dev", "builder": "build"}),
                node("octo-core", used=None, macro=None),
                node("used", below=None), node("below"), node("macro", **{"of-macro": None}),
                node("of-macro"), node("builder"), node("tester"),
            ]},
        }
        self.assertEqual([crate["name"] for crate in release.linked_crates(metadata)], ["below", "used"])


class LicenseTextTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, path, text):
        path = self.root / path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def crate(self, name):
        self.write(f"{name}/Cargo.toml", "")
        return package(name, manifest_path=str(self.root / name / "Cargo.toml"))

    def test_texts_below_the_top_folder_are_taken_too(self):
        crate = self.crate("allocator")
        self.write("allocator/LICENSE-MIT", "terms of the crate")
        self.write("allocator/c/COPYING", "terms of the bundled code")
        self.write("allocator/src/license.rs", "not a text of terms")
        texts = release.license_texts([crate], self.root / "extra")
        self.assertIn("allocator 1.0.0 (MIT)", texts)
        self.assertIn("---- LICENSE-MIT\n\nterms of the crate\n", texts)
        self.assertIn("---- c/COPYING\n\nterms of the bundled code\n", texts)
        self.assertNotIn("not a text of terms", texts)

    def test_a_crate_without_a_text_stops_the_release_unless_one_is_kept_for_its_version(self):
        crate = self.crate("grammar")
        with self.assertRaisesRegex(SystemExit, "grammar 1.0.0 ships no license file"):
            release.license_texts([crate], self.root / "extra")
        self.write("extra/grammar-0.9.0/LICENSE", "of an older version")
        with self.assertRaises(SystemExit):
            release.license_texts([crate], self.root / "extra")
        self.write("extra/grammar-1.0.0/LICENSE", "kept here")
        self.assertIn("kept here", release.license_texts([crate], self.root / "extra"))


class ArchiveTests(unittest.TestCase):
    def test_the_same_members_give_the_same_bytes_and_name_no_one(self):
        members = [("octoscanner", b"program", 0o755), ("LICENSE", b"terms", 0o644)]
        with tempfile.TemporaryDirectory() as folder:
            first, second = Path(folder, "first.tar.gz"), Path(folder, "second.tar.gz")
            release.pack(first, "octoscanner-1", members, 1_000_000)
            release.pack(second, "octoscanner-1", members, 1_000_000)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with tarfile.open(fileobj=io.BytesIO(first.read_bytes())) as archive:
                entries = archive.getmembers()
        self.assertEqual([entry.name for entry in entries],
                         ["octoscanner-1", "octoscanner-1/octoscanner", "octoscanner-1/LICENSE"])
        for entry in entries:
            self.assertEqual((entry.uid, entry.gid, entry.uname, entry.gname, entry.mtime),
                             (0, 0, "", "", 1_000_000))
        self.assertEqual([entry.mode for entry in entries], [0o755, 0o755, 0o644])


class GlibcTests(unittest.TestCase):
    def test_the_newest_version_counts_by_its_numbers(self):
        symbols = "(GLIBC_2.2.5) read\n(GLIBC_2.34) pthread_create\n(GLIBC_2.9) pipe2\n"
        self.assertEqual(release.newest_glibc(symbols), (2, 34))
        self.assertEqual(release.newest_glibc("no versions here"), (0,))


if __name__ == "__main__":
    unittest.main()
