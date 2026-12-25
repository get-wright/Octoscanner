"""Tests for the helpers of the release acceptance script."""

from pathlib import Path
import tempfile
import unittest

from scripts import run_release_acceptance as release


class DjangoLineCountTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_a_folder_named_like_a_python_file_is_not_a_file(self):
        folder = self.root / "package.py"
        folder.mkdir()
        (folder / "a.py").write_text("x = 1\ny = 2\n")
        self.assertEqual(release.count_py_files_and_loc(self.root), (1, 2))

    def test_an_unreadable_file_stops_the_count_with_its_path(self):
        # A link to nothing cannot be opened, also not by root.
        (self.root / "gone.py").symlink_to(self.root / "no-such-file")
        with self.assertRaisesRegex(OSError, "gone.py"):
            release.count_py_files_and_loc(self.root)
