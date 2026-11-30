import gzip
import ast
import base64
import inspect
import io
import shutil
import subprocess
import tarfile
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from kryptlock import ArchivePasswordError, IntegrityError, encrypt_archive, extract_archive_file, list_archive_files
import kryptlock_gui


class PreviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.file = self.root / "hello.txt"
        self.file.write_text("hello")

    def test_native_page_icons_match_source_images(self):
        for data, filename in ((kryptlock_gui.LOCK_ICON, "krypt.png"), (kryptlock_gui.UNLOCK_ICON, "krypt2.png")):
            self.assertEqual(base64.b64decode(data), Path(filename).read_bytes())

    def test_help_layout_keeps_content_and_classifies_lists(self):
        body = "Title\n\n1. Section\n   • A long item\n     - Nested item\n\nDetected Ubuntu / Linux Backends\nReady: yes"
        lines = kryptlock_gui.help_lines(body)
        self.assertEqual(lines, [
            ("Title", "title"), ("", "body"), ("1. Section", "section"),
            ("• A long item", "bullet"), ("- Nested item", "nested"),
            ("", "body"), ("Detected Ubuntu / Linux Backends", "section"), ("Ready: yes", "body"),
        ])

    def test_gui_launch_accepts_files_folders_and_archive(self):
        folder = self.root / "folder with spaces"
        folder.mkdir()
        self.assertEqual(
            kryptlock_gui.parse_gui_launch(["--pack", "--", str(self.file), str(folder)]),
            ("pack", [self.file, folder]),
        )
        self.assertEqual(kryptlock_gui.parse_gui_launch(["--unpack", "--", str(self.file)]), ("unpack", [self.file]))
        self.assertEqual(kryptlock_gui.parse_gui_launch([str(self.file)]), ("unpack", [self.file]))
        self.assertEqual(kryptlock_gui.parse_gui_launch([]), ("open", []))

    def test_gui_launch_rejects_invalid_handoffs(self):
        for args in (["--pack"], ["--pack", str(self.root / "missing")], ["--unpack", str(self.root)], ["--unpack", str(self.file), str(self.file)]):
            with self.subTest(args=args), mock.patch("sys.stderr", new_callable=io.StringIO), self.assertRaises(SystemExit):
                kryptlock_gui.parse_gui_launch(args)

    def test_gtk_handoff_stages_files_and_folders_once(self):
        source = ast.parse(inspect.getsource(kryptlock_gui.main))
        stage = next(node for node in ast.walk(source) if isinstance(node, ast.FunctionDef) and node.name == "_stage_path")
        rows = mock.Mock()
        adw = mock.Mock()
        gtk = mock.Mock()
        namespace = {"Path": Path, "Adw": adw, "Gtk": gtk, "GLib": mock.Mock(), "start_folder_preview": mock.Mock()}
        exec(compile(ast.Module(body=[stage], type_ignores=[]), "<stage>", "exec"), namespace)
        window = mock.Mock(staged_files=[], list_box=rows, preview_jobs=[])
        namespace["_stage_path"](window, self.file)
        namespace["_stage_path"](window, self.root)
        namespace["_stage_path"](window, self.file)
        self.assertEqual(window.staged_files, [self.file, self.root])
        self.assertEqual(rows.append.call_count, 2)
        namespace["start_folder_preview"].assert_called_once()

    def test_folder_preview_lists_nested_files_and_reports_scan_errors(self):
        nested = self.root / "subfolder"
        nested.mkdir()
        (nested / "inner.txt").write_text("inner")
        (self.root / "empty").mkdir()
        (self.root / "link").symlink_to(nested, target_is_directory=True)
        scheduled = []
        events = []
        kryptlock_gui.start_folder_preview(self.root, scheduled.append, lambda kind, value: events.append((kind, value)))
        deadline = time.monotonic() + 5
        while scheduled and time.monotonic() < deadline:
            scheduled.pop(0)()
            time.sleep(0.001)
        self.assertIn(("file", Path("hello.txt")), events)
        self.assertIn(("folder", Path("subfolder")), events)
        self.assertIn(("file", Path("subfolder/inner.txt")), events)
        self.assertIn(("folder", Path("empty")), events)
        self.assertNotIn(("folder", Path("link")), events)
        self.assertEqual(events[-1], ("done", None))

        events.clear()
        with mock.patch.object(kryptlock_gui.os, "walk", side_effect=PermissionError("access denied")):
            kryptlock_gui.start_folder_preview(self.root, scheduled.append, lambda kind, value: events.append((kind, value)))
            deadline = time.monotonic() + 5
            while scheduled and time.monotonic() < deadline:
                scheduled.pop(0)()
                time.sleep(0.001)
        self.assertEqual(events, [("error", "access denied"), ("done", None)])

    def test_open_archives_and_single_compressed_file(self):
        archive = self.root / "open.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("folder/hello.txt", "hello")
            zf.writestr("folder/", "")
        self.assertEqual(list_archive_files(archive), ["folder/hello.txt"])
        extract_archive_file(archive, "folder/hello.txt", self.root / "selected.txt")
        self.assertEqual((self.root / "selected.txt").read_text(), "hello")
        archive = self.root / "open.tar.gz"
        with tarfile.open(archive, "w:gz") as tf:
            data = b"hello"
            entry = tarfile.TarInfo("folder/hello.txt")
            entry.size = len(data)
            tf.addfile(entry, io.BytesIO(data))
        self.assertEqual(list_archive_files(archive), ["folder/hello.txt"])
        extract_archive_file(archive, "folder/hello.txt", self.root / "selected.txt")
        self.assertEqual((self.root / "selected.txt").read_text(), "hello")
        archive = self.root / "hello.txt.gz"
        archive.write_bytes(gzip.compress(b"hello"))
        self.assertEqual(list_archive_files(archive), ["hello.txt"])
        extract_archive_file(archive, "hello.txt", self.root / "selected.txt")
        self.assertEqual((self.root / "selected.txt").read_text(), "hello")
        self.assertFalse((self.root / "folder").exists())

    def test_klock_password_and_integrity(self):
        archive = self.root / "vault.klock"
        encrypt_archive([self.file], archive, "secret", iterations=1000)
        for password in (None, "wrong"):
            with self.assertRaises(ArchivePasswordError):
                list_archive_files(archive, password)
        self.assertEqual(list_archive_files(archive, "secret"), ["hello.txt"])
        extract_archive_file(archive, "hello.txt", self.root / "selected.txt", "secret")
        self.assertEqual((self.root / "selected.txt").read_text(), "hello")

    @unittest.skipUnless(shutil.which("zip"), "zip is unavailable")
    def test_encrypted_zip(self):
        archive = self.root / "locked.zip"
        subprocess.run(["zip", "-q", "-P", "secret", str(archive), self.file.name], cwd=self.root, check=True)
        for password in (None, "wrong"):
            with self.assertRaises(ArchivePasswordError):
                list_archive_files(archive, password)
        self.assertEqual(list_archive_files(archive, "secret"), ["hello.txt"])
        extract_archive_file(archive, "hello.txt", self.root / "selected.txt", "secret")
        self.assertEqual((self.root / "selected.txt").read_text(), "hello")

    @unittest.skipUnless(shutil.which("7z"), "7z is unavailable")
    def test_7z_with_and_without_encrypted_headers(self):
        for encrypt_headers in ("off", "on"):
            archive = self.root / f"{encrypt_headers}.7z"
            subprocess.run(
                ["7z", "a", "-psecret", f"-mhe={encrypt_headers}", str(archive), self.file.name],
                cwd=self.root, stdout=subprocess.DEVNULL, check=True,
            )
            for password in (None, "wrong"):
                with self.assertRaises(ArchivePasswordError):
                    list_archive_files(archive, password)
            self.assertEqual(list_archive_files(archive, "secret"), ["hello.txt"])
            extract_archive_file(archive, "hello.txt", self.root / "selected.txt", "secret")
            self.assertEqual((self.root / "selected.txt").read_text(), "hello")

    @unittest.skipUnless(shutil.which("7z"), "7z is unavailable")
    def test_aes_zip_and_literal_7z_member_name(self):
        aes_zip = self.root / "aes.zip"
        subprocess.run(
            ["7z", "a", "-tzip", "-mem=AES256", "-psecret", str(aes_zip), self.file.name],
            cwd=self.root, stdout=subprocess.DEVNULL, check=True,
        )
        extract_archive_file(aes_zip, "hello.txt", self.root / "selected.txt", "secret")
        self.assertEqual((self.root / "selected.txt").read_text(), "hello")
        (self.root / "literal*.txt").write_text("literal")
        (self.root / "literal-other.txt").write_text("other")
        archive = self.root / "literal.7z"
        subprocess.run(
            ["7z", "a", "-spd", str(archive), "literal*.txt", "literal-other.txt"],
            cwd=self.root, stdout=subprocess.DEVNULL, check=True,
        )
        extract_archive_file(archive, "literal*.txt", self.root / "selected.txt")
        self.assertEqual((self.root / "selected.txt").read_text(), "literal")

    @unittest.skipUnless(shutil.which("rar") and shutil.which("unrar"), "RAR tools are unavailable")
    def test_rar_with_and_without_encrypted_headers(self):
        open_archive = self.root / "open.rar"
        subprocess.run(
            ["rar", "a", "-idq", str(open_archive), self.file.name],
            cwd=self.root, stdout=subprocess.DEVNULL, check=True,
        )
        self.assertEqual(list_archive_files(open_archive), ["hello.txt"])
        for flag in ("-psecret", "-hpsecret"):
            archive = self.root / f"{flag[1:]}.rar"
            subprocess.run(
                ["rar", "a", "-idq", flag, str(archive), self.file.name],
                cwd=self.root, stdout=subprocess.DEVNULL, check=True,
            )
            for password in (None, "wrong"):
                with self.assertRaises(ArchivePasswordError):
                    list_archive_files(archive, password)
            self.assertEqual(list_archive_files(archive, "secret"), ["hello.txt"])
            extract_archive_file(archive, "hello.txt", self.root / "selected.txt", "secret")
            self.assertEqual((self.root / "selected.txt").read_text(), "hello")

    def test_open_only_selected_member_and_checksum(self):
        archive = self.root / "members.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("../report.txt", "selected")
            zf.writestr("other.txt", "other")
        with mock.patch("kryptlock_gui.tempfile.mkdtemp", return_value=str(self.root / "private")), \
             mock.patch("kryptlock_gui.shutil.which", return_value="/usr/bin/xdg-open"), \
             mock.patch("kryptlock_gui.subprocess.Popen") as run:
            (self.root / "private").mkdir(mode=0o700)
            path, _ = kryptlock_gui.open_archive_file(archive, "../report.txt", "", None)
            self.assertEqual(path, self.root / "private" / "report.txt")
            self.assertEqual(path.read_text(), "selected")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(run.call_args.args[0], ["/usr/bin/xdg-open", str(path)])
            self.assertFalse((self.root / "private" / "other.txt").exists())
        with self.assertRaises(IntegrityError):
            extract_archive_file(archive, "../report.txt", self.root / "bad.txt", expected_checksum="0" * 64)
        with self.assertRaises(ValueError):
            extract_archive_file(archive, "missing.txt", self.root / "bad.txt")

    @unittest.skipUnless(shutil.which("rar") and shutil.which("unrar"), "RAR tools are unavailable")
    def test_rar_selects_only_exact_path(self):
        for folder, text in (("one", "first"), ("two", "second")):
            (self.root / folder).mkdir()
            (self.root / folder / "same.txt").write_text(text)
        archive = self.root / "paths.rar"
        subprocess.run(
            ["rar", "a", "-idq", str(archive), "one/same.txt", "two/same.txt"],
            cwd=self.root, stdout=subprocess.DEVNULL, check=True,
        )
        extract_archive_file(archive, "one/same.txt", self.root / "selected.txt")
        self.assertEqual((self.root / "selected.txt").read_text(), "first")

    def test_open_failure_cleans_temporary_copy(self):
        archive = self.root / "members.zip"
        with zipfile.ZipFile(archive, "w") as zf:
            zf.writestr("hello.txt", "hello")
        folder = self.root / "private"
        folder.mkdir(mode=0o700)
        with mock.patch("kryptlock_gui.tempfile.mkdtemp", return_value=str(folder)), \
             mock.patch("kryptlock_gui.shutil.which", return_value="/usr/bin/xdg-open"), \
             mock.patch("kryptlock_gui.subprocess.Popen", side_effect=OSError("no app")):
            with self.assertRaisesRegex(OSError, "no app"):
                kryptlock_gui.open_archive_file(archive, "hello.txt", "", None)
        self.assertFalse(folder.exists())

    def test_application_launch_failure_is_reported(self):
        process = mock.Mock(returncode=1)
        process.communicate.return_value = (None, "no app")
        with self.assertRaisesRegex(RuntimeError, "no app"):
            kryptlock_gui.wait_for_open(process)

    def test_invalid_archive_reports_error(self):
        archive = self.root / "bad.zip"
        archive.write_bytes(b"not an archive")
        with self.assertRaises(zipfile.BadZipFile):
            list_archive_files(archive)


if __name__ == "__main__":
    unittest.main()
