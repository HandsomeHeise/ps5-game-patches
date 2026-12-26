"""Tests with small made-up program files, no game data needed.

  python -m unittest discover tests
"""
import contextlib
import hashlib
import io
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import patch  # noqa: E402

CODE = bytes(range(256)) * 4  # at address 0
DATA = b"hello world!" * 8  # at address 0x8000
SEGMENTS = [(1, 0x200, 0, CODE), (6, 0x700, 0x8000, DATA)]  # flags, offset in the ELF, address, content

TOML = """
game = "Test"
title_id = "PPSA00000"
version = "1.0"
file = "eboot.bin"
code_sha256 = "{sha}"
tested = "no"
[[patch]]
id = "first"
name = "n"
info = "i"
[[patch.change]]
address = 0x10
old = "10 11"
new = "90 90"
[[patch.change]]
address = 0x8000
old = "68"
new = "48"
[[patch]]
id = "second"
name = "n"
info = "i"
[[patch.change]]
address = {second}
old = "20 21 22"
new = "{new}"
"""


def make_elf():
    out = bytearray(0x900)
    struct.pack_into("<4s12xHHIQQQIHHHHHH", out, 0, b"\x7fELF", 2, 62, 1, 0, 64, 0, 0, 64, 56, len(SEGMENTS), 0, 0, 0)
    for i, (flags, offset, address, content) in enumerate(SEGMENTS):
        struct.pack_into("<IIQQQQQQ", out, 64 + 56 * i, 1, flags, offset, address, 0, len(content), len(content), 0x4000)
        out[offset:offset + len(content)] = content
    out[-16:] = b"only in the ELF!"  # the fSELF doesn't have this part
    return bytes(out)


def make_fself(elf, extra_flags=0, table=bytes(32)):
    count = 2 * len(SEGMENTS)
    start = 32 + 32 * count
    head = elf[:64 + 56 * len(SEGMENTS)]
    info = start + len(head) + 15 & ~15
    out = bytearray(info + 64)
    struct.pack_into("<4sBBBBIHHQHH", out, 0, b"\x54\x14\xf5\xee", 0, 1, 1, 18, 0x101, 0, 0, 0, count, 0x22)
    out[start:start + len(head)] = head
    out[info + 32:info + 64] = hashlib.sha256(elf).digest()
    for i, (_, _, _, content) in enumerate(SEGMENTS):
        for j, (flags, blob) in enumerate(((2 * i + 1 << 20 | 0x10004, table), (i << 20 | 0x2804 | extra_flags, content))):
            struct.pack_into("<QQQQ", out, 32 + 32 * (2 * i + j), flags, len(out), len(blob), len(blob))
            out += blob
    return bytes(out)


class PatchTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.game = self.root / "game"
        self.file = self.game / "eboot.bin"
        self.out = self.root / "output" / "PPSA00000" / "eboot.bin"
        (self.game / "decrypted").mkdir(parents=True)
        (self.root / "patches" / "test").mkdir(parents=True)
        self.elf = make_elf()
        self.fself = make_fself(self.elf)
        self.define()

    def define(self, second="0x20", new="90 90 90", sha=hashlib.sha256(CODE).hexdigest()):
        (self.root / "patches" / "test" / "1.0.toml").write_text(TOML.format(sha=sha, second=second, new=new), "utf-8")

    def run_tool(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = patch.main([str(a) for a in args], self.root)
        return code, out.getvalue() + err.getvalue()

    def changed(self, before, after):
        self.assertEqual(len(before), len(after))
        return {i: after[i] for i in range(len(before)) if before[i] != after[i]}

    def expected(self, source, first=True, second=True):
        """Offsets are looked up by content, independent of the tool."""
        code, data = source.index(CODE), source.index(DATA)
        want = {code + 0x10: 0x90, code + 0x11: 0x90, data: 0x48} if first else {}
        return want | ({code + 0x20 + i: 0x90 for i in range(3)} if second else {})

    def patched_elf(self):
        elf = bytearray(self.elf)
        for at, value in self.expected(self.elf).items():
            elf[at] = value
        return bytes(elf)

    def test_fself_without_elf_changes_only_the_patch_bytes(self):
        self.file.write_bytes(self.fself)
        code, text = self.run_tool("apply", self.file)
        self.assertEqual(code, 0, text)
        self.assertIn("note: the SHA-256 in the fSELF header", text)
        self.assertEqual(self.changed(self.fself, self.out.read_bytes()), self.expected(self.fself))
        self.assertEqual(self.file.read_bytes(), self.fself)

    def test_fself_with_elf_renews_the_header_digest(self):
        self.file.write_bytes(self.fself)
        (self.game / "decrypted" / "eboot.bin").write_bytes(self.elf)
        code, text = self.run_tool("apply", self.file)
        self.assertEqual(code, 0, text)
        self.assertNotIn("note:", text)
        self.assertEqual(self.out.read_bytes(), self.with_digest(self.fself))

    def with_digest(self, fself):
        out = bytearray(fself)
        for at, value in self.expected(fself).items():
            out[at] = value
        at = fself.index(hashlib.sha256(self.elf).digest())
        out[at:at + 32] = hashlib.sha256(self.patched_elf()).digest()
        return bytes(out)

    def test_wrong_elf_is_not_used(self):
        self.file.write_bytes(self.fself)
        (self.game / "decrypted" / "eboot.bin").write_bytes(self.elf[:-1] + b"?")
        code, text = self.run_tool("apply", self.file)
        self.assertEqual(code, 0, text)
        self.assertEqual(self.changed(self.fself, self.out.read_bytes()), self.expected(self.fself))

    def test_plain_elf(self):
        self.file.write_bytes(self.elf)
        code, text = self.run_tool("apply", self.file)
        self.assertEqual(code, 0, text)
        self.assertIn("plain ELF in, plain ELF out", text)
        self.assertEqual(self.out.read_bytes(), self.patched_elf())

    def test_one_patch_then_the_rest(self):
        self.file.write_bytes(self.fself)
        (self.game / "decrypted" / "eboot.bin").write_bytes(self.elf)
        half = self.game / "half.bin"
        self.assertEqual(self.run_tool("apply", self.file, "--only", "second", "-o", half)[0], 0)
        _, text = self.run_tool("check", half)
        self.assertIn("[ ] first", text)
        self.assertIn("[x] second", text)
        self.file.write_bytes(half.read_bytes())
        self.assertEqual(self.run_tool("apply", self.file)[0], 0)
        self.assertEqual(self.out.read_bytes(), self.with_digest(self.fself))
        self.assertIn("already has these patches", self.run_tool("apply", self.out, "-o", self.game / "again.bin")[1])

    def test_partly_applied_patch_is_shown(self):
        half = bytearray(self.fself)
        half[self.fself.index(DATA)] = 0x48
        self.file.write_bytes(half)
        self.assertIn("[~] first", self.run_tool("check", self.file)[1])

    def test_other_version_is_refused_and_its_hash_shown(self):
        other = self.fself.replace(CODE, CODE[:-1] + b"\0")
        self.file.write_bytes(other)
        code, text = self.run_tool("apply", self.file)
        self.assertEqual(code, 1)
        self.assertIn("no patches for this version", text)
        self.assertFalse(self.out.exists())
        self.assertIn(hashlib.sha256(CODE[:-1] + b"\0").hexdigest(), self.run_tool("check", self.file)[1])

    def test_unexpected_bytes_outside_the_code_are_refused(self):
        self.file.write_bytes(self.fself.replace(DATA, b"X" + DATA[1:]))
        self.assertIn("[?] first", self.run_tool("check", self.file)[1])
        code, text = self.run_tool("apply", self.file)
        self.assertEqual(code, 1)
        self.assertIn("unexpected bytes at 0x8000", text)
        self.assertFalse(self.out.exists())

    def test_existing_output_is_kept(self):
        self.file.write_bytes(self.fself)
        self.out.parent.mkdir(parents=True)
        self.out.write_bytes(b"keep me")
        self.assertEqual(self.run_tool("apply", self.file)[0], 1)
        self.assertEqual(self.out.read_bytes(), b"keep me")
        self.assertEqual(self.run_tool("apply", self.file, "-o", self.file)[0], 1)
        self.assertEqual(self.file.read_bytes(), self.fself)

    def test_unusable_files_are_refused(self):
        for name, data, message in (
                ("encrypted", make_fself(self.elf, extra_flags=2), "still encrypted"),
                ("checksums", make_fself(self.elf, table=b"\1" * 32), "block checksums"),
                ("cut off", self.fself[:-1], "incomplete"),
                ("very short", self.elf[:40], "incomplete"),
                ("something else", b"PK\3\4" + bytes(100), "not a PS5 program file"),
                ("empty", b"", "not a PS5 program file")):
            with self.subTest(name):
                self.file.write_bytes(data)
                code, text = self.run_tool("apply", self.file)
                self.assertEqual(code, 1)
                self.assertIn(message, text)
                self.assertFalse(self.out.exists())

    def test_unknown_patch_id_and_missing_file(self):
        self.file.write_bytes(self.fself)
        self.assertIn("unknown patch: nope", self.run_tool("apply", self.file, "--only", "nope")[1])
        self.assertEqual(self.run_tool("check", self.game / "missing.bin")[0], 1)

    def test_bad_patch_files_are_reported(self):
        for change, message in (
                (dict(new="90 90"), "same length"),
                (dict(new="20 21 22"), "different bytes"),
                (dict(second="0x11"), "overlap"),
                (dict(sha="1234"), "64 hex digits"),
                (dict(new="zz"), "non-hexadecimal"),
                (dict(second='"0x20"'), "1.0.toml")):
            with self.subTest(change):
                self.define(**change)
                code, text = self.run_tool("list")
                self.assertEqual(code, 1)
                self.assertIn(message, text)

    def test_missing_key_and_double_id(self):
        path = self.root / "patches" / "test" / "1.0.toml"
        good = path.read_text("utf-8")
        path.write_text(good.replace('tested = "no"', ""), "utf-8")
        self.assertIn("'tested' is missing", self.run_tool("list")[1])
        path.write_text(good.replace('id = "second"', 'id = "first"'), "utf-8")
        self.assertIn("same id", self.run_tool("list")[1])


class RepoTest(unittest.TestCase):
    def test_patch_files_of_this_repo_are_valid(self):
        games = patch.load_games(patch.ROOT / "patches")
        self.assertTrue(games)
        self.assertEqual(len({g.code_sha256 for g in games}), len(games))


if __name__ == "__main__":
    unittest.main()
