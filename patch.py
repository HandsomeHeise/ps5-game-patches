#!/usr/bin/env python3
"""Apply game patches to a PS5 program file (eboot.bin as fSELF or decrypted ELF).

  python patch.py list               show all patches in this repo
  python patch.py check eboot.bin    recognise the game version, show which patches the file has
  python patch.py apply eboot.bin    write a patched copy to output/<title id>/

The input file is only read, never changed.
"""
import argparse
import hashlib
import struct
import sys
import tomllib
from collections import namedtuple
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PT_LOAD = 1

Game = namedtuple("Game", "game title_id version file code_sha256 tested patches")
Patch = namedtuple("Patch", "id name info changes")
Change = namedtuple("Change", "address old new")
Segment = namedtuple("Segment", "address offset size")


class PatchError(Exception):
    """A problem the user has to know about, shown without a traceback."""


# ---------------------------------------------------------------- patch files

def load_games(folder):
    games = []
    for path in sorted(folder.glob("*/*.toml")):
        try:
            games.append(parse_game(tomllib.loads(path.read_text("utf-8"))))
        except KeyError as e:
            raise PatchError(f"{path}: {e} is missing") from e
        except (TypeError, ValueError) as e:
            raise PatchError(f"{path}: {e}") from e
    return games


def parse_game(raw):
    patches = []
    for p in raw["patch"]:
        changes = [Change(c["address"], bytes.fromhex(c["old"]), bytes.fromhex(c["new"])) for c in p["change"]]
        for c in changes:
            if len(c.old) != len(c.new) or c.old == c.new:
                raise ValueError(f"{p['id']}, 0x{c.address:X}: old and new need the same length and different bytes")
        patches.append(Patch(p["id"], p["name"], p["info"], changes))
    if len({p.id for p in patches}) != len(patches):
        raise ValueError("two patches have the same id")
    spots = sorted(c for p in patches for c in p.changes)
    for a, b in zip(spots, spots[1:]):
        if a.address + len(a.old) > b.address:
            raise ValueError(f"the changes at 0x{a.address:X} and 0x{b.address:X} overlap")
    if len(bytes.fromhex(raw["code_sha256"])) != 32:
        raise ValueError("code_sha256 needs 64 hex digits")
    return Game(raw["game"], raw["title_id"], raw["version"], raw["file"], raw["code_sha256"].lower(),
                raw["tested"], patches)


def all_changes(game):
    return [c for p in game.patches for c in p.changes]


# -------------------------------------------------------------- program files

class Program:
    """A PS5 program file. Addresses are virtual addresses from the program headers, the same in both formats."""

    def __init__(self, data):
        self.data = data
        self.digest_at = None
        try:
            self._parse()
        except struct.error as e:
            raise PatchError("the file is incomplete") from e

    def _parse(self):
        data = self.data
        if data[:4] == b"\x7fELF":
            self.format, elf = "plain ELF", 0
        elif data[:4] == b"\x54\x14\xf5\xee":
            self.format = "fSELF"
            count, = struct.unpack_from("<H", data, 24)
            elf = 32 + 32 * count
        else:
            raise PatchError("this is not a PS5 program file (fSELF or decrypted ELF)")

        phoff, = struct.unpack_from("<Q", data, elf + 32)
        phnum, = struct.unpack_from("<H", data, elf + 56)
        headers = [struct.unpack_from("<IIQQQQQQ", data, elf + phoff + 56 * i) for i in range(phnum)]
        if elf:
            where = self._fself_segments(count)
            self.digest_at = (elf + phoff + 56 * phnum + 15 & ~15) + 32
        else:
            where = {i: (h[2], h[5]) for i, h in enumerate(headers)}

        self.segments, self.code = [], None
        for i, (kind, flags, _, address, _, size, _, _) in enumerate(headers):
            if kind != PT_LOAD or not size:
                continue
            if i not in where or where[i][1] != size or where[i][0] + size > len(data):
                raise PatchError("the file is incomplete")
            self.segments.append(Segment(address, where[i][0], size))
            if flags & 1 and not self.code:
                self.code = self.segments[-1]
        if not self.code:
            raise PatchError("the file has no code segment")

    def _fself_segments(self, count):
        """Program header number -> (offset, size) in the fSELF."""
        entries = [struct.unpack_from("<QQQQ", self.data, 32 + 32 * i) for i in range(count)]
        if any(flags & 0b1010 for flags, *_ in entries):  # encrypted or compressed
            raise PatchError("this file is still encrypted, you need a decrypted dump of the game")
        where = {}
        for flags, offset, size, _ in entries:
            if flags >> 11 & 1:
                where[flags >> 20 & 0xFFF] = offset, size
            elif any(self.data[offset:offset + size]):  # fake-signed files leave these tables empty
                raise PatchError("this file has block checksums, which this tool can't renew")
        return where

    def offset(self, change):
        """Position of a change in the file, None if the file doesn't have that address."""
        for s in self.segments:
            if s.address <= change.address and change.address + len(change.old) <= s.address + s.size:
                return s.offset + change.address - s.address
        return None

    def state(self, change):
        at = self.offset(change)
        now = b"" if at is None else self.data[at:at + len(change.old)]
        return {change.old: "old", change.new: "new"}.get(now, "other")

    def code_sha256(self, undo=()):
        """SHA-256 of the code segment, with the given changes taken back."""
        code = bytearray(self.data[self.code.offset:self.code.offset + self.code.size])
        for c in undo:
            at = c.address - self.code.address
            if 0 <= at < len(code):
                code[at:at + len(c.old)] = c.old
        return hashlib.sha256(code).hexdigest()


def identify(program, games):
    """The game version this file belongs to, also when it is already patched. None if unknown."""
    untouched = program.code_sha256()
    for game in games:
        done = [c for c in all_changes(game) if program.state(c) == "new"]
        if (program.code_sha256(done) if done else untouched) == game.code_sha256:
            return game
    return None


def build(program, patches):
    """The patched file as a bytearray."""
    data = bytearray(program.data)
    for p in patches:
        for c in p.changes:
            if program.state(c) == "other":
                raise PatchError(f"{p.id}: unexpected bytes at 0x{c.address:X}, nothing was written")
            at = program.offset(c)
            data[at:at + len(c.new)] = c.new
    return data


def renew_digest(program, game, data, elf_path):
    """An fSELF header holds the SHA-256 of the complete ELF. Renewing it needs that ELF, True if it worked."""
    if not elf_path.is_file():
        return False
    elf = Program(elf_path.read_bytes())
    changes = all_changes(game)
    if any("other" in (elf.state(c), program.state(c)) for c in changes):
        return False

    def digest(source):
        copy = bytearray(elf.data)
        for c in changes:
            a, b, n = elf.offset(c), program.offset(c), len(c.old)
            copy[a:a + n] = source[b:b + n]
        return hashlib.sha256(copy).digest()

    at = program.digest_at
    if digest(program.data) != program.data[at:at + 32]:
        return False
    data[at:at + 32] = digest(data)
    return True


# --------------------------------------------------------------- command line

def title(game):
    return f"{game.game} {game.version}, {game.title_id}"


def cmd_list(games):
    for game in games:
        print(f"{title(game)}\n  tested: {game.tested}")
        for p in game.patches:
            print(f"  {p.id}: {p.name}\n      {p.info}")


def cmd_check(games, file):
    program = Program(file.read_bytes())
    game = identify(program, games)
    if not game:
        print(f"{file.name} ({program.format}): no patches for this version\n  code_sha256 = \"{program.code_sha256()}\"")
        return
    print(f"{file.name} ({program.format}): {title(game)}")
    for p in game.patches:
        states = {program.state(c) for c in p.changes}
        mark = "?" if "other" in states else "~" if len(states) > 1 else "x" if states == {"new"} else " "
        print(f"  [{mark}] {p.id}: {p.name}")


def cmd_apply(games, file, output, only, root):
    program = Program(file.read_bytes())
    game = identify(program, games)
    if not game:
        raise PatchError(f"no patches for this version of {file.name}, see \"python patch.py list\"")
    unknown = set(only or ()) - {p.id for p in game.patches}
    if unknown:
        raise PatchError(f"unknown patch: {', '.join(sorted(unknown))}")
    patches = [p for p in game.patches if not only or p.id in only]
    data = build(program, patches)
    if data == program.data:
        raise PatchError("the file already has these patches, nothing was written")

    notes = []
    if program.format == "fSELF":
        elf_path = file.parent / "decrypted" / file.name
        if not renew_digest(program, game, data, elf_path):
            notes.append(f"the SHA-256 in the fSELF header is the old one, renewing it needs the matching ELF at {elf_path}")
    else:
        notes.append("plain ELF in, plain ELF out. If the game folder has an fSELF, patch that file instead")

    output = output or root / "output" / game.title_id / game.file
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(output, "xb") as f:
            f.write(data)
    except FileExistsError as e:
        raise PatchError(f"{output} already exists, delete it or choose another name with -o") from e
    print(f"{title(game)}\n  tested: {game.tested}")
    for p in patches:
        print(f"  [x] {p.id}: {p.name}")
    for note in notes:
        print(f"  note: {note}")
    print(f"written: {output}")


def main(argv=None, root=ROOT):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="show all patches in this repo")
    check = sub.add_parser("check", help="recognise the game version, show which patches the file has")
    check.add_argument("file", type=Path)
    apply = sub.add_parser("apply", help="write a patched copy")
    apply.add_argument("file", type=Path)
    apply.add_argument("-o", "--output", type=Path, help="default: output/<title id>/<file name>")
    apply.add_argument("--only", action="append", metavar="ID", help="use only this patch, can be repeated")
    args = ap.parse_args(argv)
    try:
        games = load_games(root / "patches")
        if args.command == "list":
            cmd_list(games)
        elif args.command == "check":
            cmd_check(games, args.file)
        else:
            cmd_apply(games, args.file, args.output, args.only, root)
    except (PatchError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
