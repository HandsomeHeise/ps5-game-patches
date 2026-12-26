# ps5-game-patches

Small patches for games on a jailbroken PS5. This repo has a patch tool and a description of each patch (address, old bytes, new bytes). It has no game files: you need your own dump of the game.

## Games

| Game | Version | Title ID | Patches | Tested |
|---|---|---|---|---|
| Satisfactory | 1.1.0 (CL-473716) | PPSA16634 | No "Network Disconnected" box, no re-login in the main menu | Only in a CPU emulator, not confirmed on a console yet |

A patch fits exactly one version of a game. The tool compares the code in your file and refuses every other version.

## Use a patch

You need Python 3.11 or newer, nothing else.

```
python patch.py check path/to/eboot.bin
python patch.py apply path/to/eboot.bin
```

`check` shows the game version and marks the patches the file already has with `[x]`. `apply` writes a patched copy to `output/<title id>/eboot.bin` and never changes your file. To use a single patch, add `--only <patch id>`.

1. Patch the `eboot.bin` from the game folder itself. That is usually an fSELF (a fake-signed file that starts with the bytes `54 14 F5 EE`). The copy keeps the format of the input, and a plain ELF may not work in its place.
2. Close the game on the console completely. Rest mode is not enough.
3. In the game folder on the console, rename the old `eboot.bin`, for example to `eboot_old.bin`. Then copy the patched one there.
4. If the game still behaves as before, copy its `eboot.bin` back to the PC and run `check` on it. The size doesn't help, because the patched file is exactly as big as the original.

An fSELF header also holds the SHA-256 of the complete ELF. The tool renews it if that ELF is at `decrypted/eboot.bin` next to your file. Otherwise the old value stays and the tool says so. Whether the console checks this value is not known.

## Add a game

1. Run `python patch.py check` on the unpatched file. For an unknown version it prints the `code_sha256`.
2. Copy `patches/satisfactory/1.1.0-CL-473716.toml` to `patches/<game>/<version>.toml` and fill it in:

   | Key | Meaning |
   |---|---|
   | `game`, `title_id`, `version` | Shown by `list` and `check` |
   | `file` | Name of the patched file, normally `eboot.bin` |
   | `code_sha256` | The value from step 1 |
   | `tested` | Where the patch was tried and what is still open |
   | `[[patch]]` | One block per patch: `id`, `name`, `info` |
   | `[[patch.change]]` | One block per changed spot: `address`, `old`, `new` |

3. Run `python patch.py list`. It checks all patch files and names the one with a mistake.
4. Add the game to the table above.

`address` is the virtual address in the ELF, not the position in the file. If your disassembler loads the program at another base address, subtract that first. `old` and `new` need the same length. Include a few unchanged bytes around the changed ones, so the spot is easier to find again after a game update.

After changing `patch.py`, run `python -m unittest discover tests`. The tests build their own small files and need no game.
