"""Search a file for executables stored inside it, while it is being read for hashing.

Model weights are numbers. A Windows or Linux program sitting among them is not a model: it is
cargo, waiting for something else (a command printed by a poisoned chat template, for one) to
cut it out and run it.

The sweep rides the same pass that computes the SHA-256, so it costs no second read. It looks
for two markers: the line of text every ordinary Windows program carries near its start, and the
four bytes a Linux program starts with. The Linux marker is then confirmed against the header
fields a real program must have, because four matching bytes turn up by chance in tens of
gigabytes of weights.

Limits, stated plainly: this finds programs stored as they are. A program that was compressed or
encrypted first has no marker to find, and no file scanner can tell it from weights. A Windows
program built without the standard text line is also missed. Each marker adds about a quarter to
the time hashing takes, which is why there are two and not ten.
"""

import struct
from pathlib import Path

_DOS_STUB = b"This program cannot be run in DOS mode"
_ELF = b"\x7fELF"
_NEEDLES = (_DOS_STUB, _ELF)
_KEEP = max(len(n) for n in _NEEDLES) - 1

# Enough candidates to cover any honest file many times over; bounds memory on a hostile one.
_MAX_CANDIDATES = 20_000

_ELF_TYPES = {1, 2, 3, 4}  # relocatable, executable, shared object, core


class EmbeddedProgramSweep:
    """Feed it a file's bytes in order; ask it afterward what programs it saw."""

    def __init__(self) -> None:
        self._tail = b""
        self._offset = 0  # file offset of the next byte to be fed
        self._candidates: list[tuple[int, bytes]] = []
        self.truncated = False

    def _add(self, offset: int, needle: bytes) -> None:
        if len(self._candidates) >= _MAX_CANDIDATES:
            self.truncated = True
        else:
            self._candidates.append((offset, needle))

    def feed(self, chunk: bytes) -> None:
        """Take the next bytes of the file."""
        if not chunk:
            return
        tail = self._tail
        # markers that begin in the previous chunk and end in this one
        edge = tail + chunk[:_KEEP]
        for needle in _NEEDLES:
            at = chunk.find(needle)
            while at >= 0:
                self._add(self._offset + at, needle)
                at = chunk.find(needle, at + 1)
            if tail:
                at = edge.find(needle)
                while at >= 0:
                    if at < len(tail) < at + len(needle):
                        self._add(self._offset - len(tail) + at, needle)
                    at = edge.find(needle, at + 1)
        self._tail = chunk[-_KEEP:] if len(chunk) >= _KEEP else (tail + chunk)[-_KEEP:]
        self._offset += len(chunk)

    def confirmed(self, filepath: Path) -> list[tuple[int, str]]:
        """Check every candidate against the file and return (offset, what it is)."""
        hits: list[tuple[int, str]] = []
        if not self._candidates:
            return hits
        try:
            with open(filepath, "rb") as f:
                for offset, needle in sorted(self._candidates):
                    kind: str | None
                    if needle == _DOS_STUB:
                        kind = "Windows executable (DOS stub text)"
                    else:
                        f.seek(offset)
                        kind = _confirm_elf(f.read(24))
                    if kind is not None:
                        hits.append((offset, kind))
        except OSError:
            return hits
        return hits


def _confirm_elf(header: bytes) -> str | None:
    """True ELF headers carry a valid class, byte order, version and file type."""
    if len(header) < 24 or header[:4] != _ELF:
        return None
    if header[4] not in (1, 2) or header[5] not in (1, 2) or header[6] != 1:
        return None
    order = "<" if header[5] == 1 else ">"
    file_type = struct.unpack_from(order + "H", header, 16)[0]
    version = struct.unpack_from(order + "I", header, 20)[0]
    if file_type in _ELF_TYPES and version == 1:
        return "Linux executable (ELF header)"
    return None
