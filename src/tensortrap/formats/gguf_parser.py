"""Low-level GGUF format parser.

GGUF (GPT-Generated Unified Format) is used by llama.cpp.

Format structure:
- 4 bytes: magic number "GGUF" (0x46554747 little-endian)
- 4 bytes: version (u32)
- 8 bytes: tensor count (u64)
- 8 bytes: metadata kv count (u64)
- Metadata key-value pairs
- Tensor info table (name, dimensions, type, offset per tensor)
- Padding to the alignment
- Tensor data

The parser reads the header, the metadata and the tensor table. It never reads tensor data.

Two rules it keeps:
- Every length is checked against the bytes left in the file before it is read, so a lying
  length cannot make the parser allocate or read past the end.
- It never stops quietly. If an entry cannot be read, the header records how many entries were
  read and why it stopped, so a scanner can report that part of the file was not inspected.
"""

import os
import struct
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any, BinaryIO

# GGUF magic number: "GGUF" in ASCII
GGUF_MAGIC = 0x46554747

# GGUF versions this tool knows about. Version 1 used 32-bit lengths and is not read by
# current loaders; versions 2 and 3 share the layout parsed here.
SUPPORTED_VERSIONS = {1, 2, 3}
PARSEABLE_VERSIONS = {2, 3}

GGUF_DEFAULT_ALIGNMENT = 32

# Hard limits. They bound memory and time; hitting one is recorded, never ignored.
MAX_STRING_BYTES = 64 * 1024 * 1024
MAX_METADATA_BYTES_KEPT = 192 * 1024 * 1024
MAX_STORED_ARRAY_ENTRIES = 4_000_000
MAX_ARRAY_DEPTH = 4
MAX_TENSOR_DIMS = 8
MAX_METADATA_ENTRIES = 100_000
MAX_TENSOR_ENTRIES = 1_000_000


class GGUFValueType(IntEnum):
    """GGUF metadata value types."""

    UINT8 = 0
    INT8 = 1
    UINT16 = 2
    INT16 = 3
    UINT32 = 4
    INT32 = 5
    FLOAT32 = 6
    BOOL = 7
    STRING = 8
    ARRAY = 9
    UINT64 = 10
    INT64 = 11
    FLOAT64 = 12


_SCALAR_FORMATS: dict[int, str] = {
    GGUFValueType.UINT8: "B",
    GGUFValueType.INT8: "b",
    GGUFValueType.UINT16: "H",
    GGUFValueType.INT16: "h",
    GGUFValueType.UINT32: "I",
    GGUFValueType.INT32: "i",
    GGUFValueType.FLOAT32: "f",
    GGUFValueType.BOOL: "?",
    GGUFValueType.UINT64: "Q",
    GGUFValueType.INT64: "q",
    GGUFValueType.FLOAT64: "d",
}

# Tensor types: id -> (name, elements per block, bytes per block).
# Source: GGML_QUANT_SIZES in llama.cpp gguf-py/gguf/constants.py (build b13373, late 2026).
GGML_TYPE_SIZES: dict[int, tuple[str, int, int]] = {
    0: ("F32", 1, 4),
    1: ("F16", 1, 2),
    2: ("Q4_0", 32, 18),
    3: ("Q4_1", 32, 20),
    6: ("Q5_0", 32, 22),
    7: ("Q5_1", 32, 24),
    8: ("Q8_0", 32, 34),
    9: ("Q8_1", 32, 36),
    10: ("Q2_K", 256, 84),
    11: ("Q3_K", 256, 110),
    12: ("Q4_K", 256, 144),
    13: ("Q5_K", 256, 176),
    14: ("Q6_K", 256, 210),
    15: ("Q8_K", 256, 292),
    16: ("IQ2_XXS", 256, 66),
    17: ("IQ2_XS", 256, 74),
    18: ("IQ3_XXS", 256, 98),
    19: ("IQ1_S", 256, 50),
    20: ("IQ4_NL", 32, 18),
    21: ("IQ3_S", 256, 110),
    22: ("IQ2_S", 256, 82),
    23: ("IQ4_XS", 256, 136),
    24: ("I8", 1, 1),
    25: ("I16", 1, 2),
    26: ("I32", 1, 4),
    27: ("I64", 1, 8),
    28: ("F64", 1, 8),
    29: ("IQ1_M", 256, 56),
    30: ("BF16", 1, 2),
    34: ("TQ1_0", 256, 54),
    35: ("TQ2_0", 256, 66),
    39: ("MXFP4", 32, 17),
    40: ("NVFP4", 64, 36),
    41: ("Q1_0", 128, 18),
    42: ("Q2_0", 64, 18),
    43: ("F8_E4M3", 1, 1),
    143: ("PTQ1_0", 128, 28),
}


class GGUFParseError(Exception):
    """A header entry could not be read."""


class GGUFByteArray(list):  # type: ignore[type-arg]
    """An array of 8-bit integers. Behaves as the list of numbers it always was, and also keeps
    the raw bytes so a scanner can look at them as a block."""

    def __init__(self, values: Any, raw: bytes):
        super().__init__(values)
        self.raw = raw


@dataclass
class GGUFSkippedArray:
    """Stands in for an array too large to keep in memory. Its bytes were bounds-checked."""

    element_type: int
    count: int


@dataclass
class GGUFTensorInfo:
    """One entry of the tensor table."""

    name: str
    dims: list[int]
    type_id: int
    offset: int  # relative to the start of the data section

    @property
    def element_count(self) -> int:
        n = 1
        for d in self.dims:
            n *= d
        return n

    @property
    def type_name(self) -> str | None:
        known = GGML_TYPE_SIZES.get(self.type_id)
        return known[0] if known else None

    @property
    def byte_size(self) -> int | None:
        """Size of the tensor data in bytes, or None when the type is unknown."""
        known = GGML_TYPE_SIZES.get(self.type_id)
        if known is None:
            return None
        _name, block_elements, block_bytes = known
        return -(-self.element_count // block_elements) * block_bytes


@dataclass
class GGUFHeader:
    """Parsed GGUF file header."""

    magic: int
    version: int
    tensor_count: int
    metadata_kv_count: int
    metadata: dict[str, Any] = field(default_factory=dict)

    # How far the parser got. A scanner must compare these with the declared counts.
    file_size: int = 0
    metadata_parsed: int = 0
    metadata_error: str | None = None
    metadata_end: int | None = None
    # Every entry in file order, repeated keys included. `metadata` keeps only the last value
    # of a repeated key; a scanner must look at all of them.
    entries: list[tuple[str, Any]] = field(default_factory=list)
    duplicate_keys: list[str] = field(default_factory=list)
    skipped_arrays: list[str] = field(default_factory=list)
    tensors: list[GGUFTensorInfo] = field(default_factory=list)
    tensor_error: str | None = None
    tensor_table_end: int | None = None

    @property
    def metadata_complete(self) -> bool:
        return self.metadata_error is None and self.metadata_parsed == self.metadata_kv_count

    @property
    def tensor_table_complete(self) -> bool:
        return (
            self.metadata_complete
            and self.tensor_error is None
            and self.tensor_table_end is not None
            and len(self.tensors) == self.tensor_count
        )

    @property
    def alignment(self) -> int:
        value = self.metadata.get("general.alignment", GGUF_DEFAULT_ALIGNMENT)
        if isinstance(value, bool) or not isinstance(value, int):
            return GGUF_DEFAULT_ALIGNMENT
        if value <= 0 or value & (value - 1):
            return GGUF_DEFAULT_ALIGNMENT
        return int(value)

    @property
    def data_start(self) -> int | None:
        """File offset where tensor data begins, or None if the table was not fully read."""
        if self.tensor_table_end is None:
            return None
        a = self.alignment
        return (self.tensor_table_end + a - 1) // a * a


class _Reader:
    """Bounds-checked reads from an open file."""

    def __init__(self, f: BinaryIO, size: int):
        self.f = f
        self.size = size
        self.kept = 0  # bytes of metadata values held in memory so far

    def _keep(self, n: int) -> None:
        self.kept += n
        if self.kept > MAX_METADATA_BYTES_KEPT:
            raise GGUFParseError(
                f"metadata values exceed {MAX_METADATA_BYTES_KEPT // (1024 * 1024)} MB; "
                "a model header is a small fraction of that"
            )

    def remaining(self) -> int:
        return self.size - self.f.tell()

    def take(self, n: int) -> bytes:
        if n < 0 or n > self.remaining():
            raise GGUFParseError(
                f"a {n:,}-byte read at offset {self.f.tell():,} runs past the end of the file"
            )
        data = self.f.read(n)
        if len(data) != n:
            raise GGUFParseError(f"short read at offset {self.f.tell():,}")
        return data

    def skip(self, n: int) -> None:
        if n < 0 or n > self.remaining():
            raise GGUFParseError(
                f"a {n:,}-byte entry at offset {self.f.tell():,} runs past the end of the file"
            )
        self.f.seek(n, os.SEEK_CUR)

    def u32(self) -> int:
        return int(struct.unpack("<I", self.take(4))[0])

    def u64(self) -> int:
        return int(struct.unpack("<Q", self.take(8))[0])

    def string_bytes(self) -> bytes:
        length = self.u64()
        if length > MAX_STRING_BYTES:
            raise GGUFParseError(f"string of {length:,} bytes at offset {self.f.tell():,}")
        self._keep(length)
        return self.take(length)

    def string(self) -> str:
        return self.string_bytes().decode("utf-8", errors="replace")

    def value(self, value_type: int, depth: int = 0) -> Any:
        fmt = _SCALAR_FORMATS.get(value_type)
        if fmt is not None:
            return struct.unpack("<" + fmt, self.take(struct.calcsize(fmt)))[0]
        if value_type == GGUFValueType.STRING:
            return self.string()
        if value_type == GGUFValueType.ARRAY:
            return self._array(depth)
        raise GGUFParseError(f"unknown value type {value_type} at offset {self.f.tell():,}")

    def _array(self, depth: int) -> Any:
        if depth >= MAX_ARRAY_DEPTH:
            raise GGUFParseError("arrays nested too deeply")
        element_type = self.u32()
        count = self.u64()
        fmt = _SCALAR_FORMATS.get(element_type)
        if fmt is not None:
            width = struct.calcsize(fmt)
            if count * width > self.remaining():
                raise GGUFParseError(
                    f"array of {count:,} entries at offset {self.f.tell():,} "
                    "is larger than the rest of the file"
                )
            if count > MAX_STORED_ARRAY_ENTRIES:
                self.skip(count * width)
                return GGUFSkippedArray(element_type, count)
            self._keep(count * width)
            raw = self.take(count * width)
            if width == 1 and element_type != GGUFValueType.BOOL:
                return GGUFByteArray(struct.unpack(f"<{count}{fmt}", raw), raw)
            return list(struct.unpack(f"<{count}{fmt}", raw))
        if element_type == GGUFValueType.STRING:
            if count * 8 > self.remaining():
                raise GGUFParseError(
                    f"array of {count:,} strings at offset {self.f.tell():,} "
                    "is larger than the rest of the file"
                )
            if count > MAX_STORED_ARRAY_ENTRIES:
                for _ in range(count):
                    self.skip(self.u64())
                return GGUFSkippedArray(element_type, count)
            return [self.string() for _ in range(count)]
        if element_type == GGUFValueType.ARRAY:
            if count * 12 > self.remaining():
                raise GGUFParseError(
                    f"array of {count:,} arrays at offset {self.f.tell():,} "
                    "is larger than the rest of the file"
                )
            return [self._array(depth + 1) for _ in range(count)]
        raise GGUFParseError(f"unknown array element type {element_type}")


def read_string(f: BinaryIO) -> str:
    """Read a GGUF string (length-prefixed). Kept for callers of the older API."""
    length = struct.unpack("<Q", f.read(8))[0]
    if length > MAX_STRING_BYTES:
        raise ValueError(f"String too long: {length}")
    data: bytes = f.read(length)
    if len(data) != length:
        raise ValueError("String runs past the end of the file")
    return data.decode("utf-8", errors="replace")


def read_value(f: BinaryIO, value_type: int) -> Any:
    """Read a value of the given type. Kept for callers of the older API."""
    try:
        size = os.fstat(f.fileno()).st_size
    except (AttributeError, OSError, ValueError):
        # not a real file (an in-memory stream): measure it by seeking
        here = f.tell()
        size = f.seek(0, os.SEEK_END)
        f.seek(here)
    try:
        return _Reader(f, size).value(value_type)
    except GGUFParseError as e:
        raise ValueError(str(e)) from e


def parse_header(
    filepath: Path, max_metadata: int | None = None
) -> tuple[GGUFHeader | None, str | None]:
    """Parse GGUF file header, metadata and tensor table.

    Args:
        filepath: Path to GGUF file
        max_metadata: Read at most this many metadata entries. The default reads all of them.
            When this cuts the read short, the header says so (see metadata_error).

    Returns:
        Tuple of (header, error_message). The error is set only when the fixed 24-byte header
        cannot be read. Problems further in are recorded on the header: check
        header.metadata_complete and header.tensor_table_complete before trusting it.
    """
    try:
        size = os.path.getsize(filepath)
        with open(filepath, "rb") as f:
            # Read magic number
            magic_bytes = f.read(4)
            if len(magic_bytes) < 4:
                return None, "File too small to contain GGUF header"

            magic = struct.unpack("<I", magic_bytes)[0]
            if magic != GGUF_MAGIC:
                return (
                    None,
                    f"Invalid magic number: {hex(magic)} (expected {hex(GGUF_MAGIC)})",
                )

            # Read version
            version = struct.unpack("<I", f.read(4))[0]

            # Read counts
            tensor_count = struct.unpack("<Q", f.read(8))[0]
            metadata_kv_count = struct.unpack("<Q", f.read(8))[0]

            header = GGUFHeader(
                magic=magic,
                version=version,
                tensor_count=tensor_count,
                metadata_kv_count=metadata_kv_count,
                file_size=size,
            )

            if version not in PARSEABLE_VERSIONS:
                header.metadata_error = f"version {version} layout is not parsed"
                return header, None

            reader = _Reader(f, size)
            _read_metadata(reader, header, max_metadata)
            if header.metadata_complete:
                header.metadata_end = f.tell()
                _read_tensor_table(reader, header)

            return header, None

    except OSError as e:
        return None, f"Failed to read file: {e}"
    except struct.error as e:
        return None, f"Failed to parse header: {e}"
    except Exception as e:
        return None, f"Unexpected error: {e}"


def _read_metadata(reader: _Reader, header: GGUFHeader, max_metadata: int | None) -> None:
    limit = MAX_METADATA_ENTRIES if max_metadata is None else max_metadata
    for index in range(header.metadata_kv_count):
        if index >= limit:
            header.metadata_error = f"stopped at the limit of {limit:,} entries"
            return
        start = reader.f.tell()
        try:
            key = reader.string()
            value_type = reader.u32()
            value = reader.value(value_type)
        except (GGUFParseError, struct.error) as e:
            header.metadata_error = f"entry {index + 1} at offset {start:,}: {e}"
            return
        if key in header.metadata:
            header.duplicate_keys.append(key)
        if isinstance(value, GGUFSkippedArray):
            header.skipped_arrays.append(key)
        header.metadata[key] = value
        header.entries.append((key, value))
        header.metadata_parsed += 1


def _read_tensor_table(reader: _Reader, header: GGUFHeader) -> None:
    if header.tensor_count > MAX_TENSOR_ENTRIES:
        header.tensor_error = f"{header.tensor_count:,} tensors declared"
        return
    # the smallest possible entry is 24 bytes: empty name, no dimensions, type, offset
    if header.tensor_count * 24 > reader.remaining():
        header.tensor_error = (
            f"{header.tensor_count:,} tensors declared, more than the rest of the file can hold"
        )
        return
    for index in range(header.tensor_count):
        start = reader.f.tell()
        try:
            name = reader.string()
            n_dims = reader.u32()
            if n_dims > MAX_TENSOR_DIMS:
                raise GGUFParseError(f"tensor declares {n_dims:,} dimensions")
            dims = [reader.u64() for _ in range(n_dims)]
            type_id = reader.u32()
            offset = reader.u64()
        except (GGUFParseError, struct.error) as e:
            header.tensor_error = f"entry {index + 1} at offset {start:,}: {e}"
            return
        header.tensors.append(GGUFTensorInfo(name=name, dims=dims, type_id=type_id, offset=offset))
    header.tensor_table_end = reader.f.tell()


def iter_chat_templates(header: GGUFHeader) -> list[tuple[str, str]]:
    """Every chat template in the metadata, as (key, text).

    Covers the default template (tokenizer.chat_template), named templates
    (tokenizer.chat_template.<name>) and any other key that carries "chat_template",
    whether the value is a string or an array of strings.
    """
    found: list[tuple[str, str]] = []
    for key, value in header.entries or list(header.metadata.items()):
        lowered = key.lower()
        if "chat_template" not in lowered or lowered == "tokenizer.chat_templates":
            continue  # tokenizer.chat_templates is the list of template names, not a template
        if isinstance(value, str):
            found.append((key, value))
        elif isinstance(value, list):
            for index, item in enumerate(value):
                if isinstance(item, str):
                    found.append((f"{key}[{index}]", item))
    return found


def get_chat_template(header: GGUFHeader) -> str | None:
    """Extract the default chat template from GGUF metadata if present.

    Args:
        header: Parsed GGUF header

    Returns:
        Chat template string if present, None otherwise
    """
    # Common keys for chat templates
    template_keys = [
        "tokenizer.chat_template",
        "chat_template",
    ]

    for key in template_keys:
        if key in header.metadata:
            value = header.metadata[key]
            if isinstance(value, str):
                return value

    return None
