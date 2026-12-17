"""Build small synthetic GGUF files for tests.

Nothing here is a real model. The builder writes a correct GGUF v3 layout by default and lets a
test break one thing at a time: append bytes after the weights, leave a gap, overlap two tensors,
declare a type the scanner does not know, or plant text in a chat template.
"""

import struct
from pathlib import Path

GGUF_MAGIC = 0x46554747

# GGUF metadata value type ids
T_UINT32 = 4
T_BOOL = 7
T_STRING = 8
T_ARRAY = 9
T_UINT64 = 10

# ggml tensor type ids used in tests
GGML_F32 = 0
GGML_Q4_0 = 2
GGML_NVFP4 = 40


def _string(text: str | bytes) -> bytes:
    raw = text.encode("utf-8") if isinstance(text, str) else text
    return struct.pack("<Q", len(raw)) + raw


def kv_string(key: str, value: str) -> bytes:
    return _string(key) + struct.pack("<I", T_STRING) + _string(value)


def kv_uint32(key: str, value: int) -> bytes:
    return _string(key) + struct.pack("<I", T_UINT32) + struct.pack("<I", value)


def kv_bool(key: str, value: bool) -> bytes:
    return _string(key) + struct.pack("<I", T_BOOL) + struct.pack("<B", 1 if value else 0)


def kv_string_array(key: str, values: list[str]) -> bytes:
    body = b"".join(_string(v) for v in values)
    return (
        _string(key)
        + struct.pack("<I", T_ARRAY)
        + struct.pack("<I", T_STRING)
        + struct.pack("<Q", len(values))
        + body
    )


def kv_raw(key: str, value_type: int, payload: bytes) -> bytes:
    """A metadata entry with any type id and any payload, for malformed-file tests."""
    return _string(key) + struct.pack("<I", value_type) + payload


def _align(n: int, alignment: int) -> int:
    return (n + alignment - 1) // alignment * alignment


def build_gguf(
    path: Path,
    metadata: list[bytes] | None = None,
    tensors: list[tuple[str, list[int], int, bytes]] | None = None,
    *,
    alignment: int = 32,
    trailing: bytes = b"",
    declared_metadata_count: int | None = None,
    declared_tensor_count: int | None = None,
    offsets: list[int] | None = None,
    version: int = 3,
) -> Path:
    """Write a GGUF file.

    Args:
        path: Where to write.
        metadata: Encoded entries from the kv_* helpers.
        tensors: (name, dims, ggml type id, data bytes) per tensor.
        alignment: Data alignment. Written to general.alignment when it is not 32.
        trailing: Bytes appended after the last tensor.
        declared_metadata_count: Lie about the metadata count in the header.
        declared_tensor_count: Lie about the tensor count in the header.
        offsets: Override each tensor's offset (relative to the data section).
        version: GGUF version field.
    """
    metadata = list(metadata or [])
    tensors = list(tensors or [])
    if alignment != 32:
        metadata.append(kv_uint32("general.alignment", alignment))

    # lay the tensors out the way a normal writer does: each padded to the alignment
    natural: list[int] = []
    cursor = 0
    for _name, _dims, _type, data in tensors:
        natural.append(cursor)
        cursor = _align(cursor + len(data), alignment)
    use = offsets if offsets is not None else natural

    table = b""
    for (name, dims, type_id, _data), offset in zip(tensors, use, strict=True):
        table += _string(name) + struct.pack("<I", len(dims))
        table += b"".join(struct.pack("<Q", d) for d in dims)
        table += struct.pack("<I", type_id) + struct.pack("<Q", offset)

    head = struct.pack("<I", GGUF_MAGIC) + struct.pack("<I", version)
    head += struct.pack(
        "<Q", len(tensors) if declared_tensor_count is None else declared_tensor_count
    )
    head += struct.pack(
        "<Q", len(metadata) if declared_metadata_count is None else declared_metadata_count
    )
    head += b"".join(metadata) + table

    out = bytearray(head)
    if tensors:
        data_start = _align(len(out), alignment)
        out += b"\0" * (data_start - len(out))
        end = 0
        for (_name, _dims, _type, data), offset in zip(tensors, use, strict=True):
            need = data_start + offset + len(data)
            if len(out) < need:
                out += b"\0" * (need - len(out))
            out[data_start + offset : data_start + offset + len(data)] = data
            end = max(end, offset + len(data))
        del out[data_start + end :]
    out += trailing
    path.write_bytes(bytes(out))
    return path


def f32_tensor(name: str, count: int, fill: int = 0x11) -> tuple[str, list[int], int, bytes]:
    return (name, [count], GGML_F32, bytes([fill]) * (count * 4))


def clean_model(path: Path, template: str | None = None, **kwargs) -> Path:
    """A small well-formed model: two tensors, a few metadata entries, optional template."""
    metadata = [
        kv_string("general.architecture", "llama"),
        kv_string("general.name", "tiny-test"),
        kv_string_array("tokenizer.ggml.tokens", ["<s>", "</s>", "hello", "curl", "powershell"]),
    ]
    if template is not None:
        metadata.append(kv_string("tokenizer.chat_template", template))
    metadata.extend(kwargs.pop("extra_metadata", []))
    tensors = kwargs.pop(
        "tensors",
        [f32_tensor("token_embd.weight", 5), f32_tensor("blk.0.attn_q.weight", 16, fill=0x22)],
    )
    return build_gguf(path, metadata, tensors, **kwargs)
