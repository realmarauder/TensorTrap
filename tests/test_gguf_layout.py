"""Tests for the GGUF tensor-layout checks (bytes hidden outside the declared tensors).

Background: in November 2026 researchers reported GGUF files on Hugging Face that carried a
Windows executable after the last tensor. A loader ignores those bytes; a command printed by a
poisoned chat template carved them out and ran them.
"""

import struct

from tensortrap.scanner.engine import scan_file
from tensortrap.scanner.gguf_scanner import scan_gguf
from tensortrap.scanner.results import Severity

from .gguf_builder import (
    GGML_F32,
    GGML_NVFP4,
    GGML_Q4_0,
    build_gguf,
    clean_model,
    f32_tensor,
    kv_string,
)

BAD = (Severity.CRITICAL, Severity.HIGH)
NOTABLE = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM)

# The first bytes of a Windows executable, enough for the scanner to name what it found.
FAKE_PE = b"MZ\x90\x00" + b"\x00" * 60 + b"This program cannot be run in DOS mode" + b"\xcc" * 4000


def _messages(findings, levels=NOTABLE):
    return [f.message for f in findings if f.severity in levels]


class TestCleanLayout:
    def test_clean_model_has_no_layout_findings(self, tmp_path):
        findings = scan_gguf(clean_model(tmp_path / "clean.gguf"))
        assert _messages(findings) == []

    def test_zero_padding_after_last_tensor_is_normal(self, tmp_path):
        # token_embd is 20 bytes; a normal writer pads the file to the 32-byte alignment
        path = build_gguf(
            tmp_path / "padded.gguf", tensors=[f32_tensor("a", 5)], trailing=b"\0" * 12
        )
        assert _messages(scan_gguf(path)) == []

    def test_quantized_block_types_are_sized_correctly(self, tmp_path):
        tensors = [
            ("q4", [64], GGML_Q4_0, b"\x01" * 36),  # 2 blocks of 32 elements, 18 bytes each
            ("nv", [128], GGML_NVFP4, b"\x02" * 72),  # 2 blocks of 64 elements, 36 bytes each
            ("f", [2, 3], GGML_F32, b"\x03" * 24),
        ]
        assert _messages(scan_gguf(build_gguf(tmp_path / "quant.gguf", tensors=tensors))) == []

    def test_custom_alignment_is_honored(self, tmp_path):
        path = clean_model(tmp_path / "align64.gguf", alignment=64)
        assert _messages(scan_gguf(path)) == []

    def test_metadata_only_file_is_clean(self, tmp_path):
        path = build_gguf(tmp_path / "vocab.gguf", [kv_string("general.name", "vocab only")])
        assert _messages(scan_gguf(path)) == []


class TestBytesAfterTheWeights:
    def test_appended_executable_is_critical(self, tmp_path):
        path = clean_model(tmp_path / "tail_pe.gguf", trailing=FAKE_PE)
        findings = scan_gguf(path)
        tail = [f for f in findings if "after the end of the tensor data" in f.message]
        assert tail, f"appended bytes not reported: {[f.message for f in findings]}"
        assert tail[0].severity == Severity.CRITICAL
        assert tail[0].details["trailing_bytes"] == len(FAKE_PE)
        assert "Windows executable" in tail[0].details["looks_like"]
        assert tail[0].location == path.stat().st_size - len(FAKE_PE)

    def test_appended_compressed_bytes_are_critical(self, tmp_path):
        # the second reported variant hid a raw-Deflate stream: no recognizable header at all
        blob = bytes((i * 197 + 13) % 256 for i in range(5000))
        path = clean_model(tmp_path / "tail_blob.gguf", trailing=blob)
        tail = [f for f in scan_gguf(path) if "after the end of the tensor data" in f.message]
        assert tail and tail[0].severity == Severity.CRITICAL

    def test_appended_bytes_make_the_file_unsafe_through_the_engine(self, tmp_path):
        result = scan_file(clean_model(tmp_path / "tail_engine.gguf", trailing=FAKE_PE))
        assert result.format == "gguf"
        assert not result.is_safe
        assert result.max_severity == Severity.CRITICAL

    def test_nonzero_bytes_inside_final_padding_are_flagged(self, tmp_path):
        path = build_gguf(
            tmp_path / "pad_payload.gguf", tensors=[f32_tensor("a", 5)], trailing=b"\x90" * 12
        )
        assert any(f.severity in BAD for f in scan_gguf(path)), "non-zero padding not flagged"

    def test_bytes_after_a_file_with_no_tensors_are_flagged(self, tmp_path):
        path = build_gguf(
            tmp_path / "vocab_tail.gguf", [kv_string("general.name", "x")], trailing=FAKE_PE
        )
        assert any(f.severity == Severity.CRITICAL for f in scan_gguf(path))


class TestGapsAndOverlaps:
    def test_gap_between_tensors_is_flagged(self, tmp_path):
        tensors = [f32_tensor("a", 8), f32_tensor("b", 8, fill=0x22)]
        # b belongs at offset 32; putting it at 4128 leaves 4096 bytes nothing accounts for
        path = build_gguf(tmp_path / "gap.gguf", tensors=tensors, offsets=[0, 4128])
        raw = bytearray(path.read_bytes())
        data_start = len(raw) - (4128 + 32)
        payload = FAKE_PE[:2000]
        raw[data_start + 64 : data_start + 64 + len(payload)] = payload
        path.write_bytes(bytes(raw))
        found = [f for f in scan_gguf(path) if "gap" in f.message.lower()]
        assert found and found[0].severity in BAD

    def test_overlapping_tensors_are_flagged(self, tmp_path):
        tensors = [f32_tensor("a", 16), f32_tensor("b", 16, fill=0x22)]
        path = build_gguf(tmp_path / "overlap.gguf", tensors=tensors, offsets=[0, 32])
        found = [f for f in scan_gguf(path) if "overlap" in f.message.lower()]
        assert found and found[0].severity in BAD

    def test_misaligned_offset_is_reported(self, tmp_path):
        tensors = [f32_tensor("a", 8), f32_tensor("b", 8, fill=0x22)]
        path = build_gguf(tmp_path / "misaligned.gguf", tensors=tensors, offsets=[0, 33])
        assert any("align" in m.lower() for m in _messages(scan_gguf(path)))

    def test_nonzero_bytes_before_the_data_section_are_flagged(self, tmp_path):
        path = clean_model(tmp_path / "prepad.gguf")
        raw = bytearray(path.read_bytes())
        data_start = len(raw) - 96  # two tensors: 20 bytes padded to 32, then 64
        assert raw[data_start - 1] == 0, "test assumes padding before the data section"
        raw[data_start - 1] = 0x41
        path.write_bytes(bytes(raw))
        assert any(f.severity in BAD for f in scan_gguf(path))


class TestUnverifiableLayout:
    def test_tensor_running_past_end_of_file_is_reported(self, tmp_path):
        path = clean_model(tmp_path / "short.gguf")
        path.write_bytes(path.read_bytes()[:-40])
        msgs = _messages(scan_gguf(path))
        assert any("past the end of the file" in m for m in msgs), msgs

    def test_unknown_tensor_type_is_a_finding_not_a_pass(self, tmp_path):
        path = build_gguf(tmp_path / "unknown_type.gguf", tensors=[("x", [8], 999, b"\x01" * 32)])
        msgs = _messages(scan_gguf(path))
        assert any("unknown tensor type" in m.lower() for m in msgs), msgs

    def test_tensor_table_that_ends_early_is_reported(self, tmp_path):
        path = build_gguf(
            tmp_path / "liar.gguf", tensors=[f32_tensor("a", 8)], declared_tensor_count=5
        )
        found = [f for f in scan_gguf(path) if "tensor table" in f.message.lower()]
        assert found and found[0].severity in BAD

    def test_absurd_dimension_count_is_reported(self, tmp_path):
        head = struct.pack("<I", 0x46554747) + struct.pack("<I", 3)
        head += struct.pack("<Q", 1) + struct.pack("<Q", 0)
        head += struct.pack("<Q", 1) + b"x" + struct.pack("<I", 4000)
        path = tmp_path / "dims.gguf"
        path.write_bytes(head + b"\0" * 64)
        assert any(f.severity in BAD for f in scan_gguf(path))


class TestPayloadDeclaredAsATensor:
    """The layout stays tidy if the payload is given a tensor entry of its own."""

    PE = (
        b"MZ\x90\x00"
        + b"\x00" * 56
        + (0x80).to_bytes(4, "little")
        + b"\x00" * 64
        + b"PE\x00\x00"
        + b"\xcc" * 892
    )

    def test_executable_stored_as_a_tensor_is_critical(self, tmp_path):
        assert len(self.PE) == 1024
        tensors = [f32_tensor("token_embd.weight", 16), ("blk.9.bias", [1024], 24, self.PE)]
        path = build_gguf(tmp_path / "disguised.gguf", tensors=tensors)
        findings = scan_gguf(path)
        hit = [f for f in findings if "holds a file" in f.message]
        assert hit and hit[0].severity == Severity.CRITICAL
        assert hit[0].details["tensor"] == "blk.9.bias"
        assert not scan_file(path).is_safe

    def test_elf_and_zip_stored_as_tensors_are_critical(self, tmp_path):
        elf = b"\x7fELF\x02\x01\x01" + b"\x00" * 121
        archive = b"PK\x03\x04\x14\x00" + b"\x00" * 122
        tensors = [("a", [128], 24, elf), ("b", [128], 24, archive)]
        findings = scan_gguf(build_gguf(tmp_path / "elfzip.gguf", tensors=tensors))
        kinds = [f.details["looks_like"] for f in findings if "holds a file" in f.message]
        assert len(kinds) == 2 and any("ELF" in k for k in kinds) and any("ZIP" in k for k in kinds)

    def test_tensor_data_that_only_starts_with_mz_is_not_flagged(self, tmp_path):
        # two matching bytes happen by chance in real weights; the PE header must be there too
        data = b"MZ" + bytes((i * 31 + 7) % 251 for i in range(1022))
        path = build_gguf(tmp_path / "chance.gguf", tensors=[("w", [1024], 24, data)])
        assert _messages(scan_gguf(path)) == []
