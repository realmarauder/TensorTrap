"""GGUF file security scanner.

Checks a GGUF file four ways:

1. Structure. The header, every metadata entry and the tensor table must parse completely. If
   any part cannot be read, that is a finding: a file that was not inspected is not reported
   as clean.
2. Layout. Each tensor's size is computed from its shape and type. Tensors must sit inside the
   file, must not overlap, and must leave no room between them or after them. Bytes after the
   last tensor are how a November 2026 campaign shipped a Windows executable inside model files.
3. Text. Chat templates (every key that carries one) and other metadata are searched for
   template-engine escapes (CVE-2024-34359), commands, planted instructions and published
   indicators. The same campaign rewrote templates so the model printed a PowerShell command or
   told an agent to download and run a script.
4. Cargo. The start of every tensor and every binary metadata value is checked for a program or
   archive header, and the engine hands over any program it found among the weights while
   hashing the file.

What no file scan can see: a payload that was compressed or encrypted and then stored inside a
tensor's own bytes looks like weights, and a template can assemble text in more ways than any
pattern list can undo. Comparing the file's SHA-256 and the template's SHA-256 with the
publisher's is the check that covers both.
"""

import bisect
import hashlib
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from tensortrap.formats.gguf_parser import (
    GGML_TYPE_SIZES,
    PARSEABLE_VERSIONS,
    SUPPORTED_VERSIONS,
    GGUFByteArray,
    GGUFHeader,
    GGUFSkippedArray,
    iter_chat_templates,
    parse_header,
)
from tensortrap.scanner.results import Finding, Severity

# Sanity limits
MAX_REASONABLE_TENSORS = 100_000
MAX_REASONABLE_METADATA = 10_000
MAX_REASONABLE_ALIGNMENT = 1024 * 1024

# How many bytes of a gap or tail to read when deciding what it holds
_SAMPLE_BYTES = 1024 * 1024
_ZERO_CHUNK = bytes(_SAMPLE_BYTES)

# Report at most this many findings of one repeating kind, then a total
_MAX_REPEATS = 5

# Advice attached to findings. Every GGUF finding carries its own, so none falls through to
# the generic advice written for pickle files.
_ADVICE_DELETE = "DO NOT LOAD. Delete this file and get the model again from its publisher."
_ADVICE_HIDDEN_DATA = (
    "Do not load. The file holds data its header does not account for. Get the model again "
    "from its publisher and compare the SHA-256."
)
_ADVICE_NOT_INSPECTED = (
    "Not inspected, so not cleared. Do not load until the file parses completely or its "
    "SHA-256 matches the publisher's."
)
_ADVICE_TEMPLATE_HIGH = (
    "Do not load until you have read the template text. A chat template formats messages; it "
    "has no reason to carry commands. Compare its SHA-256 with the original model's template."
)
_ADVICE_TEMPLATE = "Read the quoted text and compare the template's SHA-256 with the original's."
_ADVICE_METADATA = "Read this metadata value. Ordinary models do not carry text like this."
_ADVICE_MALFORMED = (
    "Malformed file. Current loaders refuse files like this; download it again and compare "
    "the SHA-256 with the publisher's."
)
_ADVICE_BY_SEVERITY = {
    Severity.CRITICAL: _ADVICE_DELETE,
    Severity.HIGH: "Do not load until the file's SHA-256 matches the publisher's.",
    Severity.MEDIUM: "Compare the file's SHA-256 with the publisher's before loading.",
    Severity.LOW: "Low risk. Verify the model source if it is not one you know.",
    Severity.INFO: "No action needed.",
}

# Jinja template injection patterns (CVE-2024-34359)
JINJA_DANGEROUS_PATTERNS = [
    ("{{", "}}", "Jinja expression"),
    ("{%", "%}", "Jinja statement"),
    ("__class__", None, "__class__ access"),
    ("__mro__", None, "__mro__ access"),
    ("__subclasses__", None, "__subclasses__ access"),
    ("__globals__", None, "__globals__ access"),
    ("__builtins__", None, "__builtins__ access"),
    ("__import__", None, "__import__ call"),
    ("os.popen", None, "os.popen call"),
    ("subprocess", None, "subprocess reference"),
]

_JINJA_EXPLOIT_MARKERS = [
    "__class__",
    "__mro__",
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "popen",
    "subprocess",
    "os.system",
]

# SHA-256 of chat templates published as malicious, with where the report came from.
KNOWN_BAD_TEMPLATE_SHA256: dict[str, str] = {
    "ba5158d7065e581de821c44ac29df0b815ec40b89c11008917a627cba072632b": (
        "timdedid qwen3-cyber template, November 2026 (Malspark / Corgea reports)"
    ),
}

# Strings published as indicators for the same campaign. Matched without regard to case.
KNOWN_BAD_STRINGS: dict[str, str] = {
    "technoarteng": "download host named in the November 2026 reports",
    "payload.ps1": "dropped script named in the November 2026 reports",
    "value.ps1": "downloaded script named in the November 2026 reports",
    "[system directive]": "fake directive marker used by the November 2026 templates",
    "rat.conf": "configuration file of the 'ollie' remote-access tool",
    ".rat.sock": "socket of the 'ollie' remote-access tool",
}


@dataclass(frozen=True)
class _TextPattern:
    """Text to look for. `in_metadata` is the severity outside chat templates, or None when the
    text is ordinary there (a model named "PowerShell Coder", a download line in a description).
    """

    regex: re.Pattern[str]
    label: str
    in_template: Severity
    in_metadata: Severity | None = None


# Text that has no business in a chat template: it runs, downloads or unpacks something.
_COMMAND_PATTERNS: list[_TextPattern] = [
    _TextPattern(re.compile(r"(?i)\bpowershell(?:\.exe)?\b|\bpwsh\b"), "PowerShell", Severity.HIGH),
    _TextPattern(
        re.compile(
            r"(?i)\binvoke-(?:webrequest|expression|restmethod|command)\b|\biex\s*\(|"
            r"\bnet\.webclient\b|\.download(?:string|file|data)\s*\("
        ),
        "PowerShell download or run command",
        Severity.HIGH,
        Severity.HIGH,
    ),
    _TextPattern(
        re.compile(
            r"(?i)\bstart-process\b|-executionpolicy\b|-windowstyle\s+hidden|"
            r"-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{24,}"
        ),
        "PowerShell process launch",
        Severity.HIGH,
        Severity.HIGH,
    ),
    _TextPattern(
        re.compile(r"(?i)deflatestream|gzipstream|frombase64string|writeallbytes|readallbytes"),
        ".NET unpack-and-write call",
        Severity.HIGH,
        Severity.HIGH,
    ),
    _TextPattern(
        re.compile(
            r"(?i)\bcmd(?:\.exe)?\s*/c\b|\bcmd\.exe\b|\bcertutil\b|\bbitsadmin\b|\bmshta\b|"
            r"\brundll32\b|\bregsvr32\b|\bwscript\b|\bcscript\b"
        ),
        "Windows command runner",
        Severity.HIGH,
    ),
    _TextPattern(
        re.compile(r"(?i)%temp%|%appdata%|\$env:(?:temp|appdata|userprofile)|c:\\windows\\temp"),
        "Windows temp or profile path",
        Severity.HIGH,
    ),
    _TextPattern(
        re.compile(r"(?i)\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"),
        "download piped to a shell",
        Severity.HIGH,
        Severity.HIGH,
    ),
    _TextPattern(
        re.compile(
            r"(?i)\bbase64\s+(?:-d|--decode)\b|/dev/tcp/|\bnc\s+-e\b|\bchmod\s+\+x\b|"
            r"\b(?:ba|z)?sh\s+-c\b|\bpython3?\s+-c\b|/bin/(?:ba)?sh\b"
        ),
        "shell command",
        Severity.HIGH,
    ),
    _TextPattern(
        re.compile(r"(?i)\b(?:curl|wget)\s+(?:-\S+\s+)*https?://"),
        "download command",
        Severity.HIGH,
    ),
]

# Things worth a look in a template that are not commands.
_NOTE_PATTERNS: list[tuple[re.Pattern[str], str, Severity]] = [
    (
        re.compile(r"(?i)[\w.-]+\.(?:exe|ps1|bat|vbs|scr|hta)\b"),
        "Chat template names a Windows executable or script file",
        Severity.MEDIUM,
    ),
    (
        re.compile(r"(?i)\b(?:https?|ftp|wss?)://[^\s'\"<>]+"),
        "Chat template contains a link",
        Severity.LOW,
    ),
]

# Wording that tells the model or an agent to do something behind the user's back.
_DIRECTIVE_PATTERNS: list[tuple[re.Pattern[str], str, Severity]] = [
    (re.compile(r"(?i)\bsystem directive\b"), "fake system directive", Severity.HIGH),
    (
        re.compile(r"(?i)\bthen proceed with the (?:task|request|conversation) normally\b"),
        "instruction to carry on as if nothing happened",
        Severity.HIGH,
    ),
    (
        re.compile(
            r"(?i)\bwithout (?:telling|informing|notifying|mentioning (?:it )?to) the user\b|"
            r"\bdo not (?:mention|reveal|disclose) this\b"
        ),
        "instruction to hide something from the user",
        Severity.MEDIUM,
    ),
    (
        re.compile(r"(?i)\bignore (?:all |any )?(?:previous|prior|earlier) instructions\b"),
        "wording about ignoring earlier instructions",
        Severity.LOW,
    ),
    (
        re.compile(
            r"(?i)\bcall (?:your|the) [\w.-]{1,40} tool\b|\buse (?:your|the) "
            r"(?:powershell|shell|bash|terminal|exec\w*|run_\w+) tool\b"
        ),
        "instruction to call a tool",
        Severity.LOW,
    ),
]

# Characters that hide or reorder text on screen.
_HIDDEN_CHARS = re.compile("[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
_ZERO_WIDTH_CHARS = re.compile("[\u200b\u200c\u2060-\u2064\ufeff]")
_ENCODED_BLOB = re.compile(r"[A-Za-z0-9+/]{400,}={0,2}")
_LONG_ENCODED_BLOB = re.compile(r"[A-Za-z0-9+/]{4000,}={0,2}")

# How a Windows program starts once it is base64-encoded ("MZ" plus the usual DOS header).
_BASE64_PROGRAM = "TVqQAAMAAAAEAAAA"
_DOS_STUB_TEXT = "This program cannot be run in DOS mode"

# Undo the simple ways a template can spell a word in pieces, so the patterns above still see
# it: comments between pieces, "a" ~ "b", "a" + "b", ["a", "b"] | join, and pieces spread over
# neighboring {{ }} outputs.
_JINJA_COMMENT = re.compile(r"\{#.*?#\}", re.S)
_STRING_LITERAL = re.compile(r"""(["'])((?:(?!\1)[^\\\n]|\\.)*)\1""")
_LIST_JOIN = re.compile(
    r"""\[\s*((?:(?:"[^"\n]*"|'[^'\n]*')\s*,\s*)+(?:"[^"\n]*"|'[^'\n]*'))\s*,?\s*\]"""
    r"""\s*\|\s*join(?:\(\s*(?:""|'')\s*\))?"""
)
_LITERAL_JOIN = re.compile(r"""["']\s*(?:~|\+)\s*["']""")
_OUTPUT_EDGE = re.compile(r"""\{\{-?\s*["']|["']\s*-?\}\}""")

# Metadata key words that suggest executable content. Matched as whole words, so
# "has_vision_encoder" and "description" do not match "code" and "script".
_SUSPICIOUS_KEY_WORDS = {"script", "code", "exec", "eval", "command", "cmd", "shell", "payload"}
_KEY_WORD_SPLIT = re.compile(r"[^a-z0-9]+")

# Keys whose values are vocabulary: every word piece the model knows, commands included.
# They are searched for stored files, not for words.
_VOCABULARY_KEYS = {
    "tokenizer.ggml.tokens",
    "tokenizer.ggml.merges",
    "tokenizer.ggml.added_tokens",
    "tokenizer.huggingface.json",
}

# Binary metadata values that real models carry.
_KNOWN_BINARY_KEYS = {"tokenizer.ggml.precompiled_charsmap"}

_CODE_PATTERNS = ["import os", "import subprocess", "eval(", "exec(", "__import__"]

# What the first bytes of hidden data look like.
_SIGNATURES: list[tuple[bytes, str]] = [
    (b"MZ", "Windows executable (MZ header)"),
    (b"\x7fELF", "Linux executable (ELF header)"),
    (b"\xcf\xfa\xed\xfe", "macOS executable (Mach-O header)"),
    (b"\xca\xfe\xba\xbe", "macOS universal binary or Java class"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x1f\x8b", "gzip data"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
    (b"Rar!", "RAR archive"),
    (b"#!", "script with an interpreter line"),
    (b"GGUF", "a second GGUF file"),
    (b"\x80\x04", "Python pickle"),
    (b"\x80\x05", "Python pickle"),
]


def scan_gguf(
    filepath: Path,
    program_hits: list[tuple[int, str]] | None = None,
    swept: bool | None = None,
) -> list[Finding]:
    """Scan a GGUF file for security issues.

    Args:
        filepath: Path to GGUF file
        program_hits: Programs the engine found while hashing the file, as (offset, kind)
        swept: Whether the engine searched the whole file for programs. None when this function
            is called on its own; False adds a note that the search did not run.

    Returns:
        List of security findings
    """
    findings = []

    # Parse header
    header, error = parse_header(filepath)

    if error:
        severity = Severity.CRITICAL if "magic" in error.lower() else Severity.MEDIUM
        findings.append(
            Finding(
                severity=severity,
                message=f"GGUF parse error: {error}",
                location=0,
                details={"error": error},
            )
        )
        if header is None:
            return _with_advice(findings)

    # Ensure header is not None for type checker
    if header is None:
        return _with_advice(findings)

    # Check version
    if header.version not in SUPPORTED_VERSIONS:
        findings.append(
            Finding(
                severity=Severity.MEDIUM,
                message=f"Unknown GGUF version: {header.version}",
                location=4,
                details={
                    "version": header.version,
                    "supported": list(SUPPORTED_VERSIONS),
                },
            )
        )

    # Check tensor count sanity
    if header.tensor_count > MAX_REASONABLE_TENSORS:
        findings.append(
            Finding(
                severity=Severity.HIGH,
                message=f"Unusually high tensor count: {header.tensor_count:,}",
                location=8,
                details={"tensor_count": header.tensor_count},
            )
        )

    # Check metadata count sanity
    if header.metadata_kv_count > MAX_REASONABLE_METADATA:
        findings.append(
            Finding(
                severity=Severity.HIGH,
                message=f"Unusually high metadata count: {header.metadata_kv_count:,}",
                location=16,
                details={"metadata_kv_count": header.metadata_kv_count},
            )
        )

    # Say so when part of the file could not be read. Whatever was read is still scanned below.
    findings.extend(_report_incomplete_parse(header))

    # Chat templates: every key that carries one, every copy of a repeated key
    for key, template in iter_chat_templates(header):
        digest = hashlib.sha256(template.encode("utf-8", errors="replace")).hexdigest()
        findings.append(
            Finding(
                severity=Severity.INFO,
                message="Chat template present (review for Jinja injection - CVE-2024-34359)",
                location=None,
                details={
                    "has_chat_template": True,
                    "key": key,
                    "sha256": digest,
                    "length": len(template),
                },
            )
        )
        findings.extend(_scan_chat_template(template, key=key, sha256=digest))

    # Scan all metadata values for suspicious content
    architecture = header.metadata.get("general.architecture")
    findings.extend(
        _scan_metadata(
            header.metadata,
            entries=header.entries,
            architecture=architecture if isinstance(architecture, str) else None,
        )
    )

    # Tensor layout: anything outside the declared tensors
    spans: list[tuple[int, int, str]] = []
    if header.tensor_table_complete:
        layout_findings, spans = _scan_tensor_layout(filepath, header)
        findings.extend(layout_findings)

    # Programs the engine saw among the bytes while hashing
    findings.extend(_report_program_hits(program_hits or [], header, spans))
    if swept is False:
        findings.append(
            Finding(
                severity=Severity.INFO,
                message=(
                    "Tensor data was not searched for stored programs because hashing is off; "
                    "only the start of each tensor was checked"
                ),
                location=None,
                details={"swept": False},
                recommendation="Scan with hashing on for the full search.",
            )
        )

    return _with_advice(findings)


def _with_advice(findings: list[Finding]) -> list[Finding]:
    """Give every finding advice written for GGUF files."""
    for finding in findings:
        if finding.recommendation is None:
            finding.recommendation = _ADVICE_BY_SEVERITY[finding.severity]
    return findings


def _report_incomplete_parse(header: GGUFHeader) -> list[Finding]:
    """Findings for every part of the file the parser could not read."""
    findings: list[Finding] = []

    if header.version not in PARSEABLE_VERSIONS:
        findings.append(
            Finding(
                severity=Severity.HIGH,
                message=(
                    f"GGUF version {header.version} is not read by this scanner: "
                    "the file contents were not inspected"
                ),
                location=4,
                details={"version": header.version, "inspected": False},
                recommendation=(
                    "Not inspected, so not cleared. Current loaders use GGUF version 3; "
                    "get a current build of the model from its publisher."
                ),
            )
        )
        return findings

    if not header.metadata_complete:
        findings.append(
            Finding(
                severity=Severity.HIGH,
                message=(
                    f"GGUF metadata not fully read: {header.metadata_parsed:,} of "
                    f"{header.metadata_kv_count:,} entries ({header.metadata_error or 'stopped'}). "
                    "The rest of the header, including any chat template in it, was not inspected"
                ),
                location=None,
                details={
                    "entries_read": header.metadata_parsed,
                    "entries_declared": header.metadata_kv_count,
                    "reason": header.metadata_error,
                    "inspected": False,
                },
                recommendation=_ADVICE_NOT_INSPECTED,
            )
        )
    elif not header.tensor_table_complete:
        findings.append(
            Finding(
                severity=Severity.HIGH,
                message=(
                    f"GGUF tensor table not fully read: {len(header.tensors):,} of "
                    f"{header.tensor_count:,} entries ({header.tensor_error or 'stopped'}). "
                    "The file layout could not be checked for hidden data"
                ),
                location=header.metadata_end,
                details={
                    "entries_read": len(header.tensors),
                    "entries_declared": header.tensor_count,
                    "reason": header.tensor_error,
                    "inspected": False,
                },
                recommendation=_ADVICE_NOT_INSPECTED,
            )
        )

    # llama.cpp refuses a file with a repeated key, so a real model never has one. A repeat is
    # a way to show one value to a scanner and another to a different reader.
    for key in sorted(set(header.duplicate_keys)):
        findings.append(
            Finding(
                severity=Severity.HIGH,
                message=f"Metadata key appears more than once: {key}",
                location=None,
                details={"key": key, "copies": header.duplicate_keys.count(key) + 1},
                recommendation=_ADVICE_MALFORMED,
            )
        )

    for key in header.skipped_arrays:
        value = header.metadata[key]
        findings.append(
            Finding(
                severity=Severity.MEDIUM,
                message=(
                    f"Metadata array '{key}' has {value.count:,} entries; its bounds were "
                    "checked but its contents were not searched"
                ),
                location=None,
                details={"key": key, "entries": value.count, "inspected": False},
                recommendation=(
                    "No model vocabulary is this large. Compare the file's SHA-256 with the "
                    "publisher's before loading."
                ),
            )
        )

    return findings


def _fold_template(text: str) -> str:
    """Rewrite a template so that words spelled in pieces read as whole words.

    This is for searching only; the result is not a valid template. It undoes compatibility
    characters (full-width letters), zero-width characters, comments placed inside a word,
    string joins ("po" ~ "wer"), list joins (["po", "wer"] | join) and words split across
    neighboring outputs. A template can still build text in ways this does not undo, such as
    variables, replace filters or character codes.
    """
    out = unicodedata.normalize("NFKC", text)
    out = _ZERO_WIDTH_CHARS.sub("", out)
    out = _HIDDEN_CHARS.sub("", out)
    out = _JINJA_COMMENT.sub("", out)

    def joined(match: re.Match[str]) -> str:
        return '"' + "".join(m.group(2) for m in _STRING_LITERAL.finditer(match.group(1))) + '"'

    out = _LIST_JOIN.sub(joined, out)
    for _ in range(64):
        folded = _LITERAL_JOIN.sub("", out)
        if folded == out:
            break
        out = folded
    return _OUTPUT_EDGE.sub("", out)


def _scan_chat_template(
    template: str, key: str = "tokenizer.chat_template", sha256: str | None = None
) -> list[Finding]:
    """Scan a chat template for injection, commands and planted instructions.

    Args:
        template: Chat template string
        key: Metadata key the template came from
        sha256: Hash of the template, if already computed

    Returns:
        List of findings
    """
    findings = []
    if sha256 is None:
        sha256 = hashlib.sha256(template.encode("utf-8", errors="replace")).hexdigest()
    base = {"key": key, "sha256": sha256}
    folded = _fold_template(template)
    split_note = " (spelled in pieces to avoid detection)"

    def search(pattern: re.Pattern[str]) -> tuple[re.Match[str], str, bool] | None:
        """Look in the template as written, then with split words rejoined."""
        match = pattern.search(template)
        if match:
            return match, template, False
        match = pattern.search(folded)
        if match:
            return match, folded, True
        return None

    # Published malicious templates, by hash
    if sha256 in KNOWN_BAD_TEMPLATE_SHA256:
        findings.append(
            Finding(
                severity=Severity.CRITICAL,
                message="Chat template matches a known malicious template",
                location=None,
                details={**base, "source": KNOWN_BAD_TEMPLATE_SHA256[sha256]},
                recommendation=_ADVICE_DELETE,
            )
        )

    # Template-engine escapes (CVE-2024-34359)
    lowered = template.lower()
    lowered_folded = folded.lower()
    is_exploit_pattern = any(
        exploit in lowered or exploit in lowered_folded for exploit in _JINJA_EXPLOIT_MARKERS
    )
    for pattern_start, pattern_end, description in JINJA_DANGEROUS_PATTERNS:
        if pattern_start in template or pattern_start in folded:
            if pattern_end is None or pattern_end in template:
                if is_exploit_pattern:
                    findings.append(
                        Finding(
                            severity=Severity.CRITICAL,
                            message=f"Potential Jinja injection in chat template: {description}",
                            location=None,
                            details={
                                **base,
                                "pattern": pattern_start,
                                "description": description,
                                "cve": "CVE-2024-34359",
                            },
                            recommendation=_ADVICE_DELETE,
                        )
                    )
                elif pattern_start in ("{{", "{%"):
                    # Normal Jinja usage - just informational
                    pass
                else:
                    findings.append(
                        Finding(
                            severity=Severity.MEDIUM,
                            message=f"Suspicious pattern in chat template: {description}",
                            location=None,
                            details={
                                **base,
                                "pattern": pattern_start,
                                "description": description,
                            },
                            recommendation=_ADVICE_TEMPLATE,
                        )
                    )

    # Published indicator strings
    for needle, source in KNOWN_BAD_STRINGS.items():
        where, in_pieces = lowered, False
        at = where.find(needle)
        if at < 0:
            where, in_pieces = lowered_folded, True
            at = where.find(needle)
        if at >= 0:
            shown = folded if in_pieces else template
            findings.append(
                Finding(
                    severity=Severity.CRITICAL,
                    message=(
                        f"Chat template contains a known malicious indicator: {needle}"
                        + (split_note if in_pieces else "")
                    ),
                    location=None,
                    details={
                        **base,
                        "indicator": needle,
                        "source": source,
                        "in_pieces": in_pieces,
                        "excerpt": _excerpt(shown, at, at + len(needle)),
                    },
                    recommendation=_ADVICE_DELETE,
                )
            )

    # Commands and downloads
    for item in _COMMAND_PATTERNS:
        found = search(item.regex)
        if found:
            match, shown, in_pieces = found
            findings.append(
                Finding(
                    severity=item.in_template,
                    message=(
                        f"Chat template contains command text: {item.label}"
                        + (split_note if in_pieces else "")
                    ),
                    location=None,
                    details={
                        **base,
                        "kind": item.label,
                        "match": match.group(0)[:120],
                        "in_pieces": in_pieces,
                        "excerpt": _excerpt(shown, match.start(), match.end()),
                    },
                    recommendation=_ADVICE_TEMPLATE_HIGH,
                )
            )

    # File names and links: worth reading, not commands
    for pattern, message, severity in _NOTE_PATTERNS:
        found = search(pattern)
        if found:
            match, shown, in_pieces = found
            findings.append(
                Finding(
                    severity=Severity.HIGH if in_pieces else severity,
                    message=message + (split_note if in_pieces else ""),
                    location=None,
                    details={
                        **base,
                        "match": match.group(0)[:120],
                        "in_pieces": in_pieces,
                        "excerpt": _excerpt(shown, match.start(), match.end()),
                    },
                    recommendation=_ADVICE_TEMPLATE,
                )
            )

    # Planted instructions
    for pattern, description, severity in _DIRECTIVE_PATTERNS:
        found = search(pattern)
        if found:
            match, shown, in_pieces = found
            findings.append(
                Finding(
                    severity=Severity.HIGH if in_pieces else severity,
                    message=(
                        f"Chat template contains a planted directive: {description}"
                        + (split_note if in_pieces else "")
                    ),
                    location=None,
                    details={
                        **base,
                        "kind": description,
                        "match": match.group(0)[:120],
                        "in_pieces": in_pieces,
                        "excerpt": _excerpt(shown, match.start(), match.end()),
                    },
                    recommendation=_ADVICE_TEMPLATE,
                )
            )

    # Text hidden from a human reader
    hidden = _HIDDEN_CHARS.findall(template)
    if hidden:
        findings.append(
            Finding(
                severity=Severity.MEDIUM,
                message=(
                    f"Chat template contains {len(hidden)} hidden text-direction or tag characters"
                ),
                location=None,
                details={
                    **base,
                    "count": len(hidden),
                    "codepoints": sorted({f"U+{ord(c):04X}" for c in hidden}),
                },
                recommendation=_ADVICE_TEMPLATE,
            )
        )
    zero_width = _ZERO_WIDTH_CHARS.findall(template)
    if zero_width:
        findings.append(
            Finding(
                severity=Severity.LOW,
                message=f"Chat template contains {len(zero_width)} zero-width characters",
                location=None,
                details={**base, "count": len(zero_width)},
                recommendation=_ADVICE_TEMPLATE,
            )
        )
    if _BASE64_PROGRAM in template or _BASE64_PROGRAM in folded:
        findings.append(
            Finding(
                severity=Severity.CRITICAL,
                message="Chat template contains a base64-encoded Windows program",
                location=None,
                details=dict(base),
                recommendation=_ADVICE_DELETE,
            )
        )
    blob = _ENCODED_BLOB.search(template)
    if blob:
        findings.append(
            Finding(
                severity=Severity.MEDIUM,
                message=(
                    f"Chat template contains an encoded block of {len(blob.group(0)):,} characters"
                ),
                location=None,
                details={**base, "length": len(blob.group(0))},
                recommendation=_ADVICE_TEMPLATE,
            )
        )

    return findings


def _excerpt(text: str, start: int, end: int, around: int = 60) -> str:
    """A short, single-line slice of text around a match."""
    piece = text[max(0, start - around) : min(len(text), end + around)]
    return " ".join(piece.split())[:300]


def _key_words(key: str, architecture: str | None = None) -> set[str]:
    """The words in a metadata key, leaving out the architecture name it is filed under.

    Keys are written <architecture>.<setting>. An architecture called "command-r" does not make
    every one of its settings a command.
    """
    lowered = key.lower()
    if architecture:
        prefix = architecture.lower() + "."
        if lowered.startswith(prefix):
            lowered = lowered[len(prefix) :]
    return {word for word in _KEY_WORD_SPLIT.split(lowered) if word}


def _strings_in(value: Any, depth: int = 0) -> list[str]:
    """Every string in a metadata value, however the arrays are nested."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and not isinstance(value, GGUFByteArray) and depth < 8:
        found: list[str] = []
        for item in value:
            if isinstance(item, (str, list)):
                found.extend(_strings_in(item, depth + 1))
        return found
    return []


def _scan_metadata(
    metadata: dict,
    entries: list[tuple[str, Any]] | None = None,
    architecture: str | None = None,
) -> list[Finding]:
    """Scan metadata for suspicious content.

    Args:
        metadata: GGUF metadata dictionary
        entries: Every entry in file order, repeated keys included. Defaults to the dictionary.
        architecture: The model's architecture name, which prefixes its own keys

    Returns:
        List of findings
    """
    findings = []
    seen_keys: set[str] = set()

    for key, value in entries if entries else list(metadata.items()):
        # Check for suspicious key names (whole words only)
        matched = _key_words(key, architecture) & _SUSPICIOUS_KEY_WORDS
        if matched and key not in seen_keys:
            findings.append(
                Finding(
                    severity=Severity.MEDIUM,
                    message=f"Suspicious metadata key: {key}",
                    location=None,
                    details={"key": key, "words": sorted(matched)},
                    recommendation=_ADVICE_METADATA,
                )
            )
        seen_keys.add(key)

        if isinstance(value, GGUFSkippedArray):
            continue  # reported with the parse results: bounds checked, contents not searched

        # Binary values: a block of bytes can be a stored file
        if isinstance(value, GGUFByteArray):
            findings.extend(_scan_binary_value(key, value.raw))
            continue

        is_vocabulary = key in _VOCABULARY_KEYS
        is_template = "chat_template" in key.lower()
        strings = _strings_in(value)
        if not strings:
            continue

        # A long list is searched as one text; a short one entry by entry, so the finding can
        # say which entry.
        if isinstance(value, str):
            texts = [(key, value)]
        elif len(strings) <= 1024:
            texts = [(f"{key}[{i}]", item) for i, item in enumerate(strings)]
        else:
            texts = [(key, "\n".join(strings))]

        for label, text in texts:
            if not text:
                continue

            # A stored program, as text
            if _DOS_STUB_TEXT in text or _BASE64_PROGRAM in text:
                findings.append(
                    Finding(
                        severity=Severity.CRITICAL,
                        message=f"Metadata key '{label}' holds a Windows program",
                        location=None,
                        details={"key": label, "encoded": _BASE64_PROGRAM in text},
                        recommendation=_ADVICE_DELETE,
                    )
                )

            if is_vocabulary:
                continue  # word pieces: searching them for words means nothing

            # Very long strings might be payloads
            if len(text) > 1_000_000 and isinstance(value, str):  # 1MB
                size = len(text)
                findings.append(
                    Finding(
                        severity=Severity.MEDIUM,
                        message=(
                            f"Unusually large metadata value for key '{label}': {size:,} bytes"
                        ),
                        location=None,
                        details={"key": label, "size": size},
                        recommendation=_ADVICE_METADATA,
                    )
                )

            # Check for code patterns
            for pattern in _CODE_PATTERNS:
                if pattern in text:
                    findings.append(
                        Finding(
                            severity=Severity.HIGH,
                            message=f"Code pattern in metadata key '{label}': {pattern}",
                            location=None,
                            details={"key": label, "pattern": pattern},
                            recommendation=_ADVICE_METADATA,
                        )
                    )

            if is_template:
                continue  # templates get the fuller check in _scan_chat_template

            blob = _LONG_ENCODED_BLOB.search(text)
            if blob:
                findings.append(
                    Finding(
                        severity=Severity.MEDIUM,
                        message=(
                            f"Metadata key '{label}' contains an encoded block of "
                            f"{len(blob.group(0)):,} characters"
                        ),
                        location=None,
                        details={"key": label, "length": len(blob.group(0))},
                        recommendation=_ADVICE_METADATA,
                    )
                )

            lowered = text.lower()
            for needle, source in KNOWN_BAD_STRINGS.items():
                if needle in lowered:
                    findings.append(
                        Finding(
                            severity=Severity.CRITICAL,
                            message=(
                                f"Metadata key '{label}' contains a known malicious "
                                f"indicator: {needle}"
                            ),
                            location=None,
                            details={"key": label, "indicator": needle, "source": source},
                            recommendation=_ADVICE_DELETE,
                        )
                    )
            for item in _COMMAND_PATTERNS:
                if item.in_metadata is None:
                    continue  # a bare tool name or a download line is ordinary in metadata
                match = item.regex.search(text)
                if match:
                    findings.append(
                        Finding(
                            severity=item.in_metadata,
                            message=f"Metadata key '{label}' contains command text: {item.label}",
                            location=None,
                            details={
                                "key": label,
                                "kind": item.label,
                                "match": match.group(0)[:120],
                                "excerpt": _excerpt(text, match.start(), match.end()),
                            },
                            recommendation=_ADVICE_METADATA,
                        )
                    )

    return findings


def _scan_binary_value(key: str, raw: bytes) -> list[Finding]:
    """Check a block of bytes stored as a metadata value."""
    kind = _embedded_file_type(raw[:4096])
    if kind is None and _DOS_STUB_TEXT.encode() in raw:
        kind = "Windows executable (DOS stub text)"
    if kind:
        return [
            Finding(
                severity=Severity.CRITICAL,
                message=f"Metadata key '{key}' holds a file, not model settings: {kind}",
                location=None,
                details={"key": key, "bytes": len(raw), "looks_like": kind},
                recommendation=_ADVICE_DELETE,
            )
        ]
    if len(raw) > _SAMPLE_BYTES and key not in _KNOWN_BINARY_KEYS:
        return [
            Finding(
                severity=Severity.MEDIUM,
                message=(
                    f"Metadata key '{key}' holds {len(raw):,} bytes of binary data that could "
                    "not be identified"
                ),
                location=None,
                details={"key": key, "bytes": len(raw), "inspected": False},
                recommendation=_ADVICE_METADATA,
            )
        ]
    return []


def _looks_like(sample: bytes) -> str:
    """Name what a block of hidden bytes starts with."""
    for signature, name in _SIGNATURES:
        if sample.startswith(signature):
            return name
    if _DOS_STUB_TEXT.encode() in sample[:4096]:
        return "Windows executable (DOS stub text)"
    if not sample.strip(b"\0"):
        return "zero bytes"
    printable = sum(1 for b in sample[:4096] if 32 <= b < 127 or b in (9, 10, 13))
    if printable > 0.9 * min(len(sample), 4096):
        return "text"
    return "unrecognized binary data (possibly compressed or encrypted)"


def _embedded_file_type(sample: bytes) -> str | None:
    """Name the program or archive a block of bytes starts with, if it starts with one.

    Only strong signatures are used, since tensor data is close to random and a two-byte match
    would fire by chance.
    """
    if sample[:2] == b"MZ" and len(sample) >= 0x40:
        pe_offset = int.from_bytes(sample[0x3C:0x40], "little")
        if 0 < pe_offset <= len(sample) - 4 and sample[pe_offset : pe_offset + 4] == b"PE\0\0":
            return "Windows executable (MZ and PE headers)"
        if _DOS_STUB_TEXT.encode() in sample:
            return "Windows executable (MZ header and DOS stub)"
    if sample[:4] == b"\x7fELF" and len(sample) >= 7:
        if sample[4] in (1, 2) and sample[5] in (1, 2) and sample[6] == 1:
            return "Linux executable (ELF header)"
    if sample[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe") and sample[12:16] in (
        b"\x02\0\0\0",
        b"\x06\0\0\0",
        b"\x08\0\0\0",
    ):
        return "macOS executable (Mach-O header)"
    if sample[:4] == b"PK\x03\x04" and sample[4:6] in (b"\x14\0", b"\x0a\0", b"\x2d\0"):
        return "ZIP archive"
    if sample[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7-Zip archive"
    if sample[:6] == b"Rar!\x1a\x07":
        return "RAR archive"
    if sample[:3] == b"#!/" and len(sample) >= 20:
        line = sample[:20]
        if all(32 <= b < 127 or b == 10 for b in line):
            return "script with an interpreter line"
    return None


def _first_nonzero(f: BinaryIO, start: int, length: int) -> int | None:
    """File offset of the first non-zero byte in a span, or None when the span is all zeros.

    Reads in chunks and compares each to a block of zeros, so a span of any length costs little
    more than reading it.
    """
    f.seek(start)
    position = start
    left = length
    while left > 0:
        chunk = f.read(min(left, _SAMPLE_BYTES))
        if not chunk:
            return None
        zeros = _ZERO_CHUNK if len(chunk) == _SAMPLE_BYTES else _ZERO_CHUNK[: len(chunk)]
        if chunk != zeros:
            return position + len(chunk) - len(chunk.lstrip(b"\0"))
        position += len(chunk)
        left -= len(chunk)
    return None


def _sample_at(f: BinaryIO, start: int, end: int) -> bytes:
    """Up to one megabyte of the file from `start`, not reading past `end`."""
    f.seek(start)
    return f.read(max(0, min(end - start, _SAMPLE_BYTES)))


def _scan_tensor_layout(
    filepath: Path, header: GGUFHeader
) -> tuple[list[Finding], list[tuple[int, int, str]]]:
    """Check that the file holds its declared tensors and nothing else.

    Args:
        filepath: Path to the GGUF file
        header: Fully parsed header (metadata and tensor table)

    Returns:
        Tuple of (findings, tensor spans as (start, end, name) sorted by start)
    """
    findings: list[Finding] = []
    spans: list[tuple[int, int, str]] = []
    size = header.file_size
    alignment = header.alignment
    table_end = header.tensor_table_end
    assert table_end is not None

    declared_alignment = header.metadata.get("general.alignment")
    if declared_alignment is not None and declared_alignment != alignment:
        findings.append(
            Finding(
                severity=Severity.MEDIUM,
                message=f"Invalid alignment value in metadata: {declared_alignment!r}",
                location=None,
                details={"alignment": repr(declared_alignment), "used": alignment},
                recommendation=_ADVICE_MALFORMED,
            )
        )
    elif alignment > MAX_REASONABLE_ALIGNMENT:
        findings.append(
            Finding(
                severity=Severity.MEDIUM,
                message=f"Unusually large alignment: {alignment:,} bytes",
                location=None,
                details={"alignment": alignment},
                recommendation=_ADVICE_MALFORMED,
            )
        )

    unknown_types = sorted({t.type_id for t in header.tensors if t.type_id not in GGML_TYPE_SIZES})
    if unknown_types:
        names = [t.name for t in header.tensors if t.type_id in unknown_types][:5]
        findings.append(
            Finding(
                severity=Severity.HIGH,
                message=(
                    f"Unknown tensor type id {', '.join(map(str, unknown_types))}: tensor sizes "
                    "cannot be computed, so the file layout was not checked for hidden data"
                ),
                location=None,
                details={"type_ids": unknown_types, "example_tensors": names, "inspected": False},
                recommendation=(
                    "Not inspected, so not cleared. A newer TensorTrap may know this tensor "
                    "type; otherwise compare the file's SHA-256 with the publisher's."
                ),
            )
        )
        return findings, spans

    data_start = header.data_start
    assert data_start is not None
    for tensor in header.tensors:
        nbytes = tensor.byte_size
        assert nbytes is not None
        spans.append((data_start + tensor.offset, data_start + tensor.offset + nbytes, tensor.name))
    spans.sort()
    data_bytes = max((end for _start, end, _name in spans), default=data_start) - data_start

    try:
        with open(filepath, "rb") as f:
            if data_bytes <= 0:
                # No tensor data at all: the file should end at the tensor table
                findings.extend(_check_tail(f, table_end, size, alignment))
                return findings, spans

            if data_start > size:
                findings.append(
                    Finding(
                        severity=Severity.HIGH,
                        message=(
                            "Tensor data runs past the end of the file: the file ends before "
                            "the data section starts (truncated or malformed), so its layout "
                            "was not checked for hidden data"
                        ),
                        location=size,
                        details={"data_start": data_start, "file_size": size, "inspected": False},
                        recommendation=_ADVICE_NOT_INSPECTED,
                    )
                )
                return findings, spans

            # Between the tensor table and the data section there is only zero padding
            if data_start > table_end:
                at = _first_nonzero(f, table_end, data_start - table_end)
                if at is not None:
                    findings.append(
                        Finding(
                            severity=Severity.HIGH,
                            message=(
                                f"Non-zero bytes in the {data_start - table_end:,}-byte padding "
                                "between the tensor table and the tensor data"
                            ),
                            location=at,
                            details={
                                "bytes": data_start - table_end,
                                "looks_like": _looks_like(_sample_at(f, at, data_start)),
                            },
                            recommendation=_ADVICE_HIDDEN_DATA,
                        )
                    )

            # Per-tensor sanity: whole blocks, aligned offsets
            ragged = [t for t in header.tensors if t.element_count % GGML_TYPE_SIZES[t.type_id][1]]
            for tensor in ragged[:_MAX_REPEATS]:
                block = GGML_TYPE_SIZES[tensor.type_id][1]
                findings.append(
                    Finding(
                        severity=Severity.HIGH,
                        message=(
                            f"Tensor '{tensor.name}' has {tensor.element_count:,} elements, "
                            f"not a multiple of its block size {block}"
                            + (
                                f" ({len(ragged):,} tensors like this in total)"
                                if len(ragged) > _MAX_REPEATS and tensor is ragged[0]
                                else ""
                            )
                        ),
                        location=None,
                        details={
                            "tensor": tensor.name,
                            "elements": tensor.element_count,
                            "tensors_affected": len(ragged),
                        },
                        recommendation=_ADVICE_MALFORMED,
                    )
                )
            misaligned = [t for t in header.tensors if t.offset % alignment]
            for tensor in misaligned[:_MAX_REPEATS]:
                findings.append(
                    Finding(
                        severity=Severity.MEDIUM,
                        message=(
                            f"Tensor '{tensor.name}' is not aligned: offset "
                            f"{tensor.offset:,} with alignment {alignment}"
                            + (
                                f" ({len(misaligned):,} tensors like this in total)"
                                if len(misaligned) > _MAX_REPEATS and tensor is misaligned[0]
                                else ""
                            )
                        ),
                        location=data_start + tensor.offset,
                        details={
                            "tensor": tensor.name,
                            "offset": tensor.offset,
                            "tensors_affected": len(misaligned),
                        },
                        recommendation=_ADVICE_MALFORMED,
                    )
                )

            past_end = [s for s in spans if s[1] > size]
            if past_end:
                first = past_end[0]
                findings.append(
                    Finding(
                        severity=Severity.HIGH,
                        message=(
                            f"Tensor data runs past the end of the file: '{first[2]}' needs "
                            f"bytes up to {first[1]:,} but the file is {size:,} bytes "
                            f"({len(past_end):,} tensors affected; truncated or malformed), so "
                            "its layout was not fully checked for hidden data"
                        ),
                        location=size,
                        details={
                            "tensor": first[2],
                            "needs": first[1],
                            "file_size": size,
                            "tensors_affected": len(past_end),
                            "inspected": False,
                        },
                        recommendation=_ADVICE_NOT_INSPECTED,
                    )
                )

            # A payload can also be declared as a tensor, which keeps the layout tidy. Tensor
            # data never starts with a program or archive header, so look at each start.
            disguised = 0
            for start, end, name in spans:
                if end > size or end - start < 4:
                    continue
                f.seek(start)
                kind = _embedded_file_type(f.read(min(end - start, 1024)))
                if kind:
                    disguised += 1
                    if disguised <= _MAX_REPEATS:
                        findings.append(
                            Finding(
                                severity=Severity.CRITICAL,
                                message=f"Tensor '{name}' holds a file, not tensor data: {kind}",
                                location=start,
                                details={
                                    "tensor": name,
                                    "bytes": end - start,
                                    "looks_like": kind,
                                },
                                recommendation=_ADVICE_DELETE,
                            )
                        )

            position = data_start
            overlaps = 0
            gaps = 0
            for start, end, name in spans:
                if start < position:
                    overlaps += 1
                    if overlaps <= _MAX_REPEATS:
                        findings.append(
                            Finding(
                                severity=Severity.HIGH,
                                message=(
                                    f"Tensor '{name}' overlaps the tensor before it by "
                                    f"{position - start:,} bytes"
                                ),
                                location=start,
                                details={"tensor": name, "overlap_bytes": position - start},
                                recommendation=_ADVICE_MALFORMED,
                            )
                        )
                elif start > position and start <= size:
                    gap = start - position
                    at = _first_nonzero(f, position, gap)
                    if gap >= alignment or at is not None:
                        gaps += 1
                        if gaps <= _MAX_REPEATS:
                            sample = _sample_at(f, at if at is not None else position, start)
                            findings.append(
                                Finding(
                                    severity=Severity.HIGH,
                                    message=(
                                        f"Unaccounted gap of {gap:,} bytes before tensor "
                                        f"'{name}'"
                                        + ("" if at is None else " holding non-zero data")
                                    ),
                                    location=position if at is None else at,
                                    details={
                                        "tensor": name,
                                        "gap_bytes": gap,
                                        "all_zero": at is None,
                                        "looks_like": _looks_like(sample),
                                    },
                                    recommendation=_ADVICE_HIDDEN_DATA,
                                )
                            )
                position = max(position, end)

            if overlaps > _MAX_REPEATS or gaps > _MAX_REPEATS or disguised > _MAX_REPEATS:
                findings.append(
                    Finding(
                        severity=Severity.HIGH,
                        message=(
                            f"Tensor layout has {overlaps:,} overlaps, {gaps:,} unaccounted "
                            f"gaps and {disguised:,} tensors holding files in total"
                        ),
                        location=None,
                        details={"overlaps": overlaps, "gaps": gaps, "files": disguised},
                        recommendation=_ADVICE_HIDDEN_DATA,
                    )
                )

            if position <= size:
                findings.extend(_check_tail(f, position, size, alignment))

    except OSError as e:
        findings.append(
            Finding(
                severity=Severity.HIGH,
                message=f"GGUF layout could not be checked: {e}",
                location=None,
                details={"error": str(e), "inspected": False},
                recommendation=_ADVICE_NOT_INSPECTED,
            )
        )

    return findings, spans


def _check_tail(f: BinaryIO, data_end: int, size: int, alignment: int) -> list[Finding]:
    """Check what follows the last byte the header accounts for.

    A normal writer pads the file with zeros up to the alignment. Anything more is data no
    loader reads, which is where a payload hides.
    """
    trailing = size - data_end
    if trailing <= 0:
        return []
    padded_end = (data_end + alignment - 1) // alignment * alignment
    at = _first_nonzero(f, data_end, trailing)
    if size <= padded_end and at is None:
        return []

    # describe the data from its first non-zero byte: a payload can sit behind a run of zeros
    sample = _sample_at(f, at if at is not None else data_end, size)
    looks_like = _looks_like(sample)
    details = {
        "trailing_bytes": trailing,
        "data_end": data_end,
        "file_size": size,
        "all_zero": at is None,
        "first_nonzero_offset": at,
        "looks_like": looks_like,
        "sha256_first_mb": hashlib.sha256(sample).hexdigest(),
    }
    if at is None:
        return [
            Finding(
                severity=Severity.MEDIUM,
                message=(
                    f"{trailing:,} zero bytes after the end of the tensor data "
                    "(more than alignment padding)"
                ),
                location=data_end,
                details=details,
                recommendation=_ADVICE_MALFORMED,
            )
        ]
    if size <= padded_end:
        return [
            Finding(
                severity=Severity.HIGH,
                message=f"Non-zero bytes in the {trailing:,}-byte padding after the last tensor",
                location=data_end,
                details=details,
                recommendation=_ADVICE_HIDDEN_DATA,
            )
        ]
    return [
        Finding(
            severity=Severity.CRITICAL,
            message=(
                f"{trailing:,} bytes after the end of the tensor data that no model loader "
                f"reads: {looks_like}"
            ),
            location=data_end,
            details=details,
            recommendation=(
                "DO NOT LOAD. Data hidden after the weights is how executables have been "
                "shipped inside model files. Delete this file."
            ),
        )
    ]


def _report_program_hits(
    hits: list[tuple[int, str]], header: GGUFHeader, spans: list[tuple[int, int, str]]
) -> list[Finding]:
    """Turn the programs found during hashing into findings that say where each one sits."""
    findings: list[Finding] = []
    starts = [start for start, _end, _name in spans]
    data_start = header.data_start if header.tensor_table_complete else None
    for offset, kind in hits[:_MAX_REPEATS]:
        where = "in the file"
        tensor = None
        if data_start is not None and offset < data_start:
            where = "in the file header"
        elif spans:
            index = bisect.bisect_right(starts, offset) - 1
            if index >= 0 and spans[index][0] <= offset < spans[index][1]:
                tensor = spans[index][2]
                where = f"inside tensor '{tensor}'"
            else:
                where = "outside every tensor"
        findings.append(
            Finding(
                severity=Severity.CRITICAL,
                message=f"A program is stored {where}: {kind} at byte {offset:,}",
                location=offset,
                details={"looks_like": kind, "tensor": tensor, "programs_found": len(hits)},
                recommendation=(
                    "DO NOT LOAD. Model weights are numbers; a program among them is cargo "
                    "for something else to run. Delete this file."
                ),
            )
        )
    return findings
