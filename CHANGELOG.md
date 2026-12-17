# Changelog

All notable changes to TensorTrap will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-17

Closes the gaps that would have let the November 2026 poisoned-GGUF campaign through. Those files
carried a rewritten chat template (the model printed a PowerShell command, or an agent was told to
download and run a script) and a Windows executable after the last tensor. Version 1.2.0 reported
such a file as clean.

### Added
- **GGUF layout check**: Reads the tensor table and computes every tensor's size from its shape and type. Non-zero bytes after the last tensor are CRITICAL. Non-zero padding, unaccounted gaps, overlapping tensors, tensors that run past the end of the file and element counts that are not whole blocks are HIGH. Misaligned offsets and a run of zeros after the weights longer than padding are MEDIUM. The finding names what the hidden bytes look like, starting from the first non-zero byte.
- **Programs among the weights**: While a GGUF file is hashed, the same pass searches it for a Windows program (by the text line every standard one carries) and a Linux program (by its header). A hit is CRITICAL and names the tensor it sits in. With `--no-hash` the search does not run and the report says so.
- **Files stored as tensors or as metadata**: The start of every tensor of 4 bytes or more, and every binary metadata value, is checked for a program or archive header (Windows PE, Linux ELF, macOS Mach-O, ZIP, 7-Zip, RAR, script). Text values are checked for a base64-encoded Windows program.
- **Chat template indicators**: Commands (PowerShell, cmd, shell, download piped to a shell) and .NET unpack-and-write calls are HIGH. Fake directive turns are HIGH. Published indicators from the November 2026 reports (one template SHA-256 and six strings) are CRITICAL. Hidden text-direction characters, encoded blocks and Windows script file names are MEDIUM. Links and softer wording are LOW.
- **Words spelled in pieces**: Before matching, templates are also read with simple splits undone: `"power" ~ "shell"`, `"power" + "shell"`, `["power", "shell"] | join`, pieces in neighboring `{{ }}` outputs, a comment inside a word, zero-width characters and full-width letters. A match found only that way is reported as spelled in pieces.
- **All template keys**: Named templates (`tokenizer.chat_template.<name>`), templates inside string arrays and every copy of a repeated key are scanned, not only `tokenizer.chat_template`.
- **Template hash in findings**: Each template's key, length and SHA-256 are reported so it can be compared with the original model's template.
- **Tensor type table**: Sizes for every ggml tensor type through llama.cpp b13373, including NVFP4, MXFP4, Q1_0, Q2_0, F8_E4M3 and PTQ1_0.
- **Advice written for GGUF**: Every GGUF finding carries its own recommendation. None falls back to advice written for pickle or YAML files.

### Fixed
- **Silent parser stop**: The GGUF parser stopped without a word at the first metadata entry it could not read, at 1,000 entries, or at an array over 1,000,000 entries, and the file then scanned as clean. Anything after that point, including the chat template, went unchecked. Lengths are now checked against the bytes left in the file. The limits that remain (64 MB per string, 192 MB of metadata in all, 100,000 metadata entries, 1,000,000 tensors) are far above any real model, and reaching one is a HIGH finding that says the file was not fully inspected.
- **Repeated metadata keys**: A second copy of a key replaced the first before scanning, so a planted template could hide behind a clean one. Every copy is now scanned and a repeated key is HIGH (llama.cpp refuses such files).
- **Whole-file read**: The engine read each file fully into memory to hash it, so a 29 GB model could not be scanned on a 31 GB machine. Hashing now streams in 4 MB chunks. The polyglot check no longer reads the whole file when it has no HIGH or CRITICAL finding to analyze, which it did for names like `model.bin.gguf`.
- **False positives on ordinary keys and metadata**: Suspicious key words matched as substrings, so `clip.has_vision_encoder` ("code") and `general.description` ("script") were flagged MEDIUM. They now match whole words, and an architecture's own prefix (`command-r.block_count`) is left out.

### Changed
- An unsupported GGUF version, an unknown tensor type id, or a metadata or tensor table that cannot be read to the end is a HIGH finding that says what was not inspected.
- GGUF version 1 files are reported as not inspected. Version 1 used a different layout that the parser never read correctly, and current loaders refuse it.
- A metadata array of more than 4,000,000 entries has its bounds checked but its contents are not searched; this is reported at MEDIUM. Vocabulary values (`tokenizer.ggml.tokens`, `merges`, `added_tokens`, `tokenizer.huggingface.json`) are searched for stored programs but not for command words, since a vocabulary contains every word.
- Outside chat templates, a bare tool name ("PowerShell" in a model name) or a download line in a description is not a finding. Command shapes (`iex (...)`, `Invoke-WebRequest`, a download piped to a shell) still are.

### What a file scan cannot see
- A payload that was compressed or encrypted and then stored inside a tensor's own bytes. It has no marker and looks like weights. Two reviewers built such files; they scan clean.
- A Windows program built without the standard "cannot be run in DOS mode" line, stored among the weights.
- A template that builds its text through variables, `replace` filters or character codes. The piece-joining above undoes only the simple forms.
- Behavior trained into the weights.
The check that covers the first three is comparing the file's SHA-256, and the template's SHA-256 that TensorTrap now prints, with the original publisher's.

### Measured
- Qwen 9B Q4_K_M (5.63 GB) through the CLI: peak memory 5,578 MB to 94 MB with the same SHA-256. Wall time 7.1 s to 8.2 s; the program search adds 43% to hashing (4.8 s to 6.9 s).
- 20 real GGUF files (15 Nemotron builds from NVIDIA, ggml-org and two third-party publishers, 0.7 to 29 GB; 5 Qwen builds): no findings above INFO. The header and layout pass takes 1 to 3 seconds per file over a network mount.
- Program search over 166.7 GB of real weights (the same 20 files): 26 chance matches of the four-byte Linux marker, all rejected by the header check, and no findings. On a second machine the search alone ran at 1.44 GB/s.
- A stand-in built from a real model's header with a planted template, appended executable bytes, or both: CRITICAL in each case.
- Two independent reviews (one adversarial) ran against the first cut of this release. Of the attack files the adversarial review built, five that scanned clean are now caught; the two compressed-payload files and one split command in a non-template key are not, as listed above.

## [1.2.0] - 2026-03-27

### Performance
- **Streaming pickle parser**: Skips binary tensor weight data while scanning all security-relevant control opcodes. Files under 1MB use the full parser for maximum accuracy.
- **File data caching**: Each file is read once and shared across all scanners (pickle, polyglot, obfuscation). SHA-256 computed from cached buffer instead of re-reading.
- **ZIP header search optimization**: Uses Python's C-implemented `find()` instead of byte-by-byte iteration for locating ZIP local file headers.
- **Quick pickle validation**: Large files check header + STOP byte at end instead of parsing the entire opcode stream.

### Benchmark
- Tested on 133GB / 128 model files (Digital Ocean H200 GPU droplet)
- **Baseline (v1.1.0)**: 4 min 27.6 sec
- **Optimized (v1.2.0)**: 2 min 44.0 sec — **38% faster**
- Zero detection regressions — identical findings across all files

### Credits
- Performance optimizations inspired by @JustMaier's PR #28 (CivitAI)

## [1.1.0] - 2026-03-27

### Added
- **Web Dashboard**: Browser-based UI accessible via `tensortrap serve`
  - Dark-themed dashboard with scan summary, severity stats, and recent findings
  - Report browser for viewing all scan history with detailed findings
  - Live scanning with real-time WebSocket progress bar
  - Folder browser modal for selecting scan paths and report directories
  - Configuration page with save, discard, and reset-to-defaults controls
  - Scheduled daily scans via built-in asyncio scheduler
- **Background Service**: Auto-start TensorTrap on login
  - Linux: systemd user service (`tensortrap service install`)
  - macOS: launchd agent with logging to `~/Library/Logs/TensorTrap/`
  - CLI commands: `tensortrap service install/uninstall/status/restart`
- **Configuration System**: TOML config at `~/.config/tensortrap/config.toml`
  - Interactive setup via `tensortrap config init` with format selection
  - Report directory, retention, and format preferences
  - Web UI port and auto-open browser settings
  - Scheduled scan paths, time, and options
  - CLI commands: `tensortrap config show/set/init/reset`
- **Report Management**
  - Default report directory: `~/.local/share/tensortrap/reports/`
  - Automatic report retention cleanup (default: 30 days)
  - Web UI always generates JSON reports for dashboard viewing
- **New Dependencies** (optional)
  - `fastapi` and `uvicorn` as `[web]` extras: `pip install tensortrap[web]`
  - `tomli` for Python 3.10 TOML config support

### Changed
- Report directory defaults to `~/.local/share/tensortrap/reports/` instead of current working directory
- CLI report options now read defaults from config file (CLI flags still override)
- Updated README with web dashboard documentation, Windows standalone installer instructions, and configuration guide

## [1.0.0] - 2026-01-11

### Changed
- **Production Release**: TensorTrap is now production-ready
- Updated Development Status classifier to "Production/Stable"
- All features from v0.4.0 included in this stable release

### Highlights
- 100% detection rate on malicious model benchmarks
- Archive bypass detection (CVE-2025-1889, CVE-2025-1716)
- Multi-tier context analysis for reduced false positives
- Comprehensive scanner support: Pickle, SafeTensors, GGUF, ONNX, Keras, PyTorch, ComfyUI

## [0.4.0] - 2026-01-11

### Added
- **Archive Bypass Detection**: Critical security fix for CVE-2025-1889 style bypass attacks
  - **ZIP Trailing Data Scanner**: Detects malicious pickle data appended after ZIP EOCD marker
    - Finds ZIP end-of-central-directory (EOCD) and scans trailing bytes
    - Validates pickle signatures with opcode analysis to reduce false positives
    - Extracts and scans trailing pickle content for dangerous imports
  - **7z Archive Pickle Scanner**: Scans 7z archive bytes for embedded pickle (nullifAI bypass)
    - Raw byte scanning detects pickle signatures inside 7z structure
    - Works without py7zr dependency for broad compatibility
    - Scans embedded pickle content for dangerous code
  - **Archive Format Handler**: New "archive" format type for .zip and .7z files
    - Automatically scans archive files for security threats
    - Integrated with existing polyglot and obfuscation scanners
- New functions in `pytorch_zip.py`:
  - `find_zip_end()`: Locates ZIP EOCD and calculates archive end offset
  - `check_zip_trailing_data()`: Detects and analyzes trailing data after ZIP
  - `scan_7z_for_pickle()`: Scans 7z archives for embedded pickle signatures
  - `extract_trailing_pickle()`: Extracts pickle data from ZIP trailing bytes

### Security
- **CVE-2025-1889**: ZIP trailing data bypass - Attackers could append malicious pickle after
  valid ZIP archives. Scanners that stop at EOCD miss the trailing payload.
- **CVE-2025-1716 Enhancement**: Improved nullifAI 7z bypass detection - Now scans inside
  7z archives for embedded pickle data, not just detecting 7z format.

### Changed
- Added `.zip` and `.7z` to FORMAT_EXTENSIONS for proper archive handling
- `_scan_pytorch_archive()` now checks for trailing data after ZIP scanning
- `scan_pickle_file()` enhanced with 7z embedded pickle extraction and scanning

### Fixed
- Benchmark detection rate improved from 69% to 85% (11/13 samples)
- Zero false negatives on bypass techniques (previously 2 gaps)

## [0.3.3] - 2025-12-30

### Fixed
- Fix mypy type errors in `external_validators.py` and `cli.py`
- Fix lint errors (import sorting, line length, unused imports)
- Fix broken test for renamed `_check_code_structure_context` method

## [0.3.0] - 2025-12-29

### Added
- **Multi-tier Context Analysis**: Reduces false positive noise while maintaining detection sensitivity
  - **Tier 2: Context Analyzer** (`context_analyzer.py`)
    - Entropy analysis to detect compressed/encrypted regions (threshold: 7.0 bits/byte)
    - Archive structure validation (ZIP, RAR, 7z, GZIP)
    - AI generation metadata detection (ComfyUI, Stable Diffusion, Topaz, Midjourney, DALL-E)
    - Executable code context checking (ASP, PHP, JavaScript, Python, Shell)
    - Confidence scoring: 0.0-1.0 mapped to HIGH/MEDIUM/LOW
  - **Tier 3: External Validators** (`external_validators.py`)
    - exiftool integration for metadata confirmation
    - binwalk integration for archive extraction validation
    - Graceful degradation when tools not installed
- **Adjusted Severity Format**: CRITICAL-HIGH, CRITICAL-MEDIUM, CRITICAL-LOW
  - HIGH confidence: Quarantine immediately
  - MEDIUM confidence: Investigate manually
  - LOW confidence: Likely false positive
- **New CLI Options**:
  - `--context-analysis/--no-context-analysis`: Enable/disable context analysis (default: enabled)
  - `--external-validation/--no-external-validation`: Enable external tool validation
  - `--confidence-threshold`: Minimum confidence to report (0.0-1.0, default: 0.5)
  - `--entropy-threshold`: Entropy threshold for compressed detection (default: 7.0)
- **Enhanced Report Output**:
  - Console shows adjusted severity with confidence percentage
  - Reports include context analysis reasons and external validation status
  - Summary shows confidence level breakdown

### Changed
- Polyglot scanner now uses `scan_polyglot_with_context()` for enriched findings
- Engine passes context analysis options through scan pipeline
- Report generators display adjusted severity and confidence information

### Fixed
- False positives from AI-generated images with embedded metadata (ComfyUI workflows)
- False positives from high-entropy regions in compressed image data
- Pattern matches in random binary data incorrectly flagged as threats

## [0.2.0] - 2025-12-12

### Added
- **Polyglot scanner**: Defense-in-depth detection for image/video polyglot attacks
  - Extension mismatch detection (magic bytes vs file extension)
  - Archive-in-image attacks (ZIP/7z appended to valid images)
  - Pickle-in-image attacks (pickle bytes embedded after image data)
  - Double extension tricks (model.pkl.png)
  - SVG script injection (`<script>`, `onclick=`, `javascript:`)
  - Metadata payload detection (code patterns in EXIF/XMP)
  - Trailing data detection after image end markers
  - Video container analysis (MP4/MKV attachment scanning)
- **ONNX scanner**: Detects path traversal vulnerabilities (CVE-2024-27318, CVE-2024-5187)
- **Keras/HDF5 scanner**: Detects Lambda layers, embedded pickle, suspicious config patterns
- **YAML config scanner**: Detects unsafe deserialization (CVE-2025-50460) and code execution
- **ComfyUI workflow scanner**: Detects vulnerable nodes (CVE-2024-21576, CVE-2024-21577)
- **PyTorch ZIP extraction**: Scans internal pickle files within PyTorch archives
- **Magic byte detection**: Identifies file formats by content, not just extension (CVE-2025-1889)
- **7z archive detection**: Detects nullifAI bypass technique (CVE-2025-1716)
- **Obfuscation detection**: Base64, hex encoding, compression, high entropy analysis
- Support for .onnx, .h5, .hdf5, .keras, .yaml, .yml, .json extensions
- Support for image formats: .png, .jpg, .jpeg, .gif, .bmp, .webp, .svg
- Support for video formats: .mp4, .mov, .avi, .mkv, .webm

### Changed
- Protocol-aware pickle validation to reduce false positives in polyglot detection
- Stricter validation requiring GLOBAL opcode with module structure for protocol 2/3

### Security
- CVE-2024-27318: ONNX path traversal via external_data
- CVE-2024-5187: ONNX arbitrary file read
- CVE-2025-50460: YAML unsafe deserialization
- CVE-2024-21576: ComfyUI HueAdjust eval vulnerability
- CVE-2024-21577: ComfyUI ACE_ExpressionEval vulnerability
- CVE-2025-1889: Pickle files with non-standard extensions
- CVE-2025-1716: nullifAI bypass using 7z compression

## [0.1.0] - 2024-12-11

### Added
- Initial MVP release
- Pickle file scanner with dangerous import/opcode detection
- Safetensors file scanner with header validation
- GGUF file scanner with CVE-2024-34359 template injection detection
- CLI interface with `scan`, `info`, and `version` commands
- JSON output format for tooling integration
- Rich console output with color-coded severity levels
- SHA-256 file hashing
- Recursive directory scanning
- Comprehensive test suite

### Security
- Safe pickle analysis using `pickletools.genops()` (no code execution)
- Detection of 30+ dangerous Python modules
- Known malicious call pattern matching
- Jinja template injection detection for GGUF files
