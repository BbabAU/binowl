# Changelog

All notable changes to binowl are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **`binowl packers` — PE packer family signature table (M3.4, 2026-12-09)** —
  six-family section-name criteria in two evidence tiers: UPX `verified`
  (proven against a real packed sample) and VMProtect / Themida / Enigma /
  ASPack / MPRESS `documented` (literature-level section names); every hit
  carries its `criteria_tier`, and a miss is reported as `not-in-known-list`
  with a first-class `incompleteness` statement (R77: a name blacklist can
  never assert "not packed"). Registered through the BMP v1 module registry
  (zero kernel changes, `binowl packers` CLI auto-discovered); ships four
  self-constructed family fixtures with reproducible SHA-256. Tests 223 → 242;
  public-clone matrix 221 passed + 17 skipped, 0 failed.

### Changed
- **Rich-header MSVC decode: authoritative prodid naming (O1 closed, 2026-12-05)** —
  `decode_rich_compiler` now embeds the full 270-entry `PRODID` map extracted
  from the CodeView debug info of `msobj140-msvcrt.lib` (Microsoft internal
  `prodids.h` enum, VS2015 toolchain; A/B build variants cross-checked, zero
  divergence). Every Rich `comp.id` entry now carries `name` + `role`
  (compiler/linker/implib/…); unknown prodids degrade honestly to `None`.
  Fixes a semantic bug: the top-level build in `MSVC(modern, bNNNNN)` was
  taken from the highest-count `[0x80,0xFF]` entry, which on real samples is
  often `Implib900` (VS2008 SP1 import-lib tool, b30729) rather than the
  actual compiler — the string now reports the highest-count `Utc*` compiler
  entry (e.g. `Utc1900_CPP`, b32420). The `msvc_modern` domain narrows from
  `[0x80,0x105]` to the VS2015+ toolchain segment `[0xFD,0x10E]`, which
  correctly excludes pure-VS2008 builds and resolves the previously stated
  VS2010-SP1 ambiguity. `Implib900`/compiler "prodid reuse conflict" recorded
  on 2026-11-17 is retracted: the Microsoft enum shows a single unambiguous
  mapping; the community skochinsky PRODID_MAP uses a different value space
  and is demoted to unverified reference. Still not reported: VS release
  names for the `Utc1900` segment (reused across VS2015–VS2022, build-only
  differentiation; needs cross-version samples). Evidence:
  `learning/artifacts/2026-12-05/O1_msobj/` (extractor, JSON map, A/B libs).
  Same-day benchmark on a real VS2019 build host (cl 19.29.30159, x86+x64
  pair): `Utc1900` segment reuse **confirmed** (VS2015→VS2019 same prodid
  segment), `build` field proven to be the toolchain version third component
  (30159 ↔ banner 14.29.30159.0), and the CRT-static-lib multi-generation
  coexistence mechanism identified (highest-count entries belong to the CRT
  era, not the current build). Top-level `b` therefore anchors the **linker**
  entry (single-shot semantics; `MSVC(modern, b30159)` reproduced the host
  banner exactly on both samples); compiler-count fallback retained.

### Added
- **Module protocol BMP v1 (`PROTOCOL.md`)** — plug-in architecture for the
  package: every functional module self-describes via a `MODULE_META` dict
  (the single registration point), `binowl/registry.py` discovers modules by
  file-system scan (defensive loading, a broken module degrades instead of
  crashing), and `tests/test_protocol.py` machine-checks the contract
  (conformance all-PASS = attach is legal). Introspection:
  `python3 -m binowl.registry`. Attaching or detaching a module requires no
  kernel edits; detached modules' tests are skipped with a stated reason.
- **`binowl iat <file> [--repair OUT]`** — PE import-table view at the thunk
  level. For every `IMAGE_IMPORT_DESCRIPTOR`, walks the twin tables —
  ILT (`OriginalFirstThunk`, names) and IAT (`FirstThunk`, loader-resolved
  addresses) — and classifies each entry: `UNBOUND` (IAT == ILT on disk,
  loader will refill), `MISMATCH` (bound / packer-rewritten / dump residue —
  statically indistinguishable, stated as such), `NOILT` (ILT erased, state
  honestly unavailable). `--repair OUT` writes ILT values back into the IAT —
  a static byte-level unbound-state restore (the post-unpack "unwind IAT"
  step in miniature), never executing the file. New module `binowl.iat`
  (`parse_iat`, `repair_iat`, `render`); self-constructed three-state
  fixtures (`iat_bound.exe` / `iat_hijack.exe`, regenerable via
  `tests/make_iat_samples.py`) + cross-validation against `pefile`
  (`DIRECTORY_ENTRY_IMPORT`, 64/64 functions on a real launcher sample;
  `pefile`'s `imp.address` is a VA, compared after subtracting `ImageBase`).
- **`binowl map <file> [--to-offset ADDR]...`** — static memory-map view.
  ELF: every `PT_LOAD` with its file-backed range, zero-fill tail (`.bss`),
  page range and page-level overlaps. PE: header region and every section
  (`VA = ImageBase + RVA`, padding tail beyond `VirtualSize` flagged), with a
  default-layout (non-ASLR) image base. `--to-offset` translates one or more
  virtual addresses to file offsets; `<no file backing>` is reported for
  zero-filled or unmapped addresses instead of a made-up offset.
- New module `binowl.map` (`elf_memory_map`, `elf_vaddr_to_offset`,
  `pe_memory_map`, `pe_rva_to_offset`).
- New module `binowl.runtime` (Linux) — runtime load-address diffing:
  `spawn_stopped(path)` forks + execs under `PTRACE_TRACEME` and leaves the
  child stopped right after exec (kernel mapping done, no user code run), so
  `/proc/<pid>/maps` can be read without races; `read_maps` / `parse_maps`;
  `elf_runtime_diff` cross-checks every file-backed `PT_LOAD` against the
  kernel rows (consistent load base — non-zero for PIE, zero for non-PIE,
  per-page offset and permission equality). A CLI wrapper is planned for the
  M3.2 milestone; today the API is module-level only.
- `elf.parse()` program-header tuples now carry `p_memsz` as a 6th field.

### Fixed
- `pe.rva_to_raw()` — also consumed by the export parser:
  - RVAs inside the header region `[0, SizeOfHeaders)` now map 1:1 to the
    file instead of returning `None`.
  - RVAs in a section's zero-filled virtual tail
    `[VA + RawSize, VA + VSize)` now return `None`. Previously the function
    returned an offset **past the section's raw data** (confirmed on real
    samples: offsets ≥ `PointerToRawData + SizeOfRawData`). Export output on
    all fixtures is unchanged.

### Changed
- **`elf.parse()["phdrs"]` tuples grew from 5 to 6 fields** (`p_memsz`
  appended). Code that unpacks them positionally must be updated.

### Notes
- Divergence from `pefile.get_offset_from_rva`, measured point by point:
  file-backed and padding-tail addresses agree; for a section's zero-filled
  virtual tail `pefile` returns an offset past the section's raw data while
  binowl reports `<no file backing>`; addresses in gaps that no section
  covers (binowl: `<no file backing>`, `pefile`: identity mapping) are a
  documented gray zone — a `limitations` entry is planned.
- Regression suite 130 → 181 assertions; on the public clone 164 pass and
  the sample-dependent remainder skips with explicit reasons.
- Naming caveat: the MCP tool `binowl_map` lists segments/sections, whereas
  the CLI `binowl map` prints the file-backed/zero-fill view. Reconciling the
  two is planned for the next minor release.

## [0.2.0] - 2026-11-22

### Added
- **`limitations` protocol** on `binowl_info` and `binowl_map`: every MCP payload
  now carries a structured list of what the result does *not* claim —
  `{code, detail}` entries for stripped binaries, packed samples (no section
  table), static binaries, missing Rich header, and byte-level-only anti-debug
  observations. The key is always present; an empty list means no caveats.
  Agents can reason about confidence, not just parse output.
- **Agent integration guide** in README (Claude Code one-liner +
  Cursor/Codex `mcp.json` snippet).

## [0.1.0] - 2026-11-22

### Added
- Hand-rolled **ELF parsing** (pure Python, no `pyelftools`): headers, section
  table, program headers, dynamic info, symbols, relocations.
- **checksec**: NX / RELRO / PIE / W+X segment audit for ELF targets.
- Hand-rolled **PE parsing**: headers, sections, imports, exports, and the
  doubly-anchored **Rich header** decode (build-tool fingerprint).
- **Packer & compiler fingerprints**: UPX ($Sign section layout + `UPX!`
  magic), MSVC family hints — every judgement spells out its evidence and
  honestly reports `unknown` / `n/a` instead of guessing.
- **`anti_debug_hints`**: byte-level static hints for five common anti-debug /
  anti-analysis API families, with explicit confidence tiers.
- **Three interfaces**: `binowl <file>` one-shot triage (auto ELF/PE
  detection, `--format` override, semantic exit codes 0/2/3), `binowl fp`
  fingerprinting, and `binowl mcp` — an MCP-stdio server exposing
  `binowl_info` / `binowl_map` for agent workflows.
- **Engineering**: 130-assertion regression suite cross-validated against
  `readelf` / `objdump` / `pefile`; GitHub Actions CI matrix (Python 3.9 +
  3.12); 14 self-constructed fixtures with regeneration scripts and a
  provenance manifest (system/third-party binaries excluded from
  redistribution; related tests skip with reason).

### Notes
- Formerly **rekit** — renamed to `binowl` after a name collision on both
  PyPI and GitHub. Same codebase, same history.
