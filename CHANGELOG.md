# Changelog

All notable changes to binowl are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-25

### Fixed

- **UPX-packed PE files now get a tamper state (2026-12-24, queue batch D).** Every PE
  result used to say `unknown` because the PE checksum was not recomputed. The
  recompute is implemented from the UPX 5.0.2 source, not from an ELF analogy:
  `c_adler` is the adler32 of the compressed output (`src/packer.cpp`, end of the
  compress step), and in a PE file the compressed stream starts at the UPX1
  section's raw data (`src/pefile.cpp`, `pack0`: `[ident + header] + packed_data +
  unpacker …`; PE has one stream and no per-block headers). `intact` when it
  recomputes, `modified` when it does not, `unknown` only when the claimed stream
  fits in no section. Two real samples (one packed by the official 5.0.2) recompute;
  one flipped byte in the stream is flagged. Two older defects surfaced in the same
  cut and were fixed: the tamper state only existed when the header layer was the
  layer that matched, so an ordinary UPX file with intact section names carried none
  (every PE layer now attaches the header facts), and the CLI's evidence label
  inferred the matching layer from the presence of a `packheader` key, which then
  mislabelled a section-name hit (each layer now states its own name). The HTML
  report shows the tamper state and labels `u_file_size` for PE as a declared
  value. The layout where the ident + header bytes spill into the section
  (`ic > 0`) is implemented from the source rule but has not been seen in a real
  sample. Sealed hold-out v6, names intact and ablated: 47/47 recalled, 0/28 false
  alarms, unchanged. Tests: `test_tamper_state.py`.
- **`cryptolib`: the SHA-256 K criterion never matched a little-endian table
  (2026-12-24).** The little-endian form of the first four K constants had two bytes
  copied wrongly when the criterion was written on 2026-12-21, so it could not match
  anything on x86; the little-endian *form* existed all along, which is why the miss
  was twice blamed on the wrong cause (inlined immediates, then "big-endian only").
  Corrected from the standard constants; five real libraries (libcrypto, libsodium,
  GnuTLS, libgcrypt, mbedTLS) now match and the tier moved from `documented` to
  `verified`. The synthetic positive in the test had been copied from the criterion
  string, so it was wrong in the same way and stayed green; positives are now
  generated from the standard constants and a test asserts that the criterion
  strings equal the generated values. On the CREBench binaries the covered recall
  went from 83% to 100% at `-O0` and from 17% to 33% at `-O3`.
- **`binowl html` byte count (2026-12-20 health check).** The completion message printed the
  *character* count as "bytes", which is smaller than the on-disk size whenever the report contains
  non-ASCII text. It now prints the UTF-8 byte count, equal to the file size on disk
  (verified: message 14442 = on disk 14442).
- **Real-sample hardening batch from the 2026-12-19 calibration** — changes
  made by an earlier session on 2026-12-19 (five separate working cuts) and
  logged here afterwards from the code and the tests, not from notes; they
  span Fixed, Changed and Notes below.
  - **Lying section tables no longer take the parser down.** Real MEW-packed
    samples declare raw section ranges beyond the end of the file. `pe.py`
    (string reads: offset None, out of range, no NUL terminator) and `iat.py`
    (descriptor loop, IAT/ILT reads, hint/name) now degrade instead of raising;
    an out-of-range read used to turn every table-dependent verdict into a parse
    error. Tests: `test_pe.py`, `test_iat.py`.
  - **Export-table loops are bounded.** `parse_exports` had four gaps: the
    directory header, the `eat` derivation, the name/ordinal loops and an
    unbounded function count (`nfuncs = 0xFFFFFFF0` is a denial-of-service
    shape). A shared `_table` helper applies one semantic: address without file
    backing → guarded, per-item bounds → truncated, loop cap →
    `min(count, 1 << 20)`. Tests: `test_exports_bounds.py` (4).
  - **Rich-header compiler decode: two gates removed that misclassified real
    samples.** The `modern` gate required build ≥ 0x7000, calibrated with one
    VS2019 sample; it rejected every VS2015/VS2017 build (ElectroRAT: 12
    prodids, builds 26213–28612). The `legacy` gate required build < 0x8000,
    broken by CryptoLocker's VS2012 Update 3 (build 60610 = 0xECC2). The legacy
    branch now also derives a compiler string from the linker entry, as the
    modern branch does. Tests: `test_fingerprint.py` (34).
  - **MPRESS section names carry a leading dot.** Real samples use
    `.MPRESS1` / `.MPRESS2`; the table written from documentation on 2026-12-09
    had `MPRESS1` / `MPRESS2` and missed both real samples. The tier stays
    `documented`. Tests: `test_packers.py`.

### Changed

- **Attacker-controlled bytes are escaped at the printing layer
  (`binowl/_render.py`).** Section names, imports, exports and symbols can
  contain non-printable bytes; a raw MEW binary's section name reached the
  terminal as NUL and U+FFFD, an escape-sequence injection surface. `pe.py` and
  `elf.py` print names through one shared sanitiser; the data layer keeps the
  raw bytes, the same split as `html.escape` in the HTML report. Tests:
  `test_render_sanitize.py` (2).
- **`binowl --help` lists the subcommands.** `html`, `mcp` and `modules` are
  handled before argument parsing and were invisible in the help text; they are
  now listed in the epilog, with a regression test in `test_html.py`. No
  behaviour change.
- **`tests/build_samples.py` is safe to invoke (2026-12-19, after an
  accident).** It had no argument parsing: any invocation, including `--help`,
  rebuilt the fixtures and rewrote `tests/m2_manifest.json`, dropping entries
  that other scripts had added. Now: no arguments → usage only, no side
  effects; `--build` → rebuild and keep the unmanaged entries, backing up the
  manifest first; `--check` → read-only. `--check` now treats every `elf*` kind
  as ELF, so the Go and Rust entries are judged instead of failing, and the
  ELF32 `e_shnum` offset is corrected to 0x30 (the same memory error as in
  `fingerprint`, third copy). `--check` reports 21/21 on this machine.
- **`packers` no longer raises on a truncated or unsigned PE (2026-12-19,
  found by fuzzing).** `detect_packer_family` raised `struct.error` on an MZ
  file shorter than 64 bytes or without a PE signature. The CLI caught it and
  returned 3, but the HTML report and the MCP tool crashed on the same bytes.
  It now returns a fourth semantic, `unparseable`: no verdict was made, which
  is neither "not packed" nor "not in the known list". The CLI exit code for
  that case is still 3 (parse level). A permanent, seeded fuzz regression
  (`tests/test_fuzz_parsers.py`) feeds 600 mutants and 104 CLI calls through
  the packer library and the CLI and asserts: no exception, exit codes in
  {0, 2, 3}, bounded time. A deeper one-off run on 2026-12-19 (20,000
  mutants, 2,800 CLI calls across seven entry points) found no further escapes;
  slowest library call 1 ms, slowest CLI call 35 ms.

### Notes

- **Tests derive their paths instead of hard-coding this machine's (2026-12-20 health check).** Fourteen
  test/bench files under `tests/` pointed at sample and tool directories through literal absolute
  home-directory paths; they now resolve them relative to the file. Behaviour is unchanged on the development
  machine (the same paths resolve; pytest 451 passed / 1 skipped before and after) and on a clean
  clone the real-sample tests skip exactly as before. In the same pass `tests/verify_fingerprint.py`
  stopped deriving its expected counts from hard-coded 3 / 13 (the 2026-11-16 fixture size): it
  exited 1 although every row passed, because the manifest had grown to 21 samples; expectations now
  come from the manifest (4/4 UPX recalled, 17/17 negatives, 21/21).
- **Protocol BMP v1.3.** `registry.py` no longer treats `_`-prefixed internal
  modules as candidates; the conformance suite caught `_render` on arrival
  (third self-catch). `PROTOCOL.md` revision table updated.
- **MCP limitations text synced with the ELF packer layer.** `binowl_info` and
  `binowl_map` on an ELF now carry the packer verdict's boundary: a hit states
  the structural fact and the `c_adler` recompute status (MATCH / MISMATCH /
  not evaluated); no hit states that the ELF table covers UPX only and that
  "not in the known list" does not mean "not packed". Before, the only hint was
  "section table empty — typical of packed binaries".
- **Version bumped to 0.3.0** (unreleased until the push). Under 0.x a minor
  bump signals a potentially incompatible batch; the 2026-12-16 and 2026-12-19
  feature sets are far beyond a patch.
- **Cross-checked against Detect It Easy v4.0.0 (2026-12-19, no product
  change).** 55 samples run through both tools (including three paired
  unpacked originals as negative controls — neither tool reports a family for
  them); expectations taken only from
  locked fixture values, the packed-PE reference set and byte-verified facts,
  never from DiE's verdicts. Result: every family in binowl's table that had an
  independent expectation was found by both tools with no miss and no false
  positive (14 samples). binowl found two Enigma Virtual Box samples that DiE
  did not report even with deep scan (section names `.enigma1`/`.enigma2`).
  DiE found FSG and MEW samples that are outside binowl's table — the
  `not-in-known-list` verdict already says so. One FSG sample was missed by
  both tools; cause not established. One compiler gap surfaced: for two Delphi
  DLLs without a Rich header binowl reports no compiler while DiE names Delphi;
  the files contain `Borland`/`Delphi` strings, so a byte-verifiable criterion
  is possible (candidate, not implemented). Script: `tests/bench_die.py`;
  record: `learning/artifacts/die_benchmark_2026-12-19.md` in the learning
  workspace.

### Added
- **North star page (2026-12-24).** A one-page statement of who the tool is for,
  what problem it solves, the three mechanisms behind it (evidence layer, ruler,
  loop) and what is out of scope; a short English section at the top of the README
  links to the full Chinese page (`NORTH_STAR.md`).
- **ELF packer entry patterns now carry a discrimination figure (2026-12-24, queue
  batch E).** Each of the five ELF entry-point patterns is recorded with its
  discrimination in bits — the chance that its fixed bytes turn up by accident in
  a corpus of unpacked ELF binaries on this machine, taken as −log2. It is the same
  estimator as for the PE patterns, applied to ELF's own corpus (the PE byte
  distribution was rightly never used here). They range from 164.9 to 302.7 bits;
  the two lowest contain a run of `0xCC` padding, where adjacent equal bytes are
  common. A floor of 100 bits is recorded for anything entering the table later
  (only upward). Admission itself is unchanged: zero false alarms on the negative
  samples. Corpus: 67 files, 8.7 MB, digest recorded; on a machine whose corpus
  differs, the reproducibility check is skipped with that reason while the
  recorded-figure check still runs. Script: `tests/elf_ep_bits.py --table`.
- **ELF packers: Ezuri (fifth ELF family).** Same entry-point layer as the first ELF batch: the
  loader stub sits at a constant address (0x55570) and its first 48 bytes are identical across
  five samples. The stub shares 46 of 48 bytes with Pakkero's second form (common loader lineage,
  noted in the table) but the two families are told apart by the pattern face. Sealed hold-out v6
  (80 entries): both sealed Ezuri positives are recognised with names intact and ablated; zero
  false alarms.
- **ELF packers: MidgetPack, Pakkero, Ward (UPX was the only ELF family).** A new entry-point
  criteria layer for ELF files translates the entry virtual address to a file offset through the
  program headers and matches 48-byte patterns there (5 / 2+3 / 5 real samples from the
  dataset-packed-elf research set; the labels come from the dataset directories — no official
  tools were available to re-verify the packing facts). ELF32 is honestly unsupported for now
  (the first dataset is amd64-only). Discrimination bits are not recorded for ELF patterns —
  the PE byte-frequency model does not transfer, so the gate is a zero-false-alarm face over
  every negative instead. ELF section-name ablation (zeroing the string table) was added to the
  scorer, and the three new families survive it. On the sealed hold-out set (78 entries) all six
  sealed ELF positives are recognised in both states with zero false alarms.
  `tests/elf_ep_derive.py` derives the patterns; `tests/test_elf_families.py` pins them.
- **New judgment module `binowl/cryptolib.py` — crypto library fingerprints
  (2026-12-21, M3.5③ first cut of the two-cut split).** Library-identity layer
  (11 families; 5 verified against real system libraries on this machine:
  OpenSSL / libsodium / GnuTLS / libgcrypt / mbedTLS) plus an algorithm-constants
  layer (8 criteria; verified: ChaCha sigma, Salsa20 "expand 16-byte k", AES
  S-box, CRC32 table; documented table-form-only: SHA-256 K, MD5 T, SHA-1 init
  — the five real libraries inline those as immediates, so the table form only
  matches vendored C implementations; TEA/XXTEA delta is a *weak* 4-byte
  constant with disclosed false-positive domains — it occurs in libraries
  with no TEA implementation). Output keeps the blacklist semantics (R77):
  `not-in-known-list` never claims "no crypto"; verified/documented tiers are
  never mixed. 18 new tests; module auto-discovered via BMP v1 (zero
  registration). CLI/MCP integration and fixtures registration are the second
  cut (next silver day).
- **Entry-point patterns now carry a discrimination score.** Each pattern
  records how unlikely its fixed bytes are to turn up by chance in ordinary
  programs, in bits, computed on 7.1 MB of unpacked samples. Adjacent fixed
  bytes are scored with byte-pair statistics, because runs of 0x00 are common
  in code and scoring each byte on its own overstates the strength. A pattern
  must score at least 35 bits to stay in the table; the floor comes from a
  false-alarm budget (up to ten patterns tried per file, one false alarm
  allowed per billion files), not from fitting the data. The score appears in
  the evidence line. The weakest pattern is MEW at 41 bits, the strongest is
  MPRESS at 238 bits. `tests/ep_pattern_derive.py --table` recomputes them.
- **Harder to hide a packer by renaming sections; tamper state; cross-version check.**
  Three criteria layers were added so that a verdict does not rest on section
  names alone: a section-table structure layer (Enigma Virtual Box and NSPack
  are recognised by constants in their section tables), an entry-point
  pattern for Themida, and a UPX header layer for PE files (UPX stores a
  checksummed pack header right before the first section's data; the layout
  and the checksum are taken from UPX's own source). On the sealed hold-out
  set, with section names erased, packed samples recognised went from 21/28
  to 28/28; false alarms stayed at 0/28 and results with names intact did not
  change. UPX results now carry a `tamper` field: `intact` when the stored
  checksum recomputes, `modified` when it does not, `unknown` when it cannot
  be recomputed (UPX 5.x ELF files; PE files stayed in this state until
  2026-12-24, see Fixed above). DiE did not flag a sample with one changed byte as
  modified; binowl did. A cross-version check with three official UPX
  releases (3.96, 4.2.4, 5.0.2) on four benign inputs recognised all 12
  packed files with names intact and erased; only UPX was available in
  several official versions, so the check covers one packer family. The CLI
  now names the layer that matched instead of always saying "section name".
  Tests: `test_name_erasure.py`, `test_tamper_state.py`.
- **Three more packer families: NSPack, PECompact, WinUpack (11 known).**
  How each one is recognised was decided from real samples, not assumed:
  NSPack by its section names (`nsp0` / `nsp1`, identical in all three
  development samples — its entry point is data, so there is no byte
  pattern; without section names it is recognised by the section-table
  structure layer described above);
  PECompact only by entry-point bytes (its section names are the generic
  `.text` / `.rsrc`); WinUpack by either (section name `.Upack` in two
  samples, or one of two entry-point forms in the others). The hold-out
  samples for these families were sealed **before** any criterion existed,
  so they are an out-of-sample test by file (they share the dataset and
  packer builds with the development samples, which is recorded as a
  limit). On that set: 28/28 packed samples detected with section names
  intact, 21/28 with them erased, false alarms 0/28 in both cases. Tests:
  `test_new_families.py`, `test_bench_score.py`.
- **Calibration loop v1 (2026-12-19, `TASK_calibration_loop.md`) — "did it get
  better?" is now a number.** `tests/bench_score.py` scores binowl against a
  sample set per criterion family and reports recall / false-alarm rate
  separately for packer families, ELF facts (machine / type / entry / needed,
  expected values from `readelf` + system `elf.h`) and the compiler string.
  Expectations never come from binowl and DiE is never used as a trust root;
  samples without an independent expectation are listed as unjudged, not
  silently counted. A sealed hold-out set must be scored with its stored
  expectations (`--elf-expect`) and the scorer refuses to run if a sample's
  sha256 has changed. `--history` appends one row per scoring run to
  `learning/dashboard/bench_history.jsonl`, which feeds a recall trend line on
  the dashboard (the dashboard's pytest trend caption was hard-coded to an old
  value; it is now computed). First two points on the development set: packer
  recall 77.8% → 100%, false alarms 0% → 0%. Tests: `test_bench_score.py`.
- **Entry-point stub patterns: 1 → 6 (FSG, UPX ×2, MPRESS, ASPack, MEW).** A
  section-name verdict disappears as soon as section names are renamed or
  wiped, so the byte-level layer now covers more families. Every pattern is
  derived with `tests/ep_pattern_derive.py` from the bytes at the entry point
  of **at least two real samples of the same family**, must keep at least 8
  fixed bytes, and is checked against 37 other PEs with section names intact
  and erased. Patterns may start with a gap: UPX 5.0.2 puts a short check in
  front of its stub, and a pattern pinned to the very first byte missed all
  of those files (the sealed hold-out set scored 0/3 with section names
  erased before this was fixed). Measured with the scorer's new
  `--ablate-section-names` mode — development set, section names erased:
  packer recall 27.8% → 83.3%, false alarms 0%; with names intact 100% / 0%.
  Still not detected by bytes: Enigma (its two samples share nothing at the
  entry point) and Themida (one real sample only). The MEW pattern was then
  widened: a second, larger sealed hold-out set (55 entries) showed that two
  further MEW samples were missed with section names erased because one byte
  had been pinned to `0x40` where real samples vary. On that set: 22/22 packed
  samples detected with section names intact, 17/22 with them erased, false
  alarms 0/28 in both cases. Tests: `test_ep_stub.py`, `test_bench_score.py`.
- **FSG and MEW added to the packer table (real-sample evidence).** MEW is
  detected by its section name (both real samples carry a first section named
  `MEW`). FSG zeroes its section names, so it is detected by an entry-point
  stub byte pattern taken from the two real samples (`PACKER_EP_SIGS`; the DiE
  signature file was used only as a hint). Section names are now compared as C
  strings (cut at the first NUL) — the real MEW sample's name is
  `MEW\0F\x12…`, which the trailing-NUL-only strip missed. `known_families`
  grows from 6 to 8 (`UPX, VMProtect, Themida, Enigma, ASPack, MPRESS, MEW,
  FSG`). Acceptance: all 4 calibration samples hit, 40+ other PEs (unpacked
  controls, every other family, fixtures, theZoo) produce no FSG/MEW verdict.
  Tests: `test_packers_b2.py`.
- **Non-MSVC toolchain hints (`lang.toolchain_hints`, documented tier).** For
  PE files without a Go/Rust verdict, `binowl lang` now reports string-level
  hints: `Delphi/Borland` (needs both `Borland` and `Delphi`) and `MinGW`
  (`GCC: (`). **Packed files carry a caveat**: the Enigma-packed samples
  contain the same Delphi strings because the protector stub itself is written
  in Delphi, so on a packed file the hint is labelled as possibly belonging to
  the stub, not the original program. Also exposed in the HTML report and in
  the `binowl_lang` MCP payload (`toolchain_hints`). Tests:
  `test_toolchain_hints.py`.
- **Changed contract in `binowl lang`:** on a non-Go/Rust PE that has a
  toolchain hint the exit code is now 0 instead of 2 (there is a reportable
  result); with no hint it is still 2. Pass `--packed` when you already know
  the file is packed.
- **ELF32 support + `out-of-scope` packer semantics (2026-12-19, real-sample calibration)** —
  **Why:** the ELF parser had been ELF64-only since 2026-11-06 and was never
  backed by a real 32-bit sample. The first ELF malware batch (theZoo:
  Wirenet i386, Mirai.B ARM, Linux.Encoder.1 i386/x64) crashed every 32-bit
  file: the 64-bit header layout was applied verbatim, producing `e_shoff`
  values in the 2^53 range.
  - `elf.py`: class-aware parsing for ELF header / program headers / section
    headers / dynamic entries / symbols, endianness honoured throughout.
    `SHT_REL` (relocations without addend — the form used by ELF32) is now
    decoded, with ELF32 `r_info` splitting (sym index << 8 | type) and
    per-machine relocation names (i386 / ARM). RELR decoding parametrised by
    word size (ELF32 = 31-bit bitmaps). A section table whose offset lies
    outside the file yields an empty table instead of a crash.
  - `fingerprint.py`: the two hand-rolled ELF section readers (both
    ELF64-hardcoded) merged into one shared `_elf_shdrs` helper.
  - `tests/make_minelf32.py` + `test_elf32.py`: self-constructed i386,
    ARM (little-endian) and ARM (big-endian) fixtures with `.rel.dyn` /
    `.rel.plt`; 23 new assertions incl. `readelf -rW` line-by-line parity.
    Real samples stay out of the distribution set (path reference + skip).
  - Cross-validation on the six real ELF samples vs `readelf`: entry /
    section count / program-header count / ELF type 36/36; program-header
    five-field cells 20/20; relocation type names 6/6; dynsym
    bind/type/name 540/541 (the one difference is readelf printing a section
    name for a SECTION symbol whose `st_name` is 0).
  - **Changed semantics:** `detect_packer_family` now returns
    `semantic: "out-of-scope"` for non-PE input instead of
    `not-in-known-list`. The old label literally claims "looked, not found",
    but no check was performed; over MCP it was returned for a UPX-packed
    ELF. `family: None` (no false positive) is unchanged; the CLI already
    exited 2 for non-PE, now the library and MCP entry points say the same
    thing. `verify_m34_packers.py` A2 updated accordingly.
    *(Superseded later the same day for ELF input: once the ELF criteria
    layer below existed, an ELF file became "judged, not found" again, so
    ELF returns `not-in-known-list`; `out-of-scope` now applies to input
    that is neither PE nor ELF.)*
  - **Changed (display only):** `binowl map` labels LOAD segments by their
    LOAD ordinal in all three places (entry landing, `--to-offset`, list).
    Previously the first two used the program-header index, so on Mirai ARM
    the same segment was printed as `#1` and `#0`.
  - **Known gap, not fixed:** `binowl packers` has no ELF packer criteria of
    its own; UPX on ELF is detected by `fp` / `binowl_info` only. Relocations
    are decoded for every machine, but type names exist only for x86-64 /
    i386 / ARM (others fall back to `R_mach<N>_<n>`). Two mistakes made
    while implementing this change, both caught by real samples / `readelf`
    rather than by review: `sh_flags` is 8 bytes in ELF64, and
    i386/ARM use `R_*_JUMP_SLOT`.
  - Tests 306 → 329, all green; `verify_m34_packers.py` A1–A5 ALL PASS.
- **ELF packer criteria layer: UPX PackHeader parsing + two latent bugs
  (M3.4③, 2026-12-19, TASK_elfpackers.md)** —
  **Why:** real ELF malware (Linux.Encoder.1, ransomware) is mostly UPX-packed,
  yet `packers` had no criteria for ELF at all, and `fingerprint` missed the
  i386 variant.
  - `binowl/packers.py` is now a cross-format packer library: the PE
    section-name table is unchanged; ELF gets a structural layer that reads
    the **UPX PackHeader at EOF-36** (32-byte header + 4 trailing bytes).
    A hit requires `UPX!` magic ∧ header checksum `p[31] == sum(p[4:31]) % 251`
    ∧ an ELF-family format id ∧ header version ≥ 10. Every field of the
    header is reported (version, format, method, level, filter, cto, n_mru,
    u_file_size, u_len, c_len, adlers) plus the stub's own `$Id: UPX x.y`.
  - **Layout taken from the UPX source** (`src/packhead.cpp`,
    `src/stub/src/include/linux.h`, `src/conf.h` at ef0ffcd, 2026-12-16),
    not from memory: three assumptions made while researching (a 32-bit
    adler checksum, a trailing magic at EOF-4, identical field order for
    little- and big-endian formats) were all disproved by the real bytes.
    Only the version ≥ 10 layout is parsed; older headers are not matched
    and the incompleteness statement says so.
  - **Verified vs declared, kept apart:** the header checksum,
    `u_file_size`, format ↔ `e_machine` and the cross-check with the
    official `upx --fileinfo` are independently verified (5/5 samples:
    header version 13 and 14; methods NRV2B_LE32, NRV2E_LE32, LZMA).
    `u_len` / `c_len` / `u_adler` / `c_adler` are listed under
    `declared_not_verified`: `u_adler` equalled the adler32 of the paired
    original file on 1 of 2 real pairs, the x64 pair did not match and the
    reason was not found. The `l_info` cross-check held on header version 13
    (2/2) and does not apply to version 14, where UPX 5.x changed the layout;
    it is reported as an observation, never used as a criterion.
  - **Bug fixed — `fingerprint._elf_shnum`:** the ELF32 `e_shnum` offset was
    0x2C, which is `e_phnum`; the correct offset is 0x30. Written from
    memory in November and never exercised, because no 32-bit real sample
    existed until today. This was the real cause of the i386 UPX miss — not,
    as I first told the user, "this variant keeps two section headers"; that
    conclusion came from the buggy read itself and was corrected in session.
  - **Bug fixed — HTML report crashed on every packer hit:** the hit payload
    never carried `known_families`, which the HTML packers card indexed
    directly (`KeyError` for UPX-packed PE and ELF alike since 2026-12-16;
    it had only ever been rendered for unpacked samples). Hit payloads now
    include the key and the card reads defensively; ELF hits also render the
    packheader facts with verified and declared values labelled separately.
  - **Contract change:** `binowl packers <elf>` exits 0 and renders the ELF
    verdict (was exit 2 "non-PE"). `packers` is unreleased, so no published
    contract breaks. `verify_m34_packers.py` A2/A5 updated.
  - **Fixture:** `fp_upx_lzma` (official upx 5.0.2, `--lzma`, 7436 bytes)
    covers compression method 14; registered in `tests/m2_manifest.json`.
    `tests/build_samples.py` has no `--help` and **rebuilds fixtures and
    rewrites the manifest on any invocation** — running it to "see the
    usage" overwrote the manifest and dropped four entries that other
    scripts had added (`dyn_ls`, `evil_secnames.exe`, `go_stripped.elf`,
    `rust_stripped.elf`). No fixture file changed (postcheck 16/16); the
    manifest was restored from the 2026-12-18 snapshot after verifying all
    20 hashes against disk. Its own postcheck cannot judge
    `rust_stripped.elf` and reports one FAIL for it; that limitation
    predates this change and is left as is.
  - Tests 329 → 360, all green; `verify_m34_packers.py` A1–A5 ALL PASS
    (A2 now also checks `fp_upx`); public-clone simulation 360 passed.
- **UPX header adlers: from declared to verified (2026-12-19, second cut
  of TASK_elfpackers.md)** —
  - **What the two checksums cover, now verified:** `c_adler` is the
    adler32 of every compressed block concatenated in the order the blocks
    appear in the packed file; `u_adler` is the adler32 of the same blocks'
    uncompressed content in that order. The block chain is
    `[b_info 12 bytes][compressed data]` with no separator and no per-block
    checksum (`p_unix.cpp` `packExtent` / `unpackExtent`). The four bytes
    after the header are `overlay_offset`.
  - **Evidence:** on both real samples (header version 13) `c_adler` is
    recomputed from the packed file alone and matches (i386: 4 blocks, x64:
    5 blocks; blocks are not contiguous — about 2 KB of unpacking stub sits
    between the prefix blocks and the main block). `u_adler` needs the
    original file and also matches on both; note that the blocks are laid out
    in the original in a different order than in the packed file (x64:
    0,1,3,2,4 — exactly the program headers: read-only LOAD = 232 + 260980
    bytes, writable LOAD = 344, the 932-byte gap between them, the 55042-byte
    tail). The official `upx -d` output is byte-identical to the paired
    original for all five packed samples.
  - **New check:** `adler_check` in the hit payload recomputes `c_adler` and
    reports MATCH / MISMATCH / not evaluated. Changing one byte of a
    compressed block still matches the structural criteria (magic and header
    checksum are untouched) but is reported as `c_adler MISMATCH`, and
    `c_adler` then stays under `declared_not_verified` — the first version
    silently dropped it on mismatch, caught by my own tamper test.
  - **Still declared:** `u_len` / `c_len` (on header version 13 they are the
    main block's sizes) and `u_adler` (not recomputed by the tool, it needs
    the original file). Files packed by upx 5.x (header version 14) are
    **not verified**: their header stores totals (`u_len` equals the original
    file size, 3/3), the main block was not located, so `adler_check.match`
    is `None` and `c_adler` stays declared. Header versions below 10 are not
    parsed at all.
  - Tests 360 → 366, all green; public-clone simulation 366 passed.
- **`binowl html` + MCP: entropy/lang report domains and tool-debt clearance (B2 first cut, 2026-12-16)** —
  HTML report now renders two new domains: entropy (block-median verdict,
  per-section entropy table) and lang (Go/Rust runtime criteria, unknown state
  when no criteria hit — domain always present). Limitations panel aggregates
  entropy/lang boundary statements (R45/R77/R43). MCP tool list cleared of
  post-BMP debt: binowl_packers / binowl_tail / binowl_entropy / binowl_lang
  join binowl_info/binowl_map (2 → 6 tools), every payload carrying the
  limitations/incompleteness contract (2026-12-02 protocol). B1's 11
  regression assertions all preserved (zero external links, escaping,
  byte-identical determinism); verify 10/10, tests 288 → 294.
- **`binowl lang` — language runtime fingerprinting: Go/Rust criteria layer (M2.6, 2026-12-16)** —
  Go triple criteria: pclntab magic generation (byte scan + header validation;
  four generation constants verified against Go source `debug/gosym/pclntab.go`,
  bare-magic find false positives demonstrated twice on a real sample) +
  buildinfo (`\xff Go buildinf:` 32-byte header, uvarint version/modinfo with
  16-byte sentinel framing stripped) + strip state from symbol-table reality
  (.gopclntab survives stripping — runtime-required section). Rust criteria:
  `.comment` rustc version string (survives -C strip) + core::panicking symbol
  family + library/std source-path residue. Verified tier: real-toolchain
  samples (Go 1.22.12 / rustc 1.100.1), field-by-field parity with
  `go version -m` and `rustc --version` (11/11 verify). Deep symbol recovery
  is explicitly out of scope (limitations point to GoReSym/redress).
  Registered via BMP v1 zero-registration; tests 275 → 288.
- **`binowl entropy` — entropy criteria for encrypted/compressed regions (M3.5.1, 2026-12-16)** —
  Shannon entropy per section plus block-median verdict (4 KiB blocks;
  block-median is the judging statistic — full-file entropy is display-only,
  per R45: whole-file thresholds fail on small PE samples). Verdict tiers
  high / suspicious / normal (R43 layered confidence). First-class
  incompleteness statement (R77): high entropy is not malicious evidence;
  legal compressed resources share the domain; entropy cannot separate
  encryption from compression (that is structural criteria territory of
  packers/tail). Collected from the 2026-11-18 entropy_lab UPX experiment
  (three same-source pairs, H1-H3 verified) — lab-to-production parity
  asserted against an independent Counter-based implementation (R3).
  Registered via BMP v1 zero-registration; tests 267 → 275.
- **`binowl html` — single-file interactive HTML report (B1, 2026-12-16)** —
  aggregates existing parsers (`elf` / `pe` / `fingerprint` / `packers` /
  `tail`, zero re-parsing) into one self-contained offline-readable page:
  tabbed views, sortable tables, collapsible imports/exports, checksec
  tri-state cards, RELR panel, and a first-class limitations panel that
  renders every honest-degradation statement. All binary-controlled strings
  (section names, DLL/function names, needed entries) are force-escaped
  through `html.escape(quote=True)` — malicious section names like
  `<script>` cannot break out of the report (shipped with injected-name
  fixtures `evil_secnames.elf`/`.exe`, byte-identical-length patch, zero
  structural drift). Deterministic output (no timestamps); tests 255 → 267;
  H1–H5 verifier 23/23 PASS incl. clone-equivalence simulation (local-only
  fixtures absent, skipif guards active). Architectural note: `html` joins
  the kernel as an aggregation facade (MP-0 revision, `mcp` isomorphic) —
  registered via `cli` manual short-circuit, immune to the MP-4
  no-horizontal-import rule by construction.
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
