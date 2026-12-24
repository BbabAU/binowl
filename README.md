[![CI](https://github.com/BbabAU/binowl/actions/workflows/ci.yml/badge.svg)](https://github.com/BbabAU/binowl/actions/workflows/ci.yml)

# binowl

**Pure-Python binary triage toolkit** — hand-rolled ELF (32- and 64-bit, little- and
big-endian) and PE parsing, checksec, packer & compiler fingerprinting and anti-debug
hints, with CLI and MCP-stdio interfaces.

> Formerly **rekit** — renamed to `binowl` on 2026-11-20 after a name collision
> on both PyPI and GitHub. Same codebase, same history; see `CHANGELOG.md`.

## North star

**For coding agents and the people who run them** — in any "look at a binary"
situation (malware triage, supply-chain checks, scoping before a reverse-engineering
session), binowl is the static-identification layer that **shows its evidence and
says "unknown" out loud**.

- **Evidence layer** — every hit carries its evidence, its tier
  (`verified` / `documented`) and a first-class `incompleteness` statement; a miss
  is `not-in-known-list`, never "clean".
- **Ruler (benchmark)** — sealed hold-out sets, a scorer and a calibration loop
  that keeps the criteria honest. First external anchor: on CREBench's 432
  binaries, the byte-constant criteria hit 83% of the *covered* algorithms at
  `-O0`, 17% at `-O3`, 0% under constant-XOR obfuscation.
- **Loop** — the daily learning line is the first agent measured by that ruler;
  real samples come from a malware-sample factory.

**Not in scope**: chasing signature counts (Detect-It-Easy's job), offensive
automation, dynamic analysis, or treating a hit as proof of origin (constants
can be hand-crafted).

Full page (Chinese; signed off by the maintainer on 2026-12-24):
[NORTH_STAR.md](NORTH_STAR.md).

## Why binowl?

Every judgement is explainable and reproducible:

- **Hand-rolled parsers** — no `pyelftools`, no `pefile`, no third-party
  runtime deps; ELF/PE structures are parsed field-by-field in pure Python.
- **Cross-checked against the authorities** — every fingerprint criterion is
  validated against `readelf` / `objdump` / `pefile` output, against the UPX source
  tree and the official `upx` binary, and against real malware samples (see
  [Cross-validation](#cross-validation-against-authoritative-tools)).
- **Explainable fingerprints** — packer/compiler detection is based on
  net-room observation (section names, doubly-anchored Rich header, block-level
  median entropy, debug-API families), and honestly reports `unknown` /
  `n/a` instead of guessing.

## Install

Requires Python >= 3.9 (CI matrix: 3.9 + 3.12, see `.github/workflows/ci.yml`).

```bash
cd <your-checkout-of-this-repo>
python3 -m venv .venv && source .venv/bin/activate
pip install .
```

This installs the `binowl` console command.

## Usage

> Subcommands (`fp`, `map`, `iat`, …) are **auto-discovered** from each
> module's `MODULE_META` — see [PROTOCOL.md](PROTOCOL.md) (BMP v1) for the
> attach/detach contract. List what is loaded: `python3 -m binowl.registry`.

### 1. CLI: one-shot triage (auto ELF/PE detection)

```bash
binowl /bin/ls
binowl path/to/some.exe
```

Prints checksec status (NX / RELRO / PIE / W+X segments), entry point,
section table and program headers. Use `--format elf|pe` to force a format;
default is magic-byte auto-detection. 32-bit ELF is fully supported (i386 and ARM,
both endiannesses) since 0.3.0, calibrated on real 32-bit malware. Exit codes: `0`
success, `2` file-level error, `3` parse-level error.

### 2. CLI: packer & compiler fingerprint

```bash
binowl fp path/to/target.exe
```

Detects UPX (section layout + `UPX!` magic), MSVC Rich header
(doubly-anchored `DanS^key ↔ Rich^key`), stripped symbols and five
anti-debug API families, with the evidence spelled out:

```
fingerprint: UPX
  compiler: MSVC(modern, b30729)
  stripped: unknown
  evidence: 节名 UPX0+UPX1
  evidence: UPX! magic
  evidence: Rich 头 11 对 → msvc_modern（DOS stub 幸存）
  evidence: compiler: MSVC(modern, b30729)
  anti-debug: n/a（壳内/PE 判据不可用，诚实降级）
```

### 3. CLI: memory map & address translation

```bash
binowl map path/to/target --to-offset 0x10b0 --to-offset 0x100000
```

Prints the static memory map — ELF: every `PT_LOAD` with its file-backed
range, zero-fill tail (`.bss`) and page range; PE: header region and every
section (`VA = ImageBase + RVA`, default non-ASLR layout). `--to-offset`
translates virtual addresses to file offsets; zero-filled or unmapped
addresses report `<no file backing>` instead of a made-up offset:

```
LOAD #5  RW   vaddr [0x3d88, 0x4068) memsz 0x2e0
            file [0x2d88, 0x3060)  offset = 0x2d88 + (va - 0x3d88)
            zero-fill [0x4060, 0x4068)  pages [0x3000, 0x5000)
to-offset: va 0x10b0 -> file 0x10b0 (LOAD #3)
to-offset: va 0x100000 -> <no file backing> (zero-fill / unmapped)
```

### 4. CLI: IAT view & unbound-state repair (PE)

```bash
binowl iat path/to/target            # thunk-level import view
binowl iat dumped.exe --repair fixed.exe
```

Digs one level deeper than the import list: for every `IMAGE_IMPORT_DESCRIPTOR`
it walks the twin tables — ILT (`OriginalFirstThunk`, the surviving name
source) and IAT (`FirstThunk`, where the loader writes resolved addresses) —
and classifies each entry:

```
IAT view: 1 DLL
KERNEL32.dll  ILT 0x2060  IAT 0x2040  1 entry
  [0] ExitProcess              iat=0x41414141 ilt=0x2100 state=MISMATCH
```

- `UNBOUND` — IAT equals ILT on disk (normal unbound file; the loader will
  refill IAT from ILT)
- `MISMATCH` — IAT differs (bound import / packer-rewritten stub / memory
  dump residue; the three are indistinguishable in a static file, so binowl
  says so instead of guessing)
- `NOILT` — the ILT was erased (common after unpacking); state is honestly
  reported as unavailable

`--repair OUT` writes the ILT values back into the IAT (static byte-level
unwind), restoring the unbound state so a standard loader can re-resolve the
imports — the classic post-unpack "unwind IAT" step in miniature. It never
executes the file.

### 5. CLI: packer family criteria (PE section names + ELF UPX header)

```bash
binowl packers path/to/target.exe
binowl packers path/to/packed.elf
```

PE: section-name signature table for six known packer families, with two-tier
evidence labeling — `verified` (UPX; proven against a real packed sample) and
`documented` (VMProtect / Themida / Enigma / ASPack / MPRESS; literature-level
section names, no live-family sample verified on this machine yet):

```
family: VMProtect (criteria_tier=documented, 判据实证等级)
evidence: 节名命中 .vmp0, .vmp1
semantic: in-known-list
```

A miss is **never** reported as "clean": the output pins the semantics to
`not-in-known-list` with a first-class `incompleteness` note — unknown packers,
renamed sections and post-packing strip all evade a name blacklist, so a
`family: unknown` verdict can never be read as a safety claim. A PE whose header
cannot be read is reported as `unparseable` — no verdict was made at all.

ELF: a structural layer reads the **UPX PackHeader at EOF-36** (layout taken from
the UPX source, cross-checked field-by-field against the official `upx --fileinfo`):

```
packheader: version 13 | format 12 (UPX_F_LINUX_ELF_i386) | method 2 (M_NRV2B_LE32) | level 9
adler_check: c_adler 复算 = a4d43bca（4 块） → MATCH
declared_not_verified: u_len, c_len, u_adler
```

`c_adler` is recomputed from the packed file alone and reported as MATCH /
MISMATCH — changing one byte of a compressed block is caught even though the
structural criteria still pass. Fields whose meaning is not verified are listed
under `declared_not_verified`, never presented as facts.

### 6. CLI: entropy, language-runtime and container-tail criteria

`binowl tail FILE` reports blobs appended after the declared end of PNG / PE /
GGUF containers (the criteria stay honest: an unsupported container says so).

```bash
binowl entropy samples/packed.exe   # block-median entropy verdict (R45)
binowl lang    samples/cli-go       # Go/Rust runtime fingerprint
```

`entropy` judges by **4 KiB block-median entropy** (whole-file entropy is
display-only — whole-file thresholds fail on small PE samples); verdict tiers
high / suspicious / normal. `lang` identifies Go (pclntab magic generation +
`go version -m`-grade buildinfo: GOOS/GOARCH/build flags — survives stripping)
and Rust (`.comment` rustc version + symbol family + source-path residue), and
explicitly does *not* recover symbols (deep analysis → GoReSym/redress).

### 7. CLI: single-file interactive HTML report

```bash
binowl html samples/packed.exe -o report.html
```

One self-contained HTML file (zero external links, offline-readable) covering
all domains: triage, checksec, fingerprint, packers, tail blobs, entropy and
lang criteria, memory map, dynamic linking — plus a first-class
**limitations panel** aggregating every domain's boundary statements.

### 8. MCP server (stdio)

```bash
binowl mcp
```

Speaks JSON-RPC over stdio (echoes MCP protocol version `2025-06-18`),
exposing **seven tools**: `binowl_info` (one-shot triage), `binowl_map`
(segment/section map), `binowl_packers` (packer family criteria),
`binowl_tail` (container tail blobs), `binowl_entropy` (block-median
entropy), `binowl_lang` (language runtime criteria), `binowl_cryptolib`
(crypto-library constant fingerprints). Every payload carries a
**`limitations` / `incompleteness`** field — a structured list of what the
result does *not* claim, so agents reason about confidence, not just parse
output.
Point any MCP client at it, e.g. for Claude Desktop:

```json
{
  "mcpServers": {
    "binowl": {"command": "binowl", "args": ["mcp"]}
  }
}
```

### Python module

```python
>>> import binowl
>>> binowl.__version__
'0.3.0'
>>> from binowl import elf, pe, fingerprint, map, entropy, lang, html
```

## Sample output

`binowl tests/fixtures/bin_ls.elf` (ELF64 PIE):

```
Checksec: NX enabled (GNU_STACK RW) | RELRO full | PIE yes | W+X segs none
Entry: 0x6760  Sections: 30  Phdrs: 14
Nr  Name                     Type           Address                   Off       Size
[ 0]                          NULL           0x0000000000000000 0x00000000 0x00000000
[ 1] .note.gnu.property       NOTE           0x0000000000000350 0x00000350 0x00000020
[ 2] .note.gnu.build-id       NOTE           0x0000000000000370 0x00000370 0x00000024
...
```

## Use with AI agents (MCP)

binowl ships an MCP stdio server exposing **seven tools**: `binowl_info`
(triage summary), `binowl_map` (segment/section views), `binowl_packers`
(packer family criteria), `binowl_tail` (container tail blobs),
`binowl_entropy` (block-median entropy verdict), `binowl_lang`
(Go/Rust runtime criteria) and `binowl_cryptolib` (crypto-library
constant fingerprints). Every tool payload carries a
**`limitations`** field — a structured list of what the result does *not* claim
(stripped binaries, packed samples, byte-level-only observations), so agents
can reason about confidence, not just parse output.

**Claude Code:**

```bash
claude mcp add binowl -- python -m binowl.cli mcp
```

**Cursor / Codex / any MCP client (`mcp.json`):**

```json
{
  "mcpServers": {
    "binowl": { "command": "python", "args": ["-m", "binowl.cli", "mcp"] }
  }
}
```

Then ask your agent e.g. *"run binowl_info on this binary and tell me what the
limitations field says before you conclude anything."*

## Tests & fixtures

```bash
pip install pytest
pytest            # 493 tests collected (492 passed + 1 skipped locally). Tests
                  # that need the real malware samples or the non-shipped
                  # fixtures skip with an explicit reason — see provenance note
```

Most fixtures are **regenerable** (self-constructed samples, no vendored
binaries):

```bash
python3 tests/build_samples.py --build   # 6 crafted ELF samples + the manifest
                                         # entries it manages (others are kept;
                                         # --help and no-argument runs do nothing)
python3 tests/make_minidll.py     # minimal PE32+ DLL with export table
python3 tests/make_minipe.py      # minimal PE32+ EXE (with .idata)
python3 tests/make_fakerich.py    # fake-Rich negative sample (anti-trap)
python3 tests/make_minelf32.py    # 3 minimal ELF32 samples (i386 / ARM / big-endian ARM)
```

**Provenance note (redistribution boundary, CHARTER §4):** the ELF anchor sample is
`dyn_ls` — **self-built** (tests/src/dyn_ls.c: distro-style dynamic PIE, Full RELRO,
strip, no .comment; regenerable, readelf 2.44/2.38 dual-snapshot verified). Three
fixtures are *not* shipped: `bin_ls.elf` (host `/bin/ls` — replaced by `dyn_ls`)
and `cli-64.exe` / `cli64_upx.exe` (setuptools-wheel bundled launcher + UPX
derivative, provenance registered in the manifest, replacement queued). On a
fresh clone the affected tests **skip automatically** with an explicit reason
(no silent degradation). Either way, the wheel itself ships **only** the
`binowl` package, never any fixture (`[tool.setuptools] packages = ["binowl"]`).

## Cross-validation against authoritative tools

Parser outputs are diffed against `readelf` / `objdump` / `pefile`; packer
criteria against the UPX source and the official `upx` binary — the verification
scripts live in `tests/` and double as usage examples:

```bash
python3 tests/verify_fingerprint.py    # fp: all fixtures vs readelf/pefile
python3 tests/verify_m34_packers.py    # packers: PE families + ELF UPX header
python3 tests/verify_packaging.py      # wheel vs source-tree parity
```

## License

MIT — see [LICENSE](LICENSE).
