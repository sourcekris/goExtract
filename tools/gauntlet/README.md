# goExtract Corpus Gauntlet (`tools/gauntlet`)

`tools/gauntlet` is the black-box end-to-end corpus generator and test harness for `goextract`. It builds a content-addressed archive corpus covering all **124 native formats**, unsupported common system-package negative controls, real-world wild samples, and adversarial inputs, then exercises the compiled `goextract` CLI against every file without trusting filenames.

## What It Verifies

For every entry in `corpus/manifest.jsonl`, the runner executes the compiled `goextract` binary in an isolated temporary directory and enforces:

1. **Filename-blind identification (`identify --json`)**: Blobs are stored under opaque content-addressed `.bin` filenames (extensions are preserved only for headerless formats like `lzw`) so format detection must rely on content probing rather than extensions.
2. **Listing & integrity testing (`list` and `test`)**: Verifies clean non-zero-free exit, zero panics, and no hangs (per-archive timeout, default `15s`).
3. **Full extraction & oracle verification (`extract -o -d <tmp>`)**: Hashes every extracted file with SHA-256 and checks paths and contents according to the entry's `match_mode`.
4. **Zip-Slip confinement check**: Inspects the parent of the destination directory after every extraction (including adversarial traversal archives) to guarantee zero filesystem escapes.
5. **Adversarial & negative controls**:
   - **System packages (`neg-system`)**: Non-stdlib formats (`7z`, `rar`, `zstd`, `lz4`, `lzip`, `lzop`, `cab`, `arj`, `rpm`, `lrzip`, `rzip`, `zpaq`) must identify as `system_package` and fail extraction with `unsupported common system package format`.
   - **Noise (`neg-noise`)**: Random bytes, PNG/PDF/ELF/PE headers, plain text, and near-miss magics must never false-positive as a native format.
   - **Corrupt / truncated / bit-flipped (`neg-corrupt`)**: Truncated prefixes and mutated headers must never panic or hang.
   - **Path traversal (`neg-zipslip`)**: Malicious `../`, absolute, and drive-prefixed paths must never escape `DestDir`.
   - **Decompression bombs (`neg-bomb`)**: Oversized headers and high-expansion payloads must be rejected cleanly within safety bounds.

---

## Quick Start

Run commands from the repository root (`goExtract/`).

### Zero-External-Tools Run (Works Anywhere)

Generate native synthetic archives and negative/adversarial controls, then run the gauntlet:

```bash
go run ./tools/gauntlet gen-native
go run ./tools/gauntlet negatives
go run ./tools/gauntlet run -workers 8
```

### Full Multi-Track Corpus Build

If you have DOSBox, Windows (for Win32 archivers), WSL (with Linux archivers), and a local `uniextract` checkout:

```bash
go run ./tools/gauntlet harvest -uniextract /path/to/uniextract-main
go run ./tools/gauntlet negatives
go run ./tools/gauntlet gen-native
go run ./tools/gauntlet gen-win32 -uniextract /path/to/uniextract-main
go run ./tools/gauntlet gen-wsl
go run ./tools/gauntlet gen-dosbox -uniextract /path/to/uniextract-main -dosbox "C:\Program Files (x86)\DOSBox-0.74-3\DOSBox.exe"
go run ./tools/gauntlet fetch-wild
go run ./tools/gauntlet stats
go run ./tools/gauntlet run -workers 8
```

### Sembiance Archive Mirror & Evaluation

To slowly and respectfully mirror all 797 archive format directories from `https://sembiance.com/fileFormatSamples/archive/` into `corpus/sembiance/` (already gitignored):

```bash
# Phase 1: Crawl only the 797 HTML directory listings into corpus/sembiance/index.json (~15 min, <5 MB)
go run ./tools/gauntlet mirror-sembiance -index-only

# Preview what is already downloaded vs remaining without making any download requests
go run ./tools/gauntlet mirror-sembiance -dry-run

# Phase 2: Resume/download remaining files politely (1 connection, 1s delay + jitter, 1 MB/s cap, <= 25 MiB, breadth-first smallest-first)
# Already-downloaded files matching byte size on disk are skipped automatically; safe to Ctrl+C and resume anytime.
go run ./tools/gauntlet mirror-sembiance

# Or mirror EVERY file including >25 MiB disk images (-max-file-mb 0)
go run ./tools/gauntlet mirror-sembiance -max-file-mb 0

# Optional: test on a single format folder first
go run ./tools/gauntlet mirror-sembiance -dir ageOfEmpires3BAR
go run ./tools/gauntlet test-sembiance -dir ageOfEmpires3BAR -extract

# Full evaluation across everything mirrored so far -> corpus/reports/sembiance.md
go run ./tools/gauntlet test-sembiance -workers 8
```

### Filtering Runs During Development

```bash
# Test a single format
go run ./tools/gauntlet run -format zet

# Test a single source track (prefix match: gen-dosbox, gen-win32, gen-native, neg-, wild-online, etc.)
go run ./tools/gauntlet run -source gen-win32

# Reuse a prebuilt binary instead of rebuilding
go run ./tools/gauntlet run -bin ./goextract.exe -workers 8
```

---

## Subcommands & Flags

| Command | Description |
|---|---|
| `harvest` | Extracts embedded test blobs from `uniextract/defs/*.json`, sibling repo `samples/` directories, and local scratch archives. |
| `negatives` | Generates synthetic system packages, non-archive noise, truncated/bit-flipped corrupt archives, Zip-Slip traversal tests, and decompression bombs. |
| `gen-native` | Generates deterministic ground-truth archives directly in Go (including nested directory trees for Classic Mac, Apple II, RISC OS, game containers, DCL installers, and more). |
| `gen-win32` | Packs ground-truth flat, nested, and SFX archives using real Win32 archivers (`Cazipxp.exe`, `imp.exe`, `LZA32.EXE` × 5 stubs, `sqc.exe`, `UHARC.EXE`). |
| `gen-wsl` | Runs a single batched WSL (`kali-linux`) script invoking real Unix tools (`arc`, `jlha`, `mscompress`, `nulib2`, `uuencode`, plus native `zip`, `tar`, `gzip`/`tar.gz`, `bzip2`/`tar.bz2`, `xz`/`tar.xz`, `compress`/`tar.Z`, `cpio`, and remaining system-package controls). |
| `gen-dosbox` | Runs parallel headless DOSBox batches across 46 real MS-DOS archivers (flat, recursive subdirectory, and 14 real SFX modes). |
| `gen-sfx` | Fast standalone track that runs only the 17 real Win32 (`lza`, `sqx`, `uha`) and MS-DOS (`arhangel`, `bsa`, `car`, `dwc`, `esp`, `gsarc`, `hyp`, `jrc`, `lhark`, `lzs`, `nsk`, `rax`, `sky`, `sqz`) SFX generators. |
| `fetch-wild` | Downloads curated public real-world legacy archives from GitHub test suites and public HTTP indices. |
| `mirror-sembiance` | Politely, resumably mirrors `https://sembiance.com/fileFormatSamples/archive/` into `corpus/sembiance/` (1 connection, `1s` delay + jitter, `1 MB/s` cap, `25 MiB` max file default, breadth-first smallest-first). |
| `test-sembiance` | Evaluates the compiled `goextract` CLI against every mirrored Sembiance sample (`identify` + `test`, optional `-extract` Zip-Slip audit) and writes `corpus/reports/sembiance.md` + `.json`. |
| `run` | Builds `goextract` (if `-bin` is omitted), executes the full black-box gauntlet, and writes reports to `corpus/reports/`. |
| `stats` | Prints corpus counts by source, native format coverage (`124 / 124`), subdirectory-verified formats (`81`), and real-tool SFX-verified formats (`17`). |

### Common Flags

- `-corpus <dir>` — Path to corpus directory (default: `corpus`, gitignored).
- `-uniextract <dir>` — Path to `uniextract-main` containing `defs/` and `toolsdist/`.
- `-dosbox <path>` — Path to `DOSBox.exe` (used by `gen-dosbox`).
- `-bin <path>` — Path to an existing `goextract` binary (default: builds into `corpus/work/goextract[.exe]`).
- `-workers <n>` — Concurrent worker count for `run` and `fetch-wild` (default: `8`).
- `-timeout <sec>` — Per-archive CLI timeout in seconds (default: `15`).
- `-format <id>` — Restrict `run` to one format ID (e.g. `imp`, `sqx`, `zet`).
- `-source <prefix>` — Restrict `run` to entries whose `source` starts with `<prefix>`.

---

## Corpus Layout

The `corpus/` directory is gitignored so large binary blobs and generated reports never pollute the repository:

```text
corpus/
├── blobs/                  # Content-addressed opaque blobs (00001_<sha12>.bin)
├── manifest.jsonl          # One JSON ManifestEntry per line with oracle expectations
├── reports/
│   ├── latest.md           # Human-readable Markdown summary + per-format/source tables
│   └── latest.json         # Full structured per-archive results & repro commands
└── work/                   # Temporary staging dirs, extracted tools, built goextract binary
```

---

## Payload Profiles & Match Modes

### Deterministic Payload Profiles (`manifest.go`)

Every archive generator draws from a fixed seed (`20261227`) across 10 profiles designed to exercise codec edge cases:

- `empty` — 0-byte file (`EMPTY.DAT`)
- `tiny` — 5-byte file (`TINY.TXT`)
- `ascii_text` — 16 KiB prose + Go source (`STORY.TXT`)
- `highly_compressible` — 72 KiB repeating patterns + `0x90` RLE90 escape runs + >64 KiB LZ77 window wrap (`REPEAT.DAT`)
- `binary_structured` — 48 KiB synthetic x86 `E8` calls + 16-bit PCM triangle wave + 24-bit RGB ramp (`MEDIA.BIN`)
- `incompressible` — 12 KiB high-entropy PRNG data (`RANDOM.BIN`)
- `multi_flat` — 4 flat 8.3 files (`FILE1.TXT`..`FILE4.TIN`)
- `multi_nested` — 6 files across 3 directory levels (`README.TXT`, `ZERO.DAT`, `SUBA/ALPHA.TXT`, `SUBA/RAND.BIN`, `SUBA/SAME.TXT`, `SUBB/DEEP/SAME.TXT`), including colliding basenames across sibling/deep directories
- `multi_nested_nonempty` — Same nested tree without `ZERO.DAT` (for archivers like `HYPER` and `RAX` that intentionally skip 0-byte inputs)
- `multi_nested_unique` — 3 nested files (~2.5 KiB each, unique 8.3 basenames) for archivers that reject tiny files (`ACB`) or deduplicate basenames (`DWC`, `MDCD`)

### Verification Match Modes (`runner.go`)

- `exact` — Case-insensitive normalized full relative path + exact SHA-256 match for every expected file.
- `suffix` — Strict full relative subdirectory suffix match (`got == rel` or `strings.HasSuffix(got, "/"+rel)`) + exact SHA-256 (used for archivers such as `acb`, `dwc`, and `mdcd` that prepend the working/parent folder name).
- `basename` — Matches by basename + exact SHA-256 (for flat multi-file or single-file formats).
- `single_content` — Expects exactly 1 extracted file matching the expected SHA-256 regardless of synthesized output filename (for stream/headerless formats like `diet`, `freeze`, `lzw`, `lzz`, `mscompress`, `pack`).
- `wild` — Verifies `identify`, `list`, `test`, and `extract` succeed and produce at least 1 file without panics or escapes (for real-world wild/harvested archives without prior ground-truth hashes).
- `negative` — Enforces expected rejection / non-match / containment rules for `system_package`, `unknown`, and `corrupt` entries.

---

## Subdirectory Coverage

All **65 / 65 (100%)** native formats capable of storing subdirectories are verified with `exact` or `suffix` nested-path + SHA-256 checks:

- **DOSBox (30):** `acb`, `ain`, `amg`, `ar7`, `arh`, `arhangel`, `arq`, `bsa`, `car`, `dwc`, `eri`, `esp`, `gsarc`, `ha`, `hyp`, `lhark`, `lim`, `lzs`, `mdcd`, `pft`, `q`, `rax`, `rkv`, `sar`, `sky`, `sqz`, `uc`, `x`, `yac`, `zet`
- **Win32 (5):** `caz`, `imp`, `lza`, `sqx`, `uha`
- **WSL (2):** `lhark` (`jlha`), `nufx` (`nulib2`)
- **Native synthetic (30, overlapping `nufx`):** `ace`, `alz`, `arcfs`, `arx`, `asd`, `big`, `binary2`, `cmz`, `cpt`, `cru`, `dzip`, `egg`, `far`, `hrx`, `isz`, `kgb`, `lzx`, `mar`, `mozmar`, `nufx`, `os2pack`, `pak`, `paq`, `pcshrink`, `pma`, `rarc`, `spark`, `stuffit`, `xp3`, `zoo`

The remaining **39 / 104** formats are structurally incapable of storing subdirectories:
- **20 single-file formats:** `appledouble`, `applesingle`, `binhex`, `crlzh`, `crunch`, `diet`, `edipack`, `freeze`, `lzw`, `lzz`, `macbinary`, `mscompress`, `mw`, `nsk`, `pack`, `put`, `squeeze`, `tsc`, `uue`, `xxe`
- **19 flat-only multi-file containers:** `arg`, `blink`, `c64arc`, `cpz`, `grp`, `hap`, `jar`, `jrc`, `lbr`, `lynx`, `micrognosis`, `mpc`, `packit`, `qip`, `wad`, `xie`, `zar`, `zpk`, `zpk2`

---

## Source Files

| File | Responsibility |
|---|---|
| `main.go` | CLI subcommand dispatch and `stats` coverage summary |
| `manifest.go` | `CorpusStore`, `ManifestEntry`, deduplication, and deterministic payload profiles |
| `runner.go` | Parallel black-box `goextract` execution, match-mode verification, and Markdown/JSON report generation |
| `harvest.go` | Harvesting `uniextract`/local samples plus `negatives` (system packages, noise, corrupt, Zip-Slip, bombs) |
| `gen_native.go` | Pure-Go synthetic archive encoders (including nested folder/tree encoders) |
| `gen_win32.go` | Real Win32 archiver packing driver |
| `gen_dosbox.go` | Parallel headless DOSBox packing driver for 46 MS-DOS archivers |
| `gen_wsl.go` | Single-batch WSL Linux archiver packing driver |
| `fetch_wild.go` | Real-world public archive discovery and download |
