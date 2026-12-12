# Marisa · Archive password recovery

A local PySide6 desktop application for recovering passwords for **your own or
explicitly authorized ZIP, RAR, and 7Z archives**, including modern Zstandard and
LZ4 compression inside ZIP/7Z. TAR archives are recognized and reported as
unencrypted (TAR itself has no password protection). Password recovery is a search,
not an encryption bypass: a strong unknown password may be infeasible to recover.

## Setup and launch

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/). From this directory,
run `uv sync`, then `uv run marisawanttoguessyourarchivepasscode` (or `uv run app.py`).
Alternatively, install with `pip install -e .` into a virtual environment and use
the installed `marisawanttoguessyourarchivepasscode` entry point.
The verified environment uses Python 3.12; `.python-version` pins 3.12 and project
metadata requires `>=3.12`. This does not imply that tests have been run.

RAR additionally requires an external decompressor supported by `rarfile`, such
as UnRAR or a compatible 7-Zip installation, available on PATH. Python packages
alone do not provide RAR decompression. The application fails early if none is found.

## Workflow

1. Choose an archive and optionally a UTF-8 dictionary file (one password per line).
2. Choose CPU, or configure the GPU workflow below.
3. Configure lowercase, uppercase, digits, ASCII punctuation/space, and optionally
	 an explicit Unicode alphabet. **UTF-8 is unchecked by default.** UTF-8 is an
	 encoding, not a character set: enter the actual additional characters to try.
4. Set the **exact password length** and optional inclusive exhaustive bounds
	 `starting_password` / `ending_password`. Leave either blank for no bound on
	 that side. Length counts Unicode code points, not bytes or grapheme clusters.
5. Confirm authorization and start. Cancel remains responsive while work runs in
	 a background thread. An ongoing RAR/7Z decompression may finish before stopping.

Dictionary entries are always tried **before** exhaustive search, in file order.
Each entry is a complete, unchanged password, retaining spaces and unaffected by
exhaustive bounds, length, or character classes. There are no prefixes or suffixes.
Disable exhaustive search for a dictionary-only run. Dictionary files use strict
UTF-8 (optional BOM); decoding
errors are reported rather than silently changing passwords. Empty lines represent
an empty dictionary word. Newlines and NUL in passwords are not supported.

Exhaustive search enumerates the union of selected characters, not a requirement
that every password contain every selected class. Alphabet order is lowercase,
uppercase, digits, ASCII symbols plus space, then explicit Unicode characters,
deduplicated in first-occurrence order. The rightmost character changes fastest.
Bounds must have the exact selected length and use this alphabet; both endpoints
are included, ordered by the alphabet rather than Unicode code-point order.
An unbounded search has `alphabet_size ** password_length` candidates.

### Progress reporting

Progress is the ratio of **processed candidate positions** to the **total planned
dictionary entries plus exhaustive-search keyspace** (respecting any exhaustive
bounds and whether exhaustive search is enabled). The UTF-8 dictionary is
pre-counted in a cancellable background worker; blank lines and duplicate lines
each count as entries, without deduplication.

CPU progress advances after candidate archive checks. OpenCL and CUDA recovery
read live Hashcat updates using `--status-json --status-timer 1`, aggregating each
batch's progress with its offset in the overall search. Rejected GPU positions
count as enumerated positions, not as completed full archive checks.

Startup and hash extraction can show **preparing** or leave progress unchanged
at zero. Very short jobs may show only a final update. Early success or
cancellation retains the percentage reached rather than forcing it to 100%.
No ETA is displayed.

## Supported formats and compression

| Container | Compression | CPU recovery | GPU recovery |
| --- | --- | --- | --- |
| ZIP | stored, deflate, bzip2, LZMA, **Zstandard (method 93)** | Yes (WinZip AES and traditional PKZIP encryption) | AES members: mode 13600. Traditional PKZIP: stored/deflate only; Zstandard members fall back to CPU |
| 7Z | LZMA, LZMA2, copy, delta, BCJ, PPMd, bzip2, deflate, **Zstandard**, Brotli, **LZ4** (7-Zip ZS) | Yes, including encrypted headers | Only codecs 7z2hashcat/Hashcat support (LZMA family); Zstandard/LZ4 archives report a diagnostic and should use CPU |
| RAR | RAR3/RAR5 | Requires UnRAR or 7-Zip on PATH | Modes 12500/13000/23700/23800 |
| TAR | plain, `.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`, `.tar.lz4` (and `tgz`/`tbz2`/`txz`/`tzst`/`tlz4` aliases) | Recognized; rejected with an explanation because TAR has no password protection | Not applicable |

Zstandard ZIP support is registered into `pyzipper` at runtime (method 93);
LZ4 7Z support is registered into `py7zr` as the 7-Zip ZS codec `0x04F71104`.
Both use the `backports.zstd`/`compression.zstd` and `lz4` libraries. If a TAR is
stored inside an encrypted ZIP/RAR/7Z container, select that container instead.
There is no standard password-protected TAR; files such as `*.tar.gpg` or
`*.tar.enc` are externally encrypted and out of scope.

## GPU setup: Hashcat

The **Hashcat executable** field is empty by default. When left blank, GPU mode
automatically resolves [Hashcat](https://hashcat.net/hashcat/) from the `hashcat`
folder next to the application (the project root when running from source, or
the EXE's folder in the packaged app), then the current working directory, then
PATH; a custom executable path can also be supplied. Preserve its
complete distribution (kernels/modules/resources) and install compatible GPU drivers.
Choose the backend, click **Detect GPUs**, then select an
actual enumerated GPU model. Detection runs with the same backend flags as recovery.

| Backend | Availability |
| --- | --- |
| CPU | Built-in Python archive verification; no GPU runtime or Hashcat needed |
| CUDA | Hashcat + compatible NVIDIA GPU and runtime/driver |
| OpenCL | Hashcat + compatible GPU/OpenCL driver, useful for AMD/Intel hardware |

On Windows, CUDA may additionally require the CUDA Toolkit's NVRTC libraries.
OpenCL requires compatible vendor OpenCL drivers.

This application never silently substitutes a different backend.

### Automatic archive hash extraction

**Automatic extraction is checked by default.** Choose the archive and configure
the extraction tools in the UI:

- **7z2hashcat executable:** select the `.exe` file. The field is empty by
	default; when blank, it falls back to `assets/7z2hashcat/7z2hashcat64-2.0.exe`
	(64-bit) or `7z2hashcat32-2.0.exe` (32-bit) inside the `assets` folder next to
	the application.
- **John extractor script/executable:** choose an extractor file, or use the
	**Folder** chooser to select a John installation containing compiled `zip2john`
	and `rar2john` run utilities. The field is empty by default; when blank, it
	falls back to `assets/john-bleeding-jumbo` next to the application.

**The bundled John directory is a source tree:** `zip2john` and `rar2john` are C
sources, not Python archive-extraction scripts. That directory alone is not a
ready-to-run extractor installation; provide the compiled utilities in its `run`
directory or select a compatible installation. Alternatively, select a custom
`.py` wrapper that accepts the archive path and outputs John-compatible records.
Python wrappers run through the current Python interpreter when running from
source; the packaged EXE instead looks for `python`/`python3`/`py` on PATH and
reports an error if none is found (compiled extractors need no Python).
The application does **not** automatically download or build extraction tools.

Extraction runs in the background worker and supports cancellation. The app strips
filename labels and trailing metadata from extractor output and automatically
recognizes the supported 7Z, RAR, WinZip AES, and standard embedded-data PKZIP
records and their Hashcat modes. Unsupported external-data or checksum-only PKZIP
records and strong ZIP (`$zip3$`) records are rejected rather than treated as
supported hashes.

For a **manual hash + mode fallback**, uncheck automatic extraction, supply one raw
Hashcat-compatible hash record, and select its matching mode in the UI. The app
checks its signature and Hashcat validates its contents. See
[Hashcat example hashes](https://hashcat.net/wiki/doku.php?id=example_hashes).

Supported mode choices include 7-Zip (11600), RAR3 header encryption (12500),
RAR5 (13000), WinZip AES (13600), PKZIP modes 17200/17210/17220/17225, and
RAR3 data encryption (23700/23800). Other encryption variants, split/self-extracting
archives, and archives with different passwords per member are not guaranteed.

Only full, unbounded ASCII exhaustive searches use a native Hashcat mask. Bounded
or Unicode searches and dictionary entries are streamed into temporary
**hex-wordlist batches**, preserving the exhaustive range and order, unchanged
dictionary entries, and complete UTF-8 characters without byte-mask expansion.
Batching restarts Hashcat per batch, so large streamed searches have
startup overhead and can be much slower than a dedicated native workflow.
Hashcat's own kernel password-length and archive-format limits still apply.

## Verification, privacy, and limitations

- The bundled 7z2hashcat 2.0 rejects some modern 7Z variants, including LZMA2
	fixtures and Zstandard/LZ4 coders, and may return no hash for encrypted headers.
	Zstandard/LZ4-compressed 7Z archives cannot be verified by Hashcat at all; the
	app reports this and points to CPU recovery. Choose a newer compatible extractor
	or CPU recovery when this occurs; automatic extraction cannot add format
	support missing from the selected external tool.
- ZIP reads all encrypted entries to EOF (CRC/authentication checks). RAR/7Z use
	their libraries' full archive tests. No archive contents are extracted to disk.
- GPU results are rechecked against the selected archive. A mismatched hash,
	corrupt archive, unsupported codec, or different per-member passwords may fail.
- Wrong passwords and corruption sometimes produce indistinguishable archive
	errors. CPU recovery is deliberately conservative but cannot diagnose every
	malformed archive. Empty archives are not reliable recovery targets.
- Recovered passwords are masked in the UI by default and never deliberately
	logged. Raw archive hashes are not logged; extraction output is stored only in
	temporary files. Hashcat potfile, logfile and restore writes are disabled.
	Candidate batches and results reside in an OS temporary directory removed on normal exit;
	crashes may leave files. Deletion is not secure erasure. Treat hashes as sensitive.
- No resume/checkpoint support, distributed cracking, or custom GPU kernels.
- Cancellation terminates/reaps an active extractor or Hashcat child. Window
	closure waits for the worker to stop instead of destroying a running thread.

## Development

Run `uv sync --group dev`, then `uv run pytest` and `uv run ruff check src tests app.py`.
Tests create small encrypted ZIP/7Z fixtures (including Zstandard ZIP members and
Zstandard/LZ4 7Z coders) plus plain and compressed TAR fixtures, and exercise candidate
ordering, inclusive bounds, Unicode, cancellation, GPU argument construction (mocked),
and Qt defaults.
Real RAR and GPU integration require the external tools, hardware, and fixtures.

### Packaged Windows EXE (PyInstaller)

Run `uv sync --group dev`, then `uv run pyinstaller marisa.spec --noconfirm` to build
`dist/MarisaWantToGuessYourArchivePasscode.exe` (single file, windowed, no console).
The EXE does **not** bundle `hashcat/`, `assets/`, or the sample archives. Tool path
fields start empty; when blank, they resolve to the `hashcat`/`assets` folders next
to the EXE, then the working directory / PATH as described above. For GPU mode and
automatic hash extraction, place the complete tool folders next to the EXE or select
tool paths in the UI. CPU recovery needs no external tools. Running `.py` extractor
wrappers from the packaged EXE requires a Python interpreter on PATH; compiled
`zip2john`/`rar2john` executables work without one.

Or even better, open this directory in Codex, and type: 
"Help me build the package for Windows / macOS / Linux". 
That’s how `AGENTS.md` came to be.

## Acknowledgment

- [PySide](https://pypi.org/project/PySide6/) - LGPL License
- [Hashcat](https://hashcat.net/hashcat/) - MIT License
- [7z2Hashcat](https://github.com/philsmd/7z2hashcat) - 
	"7z2hashcat belongs to the PUBLIC DOMAIN, donated to hashcat, credits MUST go to hashcat and philsmd for their hard work."
- [John the Ripper](https://www.openwall.com/john/) - GPLv2 License

This project is licensed under the AGPLv3. External tools such as Hashcat (MIT) and John the Ripper (GPLv2) are not bundled with this repository; 
users must download and configure their paths manually to avoid license conflicts.

## Platforms

The author performed testing and packaging on Windows. 
In theory, it should also work on Linux and macOS; 
however, as the author does not have access to these operating systems, 
it is not possible to create packages for them or verify whether the software functions correctly in those environments.
