"""Local archive recovery. No extraction to disk and no shell commands."""

from __future__ import annotations

import itertools
import json
import queue
import re
import shutil
import string
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path


class Cancelled(Exception):
    """Raised when a user cancels a job."""


def checkpoint(stop: threading.Event) -> None:
    if stop.is_set():
        raise Cancelled


@dataclass(frozen=True)
class Search:
    length: int = 4
    lowercase: bool = True
    uppercase: bool = False
    digits: bool = True
    symbols: bool = False
    unicode: bool = False
    unicode_chars: str = ""
    starting_password: str = ""
    ending_password: str = ""
    dictionary: Path | None = None
    brute_force: bool = True

    @property
    def alphabet(self) -> str:
        value = ""
        for enabled, chars in (
            (self.lowercase, string.ascii_lowercase),
            (self.uppercase, string.ascii_uppercase),
            (self.digits, string.digits),
            (self.symbols, string.punctuation + " "),
            (self.unicode, self.unicode_chars),
        ):
            if enabled:
                value += chars
        return "".join(dict.fromkeys(value))

    @property
    def bounds(self) -> tuple[int, int]:
        """Inclusive indexes in selected-alphabet order (rightmost changes first)."""
        alphabet = self.alphabet
        if not alphabet:
            raise ValueError("Select at least one character set.")

        def index(password: str, default: int) -> int:
            if not password:
                return default
            if len(password) != self.length:
                raise ValueError("Starting and ending passwords must match the total length.")
            value = 0
            for char in password:
                if char not in alphabet:
                    raise ValueError("Starting and ending passwords must use allowed characters.")
                value = value * len(alphabet) + alphabet.index(char)
            return value

        start = index(self.starting_password, 0)
        end = index(self.ending_password, len(alphabet) ** self.length - 1)
        if start > end:
            raise ValueError("Starting password must not come after ending password.")
        return start, end

    @property
    def keyspace(self) -> int:
        if not self.brute_force:
            return 0
        start, end = self.bounds
        return end - start + 1

    def validate(self) -> None:
        if not 1 <= self.length <= 64:
            raise ValueError("Password length must be between 1 and 64 Unicode code points.")
        if self.dictionary is not None and not self.dictionary.is_file():
            raise ValueError("Dictionary file does not exist.")
        if not self.brute_force and self.dictionary is None:
            raise ValueError("Choose a dictionary or enable exhaustive search.")
        if self.brute_force:
            _ = self.bounds  # Evaluate and validate both inclusive endpoints.
        if self.unicode and not self.unicode_chars:
            raise ValueError("Enter a finite set of Unicode characters to search.")
        if any(c in "\r\n\x00" for c in
               self.alphabet + self.starting_password + self.ending_password):
            raise ValueError("Newlines and NUL characters are not supported.")

    def words(self, stop: threading.Event) -> Iterator[str]:
        """Dictionary entries are not constrained by exhaustive-search settings."""
        if self.dictionary is not None:
            with self.dictionary.open(encoding="utf-8-sig", errors="strict") as source:
                for line in source:
                    checkpoint(stop)
                    word = line.rstrip("\r\n")
                    if "\x00" in word:
                        raise ValueError("Dictionary contains a NUL character.")
                    yield word

    def combinations(self, stop: threading.Event) -> Iterator[str]:
        if self.brute_force:
            alphabet = self.alphabet
            start, end = self.bounds
            # Jump directly to the start instead of enumerating skipped passwords.
            for value in range(start, end + 1):
                checkpoint(stop)
                chars = [alphabet[0]] * self.length
                for position in range(self.length - 1, -1, -1):
                    value, digit = divmod(value, len(alphabet))
                    chars[position] = alphabet[digit]
                yield "".join(chars)


def project_root() -> Path:
    """Folder holding external tools: the source checkout, or the packaged exe's folder."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parents[2]


def executable(value: str) -> str:
    value = value.strip().strip('"') or "hashcat"
    # Only the default command gets automatic fallbacks; never hide a bad custom path.
    if value.lower() in {"hashcat", "hashcat.exe", "hashcat.bin"}:
        names = ("hashcat.exe",) if sys.platform == "win32" else ("hashcat.bin", "hashcat")
        for root in (project_root(), Path.cwd()):
            for name in names:
                candidate = root / "hashcat" / name
                if candidate.is_file():
                    return str(candidate.resolve())
    path = Path(value).expanduser()
    if path.is_file():
        return str(path.resolve())
    resolved = shutil.which(value)
    if resolved is None:
        raise ValueError(f"Executable not found: {value}. Select the Hashcat executable, "
                         "place its complete distribution in the project's hashcat folder, "
                         "or add it to PATH.")
    return str(Path(resolved).resolve())


def run_process(
    args: list[str], stop: threading.Event, *, on_line: Callable[[str], None] | None = None,
) -> tuple[int, str]:
    """Drain both pipes and reap children on cancellation or failure."""
    checkpoint(stop)
    with subprocess.Popen(
        args,
        cwd=str(Path(args[0]).parent),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ) as process:
        if on_line is not None:
            return _stream_process(process, stop, on_line)
        try:
            while True:
                checkpoint(stop)
                try:
                    output, _ = process.communicate(timeout=0.2)
                    return process.returncode, output.decode("utf-8", errors="replace")
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()


def _stream_process(
    process: subprocess.Popen, stop: threading.Event, on_line: Callable[[str], None],
) -> tuple[int, str]:
    """Bound both pending lines and diagnostic history; never retain status JSON."""
    lines: queue.Queue[str | Exception | None] = queue.Queue(maxsize=32)
    finished = threading.Event()
    assert process.stdout is not None
    stdout = process.stdout

    def enqueue(value: str | Exception | None) -> None:
        while not finished.is_set():
            try:
                lines.put(value, timeout=0.1)
                return
            except queue.Full:
                pass

    def read() -> None:
        try:
            oversized = False
            while not finished.is_set():
                raw = stdout.readline(65537)
                if not raw:
                    break
                # Discard oversized records, including their remaining fragments.
                if len(raw) > 65536:
                    oversized = True
                if not oversized:
                    enqueue(raw.decode("utf-8", errors="replace").rstrip("\r\n"))
                if raw.endswith(b"\n"):
                    oversized = False
        except (OSError, ValueError) as error:
            enqueue(error)
        finally:
            enqueue(None)

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    tail: deque[str] = deque(maxlen=64)
    try:
        while True:
            checkpoint(stop)
            try:
                line = lines.get(timeout=0.1)
            except queue.Empty:
                continue
            if line is None:
                break
            if isinstance(line, Exception):
                raise line
            on_line(line)
            # Even malformed JSON can contain target hashes and candidate strings.
            if not line.lstrip().startswith(("{", "[")):
                tail.append(line[-2000:] + "\n")
        while True:
            checkpoint(stop)
            try:
                return process.wait(timeout=0.1), "".join(tail)
            except subprocess.TimeoutExpired:
                pass
    finally:
        finished.set()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        reader.join()
        stdout.close()


def _candidate_total(search: Search, stop: threading.Event, report: Callable[[str], None]) -> int:
    report("Preparing search: counting dictionary entries…")
    checkpoint(stop)
    count = sum(1 for _ in search.words(stop))
    checkpoint(stop)
    return count + search.keyspace


def backend_flags(backend: str) -> list[str]:
    metal = ["--backend-ignore-metal"] if sys.platform == "darwin" else []
    if backend == "CUDA":
        return ["--backend-ignore-opencl", "--backend-ignore-hip", *metal]
    if backend == "OpenCL":
        return ["--backend-ignore-cuda", "--backend-ignore-hip", *metal, "-D", "2"]
    raise ValueError(f"{backend} is not a supported Hashcat GPU backend.")


@dataclass(frozen=True)
class Device:
    id: int
    name: str


def parse_devices(output: str) -> list[Device]:
    devices = []
    for block in re.split(r"(?=^\s*Backend Device ID #)", output, flags=re.MULTILINE):
        identity = re.match(r"\s*Backend Device ID #(\d+)", block)
        name = re.search(r"^\s*Name\.+\s*:\s*(.+)$", block, re.MULTILINE)
        if identity and name and not re.search(r"Type\.+\s*:\s*CPU", block):
            devices.append(Device(int(identity[1]), name[1].strip()))
    return devices


def discover(hashcat: str, backend: str, stop: threading.Event) -> list[Device]:
    code, output = run_process([executable(hashcat), *backend_flags(backend), "-I"], stop)
    if code:
        raise RuntimeError(f"Hashcat device discovery failed ({code}):\n{output[-4000:]}")
    devices = parse_devices(output)
    if not devices:
        raise RuntimeError("No GPU devices found. Check the selected backend and GPU drivers.\n"
                   + output[-4000:])
    return devices


class ArchiveVerifier:
    """Verify all encrypted members; never accept an unencrypted member as proof."""

    def __init__(self, archive: Path, stop: threading.Event):
        from .formats import enable_modern_codecs, tar_kind

        self.archive = archive
        self.stop = stop
        self.kind = archive.suffix.lower()
        self.members: list[str] = []
        enable_modern_codecs()
        if tar_kind(archive) is not None:
            self._reject_tar()
        elif self.kind == ".zip":
            import pyzipper

            with pyzipper.AESZipFile(archive) as source:
                self.members = [i.filename for i in source.infolist() if i.flag_bits & 1]
                if not self.members:
                    raise ValueError("ZIP contains no encrypted members.")
        elif self.kind == ".rar":
            import rarfile

            # Fail before search if no supported external decompression tool is installed.
            rarfile.tool_setup()
            with rarfile.RarFile(archive) as source:
                if not source.needs_password():
                    raise ValueError("RAR does not require a password.")
        elif self.kind == ".7z":
            import py7zr
            from py7zr.exceptions import PasswordRequired

            try:
                with py7zr.SevenZipFile(archive) as source:
                    if not source.needs_password():
                        raise ValueError("7Z does not require a password.")
            except PasswordRequired:
                # Encrypted headers cannot be inspected without a candidate password.
                pass
        else:
            raise ValueError("Choose a .zip, .rar, .7z, or .tar archive.")

    def _reject_tar(self) -> None:
        """TAR has no password protection; confirm the format, then explain."""
        import tarfile

        from .formats import ZstdError, open_tar

        try:
            with open_tar(self.archive) as source:
                source.next()
        except (tarfile.TarError, ZstdError, RuntimeError, EOFError):
            raise ValueError("The selected file is not a readable TAR archive. TAR itself "
                             "has no password protection; select an encrypted .zip, .rar, "
                             "or .7z archive instead.") from None
        raise ValueError("TAR archives (including .tar.gz, .tar.zst, and .tar.lz4) have no "
                         "password protection, so there is no password to recover. If this "
                         "TAR is stored inside an encrypted ZIP/RAR/7Z container, select "
                         "that container instead.")

    def check(self, password: str) -> bool:
        checkpoint(self.stop)
        if self.kind == ".zip":
            import pyzipper

            from .formats import ZstdError

            try:
                with pyzipper.AESZipFile(self.archive) as source:
                    for name in self.members:
                        with source.open(name, pwd=password.encode("utf-8")) as member:
                            while member.read(1024 * 1024):
                                checkpoint(self.stop)
                return True
            except (RuntimeError, pyzipper.BadZipFile, ZstdError):
                return False
            except NotImplementedError as error:
                # An undecodable member can never verify candidates; fail loudly
                # instead of silently exhausting the search.
                raise ValueError(f"Cannot verify this ZIP: {error}. Use a ZIP with "
                                 "stored, deflate, bzip2, LZMA, or Zstandard members.") from None
        if self.kind == ".rar":
            import rarfile

            try:
                with rarfile.RarFile(self.archive) as source:
                    source.setpassword(password)
                    source.testrar()
                return True
            except (rarfile.PasswordRequired, rarfile.RarWrongPassword, rarfile.RarCRCError):
                return False
        import lzma

        import py7zr
        from py7zr.exceptions import Bad7zFile, CrcError, PasswordRequired

        from .formats import Lz4Error, ZstdError

        try:
            with py7zr.SevenZipFile(self.archive, password=password) as source:
                valid = source.testzip() is None
                # Empty archives cannot supply a reliable password-verification oracle.
                return valid and bool(source.getnames())
        except (PasswordRequired, CrcError, Bad7zFile, lzma.LZMAError, UnicodeDecodeError,
                ZstdError, Lz4Error):
            return False
        except TypeError as error:
            # py7zr raises this specific parser error for wrongly decrypted headers.
            # Do not hide unrelated TypeErrors (programming/API errors).
            if str(error).startswith("Unknown field:"):
                return False
            raise


def recover_cpu(
    archive: Path, search: Search, stop: threading.Event, report: Callable[[str], None], *,
    progress: Callable[[int, int], None] | None = None,
) -> str | None:
    search.validate()
    total = _candidate_total(search, stop, report) if progress is not None else 0
    if progress is not None:
        progress(0, total)
    verifier = ArchiveVerifier(archive, stop)
    count = 0
    started = time.monotonic()
    last_progress = started
    for label, candidates in (
        ("Dictionary", search.words(stop)),
        ("Exhaustive search", search.combinations(stop)),
    ):
        report(label)
        last = 0.0
        for password in candidates:
            checkpoint(stop)
            valid = verifier.check(password)
            count += 1
            if valid:
                if progress is not None:
                    progress(count, total)
                return password
            now = time.monotonic()
            if progress is not None and now - last_progress >= 0.1:
                progress(count, total)
                last_progress = now
            if now - last >= 0.5:
                report(f"{label}: {count:,} tested · {count / max(now - started, 0.001):,.1f}/s")
                last = now
        if progress is not None:
            progress(count, total)
    return None


ARCHIVE_MODES = {
    11600: "7-Zip", 12500: "RAR3 encrypted headers", 13000: "RAR5",
    13600: "WinZip AES", 17200: "PKZIP compressed", 17210: "PKZIP uncompressed",
    17220: "PKZIP compressed multi-file", 17225: "PKZIP mixed multi-file",
    23700: "RAR3 uncompressed", 23800: "RAR3 compressed",
}


def read_hash(path: Path, mode: int) -> str:
    """Accept one raw Hashcat hash, not ambiguous John filename/metadata records."""
    lines = [line.strip() for line in path.read_text(encoding="utf-8-sig").splitlines()
             if line.strip()]
    signatures = {
        11600: "$7z$", 12500: "$RAR3$*0*", 13000: "$rar5$", 13600: "$zip2$",
        23700: "$RAR3$*1*", 23800: "$RAR3$*1*",
    }
    signature = signatures.get(mode, "$pkzip2$")
    if mode not in ARCHIVE_MODES or len(lines) != 1 or not lines[0].startswith(signature):
        raise ValueError("Provide one raw Hashcat-compatible archive hash matching the selected mode. "
                         "Remove John filename prefixes and trailing metadata first.")
    return lines[0]


def ascii_mask(search: Search) -> str | None:
    # Hashcat mask enumeration order differs from our range ordering. Bounded
    # searches use the same candidate stream as CPU recovery instead.
    if not search.alphabet.isascii() or search.starting_password or search.ending_password:
        return None
    return "?1" * search.length


def recover_gpu(
    archive: Path, search: Search, hashcat: str, backend: str, device_id: int,
    hash_file: Path | None, mode: int | None, stop: threading.Event,
    report: Callable[[str], None], *, sevenzip: str = "", john: str = "",
    progress: Callable[[int, int], None] | None = None,
) -> str | None:
    search.validate()
    total = _candidate_total(search, stop, report) if progress is not None else 0
    tested = 0
    offset = 0
    if progress is not None:
        progress(0, total)
    engine = executable(hashcat)
    flags = backend_flags(backend)
    verifier = ArchiveVerifier(archive, stop)
    if hash_file is None:
        from .extraction import extract_hash

        report("Extracting archive hash…")
        raw_hash, mode = extract_hash(archive, sevenzip, john, stop)
        report(f"Archive hash extracted · {ARCHIVE_MODES[mode]} (mode {mode}).")
    else:
        if mode is None:
            raise ValueError("Select a hash mode for the manual archive hash.")
        raw_hash = read_hash(hash_file, mode)
    with tempfile.TemporaryDirectory(prefix="marisa-") as directory:
        work = Path(directory)
        target, result = work / "archive.hash", work / "result.hex"
        target.write_text(raw_hash + "\n", encoding="utf-8")
        common = [engine, *flags, "-d", str(device_id), "-m", str(mode),
                  "--potfile-disable", "--restore-disable", "--logfile-disable", "--quiet",
                  "--outfile", str(result), "--outfile-format", "3"]
        if progress is not None:
            common.extend(["--status", "--status-json", "--status-timer", "1"])

        def attack(arguments: list[str], expected: int) -> str | None:
            nonlocal tested, offset
            checkpoint(stop)
            result.unlink(missing_ok=True)

            def status(line: str) -> None:
                nonlocal tested
                try:
                    data = json.loads(line)
                except (ValueError, RecursionError):
                    return
                values = data.get("progress") if isinstance(data, dict) else None
                if (not isinstance(values, list) or len(values) != 2
                        or any(type(value) is not int or value < 0 for value in values)
                        or values[1] == 0):
                    return
                done, attack_total = values
                scaled = expected * min(done, attack_total) // attack_total
                tested = max(tested, min(total, offset + scaled))
                if progress is not None:
                    progress(tested, total)

            args = [*common, *arguments]
            if progress is None:
                code, _ = run_process(args, stop)
            else:
                code, _ = run_process(args, stop, on_line=status)
            if code not in (0, 1):
                raise RuntimeError(f"Hashcat failed (exit code {code}). "
                                   "Check the selected backend, GPU drivers, and hash mode.")
            if code == 1:
                tested = max(tested, min(total, offset + expected))
            offset += expected
            if progress is not None:
                progress(tested, total)
            if result.exists() and result.stat().st_size:
                password = bytes.fromhex(result.read_text().splitlines()[0]).decode("utf-8")
                if not verifier.check(password):
                    raise RuntimeError("Hashcat candidate failed full archive verification. "
                                       "Check the hash/archive pair, mode, and archive integrity.")
                return password
            return None

        def word_attack(candidates: Iterator[str], label: str) -> str | None:
            count = 0
            while batch := list(itertools.islice(candidates, 32768)):
                checkpoint(stop)
                words = work / "candidates.hex"
                words.write_text("".join(word.encode("utf-8").hex() + "\n" for word in batch),
                                 encoding="ascii")
                report(f"{label}: testing batch {count + 1:,}–{count + len(batch):,}")
                password = attack(["-a", "0", "--hex-wordlist", str(target), str(words)],
                                  len(batch))
                if password is not None:
                    return password
                count += len(batch)
            return None

        # Never begin exhaustive search before the dictionary is exhausted.
        password = word_attack(search.words(stop), "Dictionary")
        if password is not None:
            return password
        if search.brute_force:
            mask = ascii_mask(search)
            if mask is not None:
                report(f"GPU mask search: {search.keyspace:,} candidates (cancel to stop)")
                charset = work / "alphabet.hcchr"
                charset.write_bytes(search.alphabet.encode("ascii"))
                return attack(["-a", "3", "-1", str(charset), str(target), mask], search.keyspace)
            return word_attack(search.combinations(stop), "Bounded / Unicode search")
    return None