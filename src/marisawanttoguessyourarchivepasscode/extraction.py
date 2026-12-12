"""Resolve archive extractors and normalize their output without logging secrets."""

import re
import shutil
import struct
import sys
import threading
from pathlib import Path

from .formats import tar_kind
from .recovery import checkpoint, project_root, run_process

_MANUAL = "Provide a raw Hashcat-compatible hash and its mode using the manual hash fallback."
_SIGNATURE = re.compile(r"(?:^|:)(\$(?:7z|RAR3|rar5|zip2|zip3|pkzip2?)\$)")
_HEX = re.compile(r"[0-9a-fA-F]+\Z")


def default_extractor_paths() -> tuple[str, str]:
    """Return project-relative bundled paths, independent of the working directory.

    The bundled John tree contains source, not necessarily compiled extractors.
    Returning its path does not claim that extraction is already available.
    """
    assets = project_root() / "assets"
    bits = 64 if struct.calcsize("P") == 8 else 32
    return (str(assets / "7z2hashcat" / f"7z2hashcat{bits}-2.0.exe"),
            str(assets / "john-bleeding-jumbo"))


def _john_error(name: str) -> ValueError:
    return ValueError(
        f"Cannot find {name}. Select a compiled {name}.exe/{name}, a compatible "
        f"{name}.py script, or a John directory containing it in run/ or its root. "
        "The bundled John source tree needs compiled zip2john/rar2john executables; "
        "build John jumbo or install a prebuilt distribution. " + _MANUAL
    )


def _john_extractor(selection: str, name: str) -> Path:
    path = Path(selection).expanduser()
    if not path.exists():
        resolved = shutil.which(selection)
        if resolved:
            path = Path(resolved)
    suffixes = (".exe", ".py", "")
    if path.is_dir():
        candidates = [folder / (name + suffix)
                      for folder in (path / "run", path) for suffix in suffixes]
    elif path.stem.lower() in {"zip2john", "rar2john"}:
        if path.stem.lower() == name:
            candidates = [path]
        else:
            # A ZIP-specific selection is not a generic RAR wrapper (and vice versa).
            siblings = dict.fromkeys((path.suffix, *suffixes))
            candidates = [path.with_name(name + suffix) for suffix in siblings]
    else:
        # A custom wrapper (in particular .py) receives the archive unchanged.
        candidates = [path]
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    raise _john_error(name)


def _script_interpreter() -> str:
    """A frozen app's sys.executable is the GUI exe, not a Python interpreter."""
    if not getattr(sys, "frozen", False):
        return sys.executable
    for name in ("python", "python3", "py"):
        resolved = shutil.which(name)
        if resolved:
            return resolved
    raise ValueError("Running .py extractors from the packaged app requires Python on PATH. "
                     "Select a compiled zip2john/rar2john executable instead. " + _MANUAL)


def extractor_command(archive: Path, sevenzip: str, john: str) -> list[str]:
    """Build an argv list; .py scripts use the running (or PATH) Python interpreter."""
    archive = archive.expanduser().resolve()
    if not archive.is_file():
        raise ValueError("Archive not found. Select an existing .7z, .zip, .rar, or .tar file.")
    if tar_kind(archive) is not None:
        raise ValueError("TAR archives (including .tar.gz, .tar.zst, and .tar.lz4) are not "
                         "password-protected, so there is no hash to extract. Select an "
                         "encrypted .7z, .zip, or .rar file, or the container holding the TAR.")
    extension = archive.suffix.lower()
    if extension not in {".7z", ".zip", ".rar"}:
        raise ValueError("Unsupported archive extension. Select a .7z, .zip, .rar, or .tar file.")
    defaults = default_extractor_paths()
    if extension == ".7z":
        path = Path(sevenzip.strip() or defaults[0]).expanduser()
        if not path.is_file() or path.suffix.lower() != ".exe":
            raise ValueError("Select an existing 7z2hashcat .exe (64-bit or 32-bit for your "
                             "Python installation), or use the manual hash fallback.")
        return [str(path.resolve()), str(archive)]
    name = "zip2john" if extension == ".zip" else "rar2john"
    path = _john_extractor(john.strip() or defaults[1], name)
    prefix = [_script_interpreter()] if path.suffix.lower() == ".py" else []
    return [*prefix, str(path), str(archive)]


def _unsupported(reason: str) -> ValueError:
    # Never include extractor output here: it contains raw hashes and filenames.
    return ValueError(f"Unsupported or malformed extractor hash: {reason}. {_MANUAL}")


def _pkzip(value: str) -> tuple[str, int]:
    """Parse John's documented DT/MT/optional-five/CT/DL/CS/[TC]/DATA records.

    Only embedded records with exactly one final full member are supported.
    Current John's $pkzip$ CS already selects CRC or timestamp correctly; copying
    it into both Hashcat checksum slots preserves that selection, unlike trying
    to reconstruct a timestamp from unrelated archive metadata.
    """
    old = value.startswith("$pkzip$")
    signature = "$pkzip$" if old else "$pkzip2$"
    ending = "$/pkzip$" if old else "$/pkzip2$"
    if not value.endswith("*" + ending):
        raise _unsupported("PKZIP closing marker is missing")
    fields = value[len(signature):-len(ending) - 1].split("*")
    index = 0

    def take() -> str:
        nonlocal index
        if index >= len(fields):
            raise _unsupported("truncated PKZIP record")
        field = fields[index]
        index += 1
        if not _HEX.fullmatch(field):
            raise _unsupported("PKZIP fields must contain hexadecimal embedded data")
        return field

    def number() -> tuple[str, int]:
        field = take()
        return field, int(field, 16)

    count_text, count = number()
    check_text, check_bytes = number()
    if not 1 <= count <= 8 or check_bytes not in (1, 2):
        raise _unsupported("invalid PKZIP member count or checksumByte")
    output = [count_text, check_text]
    types = []
    compressions = []
    for _ in range(count):
        dt_text, dt = number()
        mt_text, mt = number()
        if dt == 3:
            raise _unsupported("PKZIP DT3 external file references are not supported")
        if dt not in (1, 2) or mt != 0:
            raise _unsupported("unsupported PKZIP DT or MT")
        record = [dt_text, mt_text]
        compressed_length = None
        uncompressed_length = None
        if dt == 2:
            optional = [number() for _ in range(5)]
            compressed_length, uncompressed_length, crc, _, _ = [n for _, n in optional]
            if crc > 0xffffffff:
                raise _unsupported("PKZIP CRC exceeds 32 bits")
            record.extend(text for text, _ in optional)
        ct_text, ct = number()
        dl_text, dl = number()
        cs = take()
        tc = cs if old else take()
        data = take()
        if ct not in (0, 8):
            raise _unsupported("PKZIP compression must be stored (0) or deflate (8)")
        if len(cs) != 4 or len(tc) != 4:
            raise _unsupported("PKZIP checksums must each contain two bytes")
        if dl < 12 or len(data) != dl * 2:
            raise _unsupported("PKZIP embedded DATA does not match DL")
        if dt == 2 and compressed_length != dl:
            raise _unsupported("PKZIP full member CL does not match DL")
        if dt == 2 and ct == 0 and uncompressed_length != dl - 12:
            raise _unsupported("PKZIP stored member UL does not match its payload length")
        record.extend((ct_text, dl_text, cs, tc, data))
        output.extend(record)
        types.append(dt)
        compressions.append(ct)
    if index != len(fields):
        raise _unsupported("unexpected extra PKZIP fields")
    if 2 not in types:
        raise _unsupported("checksum-only PKZIP records have no full member")
    if types != [1] * (count - 1) + [2]:
        raise _unsupported("PKZIP requires exactly one final full embedded member")
    if count == 1:
        mode = 17200 if compressions[0] == 8 else 17210
    else:
        mode = 17220 if all(ct == 8 for ct in compressions) else 17225
    return "$pkzip2$" + "*".join(output) + "*$/pkzip2$", mode


def _normalize(value: str) -> tuple[str, int]:
    if "ZFILE" in value:
        raise _unsupported("external ZFILE data is not embedded")
    if value.startswith(("$pkzip$", "$pkzip2$")):
        return _pkzip(value)
    if value.startswith("$zip3$"):
        raise _unsupported("ZIP3 strong encryption is not supported")
    if value.startswith("$zip2$"):
        if not value.endswith("*$/zip2$"):
            raise _unsupported("WinZip AES closing marker is missing")
        return value, 13600
    if value.startswith("$7z$"):
        return value, 11600
    if value.startswith("$rar5$"):
        return value, 13000
    if value.startswith("$RAR3$*0*"):
        return value, 12500
    if value.startswith("$RAR3$*1*"):
        fields = value.split("*")
        if len(fields) != 9 or fields[6] != "1":
            raise _unsupported("RAR3-p requires full inline data, not an external file")
        method = fields[8]
        if method == "30":
            return value, 23700
        if method in {"31", "32", "33", "34", "35"}:
            return value, 23800
        raise _unsupported("unknown RAR3-p compression method")
    raise _unsupported("unknown archive signature or subtype")


def extract_hash(archive: Path, sevenzip: str, john: str,
                 stop: threading.Event) -> tuple[str, int]:
    """Extract the first compatible member hash, preserving cancellation.

    Multiple AES members are intentionally not joined or treated as an error:
    full-archive password verification remains the caller's responsibility.
    Process diagnostics are never surfaced verbatim because they may contain hashes.
    """
    checkpoint(stop)
    command = extractor_command(archive, sevenzip, john)
    try:
        code, output = run_process(command, stop)
    except OSError:
        raise ValueError("Could not start the archive extractor. Check its executable, "
                         "permissions, dependencies, and platform compatibility. " + _MANUAL) from None
    checkpoint(stop)
    if code != 0:
        raise ValueError(f"Archive extractor failed with exit code {code}. Check that the "
                         "archive is readable and the selected extractor supports it. " + _MANUAL)
    first_error = None
    for line in output.splitlines():
        checkpoint(stop)
        line = line.strip().lstrip("\ufeff")
        match = _SIGNATURE.search(line)
        if match is None:
            continue
        # John labels precede the signature; colon-delimited metadata follows it.
        value = line[match.start(1):].split(":", 1)[0].split(None, 1)[0]
        try:
            return _normalize(value)
        except ValueError as error:
            if first_error is None:
                first_error = error
    if first_error is not None:
        raise first_error
    if re.search(r"lzma2 compression.*not supported", output, re.IGNORECASE):
        raise ValueError("The selected 7z2hashcat version does not support this archive's "
                         "LZMA2 compression. Select a newer compatible extractor or use "
                         "CPU recovery. " + _MANUAL)
    coder = re.search(r"unsupported coder with codec id '(0x[0-9a-fA-F]+)'", output)
    if coder is not None:
        # Only the codec identifier is echoed; filenames stay redacted.
        names = {"0x04f71101": "Zstandard", "0x04f71102": "Brotli", "0x04f71104": "LZ4",
                 "0x04f71105": "LZ5", "0x04f71106": "Lizard"}
        name = names.get(coder[1].lower(), f"codec {coder[1].lower()}")
        raise ValueError(f"The 7z archive uses {name} compression, which 7z2hashcat and "
                         "Hashcat cannot verify. Use CPU recovery for this archive. " + _MANUAL)
    raise ValueError("The extractor returned no recognized archive hashes. The archive may "
                     "be unencrypted or unsupported; check the selected extractor. " + _MANUAL)