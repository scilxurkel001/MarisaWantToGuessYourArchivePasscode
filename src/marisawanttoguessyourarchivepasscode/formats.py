"""Modern archive codecs: Zstandard/LZ4 members in ZIP/7Z, and TAR detection.

pyzipper 0.3.x cannot decompress ZIP method 93 (Zstandard) and py7zr 1.x does
not ship the 7-Zip ZS LZ4 codec. Both gaps are closed here with small runtime
registrations instead of vendored forks. TAR itself has no password protection;
helpers only recognize and open it so callers can explain that clearly.
"""

from __future__ import annotations

import tarfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import lz4.frame

try:
    from compression import zstd  # Python 3.14+
except ImportError:
    from backports import zstd

ZstdError = zstd.ZstdError

ZIP_ZSTD = 93
SEVENZIP_LZ4_FILTER = 0x04F71104

_TAR_ALIASES = {".tgz": "gz", ".tbz": "bz2", ".tbz2": "bz2", ".txz": "xz",
                ".tzst": "zst", ".tlz4": "lz4"}
_TAR_COMPRESSED = {"gz", "bz2", "xz", "zst", "lz4"}


class Lz4Error(RuntimeError):
    """LZ4 frame failure, separated from unrelated RuntimeErrors."""


def tar_kind(path: Path) -> str | None:
    """Return the TAR compression suffix ("", "gz", "zst", …) or None if not TAR."""
    name = Path(path).name.lower()
    if name.endswith(".tar"):
        return ""
    suffix = Path(name).suffix
    if suffix in _TAR_ALIASES:
        return _TAR_ALIASES[suffix]
    stem, dot, extension = name.rpartition(".")
    if dot and stem.endswith(".tar") and extension in _TAR_COMPRESSED:
        return extension
    return None


@contextmanager
def open_tar(path: Path) -> Iterator[tarfile.TarFile]:
    """Open a plain or compressed TAR as a read-only stream, never extracting."""
    kind = tar_kind(path)
    if kind is None:
        raise ValueError("Not a TAR archive name.")
    if kind == "zst":
        with zstd.open(path, "rb") as stream, tarfile.open(fileobj=stream, mode="r|") as tar:
            yield tar
    elif kind == "lz4":
        with lz4.frame.open(str(path), "rb") as stream, \
                tarfile.open(fileobj=stream, mode="r|") as tar:
            yield tar
    else:
        with tarfile.open(str(path), "r|") as tar:
            yield tar


class Lz4Compressor:
    """7-Zip ZS-compatible LZ4 frame compressor for py7zr's alternative chain."""

    def __init__(self) -> None:
        self._compressor = lz4.frame.LZ4FrameCompressor()
        self._begun = False

    def _begin(self) -> bytes:
        self._begun = True
        return self._compressor.begin()

    def compress(self, data: bytes) -> bytes:
        prefix = b"" if self._begun else self._begin()
        return prefix + self._compressor.compress(data)

    def flush(self) -> bytes:
        prefix = b"" if self._begun else self._begin()
        return prefix + self._compressor.flush()


class Lz4Decompressor:
    """Mirror py7zr's ZstdDecompressor contract: buffer excess output upstream."""

    def __init__(self) -> None:
        self._decompressor = lz4.frame.LZ4FrameDecompressor()

    def decompress(self, data: bytes, max_length: int = -1) -> bytes:
        try:
            return self._decompressor.decompress(data)
        except RuntimeError as error:
            raise Lz4Error(str(error)) from error


_lock = threading.Lock()
_enabled = False


def _enable_zip_zstd() -> None:
    from pyzipper import zipfile

    if getattr(zipfile, "_marisa_zstd_enabled", False):
        return
    original_decompressor = zipfile.ZipExtFile.get_decompressor
    original_check = zipfile._check_compression
    original_compressor = zipfile._get_compressor

    def get_decompressor(self, compress_type):
        if compress_type == ZIP_ZSTD:
            return zstd.ZstdDecompressor()
        return original_decompressor(self, compress_type)

    def check_compression(compression):
        if compression == ZIP_ZSTD:
            return
        original_check(compression)

    def get_compressor(compress_type, compresslevel=None):
        if compress_type == ZIP_ZSTD:
            return zstd.ZstdCompressor(zstd.COMPRESSION_LEVEL_DEFAULT
                                       if compresslevel is None else compresslevel)
        return original_compressor(compress_type, compresslevel)

    zipfile.ZipExtFile.get_decompressor = get_decompressor
    zipfile._check_compression = check_compression
    zipfile._get_compressor = get_compressor
    zipfile._marisa_zstd_enabled = True


def _enable_7z_lz4() -> None:
    from py7zr.compressor import MethodsType, SupportedMethods, algorithm_class_map
    from py7zr.properties import COMPRESSION_METHOD

    if not any(method["id"] == COMPRESSION_METHOD.MISC_LZ4
               for method in SupportedMethods.methods):
        SupportedMethods.methods.append({
            "id": COMPRESSION_METHOD.MISC_LZ4,
            "name": "LZ4",
            "native": False,
            # 7-Zip ZS writes version properties; they are not needed to decode.
            "need_prop": False,
            "filter_id": SEVENZIP_LZ4_FILTER,
            "type": MethodsType.compressor,
        })
    algorithm_class_map.setdefault(SEVENZIP_LZ4_FILTER, (Lz4Compressor, Lz4Decompressor))


def enable_modern_codecs() -> None:
    """Idempotently register Zstandard ZIP and LZ4 7Z support in the libraries."""
    global _enabled
    with _lock:
        if _enabled:
            return
        _enable_zip_zstd()
        _enable_7z_lz4()
        _enabled = True
