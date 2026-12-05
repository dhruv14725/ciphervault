"""
File encryption engine.

Container format ".cvault" (version 1)
--------------------------------------
Header (36 bytes, authenticated as AAD for every record)
    4  magic        b"CVLT"
    1  version      0x01
   16  salt         random, for scrypt
    8  nonce prefix random
    1  scrypt log2(N)
    1  scrypt r
    1  scrypt p
    4  chunk size   big endian (plaintext bytes per chunk)
Records, each:  4-byte big-endian length + AES-256-GCM ciphertext (incl. 16-byte tag)
    record 0       metadata JSON (original name, size, timestamp)   AAD = header + b"M"
    record 1..n    file data chunks                                 AAD = header + b"D"
    last record                                                     AAD = header + b"F"
Nonce for record i = nonce_prefix (8 bytes) || i (4 bytes, big endian).

The key is derived from the password with scrypt. Each chunk is authenticated,
the final chunk is flagged, so truncation, re-ordering and bit-flips are detected.
"""
from __future__ import annotations

import json
import os
import struct
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"CVLT"
VERSION = 1
SALT_LEN = 16
PREFIX_LEN = 8
TAG_LEN = 16
DEFAULT_CHUNK = 1024 * 1024  # 1 MiB
MAX_CHUNK = 16 * 1024 * 1024
HEADER_FMT = ">4sB16s8sBBBI"
HEADER_LEN = struct.calcsize(HEADER_FMT)  # 36
SCRYPT_R = 8
SCRYPT_P = 1


class CryptoError(Exception):
    """Base error; message is safe to show to users."""


class InvalidFormatError(CryptoError):
    pass


class DecryptionError(CryptoError):
    pass


def _derive_key(password: str, salt: bytes, n_log2: int, r: int, p: int) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=2**n_log2, r=r, p=p)
    return kdf.derive(password.encode("utf-8"))


def _nonce(prefix: bytes, counter: int) -> bytes:
    return prefix + struct.pack(">I", counter)


def _read_exact(src: BinaryIO, n: int) -> bytes:
    data = src.read(n)
    if len(data) != n:
        raise InvalidFormatError("The file is truncated or is not a CipherVault file.")
    return data


def encrypt_stream(src: BinaryIO, dst: BinaryIO, password: str, meta: dict,
                   n_log2: int = 15, chunk_size: int = DEFAULT_CHUNK) -> int:
    """Encrypt src to dst. Returns the number of plaintext bytes processed."""
    if not password:
        raise CryptoError("A password is required.")
    salt = os.urandom(SALT_LEN)
    prefix = os.urandom(PREFIX_LEN)
    header = struct.pack(HEADER_FMT, MAGIC, VERSION, salt, prefix,
                         n_log2, SCRYPT_R, SCRYPT_P, chunk_size)
    aes = AESGCM(_derive_key(password, salt, n_log2, SCRYPT_R, SCRYPT_P))
    dst.write(header)

    def write_record(counter: int, flag: bytes, plaintext: bytes) -> None:
        ct = aes.encrypt(_nonce(prefix, counter), plaintext, header + flag)
        dst.write(struct.pack(">I", len(ct)))
        dst.write(ct)

    write_record(0, b"M", json.dumps(meta, separators=(",", ":")).encode("utf-8"))

    counter, total = 1, 0
    current = src.read(chunk_size)
    while True:
        nxt = src.read(chunk_size) if len(current) == chunk_size else b""
        total += len(current)
        write_record(counter, b"F" if not nxt else b"D", current)
        if not nxt:
            break
        counter += 1
        current = nxt
    return total


def read_header(src: BinaryIO):
    raw = _read_exact(src, HEADER_LEN)
    magic, version, salt, prefix, n_log2, r, p, chunk = struct.unpack(HEADER_FMT, raw)
    if magic != MAGIC:
        raise InvalidFormatError("This is not a CipherVault (.cvault) file.")
    if version != VERSION:
        raise InvalidFormatError("Unsupported CipherVault file version.")
    if not (10 <= n_log2 <= 20) or r != SCRYPT_R or p != SCRYPT_P or not (1 <= chunk <= MAX_CHUNK):
        raise InvalidFormatError("The file header is invalid.")
    return raw, salt, prefix, n_log2, r, p, chunk


def decrypt_stream(src: BinaryIO, dst: BinaryIO, password: str) -> dict:
    """Decrypt src to dst. Returns the metadata dict. Raises CryptoError subclasses."""
    header, salt, prefix, n_log2, r, p, chunk = read_header(src)
    aes = AESGCM(_derive_key(password, salt, n_log2, r, p))
    max_record = chunk + TAG_LEN

    def read_len():
        raw = src.read(4)
        if not raw:
            return None
        if len(raw) != 4:
            raise InvalidFormatError("The file is truncated or corrupted.")
        (length,) = struct.unpack(">I", raw)
        if length < TAG_LEN or length > max(max_record, 64 * 1024):
            raise InvalidFormatError("The file is corrupted.")
        return length

    def open_record(counter: int, flag: bytes, ct: bytes) -> bytes:
        try:
            return aes.decrypt(_nonce(prefix, counter), ct, header + flag)
        except InvalidTag:
            raise DecryptionError("Wrong password, or the file has been modified or damaged.") from None

    length = read_len()
    if length is None:
        raise InvalidFormatError("The file is truncated or corrupted.")
    meta_raw = open_record(0, b"M", _read_exact(src, length))
    try:
        meta = json.loads(meta_raw.decode("utf-8"))
    except ValueError:
        raise InvalidFormatError("The file metadata is corrupted.") from None

    counter = 1
    length = read_len()
    if length is None:
        raise InvalidFormatError("The file is truncated.")
    ct = _read_exact(src, length)
    while True:
        next_len = read_len()
        final = next_len is None
        dst.write(open_record(counter, b"F" if final else b"D", ct))
        if final:
            break
        ct = _read_exact(src, next_len)
        counter += 1
    return meta
