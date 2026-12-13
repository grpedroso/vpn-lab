"""Packet encryption for our VPN.

Every IP packet read from the TUN device is sealed with ChaCha20-Poly1305
(an AEAD cipher: it both encrypts and authenticates) before going out as a
UDP datagram. The wire format is intentionally minimal:

    +-----------------+------------------------------------------+
    | nonce (12 B)    | ciphertext (len(packet) B) + tag (16 B)  |
    +-----------------+------------------------------------------+

Known, deliberate limitations (compared with WireGuard):
  * The key is a fixed pre-shared secret read from a file; there is no
    handshake and no key rotation.
  * Nonces are random. With a 96-bit nonce the chance of a repeat is
    negligible for a lab, but a production protocol uses counters.
  * There is no replay protection: a captured datagram sent again by an
    attacker will decrypt successfully.

This project is educational and must not be used to protect real data.
"""

from __future__ import annotations

import base64
import binascii
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

KEY_SIZE = 32  # bytes (256-bit key)
NONCE_SIZE = 12  # bytes (96-bit nonce)
TAG_SIZE = 16  # bytes (Poly1305 authentication tag)
OVERHEAD = NONCE_SIZE + TAG_SIZE  # bytes added to every packet


class DecryptionError(Exception):
    """Raised when a datagram cannot be decrypted (tampered, wrong key or malformed)."""


def generate_key() -> bytes:
    """Return a new random key."""
    return ChaCha20Poly1305.generate_key()


def encode_key(key: bytes) -> str:
    """Encode a raw key as base64 text, the format stored in key files."""
    return base64.b64encode(key).decode("ascii")


def decode_key(text: str) -> bytes:
    """Decode base64 key text and check that it has the right size."""
    try:
        key = base64.b64decode(text.strip(), validate=True)
    except binascii.Error as exc:
        raise ValueError("key is not valid base64") from exc
    if len(key) != KEY_SIZE:
        raise ValueError(f"key must be {KEY_SIZE} bytes, got {len(key)}")
    return key


def load_key(path: str | os.PathLike[str]) -> bytes:
    """Read a base64 key from a file."""
    return decode_key(Path(path).read_text(encoding="ascii"))


class PacketCipher:
    """Seals and opens tunnel datagrams with a shared key."""

    def __init__(self, key: bytes) -> None:
        if len(key) != KEY_SIZE:
            raise ValueError(f"key must be {KEY_SIZE} bytes, got {len(key)}")
        self._aead = ChaCha20Poly1305(key)

    def seal(self, packet: bytes) -> bytes:
        """Encrypt a packet and return `nonce || ciphertext || tag`."""
        nonce = os.urandom(NONCE_SIZE)
        return nonce + self._aead.encrypt(nonce, packet, None)

    def open(self, datagram: bytes) -> bytes:
        """Decrypt a datagram produced by `seal`.

        Raises DecryptionError if the datagram is too short, was modified
        in transit or was encrypted with a different key.
        """
        if len(datagram) < OVERHEAD:
            raise DecryptionError(
                f"datagram too short: {len(datagram)} bytes (minimum {OVERHEAD})"
            )
        nonce, ciphertext = datagram[:NONCE_SIZE], datagram[NONCE_SIZE:]
        try:
            return self._aead.decrypt(nonce, ciphertext, None)
        except InvalidTag as exc:
            raise DecryptionError("authentication failed") from exc
