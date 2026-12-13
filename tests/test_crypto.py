import pytest

from crypto import (
    KEY_SIZE,
    NONCE_SIZE,
    OVERHEAD,
    DecryptionError,
    PacketCipher,
    decode_key,
    encode_key,
    generate_key,
    load_key,
)
from keygen import write_key

# A fake ICMP-ish payload; the cipher does not care what the bytes are.
PACKET = b"\x45\x00\x00\x54" + b"ping through the tunnel" * 3


@pytest.fixture
def cipher() -> PacketCipher:
    return PacketCipher(generate_key())


def test_round_trip(cipher):
    assert cipher.open(cipher.seal(PACKET)) == PACKET


def test_round_trip_empty_packet(cipher):
    assert cipher.open(cipher.seal(b"")) == b""


def test_sealed_size_adds_fixed_overhead(cipher):
    assert len(cipher.seal(PACKET)) == len(PACKET) + OVERHEAD


def test_ciphertext_does_not_contain_plaintext(cipher):
    assert b"ping through the tunnel" not in cipher.seal(PACKET)


def test_same_packet_encrypts_differently_each_time(cipher):
    a, b = cipher.seal(PACKET), cipher.seal(PACKET)
    assert a[:NONCE_SIZE] != b[:NONCE_SIZE]
    assert a != b


@pytest.mark.parametrize("position", [0, NONCE_SIZE, -1])  # nonce, ciphertext, tag
def test_tampered_datagram_is_rejected(cipher, position):
    sealed = bytearray(cipher.seal(PACKET))
    sealed[position] ^= 0x01
    with pytest.raises(DecryptionError, match="authentication failed"):
        cipher.open(bytes(sealed))


def test_wrong_key_is_rejected(cipher):
    other = PacketCipher(generate_key())
    with pytest.raises(DecryptionError):
        other.open(cipher.seal(PACKET))


def test_too_short_datagram_is_rejected(cipher):
    with pytest.raises(DecryptionError, match="too short"):
        cipher.open(b"\x00" * (OVERHEAD - 1))


def test_cipher_rejects_bad_key_size():
    with pytest.raises(ValueError):
        PacketCipher(b"\x00" * 16)


def test_key_encoding_round_trip():
    key = generate_key()
    assert len(key) == KEY_SIZE
    assert decode_key(encode_key(key) + "\n") == key


@pytest.mark.parametrize("text", ["not base64!!", encode_key(b"\x00" * 16)])
def test_decode_key_rejects_invalid_input(text):
    with pytest.raises(ValueError):
        decode_key(text)


def test_keygen_writes_loadable_key(tmp_path):
    path = tmp_path / "vpn.key"
    write_key(path)
    assert len(load_key(path)) == KEY_SIZE


def test_keygen_refuses_to_overwrite(tmp_path):
    path = tmp_path / "vpn.key"
    write_key(path)
    original = path.read_text()
    with pytest.raises(FileExistsError):
        write_key(path)
    assert path.read_text() == original

    write_key(path, force=True)
    assert path.read_text() != original
