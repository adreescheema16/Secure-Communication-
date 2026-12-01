"""End-to-end encryption primitives (built only from well-reviewed standard algorithms).

Message encryption follows the Noise "X" handshake pattern (one-way, sender authenticated by its
static key, fresh ephemeral key per message):

    es = DH(ephemeral_sender, static_recipient)        -> freshness / forward secrecy vs sender key theft
    ss = DH(static_sender,    static_recipient)        -> authenticates the sender
    key = HKDF-SHA256(es || ss, salt = ephemeral public key, info = protocol | sender key | recipient key)
    ciphertext = AES-256-GCM(key, random 96-bit nonce, aad = protocol | sender | recipient | message id)

Every message uses a brand-new ephemeral key, therefore a brand-new AES key: a (key, nonce) pair can
never repeat. Works while the recipient is offline (no interactive handshake needed).
"""
import hashlib
import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTO = b"securechat-e2e-v3"
_RAW_PUB = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class Identity:
    """Long-term X25519 identity key pair of an account (private half never leaves the client)."""

    def __init__(self, priv=None):
        self._priv = priv or X25519PrivateKey.generate()
        self.pub_bytes = self._priv.public_key().public_bytes(*_RAW_PUB)

    @classmethod
    def from_private_bytes(cls, raw):
        return cls(X25519PrivateKey.from_private_bytes(raw))

    @property
    def priv_bytes(self):
        return self._priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                        serialization.NoEncryption())

    @property
    def pub_hex(self):
        return self.pub_bytes.hex()


def fingerprint(pub_bytes):
    """Human-comparable fingerprint of a public key (verify out-of-band to stop key substitution)."""
    h = hashlib.sha256(b"securechat-fingerprint|" + pub_bytes).hexdigest()[:32].upper()
    return " ".join(h[i:i + 4] for i in range(0, 32, 4))


def make_aad(sender_handle, recipient_handle, mid):
    return f"{sender_handle}|{recipient_handle}|{mid}".encode()


def _key(es, ss, eph_pub, sender_pub, recipient_pub):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=eph_pub,
                info=PROTO + b"|" + sender_pub + b"|" + recipient_pub).derive(es + ss)


def seal(sender, recipient_pub, plaintext, aad):
    """Encrypts for an (online or offline) recipient. Returns (ephemeral_pub, nonce, ciphertext)."""
    eph = X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(*_RAW_PUB)
    rpk = X25519PublicKey.from_public_bytes(recipient_pub)
    key = _key(eph.exchange(rpk), sender._priv.exchange(rpk), eph_pub, sender.pub_bytes, recipient_pub)
    nonce = os.urandom(12)
    return eph_pub, nonce, AESGCM(key).encrypt(nonce, plaintext, PROTO + b"|" + aad)


def open_sealed(recipient, sender_pub, eph_pub, nonce, ciphertext, aad):
    """Decrypts and authenticates. Raises cryptography.exceptions.InvalidTag if anything was altered."""
    epk = X25519PublicKey.from_public_bytes(eph_pub)
    spk = X25519PublicKey.from_public_bytes(sender_pub)
    key = _key(recipient._priv.exchange(epk), recipient._priv.exchange(spk), eph_pub, sender_pub, recipient.pub_bytes)
    return AESGCM(key).decrypt(nonce, ciphertext, PROTO + b"|" + aad)


# ---------------------------------------------------------------- size padding (metadata privacy)
# The server sees ciphertext length. Padding the plaintext to a few fixed buckets hides the exact message length
# (it still reveals the bucket, i.e. roughly "short / medium / long"). Padding happens BEFORE encryption, so it is
# authenticated and invisible to the server.
PAD_BUCKETS = (256, 1024, 4096, 16384)
MAX_PAYLOAD = PAD_BUCKETS[-1] - 4


def pad(data):
    """4-byte length prefix + data + zero bytes up to the next bucket size."""
    if len(data) > MAX_PAYLOAD:
        raise ValueError("message too large")
    body = len(data).to_bytes(4, "big") + data
    size = next(b for b in PAD_BUCKETS if b >= len(body))
    return body + b"\x00" * (size - len(body))


def unpad(padded):
    """Inverse of pad(); raises ValueError for malformed input."""
    if len(padded) not in PAD_BUCKETS:
        raise ValueError("bad padding")
    n = int.from_bytes(padded[:4], "big")
    if n > len(padded) - 4 or any(padded[4 + n:]):
        raise ValueError("bad padding")
    return padded[4:4 + n]
