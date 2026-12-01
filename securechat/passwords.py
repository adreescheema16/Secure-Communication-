"""Argon2id password hashing.

Uses argon2-cffi (the dependency listed in requirements.txt) when it is installed. If it is not, the
same API is provided by the Argon2id implementation that ships with the `cryptography` package
(>= 45), writing the same standard PHC string format ($argon2id$v=19$m=..,t=..,p=..$salt$hash).
Either way the algorithm is Argon2id with a random 128-bit salt; there is NO weaker fallback.
"""
import base64
import hmac
import os

try:                                                        # preferred: argon2-cffi
    from argon2 import PasswordHasher
    from argon2.exceptions import InvalidHashError, VerificationError
    BACKEND = "argon2-cffi"
except ImportError:                                         # native Argon2id from `cryptography`
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    BACKEND = "cryptography"

    class VerificationError(Exception):
        pass

    class InvalidHashError(ValueError):
        pass

    def _b64e(b):
        return base64.b64encode(b).rstrip(b"=").decode()

    def _b64d(s):
        return base64.b64decode(s + "=" * (-len(s) % 4))

    class PasswordHasher:
        def __init__(self, time_cost=3, memory_cost=65536, parallelism=4, hash_len=32, salt_len=16):
            self.t, self.m, self.p, self.hl, self.sl = time_cost, memory_cost, parallelism, hash_len, salt_len

        def hash(self, password):
            salt = os.urandom(self.sl)
            raw = Argon2id(salt=salt, length=self.hl, iterations=self.t, lanes=self.p,
                           memory_cost=self.m).derive(password.encode())
            return f"$argon2id$v=19$m={self.m},t={self.t},p={self.p}${_b64e(salt)}${_b64e(raw)}"

        def verify(self, encoded, password):
            try:
                _, alg, ver, params, salt, digest = encoded.split("$")
                if alg != "argon2id" or ver != "v=19":
                    raise ValueError
                kv = dict(x.split("=") for x in params.split(","))
                m, t, p = int(kv["m"]), int(kv["t"]), int(kv["p"])
                salt, want = _b64d(salt), _b64d(digest)
            except (ValueError, KeyError):
                raise InvalidHashError("not a valid Argon2id hash")
            got = Argon2id(salt=salt, length=len(want), iterations=t, lanes=p, memory_cost=m).derive(password.encode())
            if not hmac.compare_digest(got, want):
                raise VerificationError("password does not match")
            return True

__all__ = ["PasswordHasher", "VerificationError", "InvalidHashError", "BACKEND"]
