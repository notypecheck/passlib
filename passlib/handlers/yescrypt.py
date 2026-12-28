"""passlib.handlers.yescrypt - yescrypt, through libxcrypt"""

from __future__ import annotations

import ctypes
import ctypes.util
import functools
from typing import Any, cast

import passlib.utils.handlers as uh
from passlib.utils import to_bytes, to_unicode
from passlib.utils.binary import HASH64_CHARS, h64

__all__ = [
    "yescrypt",
]

IDENT: str = "$y$"

#: The parameter field libxcrypt's crypt_gensalt() makes for each cost, 1 to 11:
#: yescrypt's flavor, N and r. Cost 5 (``j9T``, N=4096, r=32) takes 16 MiB, and
#: each step up doubles the memory and the time.
COST_PARAMS: tuple[str, ...] = (
    "j75",
    "j85",
    "j7T",
    "j8T",
    "j9T",
    "jAT",
    "jBT",
    "jCT",
    "jDT",
    "jET",
    "jFT",
)
_PARAMS_COST: dict[str, int] = {
    params: cost for cost, params in enumerate(COST_PARAMS, 1)
}

#: libxcrypt refuses passphrases of CRYPT_MAX_PASSPHRASE_SIZE (512) bytes or more.
MAX_SECRET_SIZE: int = 511

#: sizeof(libxcrypt's struct crypt_data), pinned to exactly 32768 bytes by its
#: header: https://github.com/besser82/libxcrypt/blob/develop/lib/crypt.h.in
_CRYPT_DATA_SIZE: int = 32768

# hashcat's example hash for mode 36100, checked when the backend loads:
# finding libcrypt doesn't mean it can do yescrypt (EL 8's libxcrypt 4.1.1 can't).
_PROBE: tuple[str, str] = (
    "hashcat",
    "$y$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD",
)


def _crypt_rn(lib: ctypes.CDLL, secret: bytes, setting: bytes) -> bytes | None:
    """crypt_rn(), or None if libxcrypt refuses the setting or the secret."""
    data = ctypes.create_string_buffer(_CRYPT_DATA_SIZE)
    result = lib.crypt_rn(secret, setting, data, _CRYPT_DATA_SIZE)
    # failure is NULL, or a string starting with "*" from crypt() and crypt_r()
    if not result or result.startswith(b"*"):
        return None
    return result


@functools.cache
def _load_libxcrypt() -> ctypes.CDLL | None:
    """libxcrypt, if it's installed and can do yescrypt, else None."""
    name = ctypes.util.find_library("crypt")
    if name is None:
        return None
    try:
        lib = ctypes.CDLL(name)
        # char *crypt_rn(const char *phrase, const char *setting, void *data, int size)
        lib.crypt_rn.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.c_int,
        ]
        lib.crypt_rn.restype = ctypes.c_char_p
    except (OSError, AttributeError):
        # not libxcrypt: glibc's old libcrypt, or another system's, has no crypt_rn()
        return None
    secret, hash = _PROBE
    if _crypt_rn(lib, secret.encode("ascii"), hash.encode("ascii")) != hash.encode(
        "ascii"
    ):
        return None
    return lib


class yescrypt(  # type: ignore[misc]
    uh.HasManyBackends,
    uh.HasRounds,
    uh.HasRawSalt,
    uh.GenericHandler,
):
    """This class implements yescrypt, the default password hash on current Debian,
    Ubuntu, Fedora and Arch Linux, and follows the :ref:`password-hash-api`.

    It hashes through `libxcrypt <https://github.com/besser82/libxcrypt>`_, the
    library those systems use, so it needs libxcrypt built with yescrypt
    (``libcrypt.so.1`` or ``libcrypt.so.2``).

    The :meth:`~passlib.ifc.PasswordHash.using` method accepts the following optional keywords:

    :type salt: bytes
    :param salt:
        Optional salt bytes.
        If specified, the length must be between 1-64 bytes.
        If not specified, one will be auto-generated (this is recommended).

    :type salt_size: int
    :param salt_size:
        Optional number of bytes to use when autogenerating new salts.
        Defaults to 16 bytes, as libxcrypt does, but can be any value between 1 and 64.

    :type rounds: int
    :param rounds:
        Optional cost, as libxcrypt's ``crypt_gensalt()`` takes it: the same
        number as ``YESCRYPT_COST_FACTOR`` in ``/etc/login.defs`` and
        ``mkpasswd --rounds``. Defaults to 5, must be between 1 and 11.

        .. warning::

            Each step up doubles both the time *and the memory* a hash takes;
            5 takes 16 MiB, 11 takes 1 GiB.

    :type relaxed: bool
    :param relaxed:
        By default, providing an invalid value for one of the other
        keywords will result in a :exc:`ValueError`. If ``relaxed=True``,
        and the error can be corrected, a :exc:`~passlib.exc.PasslibHashWarning`
        will be issued instead. Correctable errors include ``rounds``
        that are too small or too large, and ``salt`` strings that are too long.

    .. note::

        A hash with a parameter field that no cost makes (another N, r, p or
        flavor) still verifies, and :meth:`~passlib.ifc.PasswordHash.needs_update`
        reports it, since its cost can't be compared; its ``rounds`` is ``None``.
    """

    # ------------------------
    # PasswordHash
    # ------------------------
    name: str = "yescrypt"
    setting_kwds: tuple[str, ...] = ("salt", "salt_size", "rounds")

    # ------------------------
    # GenericHandler
    # ------------------------
    ident: str = IDENT
    checksum_chars: str = HASH64_CHARS
    checksum_size: int = 43

    # ------------------------
    # HasRawSalt
    # ------------------------
    default_salt_size: int = 16
    min_salt_size: int = 1
    max_salt_size: int = 64

    # ------------------------
    # HasRounds
    # ------------------------
    default_rounds: int = 5
    min_rounds: int = 1
    max_rounds: int = 11
    rounds_cost: str = "log2"

    # ------------------------
    # instance attrs
    # ------------------------
    #: the parameter field of a parsed hash that no cost makes, else None
    params: str | None = None

    def __init__(self, params: str | None = None, **kwds: Any) -> None:
        if params is not None:
            if kwds.get("rounds") is not None:
                raise TypeError("'params' and 'rounds' are mutually exclusive")
            if params in _PARAMS_COST:
                kwds["rounds"] = _PARAMS_COST[params]
                params = None
            else:
                # stands in for the cost these parameters don't have; reset below
                kwds["rounds"] = self.min_rounds
        super().__init__(**kwds)
        if params is not None:
            self.params = params
            self.rounds = None

    @classmethod
    def from_string(cls, hash: Any, **context: object) -> yescrypt:
        # $y$<params>$<salt>[$<checksum>]
        hash = to_unicode(hash, "ascii", "hash")
        if not hash.startswith(IDENT):
            raise uh.exc.InvalidHashError(cls)
        parts = hash[len(IDENT) :].split("$")
        if len(parts) == 2:
            params, salt = parts
            checksum = None
        elif len(parts) == 3:
            params, salt, checksum = parts
        else:
            raise uh.exc.MalformedHashError(cls)
        if not params or any(c not in HASH64_CHARS for c in params):
            raise uh.exc.MalformedHashError(cls, "invalid parameters")
        try:
            raw = h64.decode_bytes(salt.encode("ascii"))
        except ValueError:
            raw = None
        # libxcrypt takes only the canonical encoding: no stray bits in the last character
        if raw is None or h64.encode_bytes(raw).decode("ascii") != salt:
            raise uh.exc.MalformedHashError(cls, "invalid salt")
        return cls(params=params, salt=raw, checksum=checksum or None)

    def _setting(self) -> str:
        params = self.params or COST_PARAMS[cast("int", self.rounds) - 1]
        return f"{IDENT}{params}${h64.encode_bytes(self.salt).decode('ascii')}"

    def to_string(self) -> str:
        return f"{self._setting()}${self.checksum or ''}"

    def _calc_needs_update(self, secret: Any = None, **kwds: Any) -> bool:
        if self.params is not None:
            return True
        return super()._calc_needs_update(secret=secret, **kwds)

    # ------------------------
    # backends
    # ------------------------
    backends = ("libxcrypt",)

    @classmethod
    def _load_backend_libxcrypt(cls) -> bool:
        if _load_libxcrypt() is None:
            return False
        cls._set_calc_checksum_backend(cls._calc_checksum_libxcrypt)
        return True

    def _calc_checksum_libxcrypt(self, secret: str | bytes) -> str:
        secret = to_bytes(secret, "utf-8", param="secret")
        if b"\x00" in secret:
            raise uh.exc.NullPasswordError(self)
        if len(secret) > MAX_SECRET_SIZE:
            raise uh.exc.PasswordSizeError(
                MAX_SECRET_SIZE,
                msg=f"password too long ({self.name} allows at most {MAX_SECRET_SIZE} bytes)",
            )
        setting = self._setting().encode("ascii")
        lib = _load_libxcrypt()
        assert lib is not None, "libxcrypt backend loaded without a usable library"
        result = _crypt_rn(lib, secret, setting)
        if result is None:
            raise uh.exc.MalformedHashError(self, "parameters libxcrypt doesn't accept")
        return result[len(setting) + 1 :].decode("ascii")
