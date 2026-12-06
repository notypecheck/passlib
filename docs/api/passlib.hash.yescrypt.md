# passlib.hash.yescrypt - yescrypt

yescrypt is a memory-hard password hash by Alexander Peslyak (Solar Designer),
built on scrypt [^yescrypt-home]. It is the default hash in `/etc/shadow` on current
Debian, Ubuntu, Fedora and Arch Linux, which make it with
[libxcrypt](https://github.com/besser82/libxcrypt).
This class hashes through that same library, so it needs libxcrypt built with
yescrypt where it runs.
This class can be used directly as follows:

```python
from passlib.hash import yescrypt

# generate new salt, hash password
hash = yescrypt.hash("password")
print(hash)
# > '$y$j9T$OACD50fRiKdwSjlMgI6Qi.$VcCSiPMmn1qyLvt8VPuv/XWm2nfPLgawLsRdrGTOfR6'

# the same, but with an explicit cost
hashed = yescrypt.using(rounds=8).hash("password")
print(hashed)
# > '$y$jCT$cpE..XnNgrvpOjrXF6AC51$Axh69C8GQYayIq6cUKcQFZ0qjk7r.iqToSNdq1yR5J/'

# verify password
print(yescrypt.verify("password", hash))
# > True
print(yescrypt.verify("letmein", hash))
# > False
```

!!! tip
    - `password hash usage` -- for more usage examples

## Interface

::: passlib.hash.yescrypt

!!! note
    This class has one backend, `libxcrypt`: libxcrypt's `crypt_rn()` through
    `ctypes`, from `libcrypt.so.1` or `libcrypt.so.2`. It is used only if a known
    hash verifies when it loads, since not every libxcrypt build has yescrypt
    (EL 8's 4.1.1 doesn't). Without it, hashing and verifying raise
    `MissingBackendError`.

    libxcrypt takes passwords of up to 511 bytes, and none with NUL bytes; longer
    ones raise `PasswordSizeError`.

## Format & Algorithm

An example yescrypt hash (of the string `password`) is:

    $y$j9T$OACD50fRiKdwSjlMgI6Qi.$VcCSiPMmn1qyLvt8VPuv/XWm2nfPLgawLsRdrGTOfR6

A yescrypt hash string has the format `$y${params}${salt}${checksum}`, where:

- `$y$` is the prefix used to identify yescrypt hashes,
  following the [modular-crypt-format](../reference/modular-crypt-format.md).

- `{params}` is yescrypt's flavor, N and r (and p, t, g and ROM size where they
  aren't the defaults), each in yescrypt's variable-length encoding
  (`j9T` in the example: N=4096, r=32).
  libxcrypt makes one of eleven for its cost, the class's `rounds`:

    | rounds | params | memory |
    | --- | --- | --- |
    | 1 | `j75` | 1 MiB |
    | 2 | `j85` | 2 MiB |
    | 3 | `j7T` | 4 MiB |
    | 4 | `j8T` | 8 MiB |
    | 5 (default) | `j9T` | 16 MiB |
    | 6 to 11 | `jAT` to `jFT` | 32 MiB to 1 GiB |

- `{salt}` is 1 to 64 bytes in little-endian hash64 encoding
  (`OACD50fRiKdwSjlMgI6Qi.` in the example, 16 bytes).

- `{checksum}` is the 256-bit hash in the same encoding, 43 characters
  (`VcCSiPMmn1qyLvt8VPuv/XWm2nfPLgawLsRdrGTOfR6` in the example).

[^yescrypt-home]: the yescrypt homepage - <https://www.openwall.com/yescrypt/>
