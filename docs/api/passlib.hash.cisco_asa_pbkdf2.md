# passlib.hash.cisco_asa_pbkdf2 - Cisco ASA "pbkdf2" hash

This class implements the "pbkdf2" password hash used by Cisco ASA
(`username NAME password HASH pbkdf2`), which ASA uses when a user's
password is configured in plain text.
It is PBKDF2-HMAC-SHA512 with 5000 rounds by default.
This class can be used directly as follows:

```python
from passlib.hash import cisco_asa_pbkdf2

# hash password
h = cisco_asa_pbkdf2.hash("password")
print(h)
# > '$sha512$5000$hLB2zpnTOseYMybEOCdkjA==$P8+W86j6dMPya5haeDfm0Q=='

# verify password
print(cisco_asa_pbkdf2.verify("password", h))
# > True
print(cisco_asa_pbkdf2.verify("wrong", h))
# > False
```

!!! tip
    See the generic *PasswordHash* usage examples.

## Interface

::: passlib.hash.cisco_asa_pbkdf2

## Format & Algorithm

A hash has the format `$sha512${rounds}${salt}${checksum}`, where:

- `{rounds}` is the number of PBKDF2 rounds, in decimal.
  ASA 9.24 generates 5000. It also accepted hashes made with 1000 and 10000
  rounds, and a login against the 10000 round hash succeeded.

- `{salt}` is 16 bytes, encoded with standard base64, with padding
  (24 characters).

- `{checksum}` is the first 16 bytes of the PBKDF2-HMAC-SHA512 digest of the
  password, using the raw salt bytes and the given number of rounds,
  encoded with standard base64, with padding (24 characters).

Unlike [`cisco_asa`](passlib.hash.cisco_asa.md), the username isn't part of the hash.
ASA 9.24 refuses passwords longer than 127 bytes, so `hash()` raises
`PasswordSizeError` for them, and `verify()` never matches them.
Unicode passwords are encoded as UTF-8.
