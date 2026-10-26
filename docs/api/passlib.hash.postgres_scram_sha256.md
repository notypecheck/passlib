# passlib.hash.postgres_scram_sha256 - PostgreSQL SCRAM-SHA-256 password hash

This class implements the SCRAM-SHA-256 password hash used by PostgreSQL 10
and later to store its user account passwords, when `password_encryption`
is `scram-sha-256` (the default since PostgreSQL 14) [^auth].
This class can be used directly as follows:

```python
from passlib.hash import postgres_scram_sha256

# hash password
hash = postgres_scram_sha256.hash("password")
print(hash)
# > 'SCRAM-SHA-256$4096:z9mbc46xFkKI0ZqTcm6N8Q==$9xxYjUa27PA80YPPDLwH4UA2XGuC8SReVxa8uG5462Q=:it4zu7NdhJxGuoQH0GjQ70nyP/uvZOpL1MgFOkzb11U='

# verify password
print(postgres_scram_sha256.verify("password", hash))
# > True
print(postgres_scram_sha256.verify("wrong", hash))
# > False
```

!!! tip
    See the generic *PasswordHash* usage examples.

## Interface

::: passlib.hash.postgres_scram_sha256

## Format & Algorithm

A hash has the format `SCRAM-SHA-256${rounds}:{salt}${stored_key}:{server_key}`,
where:

- `{rounds}` is the number of PBKDF2 iterations, in decimal
  (PostgreSQL's `scram_iterations`, 4096 by default).

- `{salt}` is the salt, base64 encoded (PostgreSQL generates 16 bytes).

- `{stored_key}` and `{server_key}` are the SCRAM `StoredKey` and
  `ServerKey` from [RFC 5802](https://www.rfc-editor.org/rfc/rfc5802), base64 encoded:

        SaltedPassword = PBKDF2-HMAC-SHA256(password, salt, rounds)
        StoredKey      = SHA256(HMAC-SHA256(SaltedPassword, "Client Key"))
        ServerKey      = HMAC-SHA256(SaltedPassword, "Server Key")

The password is first normalized with SASLprep ([RFC 4013](https://www.rfc-editor.org/rfc/rfc4013)),
as PostgreSQL does it [^saslprep]: if the password is not valid UTF-8, or contains characters SASLprep
prohibits, it is used unchanged. `passlib.utils.saslprep` instead raises
an error for such passwords, and differs in a few other edge cases.

[^auth]: PostgreSQL documentation on password authentication -
    <https://www.postgresql.org/docs/current/auth-password.html>

[^saslprep]: PostgreSQL's SASLprep implementation -
    <https://github.com/postgres/postgres/blob/master/src/common/saslprep.c>
