# passlib.hash.cisco_convoluted_type9 - Cisco "convoluted Type 9" hash

This class implements the "convoluted Type 9" hash Cisco IOS XE stores in place
of a [Type 5](passlib.hash.md5_crypt.md) secret, when it converts one
(on upgrade to 16.12 or later, and on 17.15 at least when a Type 5 secret is
configured). It is shown as `secret 9 $14$...`.
This class can be used directly as follows:

```python
from passlib.hash import cisco_convoluted_type9

# hash password
h = cisco_convoluted_type9.hash("password")
print(h)
# > '$14$.PcA$jtmZlPDPYiJLWP$/sW4AQsJdN4ISUbnFOTrx/smqTGUF3RBfjNdwMIAnE.'

# verify password
print(cisco_convoluted_type9.verify("password", h))
# > True
print(cisco_convoluted_type9.verify("wrong", h))
# > False
```

!!! tip
    See the generic *PasswordHash* usage examples.

## Interface

::: passlib.hash.cisco_convoluted_type9

## Format & Algorithm

A hash has the format `$14${md5_salt}${salt}${checksum}`, where:

- `{md5_salt}` is the 4 character salt of the Type 5 secret it was
  converted from.

- `{salt}` is 14 characters drawn from `[./0-9A-Za-z]`.

- `{checksum}` is the [Type 9](passlib.hash.cisco_type9.md) scrypt
  digest of the whole Type 5 secret (`$1${md5_salt}${md5_checksum}`),
  using `{salt}`.

Anyone holding the original Type 5 secret, from an old configuration for
example, can compute this hash without knowing the password. Setting the
password again replaces it with a hash of the password itself.
