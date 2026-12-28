import pytest

from passlib import exc, hash
from tests.test_handlers import PASS_TABLE_UTF8, UPASS_TABLE
from tests.utils import HandlerCase


class _yescrypt_test(HandlerCase):
    handler = hash.yescrypt

    # crypt_rn() takes NUL-terminated strings
    forbidden_characters = b"\x00"

    known_correct_hashes = [
        #
        # from libxcrypt's known-answer table (test/ka-table.inc, v4.5.2)
        #
        ("", "$y$j75$.......$/FQush7wojITE6a6KwAF4pUyKZAyYRCYJdWcgqjTeS7"),
        (
            " ",
            "$y$j85$LdJMENpBABJJ3hIHjB1Bi.$xX8BSaIr7LnZUNhO1aTOEgBaSrWDc8dpOnxgOYhMhjA",
        ),
        (
            "U*U",
            "$y$j75$LdJMENpBABJJ3hIHjB1Bi.$qg5uCaJyN9mqNwXudbDtC1qEOS/SINLqwjTdEN5xk52",
        ),
        ("dragon", "$y$j85$.......$U3/SnDOqn1VP6YIo4SwaJ0Uy7w4WKrMQoUZZ2ddBN49"),
        (
            "dRaGoN",
            "$y$j75$LdJMENpBABJJ3hIHjB1Bi.$8pqiZU8Sjpl/msFkwFTpOjK/P9yGxUvn77/Yme7cAX4",
        ),
        (
            b"\xd0\xc1\xd2\xcf\xcc\xd8",
            "$y$j85$LdJMENpBABJJ3hIHjB1Bi.$xoZuC5mHSxpNTAA64K8vRHApeirQySj9XePL0xhB8DD",
        ),
        #
        # hashcat's example hash for mode 36100 (cost 5, libxcrypt's default)
        #
        ("hashcat", "$y$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD"),
        #
        # made with libxcrypt 4.4.36
        #
        # unicode
        (
            UPASS_TABLE,
            "$y$j75$.2U.1EE/4Q.07ck0AoU1D.$I3BSo3r3TU2fSWE/5MtnTWz0bQyk1v8FFAw7LwH5Ld8",
        ),
        (
            PASS_TABLE_UTF8,
            "$y$j75$.2U.1EE/4Q.07ck0AoU1D.$I3BSo3r3TU2fSWE/5MtnTWz0bQyk1v8FFAw7LwH5Ld8",
        ),
        # a 64-byte salt, the longest libxcrypt takes
        (
            "test",
            (
                "$y$j7T$.2U.1EE/4Q.07ck0AoU1D.F2GA/3JMl3MYV4PkF5Sw/6V6m6YIW7bUG8eg09hsm9k2XAnEHBqQ1CtcnCwoXDz."
                "$a0An9pXuGRLLd4I73E0tHn4flTCxWb80k1GmDiA70z5"
            ),
        ),
        # a 511-byte secret, the longest libxcrypt takes
        (
            "a" * 511,
            "$y$j75$......................$ljbN7df99L7QMqaRoCCxOFcZUGeOOWjWiJ3sdPzklu5",
        ),
        # parameters no cost makes (N=4096, r=8)
        (
            "test",
            "$y$j95$LdJMENpBABJJ3hIHjB1Bi.$trtA3qGRzOWwo5qpNkokUc/2UpNEMp56jM00zUi/x01",
        ),
    ]

    known_correct_configs = [
        # libxcrypt's setting strings, from its known-answer table
        (
            "$y$j75$LdJMENpBABJJ3hIHjB1Bi.",
            "abc",
            "$y$j75$LdJMENpBABJJ3hIHjB1Bi.$aN8IREm4mVoXwP2ZkEbfFinwVjML6Krr5zkB50rSJX3",
        ),
    ]

    known_unidentified_hashes = [
        # gost-yescrypt and scrypt in libxcrypt's format
        "$gy$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD",
        "$7$C6..../....SodiumChloride$kBGj9fHznVYFQMEn/qDCfrDevf9YDtcDdKvEqHJLV8D",
    ]

    known_malformed_hashes = [
        # no parameters
        "$y$$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD",
        # stray bits in the salt's last character
        "$y$j9T$oJqQoBLMgFz$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD",
        # a salt length no byte count encodes to
        "$y$j9T$oJqQoBLMg$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD",
        # checksum too short
        "$y$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vx",
        # too many fields
        "$y$j9T$oJqQoBLMgF5$77xERSZazujSxPgj6nYmzH5r0O2HelZJUyfW.ta7vxD$",
    ]

    class FuzzHashGenerator(HandlerCase.FuzzHashGenerator):
        def random_rounds(self):
            # each step doubles the memory: keep the fuzz runs at 1 to 4 MiB
            return self.randintgauss(1, 3, 1, 1)


yescrypt_libxcrypt_test = _yescrypt_test.create_backend_case("libxcrypt")


@pytest.fixture
def handler():
    if not hash.yescrypt.has_backend("libxcrypt"):
        pytest.skip("libxcrypt with yescrypt isn't installed")
    return hash.yescrypt


def test_rounds_is_libxcrypts_cost(handler):
    assert handler.hash("test").startswith("$y$j9T$")
    hashed = handler.using(rounds=8).hash("test")
    assert hashed.startswith("$y$jCT$")
    assert handler.from_string(hashed).rounds == 8


def test_parameters_no_cost_makes(handler):
    hashed = "$y$j95$LdJMENpBABJJ3hIHjB1Bi.$trtA3qGRzOWwo5qpNkokUc/2UpNEMp56jM00zUi/x01"
    assert handler.from_string(hashed).rounds is None
    assert handler.needs_update(hashed)
    assert not handler.needs_update(handler.hash("test"))


def test_parameters_libxcrypt_refuses(handler):
    with pytest.raises(ValueError, match="parameters libxcrypt doesn't accept"):
        handler.verify(
            "test",
            "$y$j9$LdJMENpBABJJ3hIHjB1Bi.$trtA3qGRzOWwo5qpNkokUc/2UpNEMp56jM00zUi/x01",
        )


def test_params_rounds_conflict():
    with pytest.raises(TypeError, match="mutually exclusive"):
        hash.yescrypt(params="j9T", rounds=8)


def test_secret_size(handler):
    with pytest.raises(exc.PasswordSizeError, match="too long") as info:
        handler.hash("a" * 512)
    assert info.value.max_size == 511
