"""SPIFFE ID checks must hold independently of the library's parser."""

from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import patch

import jwt
import pytest

from spiffe_doubles import (
    _mock_materials,
    make_mock_svid_bundle,
    make_mock_trust_bundle,
)
from spiffe.bundle.jwt_bundle.errors import AuthorityNotFoundError
from spiffe.svid.errors import InvalidClaimError
from vibap import spiffe_identity
from vibap._spiffe import spiffe
from vibap.passport import DEFAULT_IAT_PAST_SKEW_S

_ID = "spiffe://example.org/workload-test"
_AUDIENCE = "vibap://spiffe-mock"
_MISSING = object()
_SCHEME_VARIANTS = [
    _ID.replace("spiffe:", scheme) for scheme in ("SPIFFE:", "Spiffe:", "sPiffe:")
]
_INVALID_IDS = [
    pytest.param(_ID + "\n", id="trailing-lf"),
    pytest.param(_ID + "\r", id="trailing-cr"),
    pytest.param(_ID + "\t", id="trailing-tab"),
    pytest.param(_ID + " ", id="trailing-space"),
    pytest.param(" " + _ID, id="leading-space"),
    pytest.param(_ID + "\nchild", id="embedded-lf"),
    pytest.param(_ID + "\x00", id="nul"),
    pytest.param(_ID + "\x7f", id="del"),
    pytest.param(_ID + "\u00a0child", id="nonbreaking-space"),
    pytest.param("", id="empty"),
    pytest.param("https://example.org/workload-test", id="wrong-scheme"),
    pytest.param("SPIFFE://example.org/workload-test\n", id="uppercase-with-lf"),
]


def _signed_svid(subject: object, now: int, *, kid: str | None = None) -> str:
    claims: dict[str, object] = {"aud": [_AUDIENCE], "iat": now, "exp": now + 600}
    if subject is not _MISSING:
        claims["sub"] = subject
    return _signed_claims(claims, kid=kid)


def _signed_claims(claims: dict[str, object], *, kid: str | None = None) -> str:
    # Derive the signing material from a valid ID independently of the subject.
    materials = _mock_materials(_ID)
    return jwt.encode(
        claims,
        materials["jwt_private_key"],
        algorithm="ES256",
        headers={
            "kid": materials["jwt_jwk"]["kid"] if kid is None else kid,
            "typ": "JWT",
        },
    )


@pytest.mark.parametrize(
    ("subject", "expected"),
    [
        pytest.param(_MISSING, ("Missing required claim: sub",), id="missing"),
        pytest.param(None, ("Missing required claim: sub",), id="null"),
        pytest.param("", ("Missing required claim: sub",), id="empty"),
        pytest.param([], ("Missing required claim: sub",), id="empty-list"),
        pytest.param(
            42,
            ("'int' object is not subscriptable", "object of type 'int' has no len()"),
            id="integer",
        ),
        pytest.param(
            [_ID],
            (f"Invalid SPIFFE ID '{[_ID]}': does not start with 'spiffe://'",),
            id="list",
        ),
    ],
)
def test_invalid_subject_preserves_parser_diagnostic_before_lookup(
    subject: object, expected: tuple[str, ...]
) -> None:
    token = _signed_svid(subject, int(time.time()))
    trust = make_mock_trust_bundle(_ID)
    with (
        patch.object(spiffe_identity, "_jwks_for_spiffe_id") as lookup,
        pytest.raises(ValueError) as error,
    ):
        spiffe_identity.verify_jwt_svid(token, trust, _AUDIENCE)
    lookup.assert_not_called()
    detail = str(error.value.__cause__)
    assert detail in expected
    assert str(error.value) == f"JWT-SVID audience/shape validation failed: {detail}"


def test_empty_payload_reports_missing_audience_first() -> None:
    token = _signed_claims({})
    with pytest.raises(ValueError) as error:
        spiffe_identity.verify_jwt_svid(token, make_mock_trust_bundle(_ID), _AUDIENCE)
    assert str(error.value) == (
        "JWT-SVID audience/shape validation failed: Missing required claim: aud"
    )


def test_wrong_audience_preserves_smoke_diagnostic_and_cause() -> None:
    token = _signed_svid(_ID, int(time.time()))
    trust = make_mock_trust_bundle(_ID)
    with pytest.raises(ValueError) as error:
        spiffe_identity.verify_jwt_svid(token, trust, "wrong-audience")
    assert isinstance(error.value.__cause__, InvalidClaimError)
    assert str(error.value) == (
        "JWT-SVID audience/shape validation failed: "
        "Invalid claim value: audience does not match expected value"
    )


def test_parser_diagnostic_escapes_subject_controls() -> None:
    token = _signed_svid(_ID + "\x00\t\n\x7f\u00a0", int(time.time()))
    with pytest.raises(ValueError) as error:
        spiffe_identity.verify_jwt_svid(token, make_mock_trust_bundle(_ID), _AUDIENCE)
    message = str(error.value)
    assert _ID + r"\x00\t\n\x7f\xa0" in message
    assert message.isprintable()


@pytest.mark.parametrize(
    ("kid", "expected"),
    [("unknown", "unknown"), ("k\n\x00\x1b[31mid", r"k\n\x00\x1b[31mid")],
)
def test_unknown_kid_diagnostic_before_signature_verification(
    kid: str, expected: str
) -> None:
    token = _signed_svid(_ID, int(time.time()), kid=kid)
    unsigned = token.rsplit(".", 1)[0] + "."
    with pytest.raises(ValueError) as error:
        spiffe_identity.verify_jwt_svid(
            unsigned, make_mock_trust_bundle(_ID), _AUDIENCE
        )
    assert isinstance(error.value.__cause__, AuthorityNotFoundError)
    message = str(error.value)
    assert (
        message
        == f"JWT-SVID validation failed: Authority not found for key ID: {expected}"
    )
    assert message.isprintable()


def test_iat_window_preserves_diagnostic_and_cause() -> None:
    now = int(time.time())
    iat = now - DEFAULT_IAT_PAST_SKEW_S - 1
    token = make_mock_svid_bundle(_ID, iat=iat, exp=now + 600).jwt_svid_token
    assert token
    with (
        patch("vibap.passport.time.time", return_value=now),
        pytest.raises(ValueError) as error,
    ):
        spiffe_identity.verify_jwt_svid(token, make_mock_trust_bundle(_ID), _AUDIENCE)
    assert isinstance(error.value.__cause__, jwt.InvalidTokenError)
    assert str(error.value) == (
        f"JWT-SVID iat lies more than {DEFAULT_IAT_PAST_SKEW_S}s in the past "
        f"(iat={iat}, now={now})"
    )


def test_iat_diagnostic_escapes_controls_and_preserves_cause() -> None:
    token = _signed_svid(_ID, int(time.time()))
    cause = jwt.InvalidTokenError("iat\n\x00")
    with (
        patch("vibap.passport.assert_iat_in_window", side_effect=cause),
        pytest.raises(ValueError) as error,
    ):
        spiffe_identity.verify_jwt_svid(token, make_mock_trust_bundle(_ID), _AUDIENCE)
    assert error.value.__cause__ is cause
    assert str(error.value) == r"iat\n\x00"


@pytest.mark.parametrize(
    ("domain", "expected"),
    [("other.org", "other.org"), ("other.org\n\x1b", r"other.org\n\x1b")],
)
def test_missing_bundle_diagnostic(domain: str, expected: str) -> None:
    trust = make_mock_trust_bundle(_ID)
    parsed = SimpleNamespace(trust_domain=SimpleNamespace(name=domain))
    with (
        patch.object(spiffe, "SpiffeId", return_value=parsed),
        pytest.raises(ValueError) as error,
    ):
        spiffe_identity._jwks_for_spiffe_id(trust, _ID)
    assert error.value.__cause__ is None
    assert (
        str(error.value) == f"No trust bundle available for trust domain '{expected}'"
    )


@pytest.mark.parametrize(
    ("subject", "expected"), [(_ID, _ID), (_ID + "\t\x00", _ID + r"\t\x00")]
)
def test_ambiguous_key_diagnostic(subject: str, expected: str) -> None:
    jwks = {"keys": [{"spiffe_id": subject}, {"spiffe_id": subject}]}
    with pytest.raises(ValueError) as error:
        spiffe_identity._select_jwk(jwks, subject)
    assert error.value.__cause__ is None
    assert (
        str(error.value)
        == f"Trust bundle contains multiple keys for SPIFFE ID '{expected}'"
    )


@pytest.mark.parametrize(
    "subject",
    [_MISSING, None, 42, [_ID], "", _ID + "\n", "https://example.org/workload-test"],
)
def test_raw_subject_checked_before_lookup(subject: object) -> None:
    token = _signed_svid(subject, int(time.time()))
    trust = make_mock_trust_bundle(_ID)
    parsed = SimpleNamespace(spiffe_id=_ID)
    with (
        patch.object(spiffe.JwtSvid, "parse_insecure", return_value=parsed),
        patch.object(spiffe_identity, "_jwks_for_spiffe_id") as lookup,
        pytest.raises(ValueError, match="SPIFFE ID"),
    ):
        spiffe_identity.verify_jwt_svid(token, trust, _AUDIENCE)
    lookup.assert_not_called()


@pytest.mark.parametrize("subject", _INVALID_IDS)
def test_signed_malformed_subject_is_rejected(subject: str) -> None:
    token = _signed_svid(subject, int(time.time()))
    trust = make_mock_trust_bundle(_ID)
    with pytest.raises(ValueError) as error:
        spiffe_identity.verify_jwt_svid(token, trust, _AUDIENCE)
    assert str(error.value).isprintable()


@pytest.mark.parametrize("subject", [_ID, *_SCHEME_VARIANTS])
def test_verified_claims_use_normalized_scheme(subject: str) -> None:
    now = int(time.time())
    token = _signed_svid(subject, now)
    trust = make_mock_trust_bundle(_ID)
    claims = spiffe_identity.verify_jwt_svid(token, trust, _AUDIENCE)
    assert claims == spiffe_identity.SvidClaims(_ID, [_AUDIENCE], now, now + 600)


@pytest.mark.parametrize("subject", _SCHEME_VARIANTS)
def test_caller_scheme_case_is_preserved_for_exact_key_selection(subject: str) -> None:
    now = int(time.time())
    claims = spiffe_identity.SvidClaims(subject, [_AUDIENCE], now, now + 600)
    bundle = spiffe_identity.SvidBundle(subject, b"", b"", b"")
    assert claims.spiffe_id == bundle.spiffe_id == subject

    trust = make_mock_trust_bundle(subject)
    key = spiffe_identity.get_public_key_from_trust_bundle(trust, subject)
    expected = _mock_materials(subject)["biscuit_jwk"]["x"]
    assert bytes(key.to_bytes()) == jwt.utils.base64url_decode(expected)


@pytest.mark.parametrize("subject", _INVALID_IDS)
def test_malformed_id_never_reaches_bundle_selection(subject: str) -> None:
    token = _signed_svid(subject, int(time.time()))
    trust = make_mock_trust_bundle(_ID)
    with patch.object(spiffe_identity, "_jwks_for_spiffe_id") as lookup:
        with pytest.raises(ValueError):
            spiffe_identity.verify_jwt_svid(token, trust, _AUDIENCE)
        with pytest.raises(ValueError, match="SPIFFE ID"):
            spiffe_identity.get_public_key_from_trust_bundle(trust, subject)
        lookup.assert_not_called()


def test_fetch_rejects_malformed_workload_id_before_using_it() -> None:
    with patch.object(spiffe, "WorkloadApiClient") as factory:
        client = factory.return_value.__enter__.return_value
        client.fetch_x509_svid.return_value.spiffe_id = _ID + "\n"
        with pytest.raises(ValueError, match="SPIFFE ID"):
            spiffe_identity.fetch_svid()
        client.fetch_jwt_svid.assert_not_called()
        client.fetch_x509_bundles.assert_not_called()


def test_direct_construction_rejects_malformed_ids() -> None:
    now = int(time.time())
    with pytest.raises(ValueError, match="SPIFFE ID"):
        spiffe_identity.SvidClaims(_ID + "\n", [_AUDIENCE], now, now + 600)
    with pytest.raises(ValueError, match="SPIFFE ID"):
        spiffe_identity.SvidBundle(_ID + "\n", b"", b"", b"")


def test_oversized_subject_precedes_audience_expiry_and_key_errors() -> None:
    token = _signed_svid(_ID.ljust(2049, "a"), int(time.time()) - 3600, kid="unknown")
    trust = make_mock_trust_bundle(_ID)
    with (
        patch.object(spiffe.JwtSvid, "parse_insecure") as parse,
        patch.object(spiffe_identity, "_jwks_for_spiffe_id") as lookup,
        pytest.raises(ValueError) as error,
    ):
        spiffe_identity.verify_jwt_svid(token, trust, "wrong-audience")
    assert str(error.value) == (
        "JWT-SVID audience/shape validation failed: SPIFFE ID exceeds 2048 bytes"
    )
    parse.assert_not_called()
    lookup.assert_not_called()


def test_signed_subject_at_2048_bytes_verifies_unchanged() -> None:
    subject = _ID.ljust(2048, "a")
    spiffe_identity._validate_spiffe_id(subject)
    token = _signed_svid(subject, int(time.time()))
    trust = make_mock_trust_bundle(_ID)
    assert spiffe_identity.verify_jwt_svid(token, trust, _AUDIENCE).spiffe_id == subject


@pytest.mark.parametrize("path", ["", "/workload"])
def test_trust_domain_at_255_bytes_is_accepted(path: str) -> None:
    spiffe_identity._validate_spiffe_id("spiffe://" + "a" * 255 + path)


@pytest.mark.parametrize(
    ("subject", "message"),
    [
        pytest.param(_ID.ljust(2049, "a"), "SPIFFE ID exceeds 2048 bytes", id="uri"),
        pytest.param(
            "spiffe://" + "a" * 256 + "/workload",
            "SPIFFE ID trust domain exceeds 255 bytes",
            id="domain",
        ),
        pytest.param(
            _ID.ljust(2047, "a") + "é", "SPIFFE ID exceeds 2048 bytes", id="utf8"
        ),
        pytest.param(
            "spiffe://" + "a" * 254 + "é",
            "SPIFFE ID trust domain exceeds 255 bytes",
            id="utf8-domain-without-path",
        ),
    ],
)
def test_oversized_subject_rejected_before_lookup(subject: str, message: str) -> None:
    now = int(time.time())
    token = _signed_svid(subject, now)
    trust = make_mock_trust_bundle(_ID)
    with patch.object(spiffe_identity, "_jwks_for_spiffe_id") as lookup:
        with pytest.raises(ValueError) as error:
            spiffe_identity.verify_jwt_svid(token, trust, _AUDIENCE)
        assert (
            str(error.value) == f"JWT-SVID audience/shape validation failed: {message}"
        )
        with pytest.raises(ValueError) as error:
            spiffe_identity.get_public_key_from_trust_bundle(trust, subject)
        assert str(error.value) == message
        lookup.assert_not_called()

    with pytest.raises(ValueError) as error:
        spiffe_identity.SvidBundle(subject, b"", b"", b"")
    assert str(error.value) == message
    with pytest.raises(ValueError) as error:
        spiffe_identity.SvidClaims(subject, [_AUDIENCE], now, now + 600)
    assert str(error.value) == message


def test_unencodable_subject_rejected_without_echoing_it() -> None:
    with pytest.raises(ValueError) as error:
        spiffe_identity._validate_spiffe_id(_ID + "\ud800")
    assert str(error.value) == "SPIFFE ID must be valid UTF-8"


def test_megabyte_id_rejected_without_encoding_or_scanning() -> None:
    class LargeID(str):
        def encode(self, *args, **kwargs):
            pytest.fail("encoded the entire oversized ID")

        def __iter__(self):
            pytest.fail("scanned the oversized ID character by character")

    subject = LargeID(_ID.ljust(1024 * 1024, "a"))
    with pytest.raises(ValueError) as error:
        spiffe_identity._validate_spiffe_id(subject)
    assert str(error.value) == "SPIFFE ID exceeds 2048 bytes"
