"""SPIFFE ID checks must hold independently of the library's parser."""

from __future__ import annotations

import time
from types import SimpleNamespace
from unittest.mock import patch

import jwt
import pytest

from spiffe_doubles import _mock_materials, make_mock_trust_bundle
from spiffe.svid.errors import InvalidClaimError
from vibap import spiffe_identity
from vibap._spiffe import spiffe

_ID = "spiffe://example.org/workload-test"
_AUDIENCE = "vibap://spiffe-mock"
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
    pytest.param(_ID.replace("spiffe:", "SPIFFE:"), id="uppercase-scheme"),
]


def _signed_svid(subject: str | int | None, now: int) -> str:
    # Derive the signing material from a valid ID so only the subject varies.
    materials = _mock_materials(_ID)
    claims = {"aud": [_AUDIENCE], "iat": now, "exp": now + 600}
    if subject is not None:
        claims["sub"] = subject
    return jwt.encode(
        claims,
        materials["jwt_private_key"],
        algorithm="ES256",
        headers={"kid": materials["jwt_jwk"]["kid"], "typ": "JWT"},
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


@pytest.mark.parametrize("subject", [None, 42, _ID.replace("spiffe:", "SPIFFE:")])
def test_raw_subject_checked_before_lookup(subject: str | int | None) -> None:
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


def test_valid_signed_subject_preserves_all_claims() -> None:
    now = int(time.time())
    token = _signed_svid(_ID, now)
    trust = make_mock_trust_bundle(_ID)
    claims = spiffe_identity.verify_jwt_svid(token, trust, _AUDIENCE)
    assert claims == spiffe_identity.SvidClaims(_ID, [_AUDIENCE], now, now + 600)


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
