"""Credential rejection at the proxy's two HTTP session-start routes."""

import sys
import time
from dataclasses import replace
from unittest.mock import patch

import jwt
import pytest
from biscuit_auth import Biscuit, BiscuitBuilder, BlockBuilder, KeyPair
from cryptography.hazmat.primitives.asymmetric import ec

from spiffe_doubles import make_mock_svid_bundle, make_mock_trust_bundle
from test_http import _build_server_thread, _post_with_headers
from vibap.biscuit_passport import encode_biscuit_b64, issue_biscuit_passport
from vibap.passport import ALGORITHM, issue_passport, verify_passport
from vibap.proxy import GovernanceProxy

_HOLDER = "spiffe://example.org/agent/holder"
# Backdate only iat after issuance so the credential stays unexpired.
_OVER_AGE_S = 31 * 86400


def _lifetime(case):
    if case == "expired":
        return 120, 60
    return 0, 600


@pytest.fixture
def session_server(
    tmp_path, public_key, private_key, session_keys_dir, unused_tcp_port
):
    issuer = KeyPair()
    proxy = GovernanceProxy(
        log_path=tmp_path / "governance.jsonl",
        state_dir=tmp_path / "state",
        public_key=public_key,
        keys_dir=session_keys_dir,
        biscuit_issuer_public_key=issuer.public_key,
        biscuit_peer_trust_bundle=make_mock_trust_bundle(_HOLDER),
        biscuit_svid_audience="vibap://spiffe-mock",
    )
    _, base, shutdown = _build_server_thread(proxy, private_key, unused_tcp_port)
    try:
        yield base, proxy, issuer
    finally:
        shutdown()


def _biscuit_payload(mission, issuer, case):
    now = int(time.time())
    holder = (
        "spiffe://example.org/agent/other" if case == "holder-mismatch" else _HOLDER
    )
    age, ttl = _lifetime(case)
    raw = issue_biscuit_passport(
        replace(mission, holder_spiffe_id=holder),
        KeyPair().private_key if case == "wrong-key" else issuer.private_key,
        "spiffe://example.org/issuer",
        now=now - age,
        ttl_s=ttl,
    )
    if case == "over-age":
        source = Biscuit.from_bytes(raw, issuer.public_key).block_source(0)
        assert source.count(f"iat({now})") == 1
        source = source.replace(f"iat({now})", f"iat({now - _OVER_AGE_S})")
        raw = bytes(BiscuitBuilder(source).build(issuer.private_key).to_bytes())
    elif case == "tampered":
        assert b"read_file" in raw
        raw = raw.replace(b"read_file", b"read_film", 1)
    elif case == "failed-check":
        block = BlockBuilder('check if agent_id("unmatched-agent");')
        raw = bytes(Biscuit.from_bytes(raw, issuer.public_key).append(block).to_bytes())
    elif case == "not-biscuit":
        raw = b"not a biscuit"
    return {
        "token_type": "biscuit",
        "token": "%%%" if case == "bad-base64" else encode_biscuit_b64(raw),
        "peer_jwt_svid": make_mock_svid_bundle(_HOLDER, iat=now).jwt_svid_token,
    }


def _assert_rejected(url, payload, proxy, caplog):
    status, body, headers = _post_with_headers(url, payload)
    assert status == 401
    assert body == {"error": "invalid_token"}
    assert headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'
    assert proxy.sessions == {}
    assert "Unhandled exception" not in caplog.text


@pytest.mark.parametrize("path", ["/session/start", "/sessions"])
@pytest.mark.parametrize(
    "case",
    [
        "over-age",
        "expired",
        "tampered",
        "wrong-key",
        "failed-check",
        "not-biscuit",
    ],
)
def test_invalid_biscuit_rejected_without_session(
    session_server, example_mission, caplog, path, case
):
    base, proxy, issuer = session_server
    payload = _biscuit_payload(example_mission, issuer, case)
    _assert_rejected(base + path, payload, proxy, caplog)


@pytest.mark.parametrize("path", ["/session/start", "/sessions"])
@pytest.mark.parametrize(
    "case, expected_status, expected_error",
    [
        (
            "holder-mismatch",
            403,
            "SVID SPIFFE ID 'spiffe://example.org/agent/holder' does not match "
            "passport's holder_spiffe_id 'spiffe://example.org/agent/other' — "
            "presenter is not the credential's intended holder",
        ),
        (
            "bad-base64",
            400,
            "invalid biscuit base64: Non-base64 digit found"
            if sys.version_info < (3, 11)
            else "invalid biscuit base64: Only base64 data is allowed",
        ),
    ],
)
def test_biscuit_request_errors_preserve_response(
    session_server, example_mission, caplog, path, case, expected_status, expected_error
):
    base, proxy, issuer = session_server
    payload = _biscuit_payload(example_mission, issuer, case)
    status, body, headers = _post_with_headers(base + path, payload)
    assert status == expected_status
    assert body == {"error": expected_error}
    assert "WWW-Authenticate" not in headers
    assert proxy.sessions == {}
    assert "Unhandled exception" not in caplog.text


@pytest.mark.parametrize("path", ["/session/start", "/sessions"])
def test_valid_biscuit_starts_bound_session(session_server, example_mission, path):
    base, proxy, issuer = session_server
    payload = _biscuit_payload(example_mission, issuer, "valid")
    status, body, _ = _post_with_headers(base + path, payload)
    assert status == 200
    details = body if path == "/session/start" else body["claims"]
    assert details["credential_format"] == "biscuit-v1"
    assert proxy.sessions[body["session_id"]].passport_claims["svid_bound"] is True


@pytest.mark.parametrize("case", ["expired", "bad-signature", "over-age"])
def test_invalid_jwt_rejected_without_session(
    session_server, example_mission, private_key, caplog, case
):
    base, proxy, _ = session_server
    if case == "bad-signature":
        private_key = ec.generate_private_key(ec.SECP256R1())
    age, ttl = _lifetime(case)
    with patch("time.time", return_value=int(time.time()) - age):
        token = issue_passport(example_mission, private_key, ttl_s=ttl)
    if case == "over-age":
        claims = verify_passport(token, private_key.public_key())
        claims["iat"] -= _OVER_AGE_S
        token = jwt.encode(claims, private_key, algorithm=ALGORITHM)
    _assert_rejected(base + "/session/start", {"token": token}, proxy, caplog)
