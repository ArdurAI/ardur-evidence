"""Pin receipt verification results, including the order of competing errors."""

import hashlib
import json
import random
import time
from unittest.mock import patch

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from vibap import receipt
from vibap.canonical_json import RFC8785JSONEncoder, canonical_json_bytes
from vibap.proxy import Decision, PolicyEvent


@pytest.fixture
def claims():
    event = PolicyEvent(
        timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        step_id="read",
        actor="reader",
        verifier_id="issuer",
        tool_name="read_file",
        arguments={"path": "note"},
        action_class="read",
        target="note",
        resource_family="file",
        side_effect_class="none",
        decision=Decision.PERMIT,
        reason="within scope",
        passport_jti="grant",
        trace_id="trace",
        run_nonce="fixture-run-nonce-0001",
    )
    return receipt.build_receipt(Decision.PERMIT, event).to_dict()


def _sign(claims, key, *, kid=None, typ=receipt.RECEIPT_JWT_TYPE, canonical=True):
    headers = {"typ": typ}
    if kid is not None:
        headers["kid"] = kid
    return jwt.encode(
        claims,
        key,
        algorithm="ES256",
        headers=headers,
        json_encoder=RFC8785JSONEncoder if canonical else None,
    )


def _bad_signature(token):
    prefix, signature = token.rsplit(".", 1)
    return prefix + "." + ("A" if signature[0] != "A" else "B") + signature[1:]


def _fails(error, message, function, *args, **kwargs):
    with pytest.raises(error) as raised:
        function(*args, **kwargs)
    assert raised.type is error
    assert str(raised.value) == message


def test_header_contract(claims, private_key, public_key):
    kid = receipt.receipt_key_id(public_key)
    valid = _sign(claims, private_key, kid=kid)
    legacy = _sign(claims, private_key)
    wrong_type = _sign(claims, private_key, typ="other")
    # Only the structural check constrains typ in the original verifier.
    for token in (valid, legacy, wrong_type):
        assert receipt.verify_receipt(token, public_key) == claims
        assert receipt.verify_chain([token], public_key) == [claims]
    _fails(
        jwt.InvalidTokenError,
        f"receipt typ header must be {receipt.RECEIPT_JWT_TYPE!r}",
        receipt.assert_receipt_shaped,
        wrong_type,
    )
    other = ec.generate_private_key(ec.SECP256R1()).public_key()
    wrong_kid = _sign(dict(claims, iat=0), private_key, kid="other")
    for token, key in ((valid, other), (_bad_signature(wrong_kid), public_key)):
        _fails(
            jwt.InvalidSignatureError,
            "Signature verification failed",
            receipt.verify_receipt,
            token,
            key,
        )
    _fails(
        receipt.ReceiptKeyIdMismatchError,
        "receipt kid names a different signing key than the key used to "
        f"verify it (header kid='other', verifying key={kid!r})",
        receipt.verify_receipt,
        wrong_kid,
        public_key,
    )
    _fails(
        receipt.ReceiptChainError,
        "receipt signature/schema invalid at index 1: key ID mismatch",
        receipt.verify_chain,
        [valid, wrong_kid],
        public_key,
    )
    unsigned = jwt.encode(claims, key=None, algorithm="none")
    _fails(
        jwt.InvalidAlgorithmError,
        "The specified alg value is not allowed",
        receipt.verify_receipt,
        unsigned,
        public_key,
    )


@pytest.mark.parametrize("field", ["actor", "parent_receipt_hash", "parent_receipt_id"])
def test_missing_claim(claims, private_key, public_key, field):
    del claims[field]
    # PyJWT requires actor before kid. Nullable parent fields are checked later.
    token = _sign(claims, private_key, kid="other" if field == "actor" else None)
    _fails(
        jwt.MissingRequiredClaimError,
        f'Token is missing the "{field}" claim',
        receipt.verify_receipt,
        token,
        public_key,
    )


def test_time_checks(claims, private_key, public_key):
    expired = dict(claims, exp=1)
    token = _sign(expired, private_key)
    _fails(
        jwt.ExpiredSignatureError,
        "Signature has expired",
        receipt.verify_receipt,
        token,
        public_key,
        verify_expiry=True,
    )
    assert receipt.verify_receipt(token, public_key, verify_expiry=False) == expired
    _fails(
        jwt.ExpiredSignatureError,
        "Signature has expired",
        receipt.verify_receipt,
        _sign(expired, private_key, kid="other"),
        public_key,
    )
    for iat, direction in ((89, "past"), (111, "future")):
        token = _sign(dict(claims, iat=iat, actor=""), private_key)
        _fails(
            jwt.InvalidTokenError,
            f"receipt iat lies more than 10s in the {direction} (iat={iat}, now=100)",
            receipt.verify_receipt,
            token,
            public_key,
            now_fn=lambda: 100,
            iat_past_skew_s=10,
            iat_future_skew_s=10,
        )


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"actor": "", "iss": "other"}, "actor must be non-empty"),
        ({"verdict": "invalid"}, "verdict has invalid value (enum)"),
        (
            {"internal_denial_code": "denied"},
            "compliant receipts must not carry denial reasons",
        ),
        ({"verdict": "violation"}, "public_denial_reason has invalid value"),
        (
            {"verdict": "violation", "public_denial_reason": "policy_denied"},
            "internal_denial_code must be an audit token",
        ),
    ],
)
def test_schema_errors(claims, private_key, public_key, changes, message):
    token = _sign(claims | changes, private_key)
    _fails(
        receipt._ReceiptSchemaError,
        "receipt schema violation: " + message,
        receipt.verify_receipt,
        token,
        public_key,
    )


def test_issuer_binding(claims, private_key, public_key):
    claims["iss"] = "other"
    token = _sign(claims, private_key)
    _fails(
        jwt.InvalidTokenError,
        "receipt issuer is not trusted for verifier_id",
        receipt.verify_receipt,
        token,
        public_key,
    )
    assert (
        receipt.verify_receipt(
            token, public_key, trusted_issuer_bindings={"other": {"issuer"}}
        )
        == claims
    )


@pytest.mark.parametrize(
    "values",
    [
        {"a": [True, None, -123, 'line\nquote"']},
        {"z": 1.25, "a": 1e-7},
        {"\ue000": "text", "\U00010000": "é"},
    ],
)
def test_canonical_bytes(claims, private_key, public_key, values):
    claims["measurements"] = values
    assert receipt.verify_receipt(_sign(claims, private_key), public_key) == claims
    claims["actor"] = ""
    _fails(
        receipt._ReceiptSchemaError,
        "receipt schema violation: JWS payload is not RFC 8785 canonical JSON",
        receipt.verify_receipt,
        _sign(claims, private_key, canonical=False),
        public_key,
    )


def test_compact_json_fast_path_matches_jcs():
    rng = random.Random(8785)
    floats = (1.5, 1e21, -0.0, 0.1)
    unsafe = (2**53, -(2**53), 2**63, 10**30)
    safe = (
        None,
        True,
        False,
        0,
        2**53 - 1,
        -(2**53) + 1,
        "",
        "plain",
        '"\\/\b\f\n\r\t',
        "\x00\x01\x1f\x7f\x80",
        "\u2028\u2029\ufeff\uffff\U00010000",
    )
    leaves = safe + ("\ud800", "\udfff") + floats + unsafe

    def values():
        # Cycle through every leaf, varying its siblings, position and depth.
        for i in range(4000):
            item = leaves[i % len(leaves)]
            for _ in range(33 if i % 97 == 0 else rng.randint(1, 5)):
                sibling = rng.choice(safe)
                if rng.getrandbits(1):
                    item = [sibling, item] if rng.getrandbits(1) else [item, sibling]
                else:
                    item = {"z": item, "a": sibling}
            if i % 11 == 0:
                item = {"\ue000": item, "\U00010000": 0}
            yield {"schema_version": receipt.RECEIPT_SCHEMA_VERSION, "data": item}

    accepted = rejected = both_raise = 0
    errors = (IndexError, ValueError, TypeError)
    with patch.object(
        receipt, "canonical_json_bytes", wraps=canonical_json_bytes
    ) as jcs:
        for value in values():
            if not receipt._compact_json_matches_jcs(value):
                rejected += 1
                continue
            accepted += 1
            try:
                compact = json.dumps(
                    value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
            except errors:
                with pytest.raises(errors):
                    canonical_json_bytes(value)
                both_raise += 1
                _fails(
                    receipt._ReceiptSchemaError,
                    "receipt schema violation: JWS payload must be RFC 8785 canonicalizable",
                    receipt._validate_canonical_payload,
                    ".e30.",  # Valid base64url for {}, so decoding cannot mask errors.
                    value,
                )
            else:
                assert compact == canonical_json_bytes(value), value
                payload = jwt.utils.base64url_encode(compact).decode("ascii")
                receipt._validate_canonical_payload(f".{payload}.", value)
        jcs.assert_not_called()

        # JCS encodes negative zero as 0.
        fallback = {"schema_version": receipt.RECEIPT_SCHEMA_VERSION, "data": -0.0}
        canonical = canonical_json_bytes(fallback)
        payload = jwt.utils.base64url_encode(canonical).decode("ascii")
        receipt._validate_canonical_payload(f".{payload}.", fallback)
        jcs.assert_called_once_with(fallback)

    assert accepted - both_raise >= 1000
    assert rejected >= 1000
    assert both_raise > 0
    assert receipt._compact_json_matches_jcs([2**53 - 1, -(2**53) + 1]) is True
    for number in floats + unsafe:
        assert receipt._compact_json_matches_jcs(number) is False, number
    assert receipt._compact_json_matches_jcs({"é": 0}) is False
    nested = []
    for _ in range(32):
        nested = [nested]
    assert receipt._compact_json_matches_jcs(nested) is False


@pytest.mark.parametrize("value", [2**53, -(2**53)])
def test_unsafe_integer(claims, private_key, public_key, value):
    claims["measurements"] = [value]
    token = _sign(dict(sorted(claims.items())), private_key, canonical=False)
    _fails(
        receipt._ReceiptSchemaError,
        "receipt schema violation: JWS payload must be RFC 8785 canonicalizable",
        receipt.verify_receipt,
        token,
        public_key,
    )


@pytest.mark.parametrize(
    "token", ["é", "a" * (receipt.MAX_JWS_BYTES + 1)], ids=["unicode", "oversize"]
)
def test_malformed_token(token, public_key):
    _fails(
        ValueError,
        "signed receipt exceeds the verification limit",
        receipt.check_receipt_size,
        token,
    )
    _fails(
        jwt.DecodeError,
        "Not enough segments",
        receipt.verify_receipt,
        token,
        public_key,
    )


@pytest.mark.parametrize(
    ("index", "field", "message"),
    [
        (
            0,
            "hash",
            "receipt chain does not start at a root receipt (parent_receipt_hash must be null at index 0)",
        ),
        (1, "hash", "parent_receipt_hash mismatch at index 1"),
        (2, "hash", "parent_receipt_hash mismatch at index 2"),
        (0, "id", "root receipt must not have a parent_receipt_id"),
        (
            1,
            "id",
            "parent_receipt_id mismatch at index 1: (parent_receipt_id must equal parent_receipt_hash[:16])",
        ),
    ],
)
def test_chain_order(claims, private_key, public_key, index, field, message):
    tokens, expected = [], []
    for n in range(3):
        parent = hashlib.sha256(tokens[-1].encode("ascii")).hexdigest() if n else None
        item = dict(
            claims,
            jti=str(n),
            parent_receipt_hash=parent,
            parent_receipt_id=parent[:16] if parent else None,
        )
        tokens.append(_sign(item, private_key, kid=receipt.receipt_key_id(public_key)))
        expected.append(item)
    assert receipt.verify_chain(tokens, public_key) == expected
    broken = dict(expected[index])
    broken["parent_receipt_" + field] = "0" * (64 if field == "hash" else 16)
    tokens[index] = _sign(broken, private_key)
    _fails(receipt.ReceiptChainError, message, receipt.verify_chain, tokens, public_key)
    tokens[-1] = _bad_signature(tokens[-1])
    _fails(
        receipt.ReceiptChainError,
        "receipt signature/schema invalid at index 2: invalid signature",
        receipt.verify_chain,
        tokens,
        public_key,
    )
