"""Exercise the demo smoke with fresh test material in the Workload API wire shape."""

import json
import time
from pathlib import Path
from unittest.mock import MagicMock

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec


@pytest.fixture
def smoke(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    import smoke_jwt_svid

    return smoke_jwt_svid


@pytest.fixture
def workload_api(smoke, monkeypatch):
    # SPIRE 1.14.4 returned one EC key without use, alg, or workload metadata.
    private = ec.generate_private_key(ec.SECP256R1())
    key = jwt.algorithms.ECAlgorithm.to_jwk(private.public_key(), as_dict=True)
    key["kid"] = "test-authority"
    assert set(key) == {"crv", "kid", "kty", "x", "y"}
    now = int(time.time())
    subject = "spiffe://ardur.dev/proxy"
    token = jwt.encode(
        {"sub": subject, "aud": ["ardur-proxy"], "iat": now, "exp": now + 600},
        private,
        algorithm="ES256",
        headers={"kid": key["kid"]},
    )
    api = MagicMock()
    svids = smoke.workload_pb2.JWTSVIDResponse()
    svids.svids.add(spiffe_id=subject, svid=token)
    api.FetchJWTSVID.return_value = svids
    bundles = smoke.workload_pb2.JWTBundlesResponse()
    bundles.bundles["spiffe://ardur.dev"] = json.dumps({"keys": [key]}).encode()
    api.FetchJWTBundles.return_value.__next__.return_value = bundles
    monkeypatch.setenv("SPIFFE_ENDPOINT_SOCKET", "unix:///run/spire/sockets/agent.sock")
    monkeypatch.setattr(smoke.workload_pb2_grpc, "SpiffeWorkloadAPIStub", lambda _: api)
    return api


def test_unmodified_workload_key_verifies_and_output_is_sanitized(
    smoke, workload_api, monkeypatch, capsys
):
    verify = MagicMock(wraps=smoke.verify_jwt_svid)
    monkeypatch.setattr(smoke, "verify_jwt_svid", verify)
    assert smoke.main() == 0
    positive, negative = verify.call_args_list
    token, bundle, audience = positive.args
    assert audience == "ardur-proxy"
    assert token == workload_api.FetchJWTSVID.return_value.svids[0].svid
    bundles = workload_api.FetchJWTBundles.return_value.__next__.return_value.bundles
    assert bundle.trust_domain == "ardur.dev"
    assert bundle.jwks == json.loads(bundles["spiffe://ardur.dev"])
    assert negative.args == (token, bundle, "wrong-audience")
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.splitlines() == [
        "PASS JWT-SVID id=spiffe://ardur.dev/proxy audience=ardur-proxy "
        "alg=ES256 keys=1 fields=crv,kid,kty,x,y",
        "PASS JWT-SVID wrong audience rejected",
    ]


@pytest.mark.parametrize("missing", ["svid", "token", "bundle", "keys"])
def test_missing_evidence_fails(smoke, workload_api, missing, capsys):
    bundles = workload_api.FetchJWTBundles.return_value.__next__.return_value.bundles
    if missing == "svid":
        workload_api.FetchJWTSVID.return_value.ClearField("svids")
    elif missing == "token":
        workload_api.FetchJWTSVID.return_value.svids[0].svid = ""
    elif missing == "bundle":
        bundles.clear()
    else:
        bundles["spiffe://ardur.dev"] = b'{"keys":[]}'
    assert smoke.main() == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith("FAIL JWT-SVID:")


@pytest.mark.parametrize("accept", [True, False])
def test_only_specific_audience_rejection_counts(
    smoke, workload_api, monkeypatch, capsys, accept
):
    verify = smoke.verify_jwt_svid

    def wrong_result(token, bundle, audience):
        if audience != "ardur-proxy" and not accept:
            raise ValueError("JWT-SVID audience/shape validation failed: unrelated")
        return verify(token, bundle, "ardur-proxy")

    monkeypatch.setattr(smoke, "verify_jwt_svid", wrong_result)
    assert smoke.main() == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "FAIL JWT-SVID: wrong-audience rejection\n"
