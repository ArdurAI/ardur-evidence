"""Verify a real JWT-SVID inside the demo's registered proxy container."""

import json
import os
import sys

import grpc
import jwt
from spiffe._proto import workload_pb2, workload_pb2_grpc
from spiffe.svid.errors import InvalidClaimError

from vibap.spiffe_identity import TrustBundle, verify_jwt_svid

DOMAIN = "ardur.dev"
PROXY_ID = f"spiffe://{DOMAIN}/proxy"
AUDIENCE = "ardur-proxy"
METADATA = (("workload.spiffe.io", "true"),)
JWK_FIELDS = {"alg", "crv", "e", "key_ops", "kid", "kty", "n", "use", "x", "x5c", "y"}


def fetch_identity() -> tuple[str, TrustBundle]:
    socket = os.environ["SPIFFE_ENDPOINT_SOCKET"]
    if not socket.startswith("unix:///"):
        raise ValueError("Expected a local Workload API socket")

    # Use the SDK's generated RPCs. The high-level bundle client converts
    # the original JWKs into public key objects, losing their wire shape.
    with grpc.insecure_channel(socket) as channel:
        api = workload_pb2_grpc.SpiffeWorkloadAPIStub(channel)
        response = api.FetchJWTSVID(
            workload_pb2.JWTSVIDRequest(audience=[AUDIENCE], spiffe_id=PROXY_ID),
            metadata=METADATA,
            timeout=10,
        )
        (identity,) = response.svids
        if identity.spiffe_id != PROXY_ID or not identity.svid:
            raise ValueError("Missing proxy JWT-SVID")

        stream = api.FetchJWTBundles(
            workload_pb2.JWTBundlesRequest(), metadata=METADATA, timeout=10
        )
        try:
            raw = next(stream).bundles.get(f"spiffe://{DOMAIN}")
        finally:
            stream.cancel()
        if not raw:
            raise ValueError("Missing local JWT bundle")
        return identity.svid, TrustBundle(DOMAIN, json.loads(raw), {})


def check_wrong_audience(token: str, bundle: TrustBundle) -> None:
    try:
        verify_jwt_svid(token, bundle, "wrong-audience")
    except ValueError as exc:
        if not isinstance(exc.__cause__, InvalidClaimError) or str(exc) != (
            "JWT-SVID audience/shape validation failed: "
            "Invalid claim value: audience does not match expected value"
        ):
            raise
    else:
        raise ValueError("Wrong audience accepted")


def main() -> int:
    stage = "Workload API fetch"
    try:
        token, bundle = fetch_identity()
        stage = "proxy identity verification"
        claims = verify_jwt_svid(token, bundle, AUDIENCE)
        if claims.spiffe_id != PROXY_ID or claims.audience != [AUDIENCE]:
            raise ValueError("Unexpected verified identity or audience")

        stage = "wrong-audience rejection"
        check_wrong_audience(token, bundle)
        # Read metadata only after verification. Never echo arbitrary JWK members.
        algorithm = jwt.get_unverified_header(token)["alg"]
        keys = bundle.jwks["keys"]
        fields = sorted({field for key in keys for field in key if field in JWK_FIELDS})
    except Exception:
        # RPC and verifier errors can include credential material.
        print(f"FAIL JWT-SVID: {stage}", file=sys.stderr)
        return 1

    print(
        f"PASS JWT-SVID id={PROXY_ID} audience={AUDIENCE} alg={algorithm} "
        f"keys={len(keys)} fields={','.join(fields)}"
    )
    print("PASS JWT-SVID wrong audience rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
