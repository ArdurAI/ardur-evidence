"""Import the workload API only on SPIFFE paths."""

import warnings

from cryptography.utils import CryptographyDeprecationWarning

with warnings.catch_warnings():
    # spiffe 0.3 registers the deprecated DSA type at import time.
    warnings.filterwarnings(
        "ignore",
        message=r"^DSA is deprecated\b",
        category=CryptographyDeprecationWarning,
        module=r"^spiffe\.bundle\.jwt_bundle\.jwt_bundle$",
    )
    import spiffe as spiffe
    from spiffe.errors import PySpiffeError as PySpiffeError
