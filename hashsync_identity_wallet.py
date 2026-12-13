"""Issue existing private HS1 identity certificates with hierarchical Wallet keys.

This bridge preserves Certificate framing, issuer-tree membership and the
existing verify_identity context checks. It adds no interpretation of identity,
ownership, credential truth, policy meaning or revocation. The caller supplies
the already established private authority/relationship context. Nothing here
adds that context or the certificate to a public transaction/event.

Only the issuer public key is read from Wallet. Signing uses Wallet.sign_once,
including its durable consume-before-sign/persist-before-return rules. No master
seed or derived private key is exported. Repeating an issuance call with the
same path is rejected, even with the same context; an already issued signature
may be retrieved unchanged with Wallet.recover_signature(path, cert.message()).
Wallet rollback/cloning and native transaction-binding limits remain unchanged.
"""

from __future__ import annotations

from dataclasses import replace
import secrets

from hashsync_ots_state import Certificate, ISSUER_POLICY, membership
from hashsync_wallet import Wallet


def issue_identity(wallet, path, *, authority_root, issuer_path, credential_ref,
                   operational_root, policy, not_before, not_after, relationship_nonce=None):
    """Return a private Certificate signed once by a hierarchical issuer key.

    Certificate validation and issuer membership complete before the path is
    consumed. Signature generation or persistence failures subsequently burn
    the path according to Wallet's normal rules.
    """
    if type(wallet) is not Wallet:
        raise TypeError("hierarchical Wallet required")
    public_key = wallet.public_key(path)
    certificate = Certificate(
        authority_root=authority_root,
        issuer_public_key=public_key,
        issuer_path=issuer_path,
        credential_ref=credential_ref,
        relationship_nonce=(secrets.token_bytes(32) if relationship_nonce is None
                            else relationship_nonce),
        operational_root=operational_root,
        policy=policy,
        not_before=not_before,
        not_after=not_after,
        b=wallet.b,
    )
    if not membership(certificate.authority_root, certificate.issuer_public_key,
                      ISSUER_POLICY, certificate.issuer_path, certificate.b):
        raise ValueError("issuer is not in trusted authority tree")
    return replace(certificate, signature=wallet.sign_once(path, certificate.message()))


__all__ = ["issue_identity"]
