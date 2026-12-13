"""Compatibility and one-use checks for hierarchical private identity issuance."""

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest import mock

import hashsync_ots as ots
import hashsync_ots_state as identity
from hashsync_identity_wallet import issue_identity
from hashsync_wallet import Wallet, scope_for


SEED = bytes(range(32))
SCOPE = scope_for(network=b"synthetic-network", contract=b"private-authority",
                  output=b"private-issuer-tree", purpose=b"identity-certificates")


def arguments(wallet):
    issuers = (wallet.public_key((0,)), wallet.public_key((1,)))
    levels = identity.tree([identity.leaf(public, identity.ISSUER_POLICY, wallet.b)
                            for public in issuers])
    operational_keys = tuple(ots.keygen(wallet.b)[1] for _ in range(2))
    policy = b"private relationship scope"
    operational_tree = identity.tree([identity.leaf(public, policy, wallet.b)
                                      for public in operational_keys])
    return dict(authority_root=levels[-1][0], issuer_path=identity.proof(levels, 0),
                credential_ref=b"synthetic private credential", operational_root=operational_tree[-1][0],
                policy=policy, not_before=100, not_after=200,
                relationship_nonce=bytes(range(32, 64)))


def context(values, b):
    return dict(trusted_authority_root=values["authority_root"],
                expected_credential_ref=values["credential_ref"],
                expected_operational_root=values["operational_root"],
                expected_policy=values["policy"],
                expected_relationship_nonce=values["relationship_nonce"], now=150, b=b)


class IdentityWalletTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def database(self, b):
        return Path(self.temp.name) / ("authority-" + str(b) + ".sqlite3")

    def test_issued_certificate_uses_existing_verifier_and_fixed_wire_format(self):
        for b in (4, 9):
            with self.subTest(b=b), Wallet(self.database(b), SEED, SCOPE, b) as wallet:
                values = arguments(wallet)
                certificate = issue_identity(wallet, (0,), **values)
                self.assertIs(type(certificate), identity.Certificate)
                self.assertEqual(certificate.issuer_public_key, wallet.public_key((0,)))
                self.assertEqual(len(certificate.signature), ots.signature_bytes(b))
                self.assertTrue(identity.verify_identity(certificate, **context(values, b)))
                expected = identity.Certificate(
                    issuer_public_key=wallet.public_key((0,)), b=b, **values)
                self.assertEqual(certificate.message(), expected.message())
                self.assertEqual(wallet.status((0,)), "signed")

    def test_wrong_missing_or_malformed_issuer_membership_fails_before_consumption(self):
        for b in (4, 9):
            with Wallet(self.database(b), SEED, SCOPE, b) as wallet:
                values = arguments(wallet)
                wrong_sibling = bytes([values["issuer_path"][0][1][0] ^ 1]) + values["issuer_path"][0][1][1:]
                for changes in ({"authority_root": bytes(32)}, {"issuer_path": ()},
                                {"issuer_path": ((0, wrong_sibling),)},
                                {"issuer_path": ((True, bytes(32)),)}):
                    with self.subTest(b=b, changes=changes):
                        with mock.patch.object(wallet, "sign_once", side_effect=AssertionError("must not sign")):
                            with self.assertRaises(ValueError):
                                issue_identity(wallet, (0,), **{**values, **changes})
                        self.assertIsNone(wallet.status((0,)))
                # Another derived issuer requires its own membership path.
                with self.assertRaises(ValueError):
                    issue_identity(wallet, (1,), **values)
                self.assertIsNone(wallet.status((1,)))

    def test_invalid_certificate_context_does_not_consume_issuer(self):
        with Wallet(self.database(4), SEED, SCOPE) as wallet:
            values = arguments(wallet)
            for changes in ({"credential_ref": b""}, {"relationship_nonce": bytes(31)},
                            {"operational_root": bytes(33)}, {"not_after": 100},
                            {"not_before": True}, {"policy": "not bytes"}):
                with self.subTest(changes=changes):
                    with self.assertRaises((ValueError, TypeError)):
                        issue_identity(wallet, (0,), **{**values, **changes})
                    self.assertIsNone(wallet.status((0,)))

    def test_duplicate_path_is_refused_and_exact_signature_survives_reopen(self):
        for b in (4, 9):
            database = self.database(b)
            with Wallet(database, SEED, SCOPE, b) as wallet:
                values = arguments(wallet)
                certificate = issue_identity(wallet, (0,), **values)
                with self.assertRaises(identity.OneUseError):
                    issue_identity(wallet, (0,), **values)
                with self.assertRaises(identity.OneUseError):
                    issue_identity(wallet, (0,), **{**values, "credential_ref": b"changed credential"})
            with Wallet(database, SEED, SCOPE, b) as reopened:
                with mock.patch.object(ots, "sign", side_effect=AssertionError("must not re-sign")):
                    recovered = reopened.recover_signature((0,), certificate.message())
                    self.assertEqual(recovered, certificate.signature)
                    self.assertTrue(identity.verify_identity(replace(certificate, signature=recovered),
                                                              **context(values, b)))
                    with self.assertRaises(identity.OneUseError):
                        issue_identity(reopened, (0,), **values)

    def test_verifier_rejects_changed_relationship_context_and_time(self):
        with Wallet(self.database(4), SEED, SCOPE) as wallet:
            values = arguments(wallet)
            certificate = issue_identity(wallet, (0,), **values)
            expected = context(values, 4)
            for changes in ({"trusted_authority_root": bytes(32)},
                            {"expected_credential_ref": b"another person"},
                            {"expected_operational_root": bytes(32)},
                            {"expected_policy": b"another policy"},
                            {"expected_relationship_nonce": bytes(32)},
                            {"now": 99}, {"now": 200}, {"b": 9}):
                self.assertFalse(identity.verify_identity(certificate, **{**expected, **changes}))
            self.assertTrue(identity.verify_identity(certificate, **{**expected, "now": 100}))
            self.assertTrue(identity.verify_identity(certificate, **{**expected, "now": 199}))

    def test_certificate_fields_remain_absent_from_public_event(self):
        for b in (4, 9):
            with Wallet(self.database(b), SEED, SCOPE, b) as wallet:
                values = arguments(wallet)
                certificate = issue_identity(wallet, (0,), **values)
                operational_key = ots.keygen(b)[1]
                event = identity.Event(b"public-asset", b"p" * 32, values["operational_root"],
                                       operational_key, b"public-contract-policy", b"n" * 32,
                                       b"public action", (), b=b)
                public_fields = (event.message(), *event.witness())
                for private in (certificate.authority_root, certificate.credential_ref,
                                certificate.relationship_nonce, certificate.signature):
                    self.assertTrue(all(private not in field for field in public_fields))

    def test_generated_relationship_nonce_and_wallet_type_validation(self):
        with Wallet(self.database(4), SEED, SCOPE) as wallet:
            values = arguments(wallet)
            values.pop("relationship_nonce")
            with mock.patch("hashsync_identity_wallet.secrets.token_bytes", return_value=b"r" * 32):
                certificate = issue_identity(wallet, (0,), **values)
            self.assertEqual(certificate.relationship_nonce, b"r" * 32)
            with self.assertRaises(TypeError):
                issue_identity(object(), (1,), **values)


if __name__ == "__main__":
    unittest.main()
