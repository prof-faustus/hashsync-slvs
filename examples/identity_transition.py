#!/usr/bin/env python3
"""Run a temporary, full-profile identity-to-application workflow.

Run with ``python examples/identity_transition.py``. Only the standard library
and this repository are used. All keys are fresh demonstration keys; no real
identity, network, transaction, coins or persistent wallet is involved.

The relying party establishes its expected certificate fields before issuance.
That models an independent trust decision; it does not supply identity evidence.
One certificate and two successive application events use three distinct keys.
One real event also runs through the compiled local Script interpreter.

The temporary on-disk SQLite registry is closed, reopened and finally removed.
This demonstrates ordinary persistence, not crash injection or rollback safety.
Only non-secret status and dimensions are printed. No signature is saved.
"""
from __future__ import annotations

import json
from pathlib import Path
import secrets
import sys
from tempfile import TemporaryDirectory
import time

# Keep the documented command usable without installing a package or setting
# PYTHONPATH, including when this file is launched from a different directory.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import api
import bsv_script
import identity
import seedlock_v2 as v
from state import OneUseError, StateStore


def require(condition, message):
    """Keep the example's checks active under Python's optimisation flag."""
    if not condition:
        raise RuntimeError(message)


def snapshot(store, asset):
    """Read local state for comparisons; callers never print these values."""
    head = store.db.execute(
        "SELECT ref, root FROM assets WHERE asset=?", (asset,)
    ).fetchone()
    accepted = store.db.execute("SELECT COUNT(*) FROM accepted").fetchone()[0]
    consumed = store.db.execute("SELECT COUNT(*) FROM consumed").fetchone()[0]
    return head, accepted, consumed


def run():
    started = time.perf_counter()
    require(v.DEFAULT.rounds == api.ROUNDS == 512, "512-round profile required")

    # Independent authority and operational keys, with a nonempty Merkle path
    # for each certificate/event. The last tree models a fresh successor only.
    issuer_keys = [v.keygen(), v.keygen()]
    authority_tree = v.tree([identity.issuer_leaf(pk) for _, pk in issuer_keys])
    operational_keys = [[v.keygen(), v.keygen()] for _ in range(3)]
    asset = b"example-application-log"
    genesis_ref = b"example-trusted-genesis"
    policy = b"example:record-one-or-two"
    actions = (b"record:one", b"record:two")
    operational_trees = [
        v.tree([v.leaf(pk, policy) for _, pk in keys])
        for keys in operational_keys
    ]
    roots = [tree[-1][0] for tree in operational_trees]
    used_public_keys = (
        issuer_keys[0][1], operational_keys[0][0][1], operational_keys[1][1][1]
    )
    require(len(set(used_public_keys)) == 3, "distinct signing keys required")

    # These values represent context established by the relying party BEFORE
    # receiving the certificate. Never fill expected_* from certificate fields.
    trusted_authority_root = authority_tree[-1][0]
    expected_credential_ref = b"synthetic-private-credential:" + secrets.token_bytes(32)
    expected_relationship_nonce = secrets.token_bytes(40)
    expected_operational_root = roots[0]
    expected_policy = policy
    now = int(time.time())
    pinned_context = dict(
        trusted_authority_root=trusted_authority_root,
        expected_credential_ref=expected_credential_ref,
        expected_operational_root=expected_operational_root,
        expected_policy=expected_policy,
        expected_relationship_nonce=expected_relationship_nonce,
        now=now,
    )

    def policy_check(transition):
        # A pure predicate: no writes, payments, callbacks or external effects.
        # Both labels are allowed, so changing one to the other below tests the
        # signature's action binding, not merely rejection by this predicate.
        return (
            transition.asset == asset
            and transition.policy == expected_policy
            and transition.action in actions
        )

    with TemporaryDirectory(prefix="hashsync-example-") as temporary_directory:
        database = Path(temporary_directory) / "registry.sqlite3"
        store = StateStore(database, suite=v)
        try:
            certificate = identity.issue(
                issuer_keys[0][0],
                authority_root=trusted_authority_root,
                issuer_path=v.proof(authority_tree, 0),
                credential_ref=expected_credential_ref,
                relationship_nonce=expected_relationship_nonce,
                operational_root=expected_operational_root,
                policy=expected_policy,
                not_before=now - 60,
                not_after=now + 3600,
                sign_once=store.sign_once,
                suite=v,
            )
            require(identity.verify(certificate, **pinned_context, suite=v),
                    "independently pinned certificate verification failed")
            require(len(certificate.signature) == v.DEFAULT.sigbytes,
                    "unexpected certificate signature size")
            store.register_asset(asset, genesis_ref, expected_operational_root)

            def signed_event(index, prior):
                # Different roots and key positions make each event's complete
                # successor context explicit. Each key is signed exactly once.
                key_index = index
                secret, public_key = operational_keys[index][key_index]
                path = tuple(v.proof(operational_trees[index], key_index))
                require(v.membership(roots[index], public_key, policy, path),
                        "operational Merkle membership failed")
                message = v.transition_message(
                    asset, prior, roots[index], public_key, policy,
                    roots[index + 1], actions[index],
                )
                signature = store.sign_once(secret, message)
                require(len(signature) == v.DEFAULT.sigbytes,
                        "unexpected operational signature size")
                return dict(
                    asset=asset, prior=prior, root=roots[index],
                    public_key=public_key, policy=policy,
                    next_root=roots[index + 1], action=actions[index],
                    path=path, signature=signature,
                )

            first = signed_event(0, genesis_ref)
            before_alteration = snapshot(store, asset)
            changed = dict(first, action=actions[1])
            try:
                api.accept_application_event(store, **changed, policy_check=policy_check)
            except ValueError as error:
                require(str(error) == "invalid transition authorisation",
                        "altered action failed for an unexpected reason")
            else:
                raise RuntimeError("altered action was incorrectly accepted")
            require(snapshot(store, asset) == before_alteration,
                    "rejected action changed local state")

            # Verify the exact same event in actual compiled local bytecode.
            # This does not observe or constrain native transaction outputs.
            script, _ = api.compile_application_template(
                roots[0], asset, genesis_ref, len(first["path"])
            )
            packed_path = b"".join(bytes([direction]) + sibling
                                   for direction, sibling in first["path"])
            witness = [
                first["prior"], first["policy"], first["next_root"],
                first["action"], packed_path, first["signature"],
                first["public_key"],
            ]
            script_started = time.perf_counter()
            stack, steps = bsv_script.execute(script, witness)
            script_seconds = time.perf_counter() - script_started
            require(stack == [b"\x01"], "compiled local transition failed")
            script_metrics = dict(
                verified=True,
                script_bytes=len(script),
                executed_steps=steps,
                peak_logical_stack_bytes=stack.peak_bytes,
                largest_stack_item_bytes=stack.peak_element_bytes,
                peak_stack_items=stack.peak_items,
                execution_seconds=round(script_seconds, 3),
            )

            accepted_first, first_ref = api.accept_application_event(
                store, **first, policy_check=policy_check
            )
            require(accepted_first is True, "first successor was not accepted")
            require(snapshot(store, asset) == ((first_ref, roots[1]), 1, 2),
                    "first successor state mismatch")

            # Close/reopen the database before checking both acceptance history
            # and signing reservations. No caller transaction surrounds writes.
            before_reopen = snapshot(store, asset)
            store.close()
            store = StateStore(database, suite=v)
            require(snapshot(store, asset) == before_reopen,
                    "registry state did not survive reopen")
            try:
                store.sign_once(operational_keys[0][0][0], b"must not sign again")
            except OneUseError:
                pass
            else:
                raise RuntimeError("used signing key was available after reopen")
            replayed_first, replay_ref = api.accept_application_event(
                store, **first, policy_check=policy_check
            )
            require(replayed_first is False and replay_ref == first_ref,
                    "first replay was not idempotent")
            require(snapshot(store, asset) == before_reopen,
                    "replay or refused key reuse changed state")

            second = signed_event(1, first_ref)
            accepted_second, second_ref = api.accept_application_event(
                store, **second, policy_check=policy_check
            )
            require(accepted_second is True and second_ref != first_ref,
                    "second successor was not accepted")
            final_state = snapshot(store, asset)
            require(final_state == ((second_ref, roots[2]), 2, 3),
                    "second successor state mismatch")
            # An old accepted event remains an idempotent replay even after a
            # later successor; accepting it again must not rewind the head.
            replayed_old, old_ref = api.accept_application_event(
                store, **first, policy_check=policy_check
            )
            require(replayed_old is False and old_ref == first_ref,
                    "older replay was not idempotent")
            require(snapshot(store, asset) == final_state,
                    "older replay changed the final state")
        finally:
            store.close()

    require(not Path(temporary_directory).exists(), "temporary registry was not removed")
    return dict(
        status="passed",
        profile=api.PROFILE,
        checks=dict(
            independently_pinned_identity_verified=True,
            operational_membership_verified=True,
            distinct_signing_keys=True,
            legitimate_successors_accepted=2,
            policy_permitted_altered_action_rejected=True,
            rejected_action_preserved_state=True,
            registry_reopen_preserved_state=True,
            one_use_reservation_survived_reopen=True,
            replay_idempotent=True,
            older_replay_preserved_final_head=True,
            temporary_registry_removed=True,
        ),
        dimensions=dict(
            rounds=v.DEFAULT.rounds,
            certificates=1,
            consumed_signing_keys=final_state[2],
            accepted_events=final_state[1],
            signature_bytes_each=v.DEFAULT.sigbytes,
            public_key_and_root_bytes=v.PK_BYTES,
            event_reference_bytes=len(second_ref),
            authority_merkle_depth=len(certificate.issuer_path),
            operational_merkle_depth=len(first["path"]),
        ),
        local_script=script_metrics,
        elapsed_seconds=round(time.perf_counter() - started, 3),
        remaining_boundaries=[
            "Synthetic trust pins; external identity evidence, revocation and authority-root rotation are application duties.",
            "SQLite provides local persistence; database rollback/copy resistance and shared consensus are outside this example.",
            "Local Script execution does not establish native Bitcoin/BSV output binding or satoshi custody.",
            "A successful 512-round functional run is not a quantum-security proof.",
        ],
    )


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
