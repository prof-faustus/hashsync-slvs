"""Pinned 512-round development API for SLVS v2.

These wrappers prevent accidental use of the forgeable small test parameters
and require a trusted verification key or root. They do not provide native
transaction introspection or establish the outstanding cryptographic proof.
"""
from __future__ import annotations
import seedlock_v2 as v
from state import StateStore
from bsv_script import compile_verifier,compile_transition

ROUNDS=512
PROFILE='SLVS-v2-512'

class OneUseSigner:
    def __init__(self,database):
        self._store=StateStore(database,suite=v)
    def sign(self,secret,message):
        return self._store.sign_once(secret,message)
    def close(self):self._store.close()
    def __enter__(self):return self
    def __exit__(self,*_):self.close()

def verify(public_key,message,signature):
    """The caller supplies the trusted public key; there is no rounds override."""
    return v.verify(public_key,message,signature)

def compile_owned_verifier(public_key):
    """Fixed trusted key; verifies application bytes, not native transaction outputs."""
    public_key=v._snapshot(public_key,'public key')
    if len(public_key)!=v.PK_BYTES:raise ValueError('public key width')
    return compile_verifier(ROUNDS,public_key,profile='v2')

def compile_application_template(root,asset_id,prior_ref,depth):
    """Pin the expected asset/root/prior state for an application transition.

    Actual transaction-output observation remains the application's duty.
    This template is not a native coin-locking implementation.
    """
    root=v._snapshot(root,'root');asset_id=v._snapshot(asset_id,'asset')
    prior_ref=v._snapshot(prior_ref,'prior reference')
    if not asset_id or not prior_ref:raise ValueError('nonempty context required')
    if type(depth) is not int:raise TypeError('integer Merkle depth required')
    return compile_transition(root,asset_id,depth,ROUNDS,profile='v2',expected_prior=prior_ref)


def accept_application_event(store,*,asset,prior,root,public_key,policy,next_root,action,path,signature,policy_check):
    """Accept a signed application event with a deterministic successor reference.

    The reference is derived from the exact signed message, not accepted from
    a relay. It is an application event ID, not a native transaction ID. The
    caller provides the application's policy validator explicitly. This must
    be a pure predicate: it runs before expensive signature verification and
    must not perform payments, persist changes or initiate external actions.
    """
    from dataclasses import replace
    from state import Transition,_snapshot_transition
    if store.suite is not v:raise ValueError('v2 application state store required')
    if not callable(policy_check):raise TypeError('application policy validator required')
    t=_snapshot_transition(Transition(asset,prior,root,public_key,policy,next_root,action,path,signature,b''))
    msg=v.transition_message(t.asset,t.prior,t.root,t.pk,t.policy,t.next_root,t.action)
    event_ref=v.H(b'SLVS-v2\x00E',msg,64)
    t=replace(t,next_ref=event_ref)
    if policy_check(t) is not True:raise ValueError('application policy rejected event')
    return store.accept(t),event_ref
