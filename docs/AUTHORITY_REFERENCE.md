# Authority-owned one-use signing: reference implementation

This checkpoint implements the software side of recommendation two: allocation,
immutable role and funding context, one-use consumption, signature computation,
persisted result recovery and a public-data client interface. It preserves HS1's
signature format and the simultaneous native transaction-binding construction.

It is a reference implementation, not a deployed protected signer. The actual
service or device, transport authentication, authority rollback protection and
failover boundary remain to be selected and validated. Recommendations three
through seven remain queued. The required deployment properties are specified
in [ONE_USE_AUTHORITY.md](ONE_USE_AUTHORITY.md).

## Responsibility and trust boundary

```mermaid
flowchart TD
    subgraph CLIENT["Client interface"]
        D["Pinned public descriptors"] --> C["Build transaction and request"]
        C --> T["Authenticated transport contract"]
    end
    subgraph CORE["Authority core — reference software"]
        T --> P["Check principal, handle and immutable binding"]
        P --> R["Durably reserve exact request"]
        K["Authority-held hierarchy"] --> S["Compute one HS1 signature"]
        R --> S
        S --> V["Verify and persist exact result"]
        V --> Q["Return saved signature"]
        R --> B["Consumed after an interrupted operation"]
    end
    Q --> W["Client verifies public result"]
```

The core receives a trusted authenticated principal from its caller. That is a
contract with a future service boundary, not an authentication mechanism. A
remote service must obtain this identity from its authenticated transport and
must not accept an arbitrary principal field supplied in a request body.

The supplied in-process transport is an explicit test fixture. Python object
references in one process do not isolate authority secrets from that process's
administrator or arbitrary code. The client API does not accept a master seed
or return private signing material, but this software separation alone does not
establish the deployment boundary.

## Allocate first, bind funding afterwards

The owner public key is part of a funding output's locking script. The final
funding outpoint is therefore not known when that public key is first allocated.
The workflow has two distinct stages:

1. Allocate a fresh key and fix its principal, role, private derivation context
   and public descriptor.
2. Construct and fund the intended native locking script through the surrounding
   application. Register the resulting output with `bind_native` before signing.

`bind_native` checks the exact observed locking script against the compiled
policy and requires the allocated key/profile to appear in an owner `Key` leaf.
The binding fixes the network domain, outpoint, amount and canonical policy.
An exact repeated binding can be acknowledged without change; a different
binding cannot overwrite it or restore a signing allowance.

The supplied observation is trusted application input. Matching bytes do not
prove that an output exists, is confirmed, belongs to the client, or is unspent.
Obtaining and checking that funding evidence remains the surrounding application's
job. These reference tests use synthetic funding context only.

## Public interface

The authority implementation is [`hashsync_authority.py`](../hashsync_authority.py).
The client adapter is
[`hashsync_authority_client.py`](../hashsync_authority_client.py).

| Operation | Purpose |
|---|---|
| `allocate` | Create a fresh opaque handle and public descriptor, with immutable role and context. |
| `describe` | Retrieve that public descriptor for the authorised principal. |
| `bind_native` | Bind an owner key to its one native funding context. |
| `bind_oracle` | Bind an oracle key to its exact event and outcome. |
| `sign_native` | Construct and preflight the native message within the authority, then sign it once. |
| `sign_once` | Sign the exact message allowed by the already-fixed owner or oracle binding. |
| `status` | Read allocation/consumption state without granting signing permission. |
| `recover_signature` | Retrieve only the exact saved signature for the exact message and attempt. |

A public descriptor contains the handle, public key, profile, role and context.
It contains no private derivation path, master seed or one-time secret.
Context remains private application metadata and must not be copied into public
transactions merely to prove that a signature was requested.

This increment supports owner and oracle roles. It does not add an unrestricted
message-signing escape for owner keys. Identity-issuer support in this authority
API is not claimed; the existing separate certificate implementation remains
available under its documented local-wallet limitations.

## Checks run inside the authority

The generic-looking `sign_once` entry point still enforces typed role constraints.
It cannot bypass native owner checks by accepting an arbitrary byte string.

For an owner key, the authority validates the native envelope's exact framing,
network domain, policy identifier, current outpoint, amount, fixed Script suffix
and hash type. Both helper scalars are preflighted before reservation. The
`sign_native` convenience method additionally builds the message from the supplied
transaction and verifies its funding descriptor against the stored binding.

This preflight is scoped to the signing key's binding and the native message.
It does not establish that every other owner's witness is available, that all
contract predicates are satisfied, or that a node will admit the transaction.

For an oracle, the message must equal the canonical encoding of the registered
event and outcome. A completed oracle attestation can be recovered unchanged
and used in several independent owner-authorised outputs. That is repeated use
of one public signature, not another signing operation.

The authority records public-key uniqueness and immutable allocation roles.
Its ledger concerns its own allocated keys and bindings; it does not discover
unrecorded external key use. The existing `ApplicationStore` role registry has
its own separately documented scope.

Joint policies do not give one principal permission to reserve another
principal's unbound key. Each participant approves its own binding. An already
fixed conflicting role or funding context is rejected; merely mentioning a
foreign key in a proposed policy must not create a binding claim for that key.

## Persistence and failure behaviour

The required order is:

1. Snapshot and validate the complete request and binding.
2. Durably reserve the exact key, message and attempt identifier.
3. Compute the signature once.
4. Verify the computed signature against the fixed public key and message.
5. Persist the exact signature under the same reservation.
6. Return the persisted result.

Reservations are permanent consumption events. A signing failure, lost response,
new attempt identifier, reconstructed client or reopened connection does not
reset them. A new process does not resume a pending signature computation.

| Situation | Result |
|---|---|
| Invalid request rejected before reservation | No signature computation; key can remain allocated. |
| Two connections request the same key | At most one reservation succeeds. |
| Repeated sign request after consumption | Rejected, even for an identical message. |
| Failure after reservation | Key stays consumed; no automatic signing retry. |
| Result persisted but caller did not receive it | Explicit recovery returns the saved bytes. |
| Recovery requests a different message or attempt | Rejected. |
| Stored result fails public verification | Rejected; no replacement signature is generated. |
| Transport unavailable | Client cannot sign and has no local-key fallback. |

The SQLite reference ledger models a single durable authority history shared
by its connections. The core requires a filesystem database and rejects SQLite's
empty-name and in-memory modes, as well as URI filenames. It does not make a database immune to administrative
restoration, protect an exported seed, or prevent cloning the authority's active
execution. An actual deployment must provide those boundaries independently.

## Native integration and unchanged wire format

The authority returns the existing HS1 signature bytes. Handles, principals,
attempt identifiers, private scopes, consumption records and authority certificates
are not added to the native unlocking script.

Consequently the simple one-owner transaction creating one native successor
retains these sizes:

| Measurement | HS1-4 | HS1-9 |
|---|---:|---:|
| Signature | 2,176 bytes | 1,024 bytes |
| Unlocking script | 2,493 bytes | 1,341 bytes |
| Complete one-input, one-native-successor transaction | 9,496 bytes | 22,669 bytes |

The EC checks still run simultaneously with HS1 inside the native locking
program. They are public-parameter transaction binding, not an independent
secret ECDSA authorisation layer.

## Verification

Run the focused software checks and disposable workflow from the repository root:

```sh
python -m unittest tests_authority tests_authority_client -v
python -O -m unittest tests_authority tests_authority_client -v
python examples/authority_workflow.py
```

The native-validation workflow also generates authority-owned owner, AND, OR and
oracle-conditioned transactions in both profiles. Two independent outputs use
the same recovered oracle attestation. Their scripts execute in the pinned
actual BSV interpreter under Genesis/Chronicle and consensus/standard Script
flags. The separately implemented native preimage calculation is retained.

The recorded evidence is in
[`validation/authority-reference-checks.json`](../validation/authority-reference-checks.json).
The recorded checkpoint passed 32 authority/client tests, a combined 60-test
authority/client/role/native suite, the 32 authority/client tests with Python
optimisation enabled, and all 200 native configurations (40 authority/client
plus the original 160). All 200 independently constructed native digests matched.
An additional in-session source review covered the reference authority and
client; it is separate from recommendation seven's cryptographic review.
Passing these checks demonstrates the measured software behaviour, not remote
authentication, anti-rollback hardware, live funding, full-node transaction
admission or a completed cryptographic security reduction.

## Separate Linux processes

[hashsync_local.py](../hashsync_local.py) implements the wallet transport over
a Linux Unix-domain stream socket. The server takes a pre-bound listening
socket and a fixed mapping from client UIDs to stable principal bytes.
The wallet pins the listener UID. Both checks use SO_PEERCRED. Keep the
listener in a protected directory and create it as the expected service user.
Use a shared UID namespace with mapped accounts. Never reassign a client UID
without revoking its mapping. Every process under an authorised UID can act
as that principal. The socket authenticates the connecting process at connection
time. Do not pass connected descriptors to other processes.

The service serialises calls. One request uses one length-prefixed JSON array
with hexadecimal byte fields, up to 8 MiB including encoding. A timeout or
disconnect can leave a committed signature. Recover with the original message,
handle and attempt ID. Never automatically resubmit a signing operation.

Run `python -m unittest tests_local -v` on Linux. The disposable example in
[tests_local.py](../tests_local.py) starts a separate process with a public
test seed. It uses the same OS account for both processes. A restart reopens
the current database. These checks cannot demonstrate separate-account
secret protection, rollback resistance of the database, or failover fencing.
No private seed travels in the protocol. Production deployment remains open.
