---
eip: TBD
title: Signature Aggregation for Authenticators
description: Inline and STARK-aggregated post-quantum authenticators using witness-separated payloads and Transaction Context dependencies
author: Chris Hunter (@chunter-cb) <chris.hunter@coinbase.com>
discussions-to: TBD
status: Draft
type: Standards Track
category: Core
created: 2026-08-21
requires: 8130
---

## Abstract

> This proposal continues the work of [EIP-8288](https://github.com/ethereum/EIPs/pull/11772)
> (post-quantum signature aggregation — Vitalik Buterin, Thomas Coratger) and
> [EIP-8355](https://github.com/ethereum/EIPs/pull/12048) (FIPS 204 ML-DSA verification precompiles —
> Danno Ferrin), moving their designs into the [EIP-8130](./eip-8130.md) context: the aggregation
> machinery and the verification semantics are theirs; the contribution here is hanging both off the
> authenticator abstraction with witness-separated transaction payloads so inline and aggregated are
> two representations of one actor without mutating `tx_hash`.

Post-quantum canonical authenticators on EIP-8130 support two representations of the
same actor: **inline** (`0x00`), where the public key and signature are carried directly in the auth
blob and verified natively at fixed cost (verification semantics per EIP-8355's FIPS 204 precompiles),
and **aggregated** (`0x01`), where the transaction body carries only an immutable 53-byte reference
`SCHEME_AUTH ‖ 0x01 ‖ actorId`, raw signatures travel in a network wrapper (`pq_witness`) mirroring
[EIP-4844](./eip-4844.md), and the block carries a single `pq_block_witness` containing a recursive
STARK (proving machinery per EIP-8288) and/or inline fallback signatures. The `actorId` is identical in
both representations, `tx_hash` is invariant across STARK inclusion and inline fallback, and no
Keystore migration ever occurs. Authorization (`_actors`, scope, expiry, revocation, nonce) always
executes inline and in order. Third-party and composite-leaf dependencies ([ERC-1271](./eip-1271.md), `ThresholdAuthenticator`,
`DelegateAuthenticator`) are declared in a signed `account_changes` entry (`0x04`) and surfaced through
the Transaction Context precompile (`isDependencyProven`), giving every account and canonical
authenticator aggregated post-quantum support with zero Keystore or wallet-contract changes.

## Motivation

Post-quantum signatures are large (ML-DSA-65: 1,952-byte keys, 3,309-byte signatures; hash-based schemes
larger still) and expensive to verify in the EVM. Two responses exist in draft: verify natively via
precompiles (EIP-8355), or prove signatures once per block in a recursive STARK (EIP-8288). As the
EIP-8355 discussion concluded, these are complements — aggregation solves the recurring data load;
native verification provides standards compliance (HSM and KMS signers), prover-independence, and
availability before and beside any proof system, and "the penalty for staying outside the zk toolbox"
should be bounded gas, not exclusion.

EIP-8130's minimal Keystore is where the two combine without a seam:

- The Keystore stores only a 32-byte `actorId` per actor — raw multi-kilobyte public keys are never
  persisted, and setting EIP-8130's irreversible `FLAG_DEFAULT_EOA_REVOKED` retires legacy secp256k1
  transactions (`0x00`–`0x04`) and [EIP-7702](./eip-7702.md) tuples so existing EOAs can upgrade cleanly
  to post-quantum authenticators.
- Because the transaction names its authenticator in the first 20 bytes and its representation in byte
  21, a node knows statically before executing any EVM bytecode which `(scheme_auth, msg_hash, actorId)`
  facts must be proven.
- Because `tx_payload` carries only the fixed 53-byte `0x01` pointer and raw signatures live in an
  EIP-4844-style network wrapper and block witness, a builder switches freely between STARK aggregation
  and inline fallback (for FOCIL or prover downtime) without modifying `tx_payload`, changing `tx_hash`,
  or introducing witness-elision rules into `account_changes` or `transactionsRoot`.

## Specification

The key words "MUST", "MUST NOT", "SHOULD", "SHOULD NOT", and "MAY" in this document are to be interpreted
as described in RFC 2119 and RFC 8174.

### Constants

| Name | Value |
| --- | --- |
| `INLINE` / `AGGREGATED` | `0x00` / `0x01` (representation byte) |
| `DEP_ENTRY_TYPE` | `0x04` (`account_changes` dependency declaration entry) |
| `<SCHEME>_INLINE_COST` | TBD per scheme (benchmark-backed; see EIP-8355 gas discussion) |
| `<SCHEME>_AGG_COST` | TBD per scheme |
| `DEP_INTRINSIC_GAS` | TBD per `0x04` entry (header + table registration) |
| `IS_DEP_PROVEN_COST` | warm-`SLOAD`-equivalent |
| `MAX_DEPS_PER_TX` / `MAX_DEPS_PER_WRAPPER` | TBD |
| `MAX_EXTRA_BLOCK_FACTS` | TBD (caps unused facts from partially invalidated mempool chunks) |
| `AGGREGATION_VK_REGISTRY` | TBD (per-scheme 32-byte verification-key commitments) |

### Scheme Authenticators

Each supported post-quantum scheme is a canonical EIP-8130 authenticator: `ML_DSA_44_AUTH`,
`ML_DSA_65_AUTH`, `ML_DSA_87_AUTH` (verification per EIP-8355: pure FIPS 204, compressed public keys
expanded during verification, the 32-byte digest passed as the variable-length message, empty `ctx`;
domain separation is provided by EIP-8130's digests and `replaySafeHash`), and `LEANSPHINCS_AUTH`
(hash-based, per EIP-8288).

Auth blob layout (used identically in `sender_auth`, `payer_auth`, `0x03` config-change `auth`,
`ThresholdAuthenticator` leaf approvals, `DelegateAuthenticator` nested auth, and `validateSignature`):

```
auth =
  SCHEME_AUTH (20) ‖ 0x00 (1) ‖ pubkey ‖ signature          // INLINE (standalone, exact per-scheme length)
  SCHEME_AUTH (20) ‖ 0x01 (1) ‖ actorId (32)                // AGGREGATED (strictly 53 bytes)
```

In both representations, `actorId = keccak256(SCHEME_AUTH ‖ pubkey)`.

`SCHEME_AUTH.authenticate(bytes32 hash, bytes calldata data)`:

- **`data[0] == 0x00` (`INLINE`):** require exact per-scheme length for `pubkey ‖ signature`, verify
  natively per the scheme's specification, and return `keccak256(address(this) ‖ pubkey)` (or
  `bytes32(0)` on verification failure). Self-contained and valid on any chain or block without a
  witness wrapper or proof system.
- **`data[0] == 0x01` (`AGGREGATED`):** require `data.length == 33` (rejecting any trailing bytes to
  prevent `tx_hash` malleability), extract `actorId = bytes32(data[1:33])`, verify that the fact
  `(address(this), hash, actorId)` is proven — via the block's `PROVEN_FACTS` set on top-level native
  validation, or via `TX_CONTEXT.isDependencyProven(address(this), hash, actorId)` during EVM execution
  — and return `actorId` if proven, else `bytes32(0)`.
- Any other leading byte or length MUST revert / return `bytes32(0)`.

Because `SCHEME_AUTH` itself implements both `0x00` and `0x01` under the same authenticator address and
`actorId`, **`Keystore.sol` requires zero changes**. An account registers `(actorId, SCHEME_AUTH,
expiry, scope)` once and uses the same actor across standalone inline transactions, STARK-aggregated
transactions, FOCIL fallback blocks, `0x03` config changes, `DelegateAuthenticator`, and
`ThresholdAuthenticator`.

**Authorization is never aggregated.** The `_actors[actorId][account]` lookup, fail-closed `scope`
check (`ADMIN`, `OPERATOR`, `SPONSOR`, `POLICY`), `expiry`, revocation, `FLAG_DEFAULT_EOA_REVOKED`, and nonce
always execute inline at the transaction's exact position in the block. The block proof is an
order-independent set of cryptographic facts; an actor revoked earlier in the same block still fails at
its position even though its signature was proven.

### Dependency Declaration Entry (`0x04`) and Fact Extraction

Any `0x01` signature consumed *inside* EVM execution — including ERC-1271 (`Permit`, orders, SIWE),
`ThresholdAuthenticator` PQ leaf approvals, or `DelegateAuthenticator` nested PQ auth — MUST be
declared in the transaction's `account_changes` list via entry type `0x04` (whereas policy grants
authorized via `0x03` config-change entries are already top-level envelope fields and need no `0x04`
entry and carry zero signature bytes in `calls` calldata):

```
rlp([
  0x04,               // DEP_ENTRY_TYPE
  scheme_auth,        // 20-byte canonical PQ scheme authenticator address
  msg_hash,           // 32-byte digest signed by actorId
  actorId             // 32-byte actorId = keccak256(scheme_auth ‖ pubkey)
])
```

- Because `account_changes` is already inside `sender_sig_hash` and `payer_sig_hash`, declared
  dependencies are **immutable and non-malleable** with zero elision rules and no wrapper authenticator.
- **Heterogeneous senders supported:** any sender (secp256k1, P-256, WebAuthn, `ThresholdAuthenticator`,
  or PQ) MAY declare `0x04` entries for third-party PQ signatures (e.g., an EOA submitting a PQ user's
  `Permit`).
- **Composite authenticators supported without Keystore or authenticator changes:**
  - `ThresholdAuthenticator` with PQ leaves places `0x01 ‖ leafActorId` (33 bytes) in each
    `Approval.signature` and declares `[0x04, leaf_scheme, approvalDigest(hash, configHash), leafActorId]`
    for each PQ leaf.
  - `DelegateAuthenticator` with a nested PQ signer places `delegate ‖ scheme ‖ 0x01 ‖ nestedActorId`
    and declares `[0x04, scheme, hash, nestedActorId]`.
- At most `MAX_DEPS_PER_TX` entries of type `0x04` are permitted per transaction. Each entry MUST name
  a canonical PQ scheme authenticator and a non-zero `actorId`.

#### Stateless Required-Fact Extraction

From any `tx_payload`, a node extracts the complete list of required `(scheme_auth, msg_hash, actorId)`
facts **statelessly** before executing any EVM code:

1. `sender_auth`, if `repr == 0x01`: `(sender_scheme, sender_sig_hash, sender_actorId)`.
2. `payer_auth`, if `repr == 0x01`: `(payer_scheme, payer_sig_hash, payer_actorId)`.
3. Each `0x03` config-change entry whose `auth` has `repr == 0x01`: `(scheme, changesDigest(target, ...), admin_actorId)`, where `target = (account.length == 0) ? sender : address(account)` (the cryptographic fact MUST be present in `PROVEN_FACTS`; if `target`'s sequence or `ADMIN` authorization fails inline, that `0x03` entry skips per EIP-8130's try-apply rule).
4. Each `0x04` entry: `(scheme_auth, msg_hash, actorId)`.

#### Intrinsic Gas

- Each top-level `0x01` auth (`sender_auth`, `payer_auth`, or `0x03` config-change `auth`) is charged
  `<SCHEME>_AGG_COST` in `tx_payload` intrinsic gas (deterministic regardless of whether the builder
  satisfies it via STARK or inline fallback).
- Each `0x04` entry adds `DEP_INTRINSIC_GAS + <SCHEME>_AGG_COST` to sender-intrinsic gas (inside
  `gas_limit`, paid on revert; DoS-priced).
- Each `0x00` (`INLINE`) auth is charged `<SCHEME>_INLINE_COST` as usual.

#### Transaction Context Execution Surface

The Transaction Context precompile at `TX_CONTEXT_ADDRESS` gains three read-only functions:

```solidity
function isDependencyProven(address authenticator, bytes32 hash, bytes32 actorId) external view returns (bool);
function dependencyCount() external view returns (uint256);
function dependencyAt(uint256 i) external view returns (address authenticator, bytes32 hash, bytes32 actorId);
```

- `isDependencyProven` costs `IS_DEP_PROVEN_COST` (warm-`SLOAD`-equivalent) and returns `true` **iff**
  `(authenticator, hash, actorId)` was declared in **this transaction's own `0x04` entries** (and
  verified against `PROVEN_FACTS` prior to execution).
- **Per-transaction scoping (anti-freeloading):** a transaction's EVM execution MUST NOT observe facts
  from another transaction in the same block unless it declared and paid for them via its own `0x04`
  entries.
- **Zero-change ERC-1271:** a token calling `account.isValidSignature(hash, sig)` carries only a
  compact 54-byte signature (`sigType(1) ‖ SCHEME_AUTH(20) ‖ 0x01(1) ‖ actorId(32)`). `Keystore.validateSignature`
  computes `digest = replaySafeHash(account, chainId, hash)` and calls `SCHEME_AUTH.authenticate(digest,
  0x01 ‖ actorId)`, which queries `TX_CONTEXT.isDependencyProven(address(this), digest, actorId)`, after
  which Keystore enforces live `_actors[actorId][account]`, `expiry`, and `Scopes.isOperator(scope)`.
  Authorization for a dependency's signer is checked at *use*, never at declaration.

### Transaction Encoding, `tx_hash`, and Network Wrapper

Mirroring [EIP-4844](./eip-4844.md), an aggregatable transaction has an **immutable canonical block
encoding** and a **network wrapper encoding** for `eth_sendRawTransaction` and mempool gossip:

1. **Canonical block encoding (stored in `block.transactions`):**
   ```
   AA_TX_TYPE ‖ rlp(tx_payload)
   ```
   `tx_payload` never contains raw signatures for `0x01` references.
2. **Transaction hash (`tx_hash`):**
   ```
   tx_hash = keccak256(AA_TX_TYPE ‖ rlp(tx_payload))
   ```
   `tx_hash` is computed directly from `block.transactions[i]`, never includes `pq_witness`, and is
   **identical** across wallet submission, mempool propagation, FOCIL inclusion lists, STARK-aggregated
   blocks, and inline-fallback blocks. Because FIPS 204 signing is hedged/randomized by default, keeping
   raw signatures outside `tx_payload` also makes `tx_hash` deterministic and immune to signature
   malleability.
3. **Network encoding (`eth_sendRawTransaction` and `PooledTransaction`):**
   - A transaction with **zero** `0x01` references (pure `0x00` standalone inline, or non-PQ) uses the
     unwrapped canonical encoding `AA_TX_TYPE ‖ rlp(tx_payload)`. It is self-contained and never
     aggregated.
   - A transaction with **one or more** `0x01` references travels wrapped as:
     ```
     AA_TX_TYPE ‖ rlp([ tx_payload, pq_witness ])
     ```
     where `pq_witness` is a list of raw signature tuples covering every required fact extracted from
     `tx_payload`:
     ```
     pq_witness = [ [scheme_auth, msg_hash, pubkey, signature], ... ]
     ```
   - At RPC / mempool admission, the node extracts all required facts from `tx_payload`, checks that
     every fact is matched by a valid tuple in `pq_witness` (`keccak256(scheme_auth ‖ pubkey) == actorId`
     and native scheme verification passes), and then performs normal inline Keystore validation
     (`_actors`, scope, expiry, nonce, payer balance).

### Mempool Chunk Aggregation and Propagation

(Per EIP-8288, adopted.) Aggregatable transactions enter the mempool as `[tx_payload, pq_witness]`.
Mempool aggregators MAY batch pending transactions and fold their raw signatures into a single
recursive STARK chunk covering the union of their `(scheme_auth, msg_hash, actorId)` facts (bounded by
`MAX_DEPS_PER_WRAPPER`), gossiping `[[tx_payload_1..k], chunk_stark]` (or `[tx_hash_1..k, chunk_stark]`)
after verifying the proof.

Because a STARK proves only **stateless cryptographic facts** `(scheme_auth, msg_hash, actorId)` — not
nonces, balances, or Keystore state — if one transaction in a chunk is later invalidated (e.g., by a
nonce conflict or actor revocation), the chunk proof remains valid for all other transactions in the
chunk.

### Block Encoding and Block Validity

`block.transactions` contains every `tx_payload` **verbatim**, leaving `transactionsRoot` and every
`tx_hash` untouched. Alongside `block.transactions`, any block containing at least one `0x01` reference
carries a single `pq_block_witness`:

```
pq_block_witness = [
  block_stark_proof,      // optional recursive STARK (EIP-8288)
  inline_fallback_sigs    // optional list of [scheme_auth, msg_hash, pubkey, signature]
]
```

Where `block_stark_proof` (if non-empty) carries:

- one recursive STARK whose public inputs commit to a **deduplicated, canonically ordered** set of
  `(scheme_auth, msg_hash, actorId)` facts via `block_deps_hash`;
- a `depth_counter` public input bounding recursion (decremented at each recursive step, base cases
  valid at `0`, aggregators set `max(children) + 1`);
- per-scheme verification keys referenced as 32-byte commitments in `AGGREGATION_VK_REGISTRY`, with
  verifier data supplied as witness.

Block validation constructs the unified set `PROVEN_FACTS`:

1. Verify `block_stark_proof` (if present) and add all facts committed in `block_deps_hash` to
   `PROVEN_FACTS`.
2. For each `[scheme_auth, msg_hash, pubkey, signature]` in `inline_fallback_sigs`, verify the native
   scheme signature over `msg_hash` and add `(scheme_auth, msg_hash, keccak256(scheme_auth ‖ pubkey))`
   to `PROVEN_FACTS`.
3. Extract all required facts across every transaction in `block.transactions` and require every
   required fact to be present in `PROVEN_FACTS`.
4. **Bloat bounds:**
   - Every tuple in `inline_fallback_sigs` MUST be referenced by at least one transaction in the block
     and MUST NOT duplicate a fact already in `block_stark_proof`.
   - The number of unreferenced facts in `block_stark_proof` (left over from partially invalidated
     mempool chunks) MUST NOT exceed `MAX_EXTRA_BLOCK_FACTS`.
5. **Inline fallback gas accounting:** Each tuple in `inline_fallback_sigs` consumes
   `(<SCHEME>_INLINE_COST - <SCHEME>_AGG_COST)` as **uncharged block gas** counted strictly against the
   block gas limit. The transaction sender still pays only `<SCHEME>_AGG_COST`. This gives builders a
   direct economic incentive to aggregate while strictly bounding worst-case block verification latency.
6. Blocks with zero `0x01` references MUST omit `pq_block_witness` (empty).

### FOCIL

An inclusion-list entry for an aggregatable transaction carries `[tx_payload, pq_witness]` with raw
signatures (or a standalone 1-tx proof) — never a multi-tx chunk that cannot be split — and counts
toward IL size.

A builder facing an IL-forced aggregatable transaction MUST include `tx_payload` **verbatim** (matching
its `tx_hash`) and MAY satisfy its facts in **either** `block_stark_proof` **or** `inline_fallback_sigs`
(absorbing the uncharged block-gas delta). Because the raw signature travels in the IL entry, **an IL
entry is always satisfiable regardless of prover availability** — censorship resistance never depends
on the proof system being live, and fallback never alters `tx_hash`.

### Sequencing

This design supports clean phased rollout with zero user or Keystore migration:

1. **Inline authenticators first:** ship `ML_DSA_*_AUTH` / `LEANSPHINCS_AUTH` supporting `0x00`
   (EIP-8355 native verification) — or ship the `0x01` network wrapper and `pq_block_witness` with
   `inline_fallback_sigs` active first so wallets already emit `0x01` + `pq_witness` from day one.
2. **STARK aggregation activation:** enable `block_stark_proof` in `pq_block_witness`. Builders move
   facts from `inline_fallback_sigs` into `block_stark_proof` with zero wallet changes, zero `tx_hash`
   changes, and identical `actorId`s in Keystore.

## Rationale

**One actor, two representations.** Deriving `actorId = keccak256(SCHEME_AUTH ‖ pubkey)` identically in
`0x00` and `0x01` — inside the same canonical `SCHEME_AUTH` contract — means an account registers a PQ
key once and never migrates between standalone inline verification and block-level STARK aggregation.

**EIP-4844-style `tx_payload` + `pq_witness` / `pq_block_witness` over mutating tx bytes or SegWit
elision.** Mutating `sender_auth` or `account_changes` at block inclusion breaks `tx_hash` for wallets,
RPC receipt polling, and FOCIL matching. Defining a SegWit-style stripped `tx_hash` breaks Ethereum's
`tx_hash == keccak256(block.transactions[i])` invariant across explorers, light clients, and
`transactionsRoot` proofs, and requires recursive stripping rules wherever a PQ signature can appear.
Keeping `tx_payload` strictly witness-free (`0x01 ‖ actorId`) and placing `block_stark_proof` and
`inline_fallback_sigs` in `pq_block_witness` preserves `tx_hash == keccak256(block.transactions[i])`,
makes `tx_hash` deterministic under hedged FIPS 204 signing, allows future history pruning of bulky
fallback signatures without touching `transactionsRoot`, and avoids any elision rules in `sig_hash`.

**`0x04` `DeclareDependency` over a wrapper authenticator (`AGG_WRAP`).** A separate wrapper
authenticator has a different address than `SCHEME_AUTH`, conflicting with Keystore's
`config.authenticator == authenticator` check and forcing migration or duplicate actor registration;
it also only worked when the *sender* used a PQ authenticator. Putting third-party and composite-leaf
claims in a signed `0x04` `account_changes` entry keeps them non-malleable (already inside
`sender_sig_hash` and `payer_sig_hash`), supports heterogeneous senders (e.g., a K1 sender submitting a
PQ `Permit`), and gives `ThresholdAuthenticator` and `DelegateAuthenticator` aggregated PQ leaves with
zero Keystore or authenticator redesign.

**Authorization inline.** A block proof is order-independent; authorization is order-dependent
(revocation, expiry, scope, nonces must bind to block position). Splitting strictly at the cryptographic
check keeps the proof circuit signature-only and preserves exact revocation semantics.

**Explicit `authenticator` binding and per-tx scoping in `isDependencyProven`.** Keying `TX_CONTEXT`
by `(authenticator, hash, actorId)` prevents cross-authenticator collisions even if future authenticators
do not hash their own address into `actorId`. Restricting `isDependencyProven` to facts declared in the
current transaction's own `0x04` entries prevents transactions from freeloading on gas paid by other
transactions in the same block.

**Precompile semantics from EIP-8355; proving machinery from EIP-8288.** Compressed FIPS 204 keys keep
calldata and witness size small (Keystore stores only 32-byte `actorId`s regardless, never raw keys),
empty `ctx` relies on EIP-8130 domain separation, and EIP-8288's recursive mempool chunks,
`block_deps_hash`, `depth_counter`, and `AGGREGATION_VK_REGISTRY` commitments are adopted directly.

## Backwards Compatibility

No changes to `Keystore.sol`, canonical non-PQ authenticators, `ThresholdAuthenticator`,
`DelegateAuthenticator`, or existing transaction types. Transactions not using `0x01` references are
unaffected and carry no `pq_witness`; blocks without `0x01` references carry no `pq_block_witness`.
Standalone `0x00` (`INLINE`) transactions remain permanently valid on every chain and in every block.

## Security Considerations

**Proof soundness is consensus-critical** for blocks carrying `block_stark_proof`; `AGGREGATION_VK_REGISTRY`
entries are 32-byte commitments and verifier data is witness-checked.

**`tx_hash` non-malleability.** `0x01` auth blobs MUST have exact length 53 bytes (`SCHEME_AUTH(20) ‖
0x01(1) ‖ actorId(32)`), rejecting any trailing padding so no third party can craft a second `tx_hash`
for the same transaction.

**Cross-tx freeloading and dependency DoS.** `isDependencyProven` MUST return `true` only for facts
declared in the executing transaction's own `0x04` entries, which are bounded by `MAX_DEPS_PER_TX` and
charged `DEP_INTRINSIC_GAS + <SCHEME>_AGG_COST` upfront. Unreferenced STARK facts from partially
invalidated mempool chunks are capped by `MAX_EXTRA_BLOCK_FACTS`, and dead entries in
`inline_fallback_sigs` are forbidden.

**Block verification DoS under inline fallback.** Uncharged fallback gas `(<SCHEME>_INLINE_COST -
<SCHEME>_AGG_COST)` MUST count against the block gas limit so a block full of `inline_fallback_sigs`
cannot exceed worst-case native verification time.

**Replay and authorization at use.** `msg_hash` values SHOULD use EIP-8130 domain separation
(`replaySafeHash` for ERC-1271, `approvalDigest` for `ThresholdAuthenticator`, `changesDigest` for
`0x03`). Declaring a `0x04` dependency conveys no authority by itself; consumers resolve the signer
against live `_actors[actorId][account]`, `scope`, and `expiry` at execution.

**Revocation exactness and prover independence.** Because authorization executes inline, a block proof
cannot resurrect revoked or expired actors. Because FOCIL entries carry raw signatures and builders can
satisfy them via `inline_fallback_sigs` without mutating `tx_payload`, censorship resistance never
depends on prover liveness.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
