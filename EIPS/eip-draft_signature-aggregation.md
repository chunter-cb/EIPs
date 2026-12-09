---
eip: TBD
title: Signature Aggregation for Authenticators
description: Inline and aggregated post-quantum authenticators with witness-separated payloads and pluggable dependency proofs
author: Chris Hunter (@chunter-cb) <chris.hunter@coinbase.com>
discussions-to: TBD
status: Draft
type: Standards Track
category: Core
created: 2026-08-21
requires: 2718, 4844, 7702, 8130, 8288, 8355
---

## Abstract

Post-quantum canonical authenticators on [EIP-8130](./eip-8130.md) support two representations of the same actor: **inline** (`0x00`), where the public key and signature are carried directly in the auth blob and verified natively at fixed cost (verification semantics per [EIP-8355](./eip-8355.md)), and **aggregated** (`0x01`), where the transaction body carries only an immutable 53-byte reference `SCHEME_AUTH ‖ 0x01 ‖ key_ref`, raw signatures travel in a network wrapper (`pq_witness`) mirroring [EIP-4844](./eip-4844.md), and the block carries a header-committed `pq_block_witness` containing a dependency proof and/or inline fallback signatures. The dependency proof comes from a pluggable proof system: a recursive STARK (proving machinery per [EIP-8288](./eip-8288.md)), or a quorum certificate of post-quantum signatures from a registered attester set such as a validator network. The `actorId` is identical in both representations, both `tx_hash` and the canonical block encoding are invariant across proof systems and inline fallback, and no Keystore migration ever occurs. Authorization (`_actors`, scope, expiry, revocation, nonce) always executes inline and in order. Top-level `0x01` references—including post-quantum leaves inside canonical `ThresholdAuthenticator` and `DelegateAuthenticator` blobs—are extracted directly from `sender_auth`, `payer_auth`, and `0x03` config-change `auth` with no `sig_hash` circularity, while execution-time signatures ([ERC-1271](./eip-1271.md), in-EVM composite leaves) and arbitrary EIP-8288 dependencies such as STARK proofs are declared in a signed `account_changes` entry (`0x04`) and surfaced through the Transaction Context precompile (`isDependencyProven`). Every signature and declared dependency is an EIP-8288 `(scheme, data_hash, verification_key_hash)` triple, so one block proof covers both, and every account and canonical authenticator gets aggregated post-quantum support with zero Keystore or wallet-contract changes.

## Motivation

> This proposal continues the work of EIP-8288 (in-mempool post-quantum signature and STARK aggregation — Vitalik Buterin, Thomas Coratger) and EIP-8355 (FIPS 204 ML-DSA verification precompiles — Danno Ferrin), moving their designs into the EIP-8130 context: the aggregation machinery and the verification semantics are theirs; the contribution here is hanging both off the authenticator abstraction with witness-separated transaction payloads so inline and aggregated are two representations of one actor without mutating `tx_hash`.

Post-quantum signatures are large (ML-DSA-65: 1,952-byte keys, 3,309-byte signatures; stateless hash-based schemes such as `leanSPHINCS`: 7,740-byte signatures) and expensive to verify in the EVM. Two responses exist in draft: verify natively via precompiles (EIP-8355), or prove signatures once per block in a recursive STARK (EIP-8288). A third option needs no prover: a validator network verifies the signatures natively and certifies the result with a quorum of its own post-quantum signatures, trading the STARK's trustlessness for an honest-quorum assumption. As the EIP-8355 discussion concluded, these are complements — aggregation solves the recurring data load; native verification provides hardware/KMS compatibility, prover-independence, and availability before and beside any proof system, and "the penalty for staying outside the zk toolbox" should be bounded gas, not exclusion.

EIP-8130's minimal Keystore is where the two combine without a seam:

- The Keystore stores only a 32-byte `actorId` per actor — raw multi-kilobyte public keys are never persisted, and setting EIP-8130's irreversible `FLAG_DEFAULT_EOA_REVOKED` retires legacy secp256k1 transactions ([EIP-2718](./eip-2718.md) types `0x01`–`0x04` and legacy) and [EIP-7702](./eip-7702.md) tuples so existing EOAs can upgrade cleanly to post-quantum authenticators.
- Because every named authorization names its authenticator in the first 20 bytes (and EIP-8130 bounds canonical `DelegateAuthenticator` / `ThresholdAuthenticator` composition to depth `<= 2`), a node knows statically before executing any EVM bytecode which dependencies must be proven.
- Because `tx_payload` carries only fixed-length `0x01` pointers and raw signatures live in an EIP-4844-style network wrapper and header-committed block witness, a builder switches freely between any enabled proof system and inline fallback (for FOCIL, or when no prover or attester quorum is available) without modifying `tx_payload`, changing `tx_hash`, or introducing witness-elision rules into `account_changes` or `transactionsRoot`.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Constants

| Name | Value |
| --- | --- |
| `INLINE` / `AGGREGATED` | `0x00` / `0x01` (representation byte) |
| `AGGREGATED_SIGNATURE_TYPEHASH` | `keccak256("AggregatedSignature(bytes32 hash)")` |
| `DEP_ENTRY_TYPE` | `0x04` (`account_changes` dependency declaration entry) |
| `MSG_REF_SENDER_SIG_HASH` / `MSG_REF_PAYER_SIG_HASH` | `0x01` / `0x02` (1-byte `data_ref` sentinels in `0x04`) |
| `<SCHEME>_INLINE_COST` | TBD per signature scheme (benchmark-backed; see EIP-8355 and EIP-8288) |
| `<SCHEME>_AGG_COST` | TBD per registered `scheme` (`LEANSPHINCS_VERIFICATION_GAS` and `LEANSTARK_VERIFICATION_GAS` from EIP-8288 where defined) |
| `DEP_INTRINSIC_GAS` | TBD per `0x04` entry (header + table registration) |
| `IS_DEP_PROVEN_COST` | warm-`SLOAD`-equivalent |
| `MAX_DEPS_PER_TX` / `MAX_DEPS_PER_WRAPPER` | TBD |
| `MAX_PQ_BLOCK_WITNESS_BYTES` | TBD (caps serialized `pq_block_witness` byte size) |
| `MAX_FALLBACK_VERIFICATION_GAS` | TBD (per-block budget for inline fallback verification; see [Block Validity](#block-encoding-header-commitments-and-block-validity)) |
| `MAX_EXTRA_BLOCK_DEPENDENCIES` | TBD (caps `block_proof_extras`, the unused dependencies a reused chunk proof may carry) |
| `WEAK_SUBJECTIVITY_BLOCKS` | TBD (at least the chain's weak-subjectivity period: the oldest checkpoint a syncing node may start from, and the minimum depth behind the finalized head before authorization and `pq_block_witness` may be pruned; see [History Pruning](#history-pruning)) |
| `AGGREGATION_VK_REGISTRY` | TBD (see [Dependencies](#dependencies)) |
| `STARK_PROOF_SYSTEM` / `ATTESTATION_PROOF_SYSTEM` | `0x01` / `0x02` (`proof_system` ids; see [Dependency Proof Systems](#dependency-proof-systems)) |
| `ATTESTATION_TYPEHASH` | `keccak256("DependencyAttestation(uint256 chainId,uint64 setId,bytes32 depsHash)")` |
| `ATTESTER_SETS` | Chain-defined (attester set per `set_id`; see [Dependency Proof Systems](#dependency-proof-systems)) |
| `MAX_ATTESTERS` | TBD (caps members per attester set) |

### Dependencies

A **dependency** is an EIP-8288 triple `(scheme, data_hash, verification_key_hash)`: a statement that a valid witness exists for `data_hash` under the key or verification key that `verification_key_hash` commits to. It is proven by the block's dependency proof or by inline fallback, and it carries no authority; registration, scope, and expiry are always resolved by the Keystore.

`AGGREGATION_VK_REGISTRY` assigns each supported `scheme` id a circuit verification-key commitment, a `<SCHEME>_AGG_COST`, and a class:

- **Signature** schemes are bound one-to-one to a canonical `SCHEME_AUTH`, written `schemeOf(SCHEME_AUTH)`. `LEANSPHINCS_AUTH` is bound to EIP-8288's `LEANSPHINCS_SCHEME`; each other `SCHEME_AUTH` gets its own id. Signature dependencies may be satisfied by inline fallback.
- **Proof** schemes, such as EIP-8288's `LEANSTARK_SCHEME` once EIP-8288 defines `get_deps_hash` for it, can be declared only through `0x04` and satisfied only by `block_dependency_proof`.

A signature-scheme key is referenced in 32 bytes by `key_ref`:

```
keyRef(pubkey)     = pubkey                              if PK_LEN == 32
                   = keccak256(SCHEME_AUTH ‖ pubkey)     otherwise
actorIdOf(key_ref) = keccak256(SCHEME_AUTH ‖ key_ref)    if PK_LEN == 32
                   = key_ref                             otherwise
```

so `actorIdOf(keyRef(pubkey)) = keccak256(SCHEME_AUTH ‖ pubkey)` for every scheme. An aggregated signature by that key over a 32-byte `hash` is the dependency

```
sigDep(SCHEME_AUTH, hash, key_ref) = (schemeOf(SCHEME_AUTH), aggregatedDigest(hash), key_ref)
```

For `LEANSPHINCS_AUTH` this is EIP-8288's leanSPHINCS dependency unchanged, with the 32-byte key as its own `verification_key_hash`. For longer keys, EIP-8288's generic `verify(msg, hash(pub), (pub, sig))` transformation is instantiated with `hash(pub) = keccak256(SCHEME_AUTH ‖ pub)`, so the `verification_key_hash` is the `actorId` and the circuit checks the witnessed key against it. Every signature-scheme dependency has a `data_hash` of the form `aggregatedDigest(·)`; no dependency proves a signature over a raw message.

A **dependency witness** is `[scheme, data_hash, verification_key_hash, witness]`:

- For a signature scheme, `witness = rlp([pubkey, signature])`. It is valid iff `keyRef(pubkey) == verification_key_hash` and `signature` verifies natively over `data_hash`.
- For a proof scheme, `witness` is the scheme-defined proof, checked with the scheme's verifier.

Lists of dependencies are deduplicated and sorted lexicographically by EIP-8288's 96-byte layout, `int_to_bytes32(scheme) ‖ data_hash ‖ verification_key_hash`.

### Scheme Authenticators

Each supported post-quantum scheme is a canonical EIP-8130 authenticator covering both lattice-based and stateless hash-based hardness assumptions:

| Authenticator | Family & Specification | `PK_LEN` | `SIG_LEN` | Notes |
| --- | --- | --- | --- | --- |
| `ML_DSA_44_AUTH` | Lattice (FIPS 204 ML-DSA-44, per EIP-8355) | `1,312` | `2,420` | Compressed `pk = (rho, t1)`, 32-byte `hash` as message, empty `ctx` |
| `ML_DSA_65_AUTH` | Lattice (FIPS 204 ML-DSA-65, per EIP-8355) | `1,952` | `3,309` | NIST security level III |
| `ML_DSA_87_AUTH` | Lattice (FIPS 204 ML-DSA-87, per EIP-8355) | `2,592` | `4,627` | NIST security level V |
| `LEANSPHINCS_AUTH` | Hash-based (`leanSPHINCS`, per EIP-8288) | `32` | `7,740` | Stateless SPHINCS+ over Keccak-256; `pk = root (16) ‖ public parameter (16)`, the EIP-8288 layout |

Additional post-quantum schemes — such as [EIP-8052](./eip-8052.md) Falcon-512 (`PK_LEN = 896`, `SIG_LEN = 666`, for compact inline calldata) or NIST FIPS 205 `SLH-DSA-SHAKE-128s` (`PK_LEN = 32`, `SIG_LEN = 7,856`, for `2^64`-signature FIPS/HSM parity) — plug into the identical `SCHEME_AUTH` layout without altering `tx_payload`, `0x04`, or `pq_block_witness`.

Auth blob layout (used identically in `sender_auth`, `payer_auth`, `0x03` config-change `auth`, `ThresholdAuthenticator` leaf approvals, `DelegateAuthenticator` nested auth, and `validateSignature`):

```
auth =
  SCHEME_AUTH (20) ‖ 0x00 (1) ‖ pubkey (PK_LEN) ‖ signature (SIG_LEN)   // INLINE
  SCHEME_AUTH (20) ‖ 0x01 (1) ‖ key_ref (32)                            // AGGREGATED (strictly 53 bytes)
```

In both representations, the actor is `actorId = keccak256(SCHEME_AUTH ‖ pubkey)`; the aggregated reference carries `key_ref = keyRef(pubkey)`, from which `actorIdOf(key_ref)` recovers it.

The two representations sign different messages over the same 32-byte `hash`:

```
inline message     = hash
aggregated message = aggregatedDigest(hash) = keccak256(AGGREGATED_SIGNATURE_TYPEHASH ‖ hash)
```

A signer therefore commits to its representation. An aggregated signature taken from `pq_witness` does not verify as an inline signature, and an inline signature does not satisfy an aggregated reference, so no third party can convert one representation into the other.

`SCHEME_AUTH.authenticate(bytes32 hash, bytes calldata data)`:

- **`data[0] == 0x00` (`INLINE`):** require `data.length == 1 + PK_LEN + SIG_LEN`, verify natively per the scheme's specification over the 32-byte `hash` (domain separation is provided by EIP-8130's typed digests, `replaySafeHash`, and AA transaction signature hashes), and return `keccak256(address(this) ‖ pubkey)` (or `bytes32(0)` on verification failure). Self-contained and valid on any chain or block without a witness wrapper or proof system.
- **`data[0] == 0x01` (`AGGREGATED`):** require `data.length == 33` and `key_ref = bytes32(data[1:33]) != bytes32(0)` (rejecting trailing bytes to prevent encoding malleability), and return `actorIdOf(key_ref)` if `sigDep(address(this), hash, key_ref)` is in the executing transaction's `TX_DEPS(tx)`, else `bytes32(0)`. Clients MAY resolve this natively or through `TX_CONTEXT.isDependencyProven`; either way the lookup is scoped to `TX_DEPS(tx)`. A dependency proven for another transaction in the same block MUST NOT satisfy it, so a transaction's execution never depends on which other transactions share its block.
- Any other leading byte or length MUST revert / return `bytes32(0)`.

Because `SCHEME_AUTH` implements both `0x00` and `0x01` under the same authenticator address and `actorId`, **`Keystore.sol`, `ThresholdAuthenticator.sol`, and `DelegateAuthenticator.sol` require zero changes**. An account registers `(actorId, SCHEME_AUTH, expiry, scope)` once and uses the same actor across standalone inline transactions, proof-aggregated transactions, FOCIL fallback blocks, `0x03` config changes, `DelegateAuthenticator`, and `ThresholdAuthenticator`.

**Authorization is never aggregated.** The `_actors[actorId][account]` lookup, fail-closed `scope` check (`CONFIG`, `OPERATOR`, `PAYER`), `expiry`, revocation, `FLAG_DEFAULT_EOA_REVOKED`, and nonce always execute inline at the transaction's exact position in the block. The block proof is an order-independent set of proven dependencies; an actor revoked earlier in the same block still fails at its position even though its signature was proven.

### Top-Level Composite Extraction, Dependency Entry (`0x04`), and Dependency Extraction

#### Top-Level Envelope Extraction (`extract_auth_dependencies`)

In the AA Transaction Type proposal (`AA_TX_TYPE`), `account_changes` is hashed inside `sender_sig_hash` and `payer_sig_hash` while `sender_auth` and `payer_auth` sit outside both digests. Every account that can carry a dependency is named in the transaction bytes: an `authenticator (20) ‖ data` authorization always authenticates a 20-byte `sender` or `payer`. An identity recovered from a raw secp256k1 signature, where the transaction type allows one, contributes no dependencies. Top-level canonical authorizations — including `ThresholdAuthenticator` and `DelegateAuthenticator` with `0x01` leaves — are therefore extracted **directly from `sender_auth`, `payer_auth`, and `0x03` config-change `auth`**, requiring **zero `0x04` entries** and avoiding any `sig_hash` circularity.

Given a named authorization `auth = authenticator (20) ‖ data` over a known 32-byte `outer_hash`, `extract_auth_dependencies(authenticator, data, outer_hash)` is defined statically (bounded by EIP-8130's depth-2 composition rules):

1. **Canonical PQ `SCHEME_AUTH`:**
   - If `data.length >= 1` and `data[0] == 0x01`: require `data.length == 33` and `key_ref = bytes32(data[1:33]) != bytes32(0)`; emit `sigDep(authenticator, outer_hash, key_ref)`. (Malformed `0x01` lengths or a zero `key_ref` statically invalidate the transaction.)
2. **`DELEGATE_AUTHENTICATOR`:**
   - Parse `data = delegate (20) ‖ mask (1) ‖ nested_auth (20) ‖ nested_data` (requiring `data.length >= 41`, `mask != 0`, and `nested_auth != DELEGATE_AUTHENTICATOR` when any `0x01` leaf is present) and recurse once into `extract_auth_dependencies(nested_auth, nested_data, outer_hash)`.
3. **`THRESHOLD_AUTHENTICATOR`:**
   - Decode `(config, approvals) = abi.decode(data, (Config, Approval[]))`. If any `Approval(ownerIndex, sig)` targets an owner (`ownerIndex < config.owners.length`) whose `owner.authenticator` is a canonical PQ `SCHEME_AUTH` with `sig.length >= 1 && sig[0] == 0x01`:
     - **Canonical ABI requirement (anti-malleability):** `data` MUST equal `abi.encode(config, approvals)` byte-for-byte (rejecting non-minimal offsets or trailing padding so no third party can re-encode the authorization), `1 <= approvals.length <= 8` in strictly ascending `ownerIndex` order, and for each such `0x01` approval `sig.length == 33`, `key_ref = bytes32(sig[1:33]) != bytes32(0)`, and `actorIdOf(key_ref) == owner.actorId` under `owner.authenticator`. Violation of any static check invalidates the transaction.
     - Compute `configHash = computeConfigHash(config)` and emit `sigDep(owner.authenticator, approvalDigest(outer_hash, configHash), key_ref)` for each `0x01` PQ leaf approval.

#### Dependency Declaration Entry (`0x04`)

Any dependency consumed *inside* EVM execution MUST be declared in `account_changes` via entry type `0x04`. This covers `0x01` signatures checked during execution — ERC-1271 (`Permit`, orders, SIWE), execution-time `ThresholdAuthenticator` or `DelegateAuthenticator` PQ leaves, `KEYSTORE.applySignedAccountChanges` called inside `calls` — `0x01` signatures checked by a *custom* (non-canonical) validation-time contract authenticator on Full-AA chains, and proof-scheme dependencies such as a privacy protocol's STARK:

```
rlp([
  0x04,               // DEP_ENTRY_TYPE
  scheme,             // 1-byte AGGREGATION_VK_REGISTRY scheme id
  data_ref,           // 32-byte digest OR 1-byte sentinel (0x01 = sender_sig_hash, 0x02 = payer_sig_hash)
  verification_key_hash  // 32 bytes: key_ref for a signature scheme, vk hash for a proof scheme
])
```

- **`data_ref` resolution:**
  - `len(data_ref) == 32`: resolves to `bytes32(data_ref)` (used for ERC-1271 `replaySafeHash`, execution-time `approvalDigest(replaySafeHash, configHash)`, a proof's public-inputs hash, and other off-chain digests).
  - `data_ref == 0x01` (`MSG_REF_SENDER_SIG_HASH`): resolves to `sender_sig_hash`.
  - `data_ref == 0x02` (`MSG_REF_PAYER_SIG_HASH`, valid only when `payer` is non-empty): resolves to `payer_sig_hash`.
  - Any other `data_ref` byte string invalidates the transaction. The 1-byte sentinels let custom validation-time contract authenticators on Full-AA chains bind `0x01` PQ signatures to `sender_sig_hash` or `payer_sig_hash` without hashing those digests into `account_changes`.
- **Declared dependency:** for a signature scheme bound to `SCHEME_AUTH`, the entry declares `sigDep(SCHEME_AUTH, resolved, verification_key_hash)`, so its `data_hash` is `aggregatedDigest(resolved)`. For a proof scheme it declares `(scheme, resolved, verification_key_hash)`.
- Policy grants for external callers are installed by a call from the account and executed by the caller with zero signature bytes in `calls` calldata, so they need no `0x04` entry.
- Because `account_changes` is inside `sender_sig_hash` and `payer_sig_hash`, declared dependencies are **immutable and non-malleable** with zero elision rules, and **heterogeneous senders** (e.g., a secp256k1 EOA submitting a PQ user's `Permit`) are supported natively.
- At most `MAX_DEPS_PER_TX` entries of type `0x04` are permitted per transaction. Each entry MUST name a registered `scheme` and a non-zero `verification_key_hash`.

#### Stateless Dependency Extraction

From any `tx_payload`, a node extracts the transaction's ordered dependency list `tx_deps_raw` **statelessly** before executing any EVM code or recovering any signature:

1. **`sender_auth`:** with `sender_auth = authenticator (20) ‖ data`, append `extract_auth_dependencies(authenticator, data, sender_sig_hash)`.
2. **`payer_auth` (when `payer` is a 20-byte address):** with `payer_auth = authenticator (20) ‖ data`, append `extract_auth_dependencies(authenticator, data, payer_sig_hash)`.
3. **Each `0x03` config-change entry:** let `chain_id_for_digest = (channel == 0) ? block.chainid : 0` (EIP-8130: `0 = Local` binds `block.chainid`, `1 = Multichain` binds `0`), compute `digest = changesDigestForChain(sender, chain_id_for_digest, sequence, updates)`, and append `extract_auth_dependencies(auth_authenticator, auth_data, digest)`. This MUST be the same digest EIP-8130's try-apply computes, otherwise an aggregated `0x03` would be proven over one digest and authenticated over another, and silently skipped. Because a `Multichain` digest is chain-independent, its witness entry and dependency are reusable on every chain that replays the batch.
   - Static encoding validity of `0x01` references in `0x03.auth` and the proof of their extracted dependencies are **transaction-validity requirements** (never skipped). If both succeed, dynamic state checks (`sequence == current`, counter non-saturation, live `CONFIG` scope/expiry on `sender`) still follow EIP-8130's **try-apply** skip rule.
4. **Each `0x04` entry:** append its declared dependency.

Let `required_dependencies(tx) = deduplicate_and_sort(tx_deps_raw)` be the canonically sorted, deduplicated list of dependencies required by `tx`, and let `TX_DEPS(tx)` be `tx_deps_raw` deduplicated in first-seen extraction order.

#### Intrinsic Gas

Each `0x01` signature (including each `0x01` PQ leaf extracted from `ThresholdAuthenticator` or `DelegateAuthenticator`) is charged `<SCHEME>_AGG_COST`, and each `0x00` (`INLINE`) auth or composite leaf `<SCHEME>_INLINE_COST`, to the party that chose it, following the AA Transaction Type's split between sender-intrinsic gas and `payer_auth_cost`:

- Signatures from `sender_auth` and `0x03` config-change `auth` are charged to sender-intrinsic gas (inside `gas_limit`).
- Signatures from `payer_auth` are charged to `payer_auth_cost` (outside `gas_limit`, bounded by `MAX_AUTHENTICATION_GAS`). The payer chooses `payer_auth` after the sender has signed `gas_limit`, so no part of the payer's authentication may draw from the sender's budget.
- Each `0x04` entry adds `DEP_INTRINSIC_GAS + <SCHEME>_AGG_COST` for its `scheme` to sender-intrinsic gas (inside `gas_limit`, paid even if call execution reverts).

Charges are deterministic regardless of whether the builder satisfies a dependency via a block proof or inline fallback.

**Inline payer bound.** The AA Transaction Type meters `payer_auth` bytes at `10` gas per token, so an inline PQ `payer_auth` costs at least `<SCHEME>_INLINE_COST + 10 × tokens(SCHEME_AUTH ‖ 0x00 ‖ pubkey ‖ signature)`. That is roughly 150,000 gas for `ML_DSA_44_AUTH`, 210,000 for `ML_DSA_65_AUTH`, 290,000 for `ML_DSA_87_AUTH`, and 310,000 for `LEANSPHINCS_AUTH` before `<SCHEME>_INLINE_COST`, all above the suggested `MAX_AUTHENTICATION_GAS` of 100,000. A chain that supports inline PQ payers MUST set `MAX_AUTHENTICATION_GAS` at or above this bound for each such scheme; otherwise inline `payer_auth` is invalid for that scheme and payers use `0x01`, which costs `<SCHEME>_AGG_COST` plus 53 metered bytes.

#### Transaction Context Surface and Simulation

The Transaction Context precompile at `TX_CONTEXT_ADDRESS` gains three read-only functions:

```solidity
function isDependencyProven(uint8 scheme, bytes32 dataHash, bytes32 verificationKeyHash) external view returns (bool);
function dependencyCount() external view returns (uint256);
function dependencyAt(uint256 i) external view returns (uint8 scheme, bytes32 dataHash, bytes32 verificationKeyHash);
```

- **Validation and execution availability:** Before transaction validation begins, the client populates `TX_CONTEXT` with `TX_DEPS(tx)` (once the block has proven them), and clears `TX_CONTEXT` when the transaction finishes. `isDependencyProven`, `dependencyCount`, and `dependencyAt` MUST be callable during **both** validation (supporting contract-executed `ThresholdAuthenticator`, `DelegateAuthenticator`, and custom authenticators on Full-AA chains) and call execution.
- `isDependencyProven` costs `IS_DEP_PROVEN_COST` (warm-`SLOAD`-equivalent) and returns `true` **iff** `(scheme, dataHash, verificationKeyHash)` is in **`TX_DEPS(tx)`** (strictly scoped to the current transaction to prevent cross-transaction freeloading). For a signature dependency, `dataHash` is `aggregatedDigest(hash)`; canonical `SCHEME_AUTH` builds it, so callers going through the Keystore never handle it.
- **Zero-change ERC-1271:** a token calling `account.isValidSignature(hash, sig)` carries a compact 54-byte signature (`sigType(1) ‖ SCHEME_AUTH(20) ‖ 0x01(1) ‖ key_ref(32)`), or an aggregated `ThresholdAuthenticator` / `DelegateAuthenticator` blob. The signer signs `aggregatedDigest(replaySafeHash(account, chainId, hash))` and the submitting transaction declares `[0x04, schemeOf(SCHEME_AUTH), replaySafeHash(account, chainId, hash), key_ref]`. `Keystore.validateSignature` computes `digest = replaySafeHash(account, chainId, hash)` and invokes `authenticate(digest, data)`, which checks `sigDep(SCHEME_AUTH, digest, key_ref)` against `TX_DEPS(tx)`, after which Keystore enforces live `_actors`, `expiry`, and `Scopes.isOperator(scope)`. Authorization for a dependency's signer is checked at *use*, never at declaration.
- **RPC simulation (`eth_call`, `eth_estimateGas`):** When simulating an unwrapped `tx_payload` without `pq_witness`, RPC nodes SHOULD populate `TX_DEPS(tx)` directly from `required_dependencies(tx)` so wallets can estimate gas and simulate `0x01` transactions prior to signing.

### Transaction Encoding, `tx_hash`, and Network Wrapper

Mirroring EIP-4844, an aggregatable transaction has an **immutable canonical block encoding** and a **network wrapper encoding** for `eth_sendRawTransaction` and mempool gossip:

1. **Canonical block encoding (stored in `block.transactions`):**
   ```
   AA_TX_TYPE ‖ rlp(tx_payload)
   ```
   `tx_payload` never contains raw signatures for `0x01` references. Its outer RLP item is the 15-element `AA_TX_TYPE` list whose element `0` is the RLP byte string `chain_id`.
2. **Transaction hash (`tx_hash`):** as defined by `AA_TX_TYPE`, the [EIP-2718](./eip-2718.md) hash of the full envelope, including `sender_auth` and `payer_auth`:
   ```
   tx_hash = keccak256(AA_TX_TYPE ‖ rlp(tx_payload))
   ```
   `pq_witness` is never part of `tx_payload`, and a `0x01` reference is a fixed 53-byte value, so `tx_hash`, the canonical block encoding, and therefore `transactionsRoot` are **identical** across wallet submission, mempool propagation, FOCIL inclusion lists, proof-aggregated blocks, and inline-fallback blocks. Re-signing an aggregated transaction changes only `pq_witness`, so all three are deterministic even though FIPS 204 signing is hedged/randomized by default.
3. **Network encoding (`eth_sendRawTransaction` and `PooledTransaction`):**
   - A transaction with `len(required_dependencies(tx)) == 0` uses the unwrapped canonical encoding `AA_TX_TYPE ‖ rlp(tx_payload)`.
   - A transaction with `len(required_dependencies(tx)) >= 1` travels wrapped as a 2-element RLP list whose element `0` is itself an RLP list (`tx_payload`), disambiguating wrapped vs. canonical encodings in `O(1)` at the first inner RLP prefix byte (`block.transactions` MUST reject the wrapped form):
     ```
     AA_TX_TYPE ‖ rlp([ tx_payload, pq_witness ])
     pq_witness = [ [scheme, data_hash, verification_key_hash, witness], ... ]   // dependency witnesses
     ```
   - **Strict 1-to-1 witness matching:** `pq_witness` MUST have exact length `len(required_dependencies(tx))`, and its `i`-th entry's triple MUST equal `required_dependencies(tx)[i]`, with zero duplicate or unreferenced entries. Every entry MUST be a valid dependency witness before inline Keystore validation runs: a signature verified natively over `data_hash`, or a proof checked with its scheme's verifier (EIP-8288 mode-0 semantics).

### Mempool Chunk Aggregation and Propagation

(Per EIP-8288, adopted.) Aggregatable transactions enter the mempool as `[tx_payload, pq_witness]`. Mempool aggregators MAY batch pending transactions and cover their dependency witnesses with one chunk proof, from any enabled [proof system](#dependency-proof-systems), over the canonically sorted, deduplicated union of their `required_dependencies(tx)` (bounded by `MAX_DEPS_PER_WRAPPER`), gossiping `[[tx_payload_1..k], deps, chunk_proof]` (or `[tx_hash_1..k, deps, chunk_proof]`) after verifying `chunk_proof` against `get_deps_hash(deps)`, as in EIP-8288's mode-1 wrapper.

Because a dependency proof covers only **stateless dependencies** — not nonces, balances, or Keystore state — if one transaction in a chunk is later invalidated (e.g., by a nonce conflict or actor revocation), the chunk proof remains valid for all other transactions in the chunk. A builder may use it as-is, listing the invalidated transaction's dependencies in `block_proof_extras`. Past `MAX_EXTRA_BLOCK_DEPENDENCIES`, it drops them with a STARK recursion step through EIP-8288's `discards`, or obtains a fresh certificate from the attester set.

### Block Encoding, Header Commitments, and Block Validity

`block.transactions` contains every `tx_payload` **verbatim**, leaving `transactionsRoot` and every `tx_hash` untouched.

Let `required_dependencies(block)` be the canonically sorted, deduplicated union of `required_dependencies(tx)` across all `tx` in `block.transactions`. The execution `BlockBody` / `ExecutionPayload` carries `pq_block_witness`:

```
pq_block_witness = [
  block_dependency_proof, // empty bytes when unused, else rlp([proof_system, proof])
  block_proof_extras,     // canonically sorted triples covered by block_dependency_proof but required by no transaction
  inline_fallback_sigs    // canonically sorted list of signature-scheme dependency witnesses
]
```

The execution `BlockHeader` commits to three 32-byte fields:

- `pq_dependencies_hash`: `bytes32(0)` if `required_dependencies(block)` is empty, else `keccak256(rlp(required_dependencies(block)))`.
- `pq_witness_hash`: `bytes32(0)` if `required_dependencies(block)` is empty (in which case `pq_block_witness` MUST be `[0x, [], []]`), else `keccak256(rlp(pq_block_witness))`.
- `bodies_root`: the ordered trie root, keyed by transaction index and built like `transactionsRoot`, of `pruned_leaf(tx)` for every transaction (see [History Pruning](#history-pruning)).

Commitments in `BlockHeader` bind the exact witness to the block hash (preventing p2p witness-swapping DoS) while keeping bulky proofs and fallback signatures in the body, so nodes can prune them under [History Pruning](#history-pruning) without affecting historical header verification.

Let `proof_dependencies(block)` be `required_dependencies(block)` minus the triples of `inline_fallback_sigs`, in canonical order, and let `proof_statement(block)` be the canonically sorted union of `proof_dependencies(block)` and `block_proof_extras`. As in EIP-8288, `block_dependency_proof` carries no list of the dependencies it covers: the verifier computes them from the block. A builder reusing a chunk proof whose transactions did not all make it into the block lists the leftover triples in `block_proof_extras`, up to `MAX_EXTRA_BLOCK_DEPENDENCIES`.

Every proof system proves the same public statement, `block_deps_hash = get_deps_hash(proof_statement(block))`, computed by EIP-8288's `get_deps_hash`. Once more than one `scheme` is registered, `get_deps_hash` MUST include `scheme` in each hashed entry, so a dependency under one scheme can never stand in for the same `(data_hash, verification_key_hash)` under another.

#### Dependency Proof Systems

A proof system is a verifier `verify(block_deps_hash, proof) -> bool` registered under a 1-byte `proof_system` id. A valid proof attests that every dependency in the statement has a valid witness. It never covers state, so authorization stays inline. A chain enables one or more proof systems, and a block carries at most one `block_dependency_proof`. This proposal defines two:

- **`STARK_PROOF_SYSTEM` (`0x01`).** `proof` is an EIP-8288 recursive STARK with public statement `block_deps_hash`, a `depth_counter` public input bounding recursion (decremented at each recursive step, base cases valid at `0`, aggregators set `max(children) + 1`), and per-scheme verification keys referenced as 32-byte commitments in `AGGREGATION_VK_REGISTRY`, with verifier data supplied as witness. Soundness is cryptographic.
- **`ATTESTATION_PROOF_SYSTEM` (`0x02`).** `proof = rlp([set_id, signer_bitmap, signatures])` is a quorum certificate from an attester set, such as a validator network. `ATTESTER_SETS` maps each `set_id` to an ordered list of at most `MAX_ATTESTERS` members and a threshold `q`. Each member is a public key under a registered signature scheme (`SCHEME_AUTH`, `pubkey`). To verify, require that:
  - `set_id` is active at this block;
  - `signer_bitmap` is `ceil(n / 8)` bytes for `n` members, sets no bit at or beyond `n`, and sets at least `q` bits;
  - `signatures` holds exactly one signature per set bit, in member order;
  - each signature verifies natively under its member's scheme over `attestationDigest = keccak256(ATTESTATION_TYPEHASH ‖ chain_id ‖ set_id ‖ block_deps_hash)`.

  An attester MUST sign only after verifying every witness in the statement natively, and SHOULD retain and serve those witnesses for `WEAK_SUBJECTIVITY_BLOCKS`. The certificate costs at most `MAX_ATTESTERS` native verifications per block, outside block gas like STARK verification. It is about `q` signatures in size, independent of the number of dependencies. Membership changes only through `ATTESTER_SETS` updates, which take effect at a chain-defined boundary and never within a block. Soundness rests on the quorum (see [Attested dependencies](#security-considerations)).

Further proof systems, for example a STARK that proves an attester quorum signed `attestationDigest`, MAY be registered without changing transactions, `0x04`, or `pq_block_witness`.

Block validation:

1. Verify `pq_dependencies_hash`, `pq_witness_hash`, and `bodies_root` against `required_dependencies(block)`, `pq_block_witness`, and `block.transactions`, and require `len(rlp(pq_block_witness)) <= MAX_PQ_BLOCK_WITNESS_BYTES`.
2. Require `inline_fallback_sigs` to be canonically sorted and deduplicated, every entry's triple to be in `required_dependencies(block)` under a signature scheme, and every entry to be a valid dependency witness. Proof-scheme dependencies MUST NOT appear in `inline_fallback_sigs`.
3. Require `block_proof_extras` to be canonically sorted and deduplicated, to contain at most `MAX_EXTRA_BLOCK_DEPENDENCIES` triples, each under a scheme registered in `AGGREGATION_VK_REGISTRY`, and to share no triple with `required_dependencies(block)`. If `proof_dependencies(block)` is empty, require `block_dependency_proof` and `block_proof_extras` to be empty. Otherwise decode `block_dependency_proof` as `[proof_system, proof]`, require `proof_system` to be enabled, and verify `proof` against `get_deps_hash(proof_statement(block))`.
4. Every dependency in `required_dependencies(block)` is now proven, by exactly one of the two paths, and `TX_DEPS(tx)` may be populated for each transaction. Triples in `block_proof_extras` populate no `TX_DEPS` and satisfy nothing.
5. **Inline fallback verification budget:** Each entry in `inline_fallback_sigs` consumes `(<SCHEME>_INLINE_COST - <SCHEME>_AGG_COST)` of **fallback verification gas**, and the block total MUST NOT exceed `MAX_FALLBACK_VERIFICATION_GAS`. Fallback verification gas is uncharged (the sender still pays only `<SCHEME>_AGG_COST`) and separate from block gas: it does not count against `block.gas_limit`, toward `gas_used` for the base fee update, or toward the remaining gas FOCIL uses to excuse an omitted inclusion-list transaction. A builder's choice between `block_dependency_proof` and `inline_fallback_sigs` therefore never changes the block's gas, its base fee, or its inclusion-list obligations, while worst-case verification stays bounded by `block.gas_limit`, `MAX_FALLBACK_VERIFICATION_GAS`, and `MAX_PQ_BLOCK_WITNESS_BYTES`.

### History Pruning

A signature matters only to a node that has not yet verified it. A node that executed a block has checked every signature and proof in it. A node syncing from scratch starts from a checkpoint no older than `WEAK_SUBJECTIVITY_BLOCKS` and checks everything after it. Before that checkpoint, signers' and attesters' keys may since have exited, leaked, or been broken by a quantum adversary, so older signatures, proofs, and certificates prove nothing to anyone. This proposal therefore keeps them for that period and lets nodes drop them afterwards.

For an `AA_TX_TYPE` transaction, `body(tx)` is its canonical block encoding with `sender_auth`, `payer_auth`, and the `auth` of every `0x03` entry replaced by empty byte strings. For other transaction types, `body(tx)` is the full canonical encoding, and their signatures are not pruned by this proposal. Each transaction contributes

```
pruned_leaf(tx) = rlp([tx_hash, resolved_sender, resolved_payer, body(tx)])
```

to `bodies_root`. `tx_hash` covers the authorization that `body(tx)` drops, so it cannot be recomputed after pruning; the leaf commits the mapping from `tx_hash` to the body. `resolved_sender` and `resolved_payer` are the accounts the transaction executed as and charged, since a recovered identity cannot be recovered again without its signature.

A node MAY delete a block's `sender_auth`, `payer_auth`, `0x03` `auth` bytes, and `pq_block_witness` once both hold:

- the block is final and more than `WEAK_SUBJECTIVITY_BLOCKS` behind the finalized head;
- the node has verified the block itself, or the block precedes the checkpoint the node synced from.

Before deleting them, the node MUST keep `pruned_leaf(tx)` for every transaction in the block. A pruned block is authenticated by recomputing `bodies_root` from its leaves and checking it against the header; `receiptsRoot` is unaffected. `transactionsRoot` can no longer be recomputed for a pruned block, so peers serve pruned history as leaves checked against `bodies_root`, and only archival nodes serve full encodings below the horizon. Attesters, provers, and builders retain the witnesses they handled for at least the same period.

### FOCIL

An inclusion-list entry for an aggregatable transaction whose dependencies are all signature-scheme dependencies carries `[tx_payload, pq_witness]` with raw signatures (or a standalone 1-tx proof) — never a multi-tx chunk that cannot be split — and counts toward IL size.

A builder facing an IL-forced aggregatable transaction MUST include `tx_payload` **verbatim** (byte-for-byte, including `sender_auth` and `payer_auth`) and MAY satisfy its signature dependencies in **either** `block_dependency_proof` **or** `inline_fallback_sigs`. Because the raw signature travels in the IL entry, **an IL entry with only signature dependencies is always satisfiable regardless of prover or attester availability** — its censorship resistance never depends on any proof system being live, and fallback never alters `tx_hash`.

A transaction with any proof-scheme dependency can only be satisfied by `block_dependency_proof`. An inclusion list containing one MUST carry a dependency proof covering its proof-scheme dependencies (EIP-8288's `FOCIL = [transactions, recursive_stark]`, generalized to any enabled proof system). A builder satisfies it by recursing that STARK into `block_dependency_proof`, or by obtaining a certificate over the block's statement from the attester set. Censorship resistance for these transactions depends on the liveness of a proof system, as in EIP-8288.

The FOCIL remaining-gas check excludes fallback verification gas, so falling back cannot make a block "full" for the purpose of omitting an IL transaction. `MAX_FALLBACK_VERIFICATION_GAS` MUST be at least the fallback cost of every signature dependency that one slot's inclusion lists can carry, so a builder without any proof system can always satisfy every IL. Exhausting the fallback budget on non-IL transactions is not a valid reason to omit an IL transaction; the builder must prove or drop those transactions instead.

### Sequencing

This design supports clean phased rollout with zero user or Keystore migration:

1. **Inline authenticators first:** ship `ML_DSA_*_AUTH` / `LEANSPHINCS_AUTH` supporting `0x00` (native verification) — or ship the `0x01` network wrapper and `pq_block_witness` with `inline_fallback_sigs` active first so wallets already emit `0x01` + `pq_witness` from day one.
2. **Dependency proof activation:** enable one or more proof systems for `block_dependency_proof`, in any order: an attester set needs no prover and can come first, and the STARK can follow. Builders move signatures from `inline_fallback_sigs` into `block_dependency_proof` with zero wallet changes, zero `tx_hash` changes, and identical `actorId`s in Keystore, and later proof systems replace earlier ones the same way.

## Rationale

**One actor, two representations.** Deriving `actorId = keccak256(SCHEME_AUTH ‖ pubkey)` identically in `0x00` and `0x01` — inside the same canonical `SCHEME_AUTH` contract — means an account registers a PQ key once and never migrates between standalone inline verification and block-level aggregation.

**Pairing lattice (`ML-DSA`) and stateless hash-based (`leanSPHINCS`) authenticators.** Lattice-based ML-DSA (FIPS 204, EIP-8355) provides NIST compliance, cloud KMS/HSM support, and fast verification, while `leanSPHINCS` (EIP-8288) relies solely on Keccak-256 hash security with 32-byte public keys and native Lean Ethereum STARK circuits. Supporting both behind the uniform `SCHEME_AUTH` interface hedges cryptographic family risk without favoring one ecosystem.

**Dependencies are EIP-8288 triples.** Making every signature and every declared dependency the same `(scheme, data_hash, verification_key_hash)` triple means the STARK proof system is EIP-8288's recursive STARK with no translation layer: validators compute `block_deps_hash` straight from the transactions, and signatures and proofs share one aggregation pipeline. The `0x04` entry is then a superset of an EIP-8288 dependency frame, declared inside the signed `account_changes` instead of as a separate frame, and canonical authenticators need no account code to consume it.

**Pluggable proof systems.** Validators need only one fact from a block proof: every dependency in `proof_statement(block)` has a valid witness. Fixing that statement and letting the proof that attests it vary lets each chain pick its trade-off without touching wallets, transactions, or the Keystore. A STARK is trustless and shrinks the block, but needs provers. TIP-1182 measures Falcon verification in a zkVM at about 1,100 to 3,400 high-end GPUs for 10k TPS. An attester set needs no prover: each member verifies natively, which takes well under a millisecond per ML-DSA signature, and the block carries about `q` signatures however many dependencies it has. Its soundness is an honest quorum. That fits chains whose validator set already carries the consensus trust assumption, and it lets aggregation ship before a production prover exists. The attester signatures use the same registered post-quantum schemes as accounts, so the certificate needs no new cryptography.

**Bounded extras instead of exact proofs or a full dependency list.** Requiring the block proof to cover exactly `proof_dependencies(block)` would force a recursion step, or a fresh certificate, whenever a single transaction drops out of a proven chunk, which is a common case at block-building time. Carrying the full list of proven dependencies instead would cost about 65 bytes per aggregated signature in every block. `block_proof_extras` carries only the leftovers, usually none, so a builder can reuse a mempool chunk proof unchanged, and `MAX_EXTRA_BLOCK_DEPENDENCIES` bounds how many unused statements, and their bytes, a block can carry. Triples required by a transaction are never extras, so each required dependency is proven by exactly one path.

**`key_ref` instead of `actorId` in `0x01`.** A validator must rebuild every triple from the transaction bytes, and a leanSPHINCS triple contains the public key, which cannot be recovered from an `actorId`. Carrying a 32-byte key itself costs no extra bytes and lets EIP-8288's leanSPHINCS circuit run unchanged, without proving Keccak over `SCHEME_AUTH ‖ pubkey` inside the STARK. Keys longer than 32 bytes go through EIP-8288's hash-of-key transformation anyway, and choosing `actorId` as that hash keeps the reference identical to what the Keystore stores. `actorIdOf` maps both forms to the same `actorId` the inline representation returns.

**Signature dependencies always bind the aggregated representation.** Every signature-scheme `data_hash` is `aggregatedDigest(·)`, including those declared through `0x04`. A dependency therefore never proves that a key signed a raw message, so an inline signature lifted from one context can never satisfy an aggregated check in another, for canonical and custom consumers alike. The cost is that a signature made over a raw message outside this protocol cannot be aggregated as-is; protocols that need that can define a proof scheme for it.

**Proof-only schemes.** Inline fallback exists so that signature transactions never depend on a prover or an attester quorum. A STARK dependency's witness is the proof itself, 128 to 512 kB in EIP-8288's estimates, which does not fit a bounded per-block fallback budget. Such dependencies are satisfied only by `block_dependency_proof`, which gives them the guarantees of the proof system used, while signature transactions keep independence from every proof system.

**Direct top-level composite extraction over `0x04` self-reference.** Because `account_changes` is covered by `sender_sig_hash` and `payer_sig_hash`, requiring top-level `ThresholdAuthenticator` or `DelegateAuthenticator` authorizations to declare `0x04` entries over `sender_sig_hash` would create a hash cycle. Extracting `0x01` leaves directly from `sender_auth`, `payer_auth`, and `0x03.auth` (bounded by EIP-8130's depth-2 composition rules) eliminates the cycle with zero `0x04` overhead, while 1-byte `data_ref` sentinels (`0x01`, `0x02`) cover custom validation-time authenticators on Full-AA chains.

**EIP-4844-style `tx_payload` + `pq_witness` / `pq_block_witness` over rewriting authorization at inclusion.** Swapping an inline signature for an aggregated reference at inclusion would change `tx_hash`, the block encoding and `transactionsRoot`, the metered authentication bytes, and the intrinsic gas (`<SCHEME>_INLINE_COST` versus `<SCHEME>_AGG_COST`), so the sender's charge would depend on the builder's choice, and the raw signatures would be stored in the block body permanently. Fixing the representation in `tx_payload` at signing time (`0x01 ‖ key_ref`) and carrying raw signatures only in `pq_witness` and the header-committed `pq_block_witness` keeps gas deterministic, keeps `tx_hash` and the canonical block encoding identical across proof systems and inline fallback, and needs no elision rules in any signature hash.

**Weak subjectivity as the pruning horizon.** Any retention window is arbitrary unless it is tied to what a signature proves. A node that has verified a signature learns nothing more by keeping it, and a node syncing from further back than the weak-subjectivity period has to trust a checkpoint anyway, because anyone holding keys from that far back can forge a conflicting history. Retaining authorization for exactly that period therefore loses no security. It applies equally to proofs and attester certificates, whose keys age the same way.

**Pruning all authorization, with a committed `tx_hash` mapping.** Pruning only `pq_block_witness` would leave inline `0x00` signatures, inline `0x03` authorizations, and composite blobs in history forever, so an account that never aggregates would cost the most to store. `body(tx)` drops every authorization field instead. Because `tx_hash` covers those fields, a pruned node cannot recompute it, so `pruned_leaf` commits `tx_hash` together with the resolved accounts, and lookup by hash and attribution stay authenticated after pruning. Execution-time signatures declared through `0x04` already live in `pq_witness`, so they are pruned too.

**`0x04` `DeclareDependency` over a wrapper authenticator (`AGG_WRAP`).** A separate wrapper authenticator has a different address than `SCHEME_AUTH`, conflicting with Keystore's `config.authenticator == authenticator` check and forcing migration or duplicate actor registration; it also only worked when the *sender* used a PQ authenticator. Putting execution-time claims in a signed `0x04` `account_changes` entry keeps them non-malleable, supports heterogeneous senders (e.g., a secp256k1 sender submitting a PQ `Permit`), and populates `TX_CONTEXT` for both validation and execution.

**Authorization inline.** A block proof is order-independent; authorization is order-dependent (revocation, expiry, scope, nonces must bind to block position). Splitting strictly at the cryptographic check keeps every proof system stateless and preserves exact revocation semantics.

## Backwards Compatibility

No changes to `Keystore.sol`, canonical non-PQ authenticators, `ThresholdAuthenticator`, `DelegateAuthenticator`, or existing transaction types. Transactions not using `0x01` references are unaffected and carry no `pq_witness`; blocks without dependencies set `pq_dependencies_hash` and `pq_witness_hash` to `bytes32(0)` and carry an empty `pq_block_witness`. Standalone `0x00` (`INLINE`) transactions remain permanently valid on every chain and in every block. Below the pruning horizon, pruning nodes return `AA_TX_TYPE` transactions without their authorization fields from RPC methods such as `eth_getTransactionByHash` and `eth_getBlockByNumber`, with `from` and the payer taken from `pruned_leaf`. Transaction hashes, receipts, and `receiptsRoot` do not change; anyone who needs historical signatures runs an archival node.

## Security Considerations

**Proof soundness and witness binding.** Soundness of `block_dependency_proof` is consensus-critical. For `STARK_PROOF_SYSTEM`, `AGGREGATION_VK_REGISTRY` entries are 32-byte commitments and verifier data is witness-checked. `ATTESTATION_PROOF_SYSTEM` relies on its quorum, below. Committing both `pq_dependencies_hash` and `pq_witness_hash` in `BlockHeader` prevents p2p peers from swapping or malleating `pq_block_witness` for a given block hash.

**Attested dependencies.** An attester certificate replaces cryptographic soundness with the honesty of `q` members of the attester set. A colluding quorum can certify a dependency that has no valid witness, and thereby satisfy a `0x01` reference for any registered actor under an aggregatable scheme. Keystore registration, scope, expiry, and nonces still apply, but within them the quorum can authorize anything those actors could. An account cannot opt out, because whoever builds a transaction chooses the `0x01` representation. A block with a certificate carries no witnesses for the dependencies it covers, so a full node cannot detect a forged dependency from the block alone. Chains enabling it SHOULD therefore choose the set and `q` so this assumption is no weaker than the chain's existing consensus assumption, for example the consensus validator set at its finality threshold. Certificates are attributable through `signer_bitmap`, and attesters retain the witnesses they certified, so a chain MAY slash signers who cannot produce a valid witness for a dependency they certified. This proposal leaves that accountability mechanism out of scope. `attestationDigest` binds `chain_id` and `set_id`, so a certificate is valid only for the set and chain it names. Inline fallback is unaffected.

**Encoding non-malleability.** `sender_auth` and `payer_auth` sit outside both signature hashes, so a third party relaying a transaction could otherwise pad them, producing a different `tx_hash` and block encoding for one signed transaction and inflating the metered authentication bytes the sender or payer pays for. `0x01` `SCHEME_AUTH` data MUST therefore be strictly 33 bytes (`0x01 ‖ key_ref`), `DelegateAuthenticator` wrapping a `0x01` leaf MUST have exact length, and any `ThresholdAuthenticator` blob carrying a `0x01` leaf MUST satisfy `data == abi.encode(config, approvals)` byte-for-byte. The same reasoning requires the two representations to sign different messages: if an aggregated signature also verified inline, anyone holding `pq_witness` could rewrite `0x01 ‖ key_ref` into `0x00 ‖ pubkey ‖ signature`, a second valid encoding of the same signed transaction under a different `tx_hash`, raising the sender's gas from `<SCHEME>_AGG_COST` to `<SCHEME>_INLINE_COST` plus several kilobytes of metered bytes, enough to push a tight `gas_limit` over. Signing `aggregatedDigest(hash)` for `0x01` and `hash` for `0x00` makes each representation unforgeable from the other.

**Fallback and inclusion lists.** If fallback verification gas counted against `block.gas_limit`, a builder holding a valid block proof could include the same transactions with `inline_fallback_sigs` instead, consume the block's remaining gas for free, and omit an IL transaction as not fitting. Keeping fallback verification gas in its own budget, excluded from base fee accounting and the FOCIL remaining-gas check, removes that lever.

**Cross-tx freeloading and witness/dependency DoS.** `isDependencyProven` and the `0x01` lookup MUST return `true` only for dependencies in the executing transaction's own `TX_DEPS(tx)`. `pq_witness` MUST match `required_dependencies(tx)` 1-to-1 with no duplicate or unused entries. `block_dependency_proof` commits to the dependencies not covered by fallback plus at most `MAX_EXTRA_BLOCK_DEPENDENCIES` listed extras, which satisfy nothing; dead or duplicate entries in `inline_fallback_sigs` are forbidden; and `MAX_PQ_BLOCK_WITNESS_BYTES` plus `MAX_FALLBACK_VERIFICATION_GAS` bound both block size and worst-case verification CPU time.

**Scheme separation.** A triple's `scheme` decides which verifier proves it, so the hash a block proof commits to must include `scheme` once several schemes are registered; otherwise a dependency proven under a weak or permissive scheme could satisfy a lookup under another. `schemeOf` is one-to-one, so two `SCHEME_AUTH` contracts never share a signature `scheme`, and `actorIdOf` hashes the authenticator address, so equal `key_ref`s under different authenticators remain different actors.

**Pruned history.** Validators recompute `bodies_root` before accepting a block, so a builder cannot commit leaves that disagree with the transactions. A peer serving pruned history can withhold leaves but cannot forge them, since they are checked against `bodies_root` in a header that is already trusted. Pruning never happens before a block is final and past the horizon, and never before the pruning node has verified the block or synced past it, so every node keeps the witnesses it still needs. Old certificates and proofs become forgeable once their keys age past the weak-subjectivity period, which is why a syncing node never treats anything before its checkpoint as evidence.

**`leanSPHINCS` invocation bound for high-volume signers.** `leanSPHINCS` keys are parameterized for at most `2^30` distinct messages per key (each message randomly selects FORS leaves). While ordinary user accounts never approach `2^30` signatures, high-volume payers using `PAYER` actors under `LEANSPHINCS_AUTH` MUST track signature volume and rotate to a fresh `PAYER` actor in the Keystore well before `2^30` distinct sponsored transactions (or use `ML_DSA_*_AUTH` / `SLH-DSA`, which have no `2^30` bound).

**Replay, revocation exactness, and prover independence.** Consumers resolve signers against live `_actors[actorId][account]`, `scope`, and `expiry` inline at the transaction's block position, so a block proof cannot resurrect revoked or expired actors. Because FOCIL entries carry raw signatures and builders can satisfy them via `inline_fallback_sigs` without mutating `tx_payload`, censorship resistance for signature transactions never depends on prover or attester liveness. Transactions with proof-scheme dependencies depend on the liveness of a proof system, as in EIP-8288.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
