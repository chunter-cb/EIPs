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
requires: 2718, 4844, 7702, 8130, 8288, 8355
---

## Abstract

Post-quantum canonical authenticators on [EIP-8130](./eip-8130.md) support two representations of the same actor: **inline** (`0x00`), where the public key and signature are carried directly in the auth blob and verified natively at fixed cost (verification semantics per [EIP-8355](./eip-8355.md)), and **aggregated** (`0x01`), where the transaction body carries only an immutable 53-byte reference `SCHEME_AUTH ‖ 0x01 ‖ actorId`, raw signatures travel in a network wrapper (`pq_witness`) mirroring [EIP-4844](./eip-4844.md), and the block carries a header-committed `pq_block_witness` containing a recursive STARK (proving machinery per [EIP-8288](./eip-8288.md)) and/or inline fallback signatures. The `actorId` is identical in both representations, both `tx_hash` and the canonical block encoding are invariant across STARK inclusion and inline fallback, and no Keystore migration ever occurs. Authorization (`_actors`, scope, expiry, revocation, nonce) always executes inline and in order. Top-level `0x01` references—including post-quantum leaves inside canonical `ThresholdAuthenticator` and `DelegateAuthenticator` blobs—are extracted directly from `sender_auth`, `payer_auth`, and `0x03` config-change `auth` with no `sig_hash` circularity, while execution-time and custom dependencies ([ERC-1271](./eip-1271.md), in-EVM composite leaves) are declared in a signed `account_changes` entry (`0x04`) and surfaced through the Transaction Context precompile (`isSignatureProven`), giving every account and canonical authenticator aggregated post-quantum support with zero Keystore or wallet-contract changes.

## Motivation

> This proposal continues the work of EIP-8288 (in-mempool post-quantum signature and STARK aggregation — Vitalik Buterin, Thomas Coratger) and EIP-8355 (FIPS 204 ML-DSA verification precompiles — Danno Ferrin), moving their designs into the EIP-8130 context: the aggregation machinery and the verification semantics are theirs; the contribution here is hanging both off the authenticator abstraction with witness-separated transaction payloads so inline and aggregated are two representations of one actor without mutating `tx_hash`.

Post-quantum signatures are large (ML-DSA-65: 1,952-byte keys, 3,309-byte signatures; stateless hash-based schemes such as `leanSPHINCS`: 7,740-byte signatures) and expensive to verify in the EVM. Two responses exist in draft: verify natively via precompiles (EIP-8355), or prove signatures once per block in a recursive STARK (EIP-8288). As the EIP-8355 discussion concluded, these are complements — aggregation solves the recurring data load; native verification provides hardware/KMS compatibility, prover-independence, and availability before and beside any proof system, and "the penalty for staying outside the zk toolbox" should be bounded gas, not exclusion.

EIP-8130's minimal Keystore is where the two combine without a seam:

- The Keystore stores only a 32-byte `actorId` per actor — raw multi-kilobyte public keys are never persisted, and setting EIP-8130's irreversible `FLAG_DEFAULT_EOA_REVOKED` retires legacy secp256k1 transactions ([EIP-2718](./eip-2718.md) types `0x01`–`0x04` and legacy) and [EIP-7702](./eip-7702.md) tuples so existing EOAs can upgrade cleanly to post-quantum authenticators.
- Because every named authorization names its authenticator in the first 20 bytes (and EIP-8130 bounds canonical `DelegateAuthenticator` / `ThresholdAuthenticator` composition to depth `<= 2`), a node knows statically before executing any EVM bytecode which `(scheme_auth, msg_hash, actorId)` signatures must be proven.
- Because `tx_payload` carries only fixed-length `0x01` pointers and raw signatures live in an EIP-4844-style network wrapper and header-committed block witness, a builder switches freely between STARK aggregation and inline fallback (for FOCIL or prover downtime) without modifying `tx_payload`, changing `tx_hash`, or introducing witness-elision rules into `account_changes` or `transactionsRoot`.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Constants

| Name | Value |
| --- | --- |
| `INLINE` / `AGGREGATED` | `0x00` / `0x01` (representation byte) |
| `AGGREGATED_SIGNATURE_TYPEHASH` | `keccak256("AggregatedSignature(bytes32 hash)")` |
| `DEP_ENTRY_TYPE` | `0x04` (`account_changes` dependency declaration entry) |
| `MSG_REF_SENDER_SIG_HASH` / `MSG_REF_PAYER_SIG_HASH` | `0x01` / `0x02` (1-byte `msg_ref` sentinels in `0x04`) |
| `<SCHEME>_INLINE_COST` | TBD per scheme (benchmark-backed; see EIP-8355 and EIP-8288) |
| `<SCHEME>_AGG_COST` | TBD per scheme |
| `DEP_INTRINSIC_GAS` | TBD per `0x04` entry (header + table registration) |
| `IS_DEP_PROVEN_COST` | warm-`SLOAD`-equivalent |
| `MAX_DEPS_PER_TX` / `MAX_DEPS_PER_WRAPPER` | TBD |
| `MAX_EXTRA_BLOCK_SIGNATURES` | TBD (caps unused proven signatures from partially invalidated mempool chunks) |
| `MAX_PQ_BLOCK_WITNESS_BYTES` | TBD (caps serialized `pq_block_witness` byte size) |
| `MAX_FALLBACK_VERIFICATION_GAS` | TBD (per-block budget for inline fallback verification; see [Block Validity](#block-encoding-header-commitments-and-block-validity)) |
| `MIN_EPOCHS_FOR_PQ_WITNESS` | TBD (minimum retention window before optional `pq_block_witness` pruning) |
| `AGGREGATION_VK_REGISTRY` | TBD (per-scheme 32-byte verification-key commitments and EIP-8288 circuit `scheme` ids; `LEANSPHINCS_AUTH` maps to `LEANSPHINCS_SCHEME`) |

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
  SCHEME_AUTH (20) ‖ 0x01 (1) ‖ actorId (32)                            // AGGREGATED (strictly 53 bytes)
```

In both representations, `actorId = keccak256(SCHEME_AUTH ‖ pubkey)`.

The two representations sign different messages over the same 32-byte `hash`:

```
inline message     = hash
aggregated message = aggregatedDigest(hash) = keccak256(AGGREGATED_SIGNATURE_TYPEHASH ‖ hash)
```

A signer therefore commits to its representation. An aggregated signature taken from `pq_witness` does not verify as an inline signature, and an inline signature does not satisfy an aggregated reference, so no third party can convert one representation into the other.

A **proven signature** is a tuple `(scheme_auth, msg_hash, actorId)` attesting that the key behind `actorId` signed `aggregatedDigest(msg_hash)` under `scheme_auth`: a verified aggregated signature with its public key and signature bytes removed. It carries no authority; registration, scope, and expiry are always resolved by the Keystore.

`SCHEME_AUTH.authenticate(bytes32 hash, bytes calldata data)`:

- **`data[0] == 0x00` (`INLINE`):** require `data.length == 1 + PK_LEN + SIG_LEN`, verify natively per the scheme's specification over the 32-byte `hash` (domain separation is provided by EIP-8130's typed digests, `replaySafeHash`, and AA transaction signature hashes), and return `keccak256(address(this) ‖ pubkey)` (or `bytes32(0)` on verification failure). Self-contained and valid on any chain or block without a witness wrapper or proof system.
- **`data[0] == 0x01` (`AGGREGATED`):** require `data.length == 33` and `actorId != bytes32(0)` (rejecting trailing bytes to prevent encoding malleability), extract `actorId = bytes32(data[1:33])`, and return `actorId` if `(address(this), hash, actorId)` is in the executing transaction's `TX_DEPS(tx)`, else `bytes32(0)`. Clients MAY resolve this natively or through `TX_CONTEXT.isSignatureProven(address(this), hash, actorId)`; either way the lookup is scoped to `TX_DEPS(tx)`. A signature proven elsewhere in the block (in `PROVEN_SIGNATURES` for another transaction) MUST NOT satisfy it, so a transaction's execution never depends on which other transactions share its block.
- Any other leading byte or length MUST revert / return `bytes32(0)`.

Because `SCHEME_AUTH` implements both `0x00` and `0x01` under the same authenticator address and `actorId`, **`Keystore.sol`, `ThresholdAuthenticator.sol`, and `DelegateAuthenticator.sol` require zero changes**. An account registers `(actorId, SCHEME_AUTH, expiry, scope)` once and uses the same actor across standalone inline transactions, STARK-aggregated transactions, FOCIL fallback blocks, `0x03` config changes, `DelegateAuthenticator`, and `ThresholdAuthenticator`.

**Authorization is never aggregated.** The `_actors[actorId][account]` lookup, fail-closed `scope` check (`CONFIG`, `OPERATOR`, `PAYER`), `expiry`, revocation, `FLAG_DEFAULT_EOA_REVOKED`, and nonce always execute inline at the transaction's exact position in the block. The block proof is an order-independent set of proven signatures; an actor revoked earlier in the same block still fails at its position even though its signature was proven.

### Top-Level Composite Extraction, Dependency Entry (`0x04`), and Signature Extraction

#### Top-Level Envelope Extraction (`extract_auth_signatures`)

In the AA Transaction Type proposal (`AA_TX_TYPE`), `account_changes` is hashed inside `sender_sig_hash` and `payer_sig_hash` while `sender_auth` and `payer_auth` sit outside both digests (and outside `tx_hash`). Every account is named in the transaction bytes: `sender` is always a 20-byte address, and any explicit `payer` is a 20-byte address. Top-level canonical authorizations — including `ThresholdAuthenticator` and `DelegateAuthenticator` with `0x01` leaves — are therefore extracted **directly from `sender_auth`, `payer_auth`, and `0x03` config-change `auth`**, requiring **zero `0x04` entries** and avoiding any `sig_hash` circularity.

Given a named authorization `auth = authenticator (20) ‖ data` over a known 32-byte `outer_hash`, `extract_auth_signatures(authenticator, data, outer_hash)` is defined statically (bounded by EIP-8130's depth-2 composition rules):

1. **Canonical PQ `SCHEME_AUTH`:**
   - If `data.length >= 1` and `data[0] == 0x01`: require `data.length == 33` and `actorId = bytes32(data[1:33]) != bytes32(0)`; emit `(authenticator, outer_hash, actorId)`. (Malformed `0x01` lengths or zero `actorId` statically invalidate the transaction.)
2. **`DELEGATE_AUTHENTICATOR`:**
   - Parse `data = delegate (20) ‖ mask (1) ‖ nested_auth (20) ‖ nested_data` (requiring `data.length >= 41`, `mask != 0`, and `nested_auth != DELEGATE_AUTHENTICATOR` when any `0x01` leaf is present) and recurse once into `extract_auth_signatures(nested_auth, nested_data, outer_hash)`.
3. **`THRESHOLD_AUTHENTICATOR`:**
   - Decode `(config, approvals) = abi.decode(data, (Config, Approval[]))`. If any `Approval(ownerIndex, sig)` targets an owner (`ownerIndex < config.owners.length`) whose `owner.authenticator` is a canonical PQ `SCHEME_AUTH` with `sig.length >= 1 && sig[0] == 0x01`:
     - **Canonical ABI requirement (anti-malleability):** `data` MUST equal `abi.encode(config, approvals)` byte-for-byte (rejecting non-minimal offsets or trailing padding so no third party can re-encode the authorization), `1 <= approvals.length <= 8` in strictly ascending `ownerIndex` order, and for each such `0x01` approval `sig.length == 33` and `bytes32(sig[1:33]) == owner.actorId != bytes32(0)`. Violation of any static check invalidates the transaction.
     - Compute `configHash = computeConfigHash(config)` and emit `(owner.authenticator, approvalDigest(outer_hash, configHash), owner.actorId)` for each `0x01` PQ leaf approval.

#### Dependency Declaration Entry (`0x04`)

Any `0x01` signature consumed *inside* EVM execution — including ERC-1271 (`Permit`, orders, SIWE), execution-time `ThresholdAuthenticator` or `DelegateAuthenticator` PQ leaves, or `KEYSTORE.applySignedAccountChanges` called inside `calls` — as well as any `0x01` signature verified by a *custom* (non-canonical) validation-time contract authenticator on Full-AA chains, MUST be declared in `account_changes` via entry type `0x04`:

```
rlp([
  0x04,               // DEP_ENTRY_TYPE
  scheme_auth,        // 20-byte canonical PQ scheme authenticator address
  msg_ref,            // 32-byte digest OR 1-byte sentinel (0x01 = sender_sig_hash, 0x02 = payer_sig_hash)
  actorId             // 32-byte actorId = keccak256(scheme_auth ‖ pubkey)
])
```

- **`msg_ref` resolution:**
  - `len(msg_ref) == 32`: resolves directly to `msg_hash = bytes32(msg_ref)` (used for ERC-1271 `replaySafeHash`, execution-time `approvalDigest(replaySafeHash, configHash)`, and other off-chain digests).
  - `msg_ref == 0x01` (`MSG_REF_SENDER_SIG_HASH`): resolves to `sender_sig_hash`.
  - `msg_ref == 0x02` (`MSG_REF_PAYER_SIG_HASH`, valid only when `payer` is non-empty): resolves to `payer_sig_hash`.
  - Any other `msg_ref` byte string invalidates the transaction. The 1-byte sentinels allow custom validation-time contract authenticators on Full-AA chains to bind `0x01` PQ signatures to `sender_sig_hash` or `payer_sig_hash` without hashing those digests into `account_changes`.
- Policy grants for external callers are installed by a call from the account and executed by the caller with zero signature bytes in `calls` calldata, so they need no `0x04` entry.
- Because `account_changes` is inside `sender_sig_hash` and `payer_sig_hash`, declared dependencies are **immutable and non-malleable** with zero elision rules, and **heterogeneous senders** (e.g., a secp256k1 EOA submitting a PQ user's `Permit`) are supported natively.
- At most `MAX_DEPS_PER_TX` entries of type `0x04` are permitted per transaction. Each entry MUST name a canonical PQ `SCHEME_AUTH` and a non-zero `actorId`.

#### Stateless Required-Signature Extraction

From any `tx_payload`, a node extracts the transaction's ordered dependency list `tx_deps_raw` **statelessly** before executing any EVM code or recovering any signature:

1. **`sender_auth`:** with `sender_auth = authenticator (20) ‖ data`, append `extract_auth_signatures(authenticator, data, sender_sig_hash)`.
2. **`payer_auth` (when `payer` is a 20-byte address):** with `payer_auth = authenticator (20) ‖ data`, append `extract_auth_signatures(authenticator, data, payer_sig_hash)`.
3. **Each `0x03` config-change entry:** let `chain_id_for_digest = (channel == 0) ? block.chainid : 0` (EIP-8130: `0 = Local` binds `block.chainid`, `1 = Multichain` binds `0`), compute `digest = changesDigestForChain(sender, chain_id_for_digest, sequence, updates)`, and append `extract_auth_signatures(auth_authenticator, auth_data, digest)`. This MUST be the same digest EIP-8130's try-apply computes, otherwise an aggregated `0x03` would be proven over one digest and authenticated over another, and silently skipped. Because a `Multichain` digest is chain-independent, its witness entry and proven signature are reusable on every chain that replays the batch.
   - Static encoding validity of `0x01` references in `0x03.auth` and membership of their extracted signatures in `PROVEN_SIGNATURES` are **transaction-validity requirements** (never skipped). If static extraction and `PROVEN_SIGNATURES` verification succeed, dynamic state checks (`sequence == current`, counter non-saturation, live `CONFIG` scope/expiry on `sender`) still follow EIP-8130's **try-apply** skip rule.
4. **Each `0x04` entry:** resolve `msg_ref` to `msg_hash` and append `(scheme_auth, msg_hash, actorId)`.

Let `required_signatures(tx) = deduplicate_and_sort(tx_deps_raw)` be the canonically sorted (lexicographically by `scheme_auth ‖ msg_hash ‖ actorId`), deduplicated list of proven signatures required by `tx`, and let `TX_DEPS(tx)` be `tx_deps_raw` deduplicated in first-seen extraction order.

#### Intrinsic Gas

Each `0x01` signature (including each `0x01` PQ leaf extracted from `ThresholdAuthenticator` or `DelegateAuthenticator`) is charged `<SCHEME>_AGG_COST`, and each `0x00` (`INLINE`) auth or composite leaf `<SCHEME>_INLINE_COST`, to the party that chose it, following the AA Transaction Type's split between sender-intrinsic gas and `payer_auth_cost`:

- Signatures from `sender_auth` and `0x03` config-change `auth` are charged to sender-intrinsic gas (inside `gas_limit`).
- Signatures from `payer_auth` are charged to `payer_auth_cost` (outside `gas_limit`, bounded by `MAX_AUTHENTICATION_GAS`). The payer chooses `payer_auth` after the sender has signed `gas_limit`, so no part of the payer's authentication may draw from the sender's budget.
- Each `0x04` entry adds `DEP_INTRINSIC_GAS + <SCHEME>_AGG_COST` to sender-intrinsic gas (inside `gas_limit`, paid even if call execution reverts).

Charges are deterministic regardless of whether the builder satisfies a signature via STARK or inline fallback.

**Inline payer bound.** The AA Transaction Type meters `payer_auth` bytes at `10` gas per token, so an inline PQ `payer_auth` costs at least `<SCHEME>_INLINE_COST + 10 × tokens(SCHEME_AUTH ‖ 0x00 ‖ pubkey ‖ signature)`. That is roughly 150,000 gas for `ML_DSA_44_AUTH`, 210,000 for `ML_DSA_65_AUTH`, 290,000 for `ML_DSA_87_AUTH`, and 310,000 for `LEANSPHINCS_AUTH` before `<SCHEME>_INLINE_COST`, all above the suggested `MAX_AUTHENTICATION_GAS` of 100,000. A chain that supports inline PQ payers MUST set `MAX_AUTHENTICATION_GAS` at or above this bound for each such scheme; otherwise inline `payer_auth` is invalid for that scheme and payers use `0x01`, which costs `<SCHEME>_AGG_COST` plus 53 metered bytes.

#### Transaction Context Surface and Simulation

The Transaction Context precompile at `TX_CONTEXT_ADDRESS` gains three read-only functions:

```solidity
function isSignatureProven(address authenticator, bytes32 hash, bytes32 actorId) external view returns (bool);
function dependencyCount() external view returns (uint256);
function dependencyAt(uint256 i) external view returns (address authenticator, bytes32 hash, bytes32 actorId);
```

- **Validation and execution availability:** Before transaction validation begins, the client populates `TX_CONTEXT` with `TX_DEPS(tx)` (once verified against `PROVEN_SIGNATURES`), and clears `TX_CONTEXT` when the transaction finishes. `isSignatureProven`, `dependencyCount`, and `dependencyAt` MUST be callable during **both** validation (supporting contract-executed `ThresholdAuthenticator`, `DelegateAuthenticator`, and custom authenticators on Full-AA chains) and call execution.
- `isSignatureProven` costs `IS_DEP_PROVEN_COST` (warm-`SLOAD`-equivalent) and returns `true` **iff** `(authenticator, hash, actorId)` is in **`TX_DEPS(tx)`** (strictly scoped to the current transaction to prevent cross-transaction freeloading).
- **Zero-change ERC-1271:** a token calling `account.isValidSignature(hash, sig)` carries a compact 54-byte signature (`sigType(1) ‖ SCHEME_AUTH(20) ‖ 0x01(1) ‖ actorId(32)`), or an aggregated `ThresholdAuthenticator` / `DelegateAuthenticator` blob. The signer signs `aggregatedDigest(replaySafeHash(account, chainId, hash))` and the submitting transaction declares `(SCHEME_AUTH, replaySafeHash(account, chainId, hash), actorId)` in a `0x04` entry. `Keystore.validateSignature` computes `digest = replaySafeHash(account, chainId, hash)` and invokes `authenticate(digest, data)`, which queries `TX_CONTEXT.isSignatureProven`, after which Keystore enforces live `_actors`, `expiry`, and `Scopes.isOperator(scope)`. Authorization for a dependency's signer is checked at *use*, never at declaration.
- **RPC simulation (`eth_call`, `eth_estimateGas`):** When simulating an unwrapped `tx_payload` without `pq_witness`, RPC nodes SHOULD populate `TX_DEPS(tx)` directly from `required_signatures(tx)` so wallets can estimate gas and simulate `0x01` transactions prior to signing.

### Transaction Encoding, `tx_hash`, and Network Wrapper

Mirroring EIP-4844, an aggregatable transaction has an **immutable canonical block encoding** and a **network wrapper encoding** for `eth_sendRawTransaction` and mempool gossip:

1. **Canonical block encoding (stored in `block.transactions`):**
   ```
   AA_TX_TYPE ‖ rlp(tx_payload)
   ```
   `tx_payload` never contains raw signatures for `0x01` references. Its outer RLP item is the 15-element `AA_TX_TYPE` list whose element `0` is the RLP byte string `chain_id`.
2. **Transaction hash (`tx_hash`):** as defined by `AA_TX_TYPE`,
   ```
   tx_hash = keccak256(AA_TX_TYPE ‖ rlp(body))
   ```
   where `body` is `tx_payload` without `sender_auth` and `payer_auth`. `tx_hash` never includes `pq_witness` and is **identical** across wallet submission, mempool propagation, FOCIL inclusion lists, STARK-aggregated blocks, and inline-fallback blocks. Because `pq_witness` also stays out of `tx_payload`, the canonical block encoding, and therefore `transactionsRoot`, is equally invariant, and it is deterministic even though FIPS 204 signing is hedged/randomized by default.
3. **Network encoding (`eth_sendRawTransaction` and `PooledTransaction`):**
   - A transaction with `len(required_signatures(tx)) == 0` uses the unwrapped canonical encoding `AA_TX_TYPE ‖ rlp(tx_payload)`.
   - A transaction with `len(required_signatures(tx)) >= 1` travels wrapped as a 2-element RLP list whose element `0` is itself an RLP list (`tx_payload`), disambiguating wrapped vs. canonical encodings in `O(1)` at the first inner RLP prefix byte (`block.transactions` MUST reject the wrapped form):
     ```
     AA_TX_TYPE ‖ rlp([ tx_payload, pq_witness ])
     pq_witness = [ [scheme_auth, msg_hash, pubkey, signature], ... ]
     ```
   - **Strict 1-to-1 witness matching:** `pq_witness` MUST have exact length `len(required_signatures(tx))` in canonical sorted order (`(scheme_auth_i, msg_hash_i, keccak256(scheme_auth_i ‖ pubkey_i)) == required_signatures(tx)[i]`), with zero duplicate or unreferenced entries, and every `(pubkey_i, signature_i)` MUST pass native scheme verification over `aggregatedDigest(msg_hash_i)` before inline Keystore validation runs.

### Mempool Chunk Aggregation and Propagation

(Per EIP-8288, adopted.) Aggregatable transactions enter the mempool as `[tx_payload, pq_witness]`. Mempool aggregators MAY batch pending transactions and fold their raw signatures into a single recursive STARK chunk covering the canonically sorted, deduplicated union of their `required_signatures(tx)` (bounded by `MAX_DEPS_PER_WRAPPER`), gossiping `[[tx_payload_1..k], chunk_stark]` (or `[tx_hash_1..k, chunk_stark]`) after verifying the proof. `chunk_stark` uses the `block_stark_proof` encoding defined in [Block Validity](#block-encoding-header-commitments-and-block-validity).

Because a STARK proves only **stateless proven signatures** `(scheme_auth, msg_hash, actorId)` — not nonces, balances, or Keystore state — if one transaction in a chunk is later invalidated (e.g., by a nonce conflict or actor revocation), the chunk proof remains valid for all other transactions in the chunk.

### Block Encoding, Header Commitments, and Block Validity

`block.transactions` contains every `tx_payload` **verbatim**, leaving `transactionsRoot` and every `tx_hash` untouched.

Let `required_signatures(block)` be the canonically sorted, deduplicated union of `required_signatures(tx)` across all `tx` in `block.transactions`. The execution `BlockBody` / `ExecutionPayload` carries `pq_block_witness`:

```
pq_block_witness = [
  block_stark_proof,      // empty bytes when unused, else recursive STARK (EIP-8288)
  inline_fallback_sigs    // canonically sorted list of [scheme_auth, msg_hash, pubkey, signature]
]
```

The execution `BlockHeader` commits to two 32-byte fields:

- `proven_signatures_hash`: `bytes32(0)` if `required_signatures(block)` is empty, else `keccak256(rlp(required_signatures(block)))`.
- `pq_witness_hash`: `bytes32(0)` if `required_signatures(block)` is empty (in which case `pq_block_witness` MUST be `[0x, []]`), else `keccak256(rlp(pq_block_witness))`.

Commitments in `BlockHeader` bind the exact witness to the block hash (preventing p2p witness-swapping DoS) while keeping bulky proofs and fallback signatures in the body so nodes MAY prune `pq_block_witness` payloads older than `MIN_EPOCHS_FOR_PQ_WITNESS` (mirroring EIP-4844 blob pruning) without affecting `transactionsRoot` or historical header verification.

Where `block_stark_proof` (if non-empty) is `rlp([stark_proof, proof_signatures])`, and `proof_signatures` is a list of `[scheme_auth, msg_hash, key_ref]` entries, deduplicated and sorted by the proven signature each denotes. `key_ref` is the 32-byte public key when `scheme_auth == LEANSPHINCS_AUTH` and the `actorId` otherwise. Each entry denotes:

- the proven signature `(scheme_auth, msg_hash, actorId)`, with `actorId = keccak256(scheme_auth ‖ key_ref)` for `LEANSPHINCS_AUTH` and `actorId = key_ref` otherwise;
- the EIP-8288 dependency triple `(scheme, data_hash, verification_key_hash)`, with `scheme` the circuit id registered for `scheme_auth` in `AGGREGATION_VK_REGISTRY`, `data_hash = aggregatedDigest(msg_hash)`, and `verification_key_hash = key_ref`.

For `LEANSPHINCS_AUTH` this triple is EIP-8288's leanSPHINCS dependency unchanged: the 32-byte key is its own `verification_key_hash`. For other schemes, EIP-8288's generic `verify(msg, hash(pub), (pub, sig))` transformation is instantiated with `hash(pub) = keccak256(scheme_auth ‖ pub)`, so the `verification_key_hash` is the `actorId` and the circuit checks the witnessed key against it. `stark_proof` carries:

- one recursive STARK whose public inputs commit to the triples of `proof_signatures`, in order, via `block_deps_hash` as defined in EIP-8288, each proving a valid signature over `aggregatedDigest(msg_hash)`;
- a `depth_counter` public input bounding recursion (decremented at each recursive step, base cases valid at `0`, aggregators set `max(children) + 1`);
- per-scheme verification keys referenced as 32-byte commitments in `AGGREGATION_VK_REGISTRY`, with verifier data supplied as witness.

Block validation constructs the unified set `PROVEN_SIGNATURES`:

1. Verify `proven_signatures_hash` and `pq_witness_hash` against `required_signatures(block)` and `pq_block_witness`, and require `len(rlp(pq_block_witness)) <= MAX_PQ_BLOCK_WITNESS_BYTES`.
2. If `block_stark_proof` is non-empty, require `proof_signatures` to be canonically sorted and deduplicated, compute `block_deps_hash` from its triples, verify `stark_proof` against it, and add the proven signature of every entry to `PROVEN_SIGNATURES`.
3. Require `inline_fallback_sigs` to be canonically sorted and deduplicated by `(scheme_auth, msg_hash, actorId)`; for each `[scheme_auth, msg_hash, pubkey, signature]`, verify the native scheme signature over `aggregatedDigest(msg_hash)` and add `(scheme_auth, msg_hash, keccak256(scheme_auth ‖ pubkey))` to `PROVEN_SIGNATURES`.
4. Require every signature in `required_signatures(block)` to be present in `PROVEN_SIGNATURES`.
5. **Bloat bounds:**
   - Every tuple in `inline_fallback_sigs` MUST be in `required_signatures(block)` and MUST NOT duplicate a signature already proven by `block_stark_proof`.
   - The number of signatures in `block_stark_proof` not in `required_signatures(block)` (left over from partially invalidated mempool chunks) MUST NOT exceed `MAX_EXTRA_BLOCK_SIGNATURES`.
6. **Inline fallback verification budget:** Each tuple in `inline_fallback_sigs` consumes `(<SCHEME>_INLINE_COST - <SCHEME>_AGG_COST)` of **fallback verification gas**, and the block total MUST NOT exceed `MAX_FALLBACK_VERIFICATION_GAS`. Fallback verification gas is uncharged (the sender still pays only `<SCHEME>_AGG_COST`) and separate from block gas: it does not count against `block.gas_limit`, toward `gas_used` for the base fee update, or toward the remaining gas FOCIL uses to excuse an omitted inclusion-list transaction. A builder's choice between `block_stark_proof` and `inline_fallback_sigs` therefore never changes the block's gas, its base fee, or its inclusion-list obligations, while worst-case verification stays bounded by `block.gas_limit`, `MAX_FALLBACK_VERIFICATION_GAS`, and `MAX_PQ_BLOCK_WITNESS_BYTES`.

### FOCIL

An inclusion-list entry for an aggregatable transaction carries `[tx_payload, pq_witness]` with raw signatures (or a standalone 1-tx proof) — never a multi-tx chunk that cannot be split — and counts toward IL size.

A builder facing an IL-forced aggregatable transaction MUST include `tx_payload` **verbatim** (byte-for-byte, including `sender_auth` and `payer_auth`, which `tx_hash` does not cover) and MAY satisfy its signatures in **either** `block_stark_proof` **or** `inline_fallback_sigs`. Because the raw signature travels in the IL entry, **an IL entry is always satisfiable regardless of prover availability** — censorship resistance never depends on the proof system being live, and fallback never alters `tx_hash`.

The FOCIL remaining-gas check excludes fallback verification gas, so falling back cannot make a block "full" for the purpose of omitting an IL transaction. `MAX_FALLBACK_VERIFICATION_GAS` MUST be at least the fallback cost of every signature that one slot's inclusion lists can carry, so a builder without a prover can always satisfy every IL. Exhausting the fallback budget on non-IL transactions is not a valid reason to omit an IL transaction; the builder must prove or drop those transactions instead.

### Sequencing

This design supports clean phased rollout with zero user or Keystore migration:

1. **Inline authenticators first:** ship `ML_DSA_*_AUTH` / `LEANSPHINCS_AUTH` supporting `0x00` (native verification) — or ship the `0x01` network wrapper and `pq_block_witness` with `inline_fallback_sigs` active first so wallets already emit `0x01` + `pq_witness` from day one.
2. **STARK aggregation activation:** enable `block_stark_proof` in `pq_block_witness`. Builders move signatures from `inline_fallback_sigs` into `block_stark_proof` with zero wallet changes, zero `tx_hash` changes, and identical `actorId`s in Keystore.

## Rationale

**One actor, two representations.** Deriving `actorId = keccak256(SCHEME_AUTH ‖ pubkey)` identically in `0x00` and `0x01` — inside the same canonical `SCHEME_AUTH` contract — means an account registers a PQ key once and never migrates between standalone inline verification and block-level STARK aggregation.

**Pairing lattice (`ML-DSA`) and stateless hash-based (`leanSPHINCS`) authenticators.** Lattice-based ML-DSA (FIPS 204, EIP-8355) provides NIST compliance, cloud KMS/HSM support, and fast verification, while `leanSPHINCS` (EIP-8288) relies solely on Keccak-256 hash security with 32-byte public keys and native Lean Ethereum STARK circuits. Supporting both behind the uniform `SCHEME_AUTH` interface hedges cryptographic family risk without favoring one ecosystem.

**Reusing the EIP-8288 circuit.** A validator must rebuild every dependency triple from `proof_signatures` to compute `block_deps_hash`, and a leanSPHINCS triple contains the public key, which cannot be recovered from an `actorId`. Carrying the 32-byte key in place of the `actorId` costs no extra bytes and lets the EIP-8288 leanSPHINCS circuit run unchanged, without proving Keccak over `scheme_auth ‖ pubkey` inside the STARK. Keys longer than 32 bytes go through EIP-8288's hash-of-key transformation anyway, and choosing `actorId` as that hash means their triples are built from proven signatures alone. Binding the representation through `aggregatedDigest` happens outside the circuit, in `data_hash`, so the circuit never needs to know which representation it is proving.

**Direct top-level composite extraction over `0x04` self-reference.** Because `account_changes` is covered by `sender_sig_hash` and `payer_sig_hash`, requiring top-level `ThresholdAuthenticator` or `DelegateAuthenticator` authorizations to declare `0x04` entries over `sender_sig_hash` would create a hash cycle. Extracting `0x01` leaves directly from `sender_auth`, `payer_auth`, and `0x03.auth` (bounded by EIP-8130's depth-2 composition rules) eliminates the cycle with zero `0x04` overhead, while 1-byte `msg_ref` sentinels (`0x01`, `0x02`) cover custom validation-time authenticators on Full-AA chains.

**EIP-4844-style `tx_payload` + `pq_witness` / `pq_block_witness` over rewriting authorization at inclusion.** `AA_TX_TYPE` already computes `tx_hash` over the body and excludes `sender_auth` and `payer_auth`, so swapping an inline signature for an aggregated reference at inclusion would not change `tx_hash`. It would still change the block encoding and `transactionsRoot`, the metered authentication bytes, and the intrinsic gas (`<SCHEME>_INLINE_COST` versus `<SCHEME>_AGG_COST`), so the sender's charge would depend on the builder's choice, and the raw signatures would be stored in the block body permanently. Fixing the representation in `tx_payload` at signing time (`0x01 ‖ actorId`) and carrying raw signatures only in `pq_witness` and the header-committed `pq_block_witness` keeps gas deterministic, keeps the canonical block encoding identical across STARK inclusion and inline fallback, allows pruning bulky fallback signatures after `MIN_EPOCHS_FOR_PQ_WITNESS`, and needs no elision rules in any signature hash.

**`0x04` `DeclareDependency` over a wrapper authenticator (`AGG_WRAP`).** A separate wrapper authenticator has a different address than `SCHEME_AUTH`, conflicting with Keystore's `config.authenticator == authenticator` check and forcing migration or duplicate actor registration; it also only worked when the *sender* used a PQ authenticator. Putting execution-time claims in a signed `0x04` `account_changes` entry keeps them non-malleable, supports heterogeneous senders (e.g., a secp256k1 sender submitting a PQ `Permit`), and populates `TX_CONTEXT` for both validation and execution.

**Authorization inline.** A block proof is order-independent; authorization is order-dependent (revocation, expiry, scope, nonces must bind to block position). Splitting strictly at the cryptographic check keeps the proof circuit signature-only and preserves exact revocation semantics.

## Backwards Compatibility

No changes to `Keystore.sol`, canonical non-PQ authenticators, `ThresholdAuthenticator`, `DelegateAuthenticator`, or existing transaction types. Transactions not using `0x01` references are unaffected and carry no `pq_witness`; blocks without `0x01` references set `proven_signatures_hash` and `pq_witness_hash` to `bytes32(0)` and carry an empty `pq_block_witness`. Standalone `0x00` (`INLINE`) transactions remain permanently valid on every chain and in every block.

## Security Considerations

**Proof soundness and witness binding.** Soundness of `block_stark_proof` is consensus-critical; `AGGREGATION_VK_REGISTRY` entries are 32-byte commitments and verifier data is witness-checked. Committing both `proven_signatures_hash` and `pq_witness_hash` in `BlockHeader` prevents p2p peers from swapping or malleating `pq_block_witness` for a given block hash.

**Encoding non-malleability.** `sender_auth` and `payer_auth` sit outside both signature hashes and outside `tx_hash`, so a third party relaying a transaction could otherwise pad them without changing `tx_hash`, inflating the metered authentication bytes the sender or payer pays for and producing distinct block encodings of one transaction. `0x01` `SCHEME_AUTH` data MUST therefore be strictly 33 bytes (`0x01 ‖ actorId`), `DelegateAuthenticator` wrapping a `0x01` leaf MUST have exact length, and any `ThresholdAuthenticator` blob carrying a `0x01` leaf MUST satisfy `data == abi.encode(config, approvals)` byte-for-byte. The same reasoning requires the two representations to sign different messages: if an aggregated signature also verified inline, anyone holding `pq_witness` could rewrite `0x01 ‖ actorId` into `0x00 ‖ pubkey ‖ signature`, keeping `tx_hash` while changing the block encoding and raising the sender's gas from `<SCHEME>_AGG_COST` to `<SCHEME>_INLINE_COST` plus several kilobytes of metered bytes, enough to push a tight `gas_limit` over. Signing `aggregatedDigest(hash)` for `0x01` and `hash` for `0x00` makes each representation unforgeable from the other.

**Fallback and inclusion lists.** If fallback verification gas counted against `block.gas_limit`, a builder holding a valid STARK could include the same transactions with `inline_fallback_sigs` instead, consume the block's remaining gas for free, and omit an IL transaction as not fitting. Keeping fallback verification gas in its own budget, excluded from base fee accounting and the FOCIL remaining-gas check, removes that lever.

**Cross-tx freeloading and witness/dependency DoS.** `isSignatureProven` MUST return `true` only for signatures in the executing transaction's own `TX_DEPS(tx)`. `pq_witness` MUST match `required_signatures(tx)` 1-to-1 with no duplicate or unused tuples. Unreferenced STARK signatures from partially invalidated mempool chunks are capped by `MAX_EXTRA_BLOCK_SIGNATURES`, dead or duplicate entries in `inline_fallback_sigs` are forbidden, and `MAX_PQ_BLOCK_WITNESS_BYTES` plus `MAX_FALLBACK_VERIFICATION_GAS` bound both block size and worst-case verification CPU time.

**`leanSPHINCS` invocation bound for high-volume signers.** `leanSPHINCS` keys are parameterized for at most `2^30` distinct messages per key (each message randomly selects FORS leaves). While ordinary user accounts never approach `2^30` signatures, high-volume payers using `PAYER` actors under `LEANSPHINCS_AUTH` MUST track signature volume and rotate to a fresh `PAYER` actor in the Keystore well before `2^30` distinct sponsored transactions (or use `ML_DSA_*_AUTH` / `SLH-DSA`, which have no `2^30` bound).

**Replay, revocation exactness, and prover independence.** Consumers resolve signers against live `_actors[actorId][account]`, `scope`, and `expiry` inline at the transaction's block position, so a block proof cannot resurrect revoked or expired actors. Because FOCIL entries carry raw signatures and builders can satisfy them via `inline_fallback_sigs` without mutating `tx_payload`, censorship resistance never depends on prover liveness.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
