---
title: Native Authenticator Delegation
description: An EOA designator committing root authority to a stateless authenticator, with an optional code delegate
author: Chris Hunter (@chunter-cb) <chris.hunter@coinbase.com>
discussions-to: https://ethereum-magicians.org/t/TBD
status: Draft
type: Standards Track
category: Core
created: 2026-12-10
requires: 2, 2718, 2929, 3541, 3607, 7702, 8130, 8141, 8151, 8430
---

## Abstract

This proposal defines an account designator, `0xef0101 ‖ commitment [‖ codeDelegate]`, that moves an EOA's root authority from its secp256k1 key to a 32-byte commitment to a stateless [EIP-8130](./eip-8130.md) `IAuthenticator` contract and an `actorId`, and optionally points the account's execution at a separate code delegate. The protocol authenticates such an account by calling the authenticator named in the authorization, and checking that the authenticator and the `actorId` it returns hash to the stored commitment. Any signature scheme (P-256, WebAuthn, ML-DSA, threshold multisig) can therefore become an account's root key with no smart-account deployment, no storage, and no witness beyond the authorization itself. The root actor is an admin key: it originates transactions and changes authority, while application signatures and session keys belong to the account's code. An authority change travels inside the transaction that uses it, as an [EIP-8430](./eip-8430.md) account change entry or an [EIP-8141](./eip-8141.md) frame. It is signed by the account's current authority and covered by the transaction's nonce. Installing the designator permanently retires the account's original secp256k1 key. This proposal replaces [EIP-7851](./eip-7851.md) and takes over its `0xef0101` prefix.

## Motivation

**Root-key agility without migration.** Hardcoding curves into transaction validation limits cryptographic agility, and a full smart account carries deployment, storage, and per-wallet validation logic that nodes must simulate. Storing a 32-byte commitment to an `(authenticator, actorId)` pair in the account's code lets an existing EOA adopt a passkey, a post-quantum scheme, or a threshold multisig as its root key, at the same address, with validation that is one code read plus one bounded `STATICCALL` to a stateless verifier.

**Authority separate from execution.** Wallet execution logic is large and changes often. Authentication logic is small and should almost never change. Keeping them in separate contracts (the authenticator, and an optional code delegate) means a bug in wallet code cannot rotate or bypass the account's root key, and an account that wants no wallet code at all stays code-free apart from its 35-byte designator.

**One account model across transports.** [EIP-8430](./eip-8430.md) AA transactions and [EIP-8141](./eip-8141.md) frame transactions both need a way to authenticate accounts whose keys are not secp256k1. This proposal defines one designator, one authentication rule, and one authority-change message that both transports apply identically.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119) and [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174).

`‖` denotes byte concatenation.

### Constants

| Name | Value | Description |
|------|-------|-------------|
| `AUTH_DESIGNATOR_PREFIX` | `0xef0101` | Prefix of an auth designator. Any other unused `0xef01xx` version would work equally (see [Rationale](#why-0xef0101)) |
| `AUTH_ONLY_LENGTH` | `35` | Designator length without a code delegate |
| `AUTH_AND_CODE_LENGTH` | `55` | Designator length with a code delegate |
| `AUTH_COMMITMENT_TYPE` | `0x7904` | Domain of a root-actor commitment |
| `AUTH_CHANGE_TYPE` | `0x7903` | Signing domain of an authority-change digest |
| `AUTH_CHANGE_ENTRY` | `0x05` | [EIP-8430](./eip-8430.md) `account_changes` entry type for an authority change |
| `AUTH_CHANGE_ADDRESS` | TBD | Authority-change precompile for [EIP-8141](./eip-8141.md) frame transactions |
| `AUTH_CODE_COST` | `11000` | Designator deposit, `200 × AUTH_AND_CODE_LENGTH`, charged for every designator write regardless of the resulting length |
| `AUTH_READ_COST` | `2100` | Cold read of the authenticated account's designator, charged when authentication calls an authenticator contract |
| `ENTRY_POINT` | `address(0xaa)` | Caller of authenticator `STATICCALL`s, as in [EIP-8141](./eip-8141.md) |

`K1_AUTHENTICATOR`, `K1_AUTH_COST`, and `MAX_AUTHENTICATION_GAS` are as defined in [EIP-8430](./eip-8430.md). On chains without EIP-8430, `K1_AUTHENTICATOR = address(1)`, `K1_AUTH_COST = 5100`, and `MAX_AUTHENTICATION_GAS` is a chain parameter (suggested `100000`).

### Relationship to EIP-7851

This proposal replaces [EIP-7851](./eip-7851.md). A chain that activates this proposal MUST NOT activate EIP-7851. There is no `SETSELFDELEGATE` opcode, the 23-byte `0xef0101 ‖ delegate` form does not exist, and account code beginning with `0xef0101` has only the meaning defined here. Retiring an account's secp256k1 key happens only by installing a root commitment through an [authority change](#authority-changes).

### Auth Designator

An account is **auth-designated** when its code is exactly one of:

```
0xef0101 ‖ commitment (32)                       // 35 bytes
0xef0101 ‖ commitment (32) ‖ codeDelegate (20)   // 55 bytes
```

For an auth-designated account `A`:

- `rootCommitment(A) = code(A)[3:35]`
- `codeDelegate(A) = code(A)[35:55]` if `len(code(A)) == 55`, otherwise none

A **root actor** is an `(authenticator, actorId)` pair, and its commitment is:

```
root_commitment(authenticator, actorId) = keccak256(AUTH_COMMITMENT_TYPE ‖ authenticator ‖ actorId)
```

with `authenticator` as 20 bytes and `actorId` as 32 bytes. `A`'s root actor is any pair whose commitment equals `rootCommitment(A)`. The designator stores only the hash; wallets keep the preimage.

In the 55-byte form, `codeDelegate != address(0)`. [EIP-3541](./eip-3541.md) prevents contract creation from deploying code that begins with `0xef`, so only the mechanisms in this proposal can write a designator.

### Authenticator Interface

The authenticator is a contract implementing the [EIP-8130](./eip-8130.md) stateless verification interface:

```solidity
interface IAuthenticator {
    /// @notice Verifies `data` over `hash` and returns the authenticated actor identifier,
    ///         or bytes32(0) if verification fails.
    function authenticate(bytes32 hash, bytes calldata data) external view returns (bytes32 actorId);
}
```

### Root Authentication

An **auth blob** has the shape `authenticator (20) ‖ data`, as `sender_auth` does in [EIP-8430](./eip-8430.md). The same blob format is used in every transport.

`authenticate_root(A, hash, auth)` succeeds when all of the following hold:

1. `A` is auth-designated and `len(auth) >= 20`. Let `authenticator = auth[0:20]` and `data = auth[20:]`.
2. If `authenticator == K1_AUTHENTICATOR`: `len(data) == 65` as `r ‖ s ‖ v`, `s <= secp256k1n / 2` per [EIP-2](./eip-2.md), `v ∈ {27, 28}`, and the recovered address `signer = ecrecover(hash, v, r, s)` is non-zero and not `A`. Let `actorId = bytes32(uint256(uint160(signer)))`.
3. Otherwise: a `STATICCALL` from `ENTRY_POINT` to `authenticator` with calldata `abi.encodeCall(IAuthenticator.authenticate, (hash, data))`, value `0`, and gas `min(available_gas, MAX_AUTHENTICATION_GAS)` succeeds and returns exactly 32 bytes with a non-zero value. Let `actorId` be that value.
4. `root_commitment(authenticator, actorId) == rootCommitment(A)`.

The **cost** of root authentication is `K1_AUTH_COST` in case 2, and `AUTH_READ_COST` plus the gas consumed by the `STATICCALL` in case 3. The commitment hash is covered by these costs.

A designated account MAY rotate to a different secp256k1 key by committing to `(K1_AUTHENTICATOR, bytes32(uint256(uint160(newKey))))`. Step 2 rejects a signature that recovers the account itself, so a commitment to the account's own key can never authenticate.

### Authority Changes

An **authority change** installs a new root commitment on a transaction's sender and optionally sets, keeps, or clears its code delegate. It travels inside the transaction, is signed by the sender's current authority, and is covered by the transaction's nonce. It is the only way to write or rewrite a root commitment.

#### Change Fields

| Field | Description |
|-------|-------------|
| `commitment` | New root commitment, `root_commitment(authenticator, actorId)` for the new root actor |
| `code_delegate` | Empty to keep the current code delegate, 20 zero bytes to clear it, or a 20-byte address to set it |
| `auth` | Auth blob over `auth_change_digest`, produced by the sender's current authority |

#### Change Digest

```
auth_change_digest = keccak256(AUTH_CHANGE_TYPE ‖ rlp([
  chain_id,        // the transaction's chain ID
  sender,          // the transaction's sender
  nonce,           // the transaction's sender nonce
  commitment,
  code_delegate
]))
```

`chain_id`, `sender`, and `nonce` are taken from the enclosing transaction, not carried in the change: `nonce_sequence` for [EIP-8430](./eip-8430.md) (where `nonce_key` is `0`), and `tx.nonce` for [EIP-8141](./eip-8141.md). A change is therefore valid in exactly one transaction slot, and including that transaction consumes it.

#### Eligibility and Authorization

| `code(sender)` before the change | Eligible | `auth` must satisfy |
|---|---|---|
| Empty | Yes | `auth[0:20] == K1_AUTHENTICATOR`, and `auth[20:]` is a canonical `r ‖ s ‖ v` signature over `auth_change_digest` recovering `sender` |
| `0xef0100 ‖ target` (23 bytes) | Yes | Same as empty |
| Auth-designated | Yes | `authenticate_root(sender, auth_change_digest, auth)` |
| Any other code | No | — |

`commitment` MUST be 32 bytes, and `len(code_delegate)` MUST be `0` or `20`.

#### Resulting Code

Let `next_delegate` be:

- If `code_delegate` is empty: `target` when the current code is `0xef0100 ‖ target`, `codeDelegate(sender)` when the sender is auth-designated, otherwise none.
- If `code_delegate` is 20 zero bytes: none.
- Otherwise: `code_delegate`.

Applying a valid change sets `code(sender) = AUTH_DESIGNATOR_PREFIX ‖ commitment`, followed by `‖ next_delegate` when `next_delegate` is not none. The change does not modify the account nonce; the transaction's own nonce update consumes it.

A pre-existing [EIP-7702](./eip-7702.md) delegation therefore carries over as the code delegate unless the change replaces or clears it, so an EOA keeps its wallet code when it migrates. A change that re-states the sender's current commitment is valid, and is how a code-delegate-only change is expressed in a frame transaction.

#### Ordering

In every transport, the change is applied before the sender is authenticated, and the sender is authenticated against the resulting designator. The transaction that installs a commitment is therefore always signed by a root actor that opens it. Because the protocol sees only the hash, this is what guarantees a new commitment is usable: a commitment no key can open makes the installing transaction invalid instead of locking the account.

### ECDSA Retirement

Once an account is auth-designated, its original secp256k1 key authorizes nothing at the protocol level:

- A transaction of type `0x00`–`0x04`, or any other type authenticated by recovering the sender with secp256k1, whose sender is auth-designated is invalid. Auth-designated code is not an [EIP-3607](./eip-3607.md) exemption.
- An [EIP-7702](./eip-7702.md) authorization whose authority is auth-designated is invalid and skipped.
- [EIP-8430](./eip-8430.md) and [EIP-8141](./eip-8141.md) authenticate auth-designated accounts only through [root authentication](#root-authentication), which never accepts the account's own key.
- No mechanism returns an auth-designated account to empty code or to an `0xef0100` indicator.

On chains that also activate [EIP-8151](./eip-8151.md), `ecrecover` returns zero for an auth-designated account's original key, because its code is neither empty nor an `0xef0100` indicator. Without EIP-8151, contracts that verify secp256k1 signatures with `ecrecover` still accept that key.

### EVM Semantics

For an auth-designated account `A`:

- **Code execution.** Every code-executing operation targeting `A` (`CALL`, `CALLCODE`, `DELEGATECALL`, `STATICCALL`, EIP-8430 `calls`, and EIP-8141 frames except where [overridden](#designator-code)) executes the code at `codeDelegate(A)` with [EIP-7702](./eip-7702.md) delegated-code semantics: only the first hop is followed, a precompile delegate yields empty code, and access to `codeDelegate(A)` is charged warm or cold like an EIP-7702 delegation target. If `A` has no code delegate, it executes as empty code, so calls and value transfers to it succeed without running any code.
- **Code reading.** `EXTCODESIZE`, `EXTCODECOPY`, and `EXTCODEHASH` targeting `A` operate on its raw 35- or 55-byte designator. During delegated execution, `CODESIZE` and `CODECOPY` operate on the delegate's code. Both follow EIP-7702.

### EIP-8430 Integration

This section applies on chains where [EIP-8430](./eip-8430.md) is active. It extends EIP-8430's authenticator selector, its delegation entry, and its `account_changes` registry, and replaces its EIP-7851 rules.

#### Sender and Payer Authentication

When the named account is auth-designated, `sender_auth` authenticates `sender` only if `authenticate_root(sender, sender_sig_hash, sender_auth)` succeeds, and a non-empty `payer_auth` authenticates `payer` only if `authenticate_root(payer, payer_sig_hash, payer_auth)` succeeds. The root actor authorizes everything EIP-8430 allows the account's own key to authorize: originating, paying, and delegating. This replaces EIP-8430's rule for ECDSA-disabled accounts.

For accounts that are not auth-designated, EIP-8430 authentication is unchanged.

#### Authority Change Entry (`0x05`)

```
rlp([
  0x05,            // type: authority change
  commitment,      // bytes32
  code_delegate,   // empty | 20 bytes
  auth             // auth blob over auth_change_digest by the sender's current authority
])
```

Rules:

- At most one `0x05` entry per transaction, and a transaction MUST NOT contain both a `0x05` entry and a delegation entry (`0x01`). `code_delegate` covers delegation in the same step.
- `nonce_key` MUST be `0`, as for a delegation entry. `auth_change_digest` uses the transaction's `chain_id`, `sender`, and `nonce_sequence`.
- The entry is applied per [Authority Changes](#authority-changes). If the change is invalid, the transaction is invalid.
- `sender_auth`, and `payer_auth` when `payer == sender`, are authenticated against `code(sender)` **after** the entry is applied. A migrating EOA signs the entry with its secp256k1 key and signs `sender_auth` with its new root actor.

#### Delegation Entry (`0x01`)

On chains that activate this proposal, `disable_ecdsa` MUST be `0` in every delegation entry. Retiring the secp256k1 key without installing a replacement authority would leave the account uncontrollable, so keys are retired only by a `0x05` entry.

When `sender` is auth-designated, a delegation entry `rlp([0x01, target, 0])` changes only the code delegate, and is authorized by `sender_auth` through root authentication. This replaces EIP-8430's requirement that the delegating sender authenticate with its own secp256k1 key and have empty or `0xef0100` code.

- `target != address(0)` sets the 55-byte form with `codeDelegate = target`. `target == address(0)` sets the 35-byte form. The root commitment is unchanged.
- `nonce_key` MUST be `0`, as for every delegation entry.

#### Validation Flow

EIP-8430's [mempool acceptance](./eip-8430.md#mempool-acceptance) and [block execution](./eip-8430.md#block-execution) are extended as follows:

1. Structural validation additionally checks the `0x05` entry count and shape, its exclusion with `0x01`, `nonce_key == 0`, and `disable_ecdsa == 0` in any delegation entry.
2. Before authenticating the sender, nodes validate the `0x05` entry against current state and compute the resulting `code(sender)`. Sender authentication, and explicit self-pay payer authentication, use the resulting code.
3. In block execution, the entry is applied with the other `account_changes` (EIP-8430 step 3). The transaction is valid only if `sender_auth` authenticates against `code(sender)` after `account_changes` are applied.

#### Intrinsic Gas

| Component | Value |
|-----------|-------|
| `sender_auth_cost` | `K1_AUTH_COST` if `sender_auth[0:20] == K1_AUTHENTICATOR`, otherwise the [root authentication](#root-authentication) cost. `sender_auth` bytes are metered in `tx_payload_cost` per EIP-8430 |
| `payer_auth_cost` | As for `sender_auth_cost`, plus EIP-8430's `10` gas per token over `payer_auth` bytes. MUST NOT exceed `MAX_AUTHENTICATION_GAS` |
| `account_changes_cost` (`0x05`) | `AUTH_CODE_COST` plus the authentication cost of the entry's `auth` |
| `account_changes_cost` (`0x01` on a designated sender) | `AUTH_CODE_COST` instead of `DELEGATION_COST` |

Authenticator gas depends on state, so these components are computed during validation, as in [EIP-8130](./eip-8130.md). Each authenticator `STATICCALL` is bounded by `MAX_AUTHENTICATION_GAS`.

### EIP-8141 Integration

This section applies on chains where [EIP-8141](./eip-8141.md) is active.

#### Designator Code

In EIP-8141 frame dispatch, after the precompile and empty-code-hash checks, if `resolved_target` is auth-designated, the frame executes **designator code**:

- If `mode` is `VERIFY`:
  - Let `allowed_scope = frame.flags & APPROVE_SCOPE_MASK`. If `allowed_scope == APPROVE_SCOPE_NONE`, revert.
  - Let `sig_index = 0` if `allowed_scope & APPROVE_EXECUTION != 0`, else `sig_index = 1`.
  - Require that `tx.signatures[sig_index]` exists, has `scheme == ARBITRARY` and empty `msg`, and that `authenticate_root(resolved_target, compute_sig_hash(tx), sig.signature)` succeeds, with authenticator gas drawn from the frame's `gas_left`. Otherwise revert.
  - Apply the effects of `APPROVE(allowed_scope)`. No opcode executes; the protocol approves directly, as for default code.
- If `mode` is `SENDER` or `DEFAULT`: execute the code delegate per [EVM Semantics](#evm-semantics), or return successfully as empty code if there is none.

`VERIFY` frames targeting an auth-designated account never run its code delegate. `compute_sig_hash` elides the `ARBITRARY` entry's signature bytes because its `msg` is empty, so the auth blob signs over a hash that excludes itself.

#### `APPROVE` Restriction

`APPROVE` executed in code whose `ADDRESS` is an auth-designated account reverts. Only the protocol-defined `VERIFY` logic above can approve execution or payment for such an account.

#### Authority Changes in Frame Transactions

Frame transactions carry an authority change in an **`auth_change` frame**: a `DEFAULT`-mode frame with `flags == 0` and `target == AUTH_CHANGE_ADDRESS`, whose `data` calls the precompile:

```solidity
interface IAuthChange {
    /// @param codeDelegate empty keeps the current delegate, 20 zero bytes clears it, otherwise sets it.
    function applyAuthChange(bytes32 commitment, bytes calldata codeDelegate, bytes calldata auth) external;
}
```

- The precompile succeeds only as the top-level target of an `auth_change` frame in a frame transaction, while `sender_approved == false`, and at most once per transaction. Any other call reverts.
- The change applies to `tx.sender`, with `auth_change_digest` computed from `tx.chain_id`, `tx.sender`, and `tx.nonce`. The precompile does not modify the nonce: the sender's `APPROVE` consumes `tx.nonce` as usual.
- If the `auth_change` frame reverts, the transaction is invalid, as for a failed `VERIFY` frame.
- The designator write is charged as a code deposit of `AUTH_AND_CODE_LENGTH` bytes under the frame transaction's gas model, plus the authentication cost of `auth`.
- The effect is visible to later frames: the sender's `VERIFY` frame authenticates against the new commitment.
- On success the precompile SHOULD emit a log `AuthChanged(address indexed account, bytes32 commitment, address codeDelegate)`, with `codeDelegate = address(0)` when the resulting designator has none.

#### Public Mempool

- An `auth_change` frame MAY occupy the `deploy` position in each recognized validation prefix, in place of a `deploy` frame.
- A validation prefix whose frames are designator code authenticated by the secp256k1 path or a chain-accepted authenticator, `auth_change` frames, or EIP-8141's existing protocol-defined species MAY be evaluated directly. Otherwise the authenticator `STATICCALL` is simulated under EIP-8141's validation trace and opcode rules.
- Authenticator gas counts against `MAX_VERIFY_GAS`.

### Interaction with EIP-8130

On chains where [EIP-8130](./eip-8130.md) is also active:

- Installing a root commitment takes the place of EIP-8130's EIP-7851 retirement of an EOA's native key. EIP-8130's implicit secp256k1 self-actor is already inactive for auth-designated accounts, because their code is neither empty nor an `0xef0100` indicator.
- An auth blob on an auth-designated account whose authenticator and returned `actorId` open the root commitment holds every capability (`CONFIG`, `OPERATOR`, and `PAYER`). Otherwise the same `actorId` resolves through the Keystore as EIP-8130 specifies.
- The Keystore's `authenticateActor` SHOULD resolve the root actor the same way, so EVM consumers see the same authority as the protocol.

### Acceptance Policy

Chains choose which authenticators they accept on transaction validation paths (EIP-8430 `sender_auth`, `payer_auth`, and `0x05` `auth`, and EIP-8141 designator code and `auth_change` frames), following [EIP-8130](./eip-8130.md)'s acceptance policy: **permissive** chains accept any authenticator that returns within `MAX_AUTHENTICATION_GAS`, and **canonical-only** chains accept only a fixed set at enshrined costs. Wallets SHOULD NOT commit to a root actor whose authenticator the chain does not accept, because the account could then not originate or pay for transactions there.

## Rationale

### Why `0xef0101`?

It is the next designator version after [EIP-7702](./eip-7702.md)'s `0xef0100`. [EIP-7851](./eip-7851.md) used the same byte for a 23-byte ECDSA-disabled delegation, but this proposal replaces EIP-7851, and the two never coexist on a chain, so the byte has one meaning wherever this proposal is active. A chain that has already activated EIP-7851 can assign any other unused `0xef01xx` version without changing anything else in this proposal.

### Why Replace EIP-7851?

EIP-7851 lets wallet code retire the secp256k1 key and change its own delegate with `SETSELFDELEGATE`, which puts root authority in wallet code. It also allows retiring the key without installing any replacement authority. This proposal retires the key only by installing a root commitment, and puts both authority changes and delegate changes behind the root actor rather than behind wallet code.

### Why a Commitment?

The protocol already learns both halves of the root actor from every authorization: the authenticator from the auth blob, and the `actorId` from the authenticator's return value. Storing their hash rather than the pair costs no witness and saves 20 bytes per account. The designator stays a fixed 35 or 55 bytes whatever the authenticator, and `actorId` can itself commit to anything the authenticator understands, such as a threshold configuration or a Merkle root of keys. The cost is that the authenticator is not readable from state, so wallets keep the preimage, as they already must for any key.

The `0x05` entry carries only the new commitment, because the protocol could not check a preimage it does not otherwise use. Usability of the new commitment is instead proven by the installing transaction's own authentication, and the one property the hash hides, that the root actor is not the account's own secp256k1 key, is enforced at authentication time.

### Why No Version?

The root actor is an admin key. It signs only transactions and authority changes, and both are bound to the transaction nonce, so no signature it produces can be replayed. Application signatures, session keys, and their revocation belong to the account's code, which can manage them however the wallet needs. A design in which the root key also signs application messages needs a version in its commitment and signature digests, so that a rotation revokes outstanding signatures, and pays for it by voiding long-lived ones such as payment-channel vouchers on every rotation. Decoupling authority from execution avoids both.

### Why a Separate Signature for Authority Changes Only?

A change of authority must be approved by the old authority. Signing the transaction with the new one proves the new key opens the commitment before the change is accepted, which prevents an account from bricking itself with a wrong commitment. A code-delegate-only change does not change authority, so on EIP-8430 it rides on `sender_auth` through the existing delegation entry and costs no second signature, which matters for large post-quantum signatures.

### Why Does the Transaction Nonce Cover the Change?

An authority change, like an [EIP-8430](./eip-8430.md) delegation entry, is part of the transaction that uses it. Binding its digest to the transaction's chain, sender, and nonce makes it valid in exactly one transaction slot, and inclusion consumes that slot. No separate counter or extra nonce increment is needed, and because nonces only increase, an old change can never be replayed, even after the account returns to an earlier root actor. The cost is that changes are per chain and cannot be relayed: migrating on several chains takes one transaction per chain.

### Why Can't Delegate Code Approve or Change Authority?

The point of separating authority from execution is that wallet code cannot exercise root authority. If an EIP-8141 `VERIFY` frame ran the code delegate, or if delegate code could call `APPROVE` or write its own designator, a bug in the delegate would compromise the root key. Session keys and policies registered by the account's code act through calls into that code, made by callers that originate their own transactions, as with [EIP-8130](./eip-8130.md) policy grants. For the same reason, there is no recovery hook in the code delegate: recovery belongs in a threshold or guardian authenticator.

### Why a Precompile for Frame Transactions?

[EIP-8141](./eip-8141.md) has no `account_changes` field. A precompile that is only valid in the `deploy` position, before the sender approves, reproduces EIP-8430's "change, then authenticate" ordering without adding a frame mode. Restricting it to that position keeps the change bound to the transaction nonce and guarantees that the sender's `VERIFY` frame is signed by a root actor that opens the new commitment.

### Relationship to EIP-8130

[EIP-8130](./eip-8130.md)'s Keystore supports many actors per account with capability scopes and expiry. This proposal is a lighter layer: one root actor with full authority, committed to in code. The two compose. An account can keep its root actor in its designator and register scoped actors in the Keystore.

## Backwards Compatibility

Existing accounts and [EIP-7702](./eip-7702.md) delegations are unchanged, and no account is designated automatically. [EIP-3541](./eip-3541.md) ensures no deployed contract begins with `0xef`. This proposal replaces [EIP-7851](./eip-7851.md). A chain that has already activated EIP-7851 must either choose a different prefix or migrate existing 23-byte `0xef0101` accounts.

Tools that detect delegated EOAs by the `0xef0100` prefix will not recognize auth-designated accounts and need updating. As with EIP-7702, `EXTCODESIZE` on an auth-designated account is non-zero, so `isContract`-style checks report it as a contract. An account without a code delegate has non-zero code size but runs as empty code, so contract-signature checks (`isValidSignature`) and `onERC721Received` callbacks to it fail. Accounts that need either install a code delegate.

Designating an account is irreversible for its secp256k1 key. Legacy transactions and EIP-7702 authorizations signed by that key stop being valid.

## Test Cases

With `P = 0x1111111111111111111111111111111111111111` as an authenticator, `X = 0x2222…22` (32 bytes) as an `actorId`, `C = root_commitment(P, X) = keccak256(0x7904 ‖ P ‖ X)`, and `W = 0x3333333333333333333333333333333333333333` as a code delegate:

```
35 bytes: 0xef0101 ‖ C
55 bytes: 0xef0101 ‖ C ‖ 3333333333333333333333333333333333333333
```

Authority changes for sender `E`, each in a transaction whose `sender_auth` is signed by the root actor the change installs:

| Before | Change (`commitment`, `code_delegate`) | `auth` | Result |
|---|---|---|---|
| empty | `(C, empty)` | secp256k1 by `E` | 35-byte `C` |
| `0xef0100 ‖ W` | `(C, empty)` | secp256k1 by `E` | 55-byte `C ‖ W` |
| `0xef0100 ‖ W` | `(C, 20 zero bytes)` | secp256k1 by `E` | 35-byte `C` |
| 35-byte `C` | `(C, W)` | root actor `(P, X)` | 55-byte `C ‖ W` |
| 35-byte `C` | `(C', empty)` | secp256k1 by `E` | Invalid: ECDSA retired |
| empty | `(root_commitment(K1_AUTHENTICATOR, bytes32(E)), empty)` | secp256k1 by `E` | Invalid: `sender_auth` cannot open it, because root authentication rejects `E`'s own key |
| empty | `(C, empty)`, with `sender_auth` from an actor other than `(P, X)` | secp256k1 by `E` | Invalid: `sender_auth` does not open `C` |
| contract code | any | any | Invalid: not eligible |

EIP-8430 delegation entries:

| Before | Entry | Result |
|---|---|---|
| 55-byte `C ‖ W` | `[0x01, address(0), 0]` | 35-byte `C` |
| empty | `[0x01, W, 1]` | Invalid: `disable_ecdsa` must be `0` |

Commitment and digest test vectors are TBD.

## Reference Implementation

```python
PREFIX = bytes.fromhex("ef0101")
AUTH_COMMITMENT_TYPE = bytes.fromhex("7904")

def is_auth_designated(code: bytes) -> bool:
    return code[:3] == PREFIX and len(code) in (35, 55)

def root_commitment(authenticator: bytes, actor_id: bytes) -> bytes:
    return keccak256(AUTH_COMMITMENT_TYPE + authenticator + actor_id)

def authenticate_root(state, account, digest, auth) -> bool:
    code = state[account].code
    if not is_auth_designated(code) or len(auth) < 20:
        return False
    authenticator, data = auth[:20], auth[20:]
    if authenticator == K1_AUTHENTICATOR:
        signer = recover_canonical_rsv(digest, data)  # low-s, v in {27, 28}, len 65
        if signer is None or signer == account:
            return False
        actor_id = left_pad_32(signer)
    else:
        ok, ret = static_call(
            caller=ENTRY_POINT, to=authenticator,
            data=encode_authenticate(digest, data), gas=MAX_AUTHENTICATION_GAS,
        )
        if not ok or len(ret) != 32 or ret == bytes(32):
            return False
        actor_id = ret
    return root_commitment(authenticator, actor_id) == code[3:35]

def apply_auth_change(state, tx, commitment, code_delegate, auth):
    sender = tx.sender
    code = state[sender].code
    assert len(commitment) == 32 and len(code_delegate) in (0, 20)

    digest = keccak256(AUTH_CHANGE_TYPE + rlp([tx.chain_id, sender, tx.nonce, commitment, code_delegate]))
    if len(code) == 0 or (len(code) == 23 and code[:3] == bytes.fromhex("ef0100")):
        assert auth[:20] == K1_AUTHENTICATOR and recover_canonical_rsv(digest, auth[20:]) == sender
        current_delegate = code[3:23] if code else None
    elif is_auth_designated(code):
        assert authenticate_root(state, sender, digest, auth)
        current_delegate = code[35:55] if len(code) == 55 else None
    else:
        raise Invalid("sender not eligible")

    if len(code_delegate) == 0:
        next_delegate = current_delegate
    elif code_delegate == bytes(20):
        next_delegate = None
    else:
        next_delegate = code_delegate

    state[sender].code = PREFIX + commitment + (next_delegate or b"")
    # The caller then authenticates the sender against the new code; failure invalidates the transaction.
```

## Security Considerations

**Irreversible key retirement.** Installing a designator permanently retires the account's secp256k1 key at the protocol level. If the new root actor's key is lost, the account is unrecoverable unless the root actor itself provides recovery. In both transports the transaction that installs a commitment is authenticated by a root actor that opens it, so a wrong commitment or an unusable authenticator makes the transaction invalid rather than bricking the account.

**Commitment preimage.** The designator does not reveal the authenticator or `actorId`. Wallets MUST keep the preimage of every commitment they install. It can also be recovered from the authenticator named in any later transaction's auth blob together with the key material, but not from state alone.

**Per-chain migration.** Changes are bound to one chain. An account that migrates on one chain still has its secp256k1 key on every chain where it has not, and a compromised key can still act there. Users SHOULD migrate on every chain where the account holds value.

**Authenticator trust.** An account trusts its authenticator's code permanently. An upgradeable authenticator (a proxy, or code that depends on mutable state) hands control of every account that uses it to whoever can upgrade it. Authenticators SHOULD be immutable and stateless. Chains with a canonical-only acceptance policy limit validation to a reviewed set.

**Shared actors.** The same root actor MAY be committed to by several accounts, for example one passkey used on two accounts. Every digest this proposal authenticates binds the account: `auth_change_digest` includes `sender`, and the EIP-8430 and EIP-8141 signature hashes commit to the sender and payer, so a signature for one account cannot be replayed on another.

**Execution is still powerful.** Separating authority from execution protects the root key, not the account's assets. A code delegate runs as the account and can move its funds, and session keys it registers are only as safe as its code. What it cannot do is approve EIP-8141 frames, change the root commitment or the code delegate, or re-enable the secp256k1 key.

**Mempool denial of service.** Authenticator calls run during validation. Each is bounded by `MAX_AUTHENTICATION_GAS` (and by `MAX_VERIFY_GAS` on EIP-8141), and permissive chains MUST apply the EIP-8141 validation trace rules or equivalent storage and opcode restrictions so that validity depends only on state the mempool tracks. Because the designator stores only a hash, a node cannot reject an auth blob that names the wrong authenticator before calling it; permissive chains SHOULD rate-limit failed authentications per account. A pending transaction is invalidated when the sender's or payer's code, the sender's nonce, or state read by a non-canonical authenticator changes.

**Recovery.** There is no protocol fallback for a lost root key. Accounts that need social or multisig recovery SHOULD use a threshold or guardian authenticator as their root actor, or register recovery actors in the [EIP-8130](./eip-8130.md) Keystore.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
