# DISCRETE-AUTH-SPEC-001 — Authorization suites, policy outputs and recovery

| | |
|---|---|
| Status | Non-normative draft v0.3 |
| Date | 2026-12-16 |
| Scope | Surviving a cryptanalytic break of the primitives Discrete relies on, ML-DSA-65 first |
| Based on | `master` `a39f0c2`, PQ wire format and ownership model docs, design reviews by Chi and Mira |

## 1. Summary

Every Discrete spend key already carries a hash anchor. The wallet derives a 32-byte seed
ξ = HKDF-SHA3-256(seedMaster, domain) and calls `ML-DSA.KeyGen_internal(ξ)`. FIPS 204
computes ρ = SHAKE256(ξ ‖ k ‖ l)[0..32] and stores ρ as the first 32 bytes of the public
key. A lattice break lets an attacker forge signatures or recover (s1, s2), but not ξ,
because ξ is a SHAKE preimage. So knowing ξ proves ownership with nothing but a hash.

This holds for every key the reference code has ever produced, back to genesis
(section 8.1). The protocol therefore only needs **dormant rules** that switch on when a
break is proven or a height is scheduled:

1. a registry of primitives and suites with a `RECOVERY_ONLY` state;
2. a commit-reveal rescue that proves knowledge of ξ;
3. a NUMS canary that activates `RECOVERY_ONLY` automatically on a proven forgery;
4. a hash-based (SLH-DSA) destination for rescued coins.

Policy outputs (recoverable, vault, guarded) are optional extras on top.

A break of the math becomes a scheduled upgrade, not a confiscation.

## 2. Goals and non-goals

Goals:

- A break of ML-DSA-65 does not mean loss of coins, provided the network switches the
  primitive to `RECOVERY_ONLY`.
- Zero extra bytes on unspent outputs until the rules fire.
- ML-DSA and ML-KEM breaks are handled independently.
- Suite state changes only by consensus rule at a known height or by a proven canary
  spend, deterministically under reorgs, mempool revalidation and history sync.
- A fixed set of policy templates; no script language.
- No expiry: the right to rescue never lapses.

Non-goals:

- Protection against seed theft. Lifeboat-style recovery protects against cryptanalysis
  only; seed theft needs a vault or guarded output with an independent key (section 6.5).
- Dual-PQ (hybrid KEM) delivery: a separate spec after HQC is standardized.
- A break of SHA3/SHAKE: every commitment depends on it, so it is outside the model.
- Hidden-amount constructions and supply proofs: only the interface points (section 10).
- Who decides a manual activation: only the mechanics are specified here.

## 3. Design principles

1. **Policy lives in `spendCommit`.** A new domain `discrete-pq-policy-commit-v1`
   replaces `discrete-pq-spend-commit-v1` for policy outputs. Output types `0x10` and
   `0x11` keep their layout; the policy becomes visible only when spent.
2. **Authorization and delivery are separate axes.** The ownership suite is named in the
   policy; the delivery suite is given by the output type. A single monolithic suite id
   would force an ownership migration when only the KEM breaks, and vice versa.
3. **Domain separation prevents downgrade.** Legacy and policy commitments use different
   domains. Passing a policy output off as legacy requires a SHA3-256 preimage.
4. **Recovery is never an OR alternative in normal operation.** An OR policy is as weak as
   its weakest scheme. The recovery path is accepted only in `RECOVERY_ONLY`.
5. **Cryptanalysis breaks primitives, not suites.** Emergency transitions are keyed by
   primitive and applied atomically to every suite that uses it.
6. **Minimal consensus change:** fixed templates, one new input form, digest v3,
   nullifier v2, a state table.

## 4. Primitives, suites and lifecycle

### 4.1 Primitives

| primitiveId | Primitive | Used by |
|---|---|---|
| `0x01` | ML-DSA-65 | suites `0x0001`, `0x0002`, DiscretePower block signatures |
| `0x02` | SLH-DSA-SHAKE-192s | suite `0x0101` |
| `0x03` | ML-KEM-768 | delivery suite `0x10` |

An emergency transition (canary or manual activation) is declared for a primitive and
applies atomically to every suite built on it. A suite's effective state is the worst of
its primitives' states and its own scheduled state.

### 4.2 Ownership suites

| suiteId | Name | Scheme | Role |
|---|---|---|---|
| `0x0001` | `LEGACY_MLDSA65` | ML-DSA-65, domain `discrete-pq-spend-commit-v1` | every existing output; no recovery key |
| `0x0002` | `MLDSA65` | ML-DSA-65 (FIPS 204) | primary key in a policy |
| `0x0101` | `SLHDSA_SHAKE_192S` | SLH-DSA-SHAKE-192s (FIPS 205) | rescue destination, recovery key, vault second key |

`0x0003–0x00FF` are reserved for future primary schemes, `0x0102–0x01FF` for hash-based
recovery schemes.

### 4.3 Ownership states

There are three states. `RECOVERY_ONLY` is terminal. There is no `RETIRED` state for
ownership: only the normal path is ever switched off, and the right to rescue is
permanent, because an expiry date on ownership would contradict "no confiscation".

| State | Normal path | Rescue (recovery key or ξ) | Next |
|---|---|---|---|
| `ACTIVE` | yes | no | `DEPRECATED` or `RECOVERY_ONLY` |
| `DEPRECATED` | only for outputs created below the deprecation height | no | `RECOVERY_ONLY` (planned or on a break) |
| `RECOVERY_ONLY` | no | yes, forever | — (terminal) |

Consensus cannot check at creation time that an output avoids a deprecated suite, because
the policy is hidden in `spendCommit`. The rule is enforced at spend time instead: the
normal path is rejected if the output was created at or above the deprecation height of
its primary suite.

Transitions never go backwards. Each transition is a hard-fork table entry or a proven
canary spend. Nodes revalidate the mempool at each activation height.

### 4.4 Delivery suites

The delivery suite is given by the output type: `0x10` is ML-KEM-768 + ChaCha20-Poly1305
with `out-context-v2`; `0x11` (coinbase) and `0x12` (rescue, section 8.5) have no
delivery. A KEM break exposes privacy but cannot steal coins, so delivery suites only use
`ACTIVE`, `DEPRECATED` and `RETIRED`.

## 5. Spend-key hash anchor (derivation invariant)

The rescue in section 8 is only sound while every spend key is seed-derived. This was
accidental; it is now a rule:

| Risk | Protection | Status |
|---|---|---|
| liboqs upgrade or a changed derand patch alters keygen | `dsa_keygen_from_seed` checks ρ in `detail::validate_dsa_keygen_seed`, clears the secret key and throws on mismatch; note in `external/liboqs/UPSTREAM.md` | implemented (PR #9), unit-tested |
| random keygen used for a spend key | random `dsa_keygen()` removed; tests use seeded keys | implemented (PR #9) |
| HKDF derivation or domain changes | known-answer test with vectors computed outside this code base | implemented |
| the test exists but never runs | `PqDomainsTests` added to the CI security job | implemented |
| import of a raw ML-DSA secret | no such path: wallets import only seedMaster or the mnemonic; keep it that way | verified |
| third-party wallets (JS web wallet, hardware) | normative test vectors (section 5.1) in their test suites | open |
| a new signature scheme in the registry | admission rule: the public key must commit to a hash of its seed, or the scheme must carry a separate recovery commitment | spec rule |

Consensus cannot verify that someone else's key is anchored; only the owner knows ξ. The
protection lives in wallet code, tests and this spec.

### 5.1 Test vectors

seedMaster = `000102…1f` (32 bytes, counting up).

| Value | Hex |
|---|---|
| ξ = HKDF-SHA3-256(seedMaster, `discrete-pq-spend-root-v1`) | `56e791279e5d6af0ffd876fb54bc739d8ea53c59f15a9bdb3c587c333a92c17a` |
| spend pub[0..32] = SHAKE256(ξ ‖ 06 ‖ 05)[0..32] | `05cdbf2bc06e0c0c1e11efd24b4defe7253055512d80479a7a09884c484cea27` |
| SHA3-256(spend pub) | `c1e326f1c0134e10c5314ad5047138b6fcf76b9f1ab71458e6806ae4428691b1` |
| ξ_d = HKDF(seedMaster, `discrete-pq-deposit-spend-v1` ‖ LE32(7)) | `e7e984ab361ae47440fb5e7842cf5112165c90e1915a4805eea51c669c123d68` |
| deposit pub[0..32] | `133ac8cf3eff208063bf0705f8e09f74ca32fa26a9943ed93654eb7aefecb10d` |
| SHA3-256(deposit pub) | `39e9d6002d3391edd1e2037d5454b38358d4996d75ea5260d1015536f81c597a` |

ξ and ρ were computed independently in Python (`hmac` + `hashlib.sha3_256`,
`hashlib.shake_256`); the full-key hashes were cross-checked against OpenSSL's ML-DSA-65 and pin
wallet-restore compatibility.

## 6. Policy outputs (optional)

### 6.1 Encoding

A policy is 70 bytes:

| Field | Size | Value |
|---|---|---|
| `version` | 1 | `0x01` |
| `template` | 1 | `0x01` RECOVERABLE, `0x02` VAULT, `0x03` reserved (inheritance), `0x04` SINGLE, `0x05` GUARDED |
| `primarySuite` | LE16 | e.g. `0x0002`, or `0x0101` for SINGLE rescue destinations |
| `primaryKeyHash` | 32 | SHA3-256(`discrete-pq-policy-key-v1` ‖ primaryPub) |
| `recoverySuite` | LE16 | `0x0101`, or `0` for SINGLE |
| `recoveryKeyHash` | 32 | SHA3-256(`discrete-pq-recovery-key-v1` ‖ recoveryPub), or zero for SINGLE |

```
policyHash  = SHA3-256("discrete-pq-policy-v1" || policy)
spendCommit = SHA3-256("discrete-pq-policy-commit-v1" || policyHash || rho)
```

Unknown `version`, `template` or suite values are rejected at spend time.

### 6.2 Templates

| Template | Normal path | Recovery path (`RECOVERY_ONLY` only) | Use |
|---|---|---|---|
| `0x01` RECOVERABLE | primary signature | recovery signature | one-transaction rescue without revealing ξ |
| `0x02` VAULT | primary **and** recovery signatures | recovery signature | cold storage with an offline key |
| `0x04` SINGLE | primary signature | — | rescue destination on `0x0101` |
| `0x05` GUARDED | primary alone, but only into an unvaulting output with `unlockHeight = h + T` | recovery key may claw back before `h + T`, ignoring `unlockHeight` | daily key plus cold claw-back key |

### 6.3 Addresses and the account registry

A sender needs only the recipient's `policyHash`, not the 1952-byte `spend_pub`. Address
v2 = ML-KEM view pub ‖ `policyHash`, about 1.9 KB shorter. H-I-A-C registry records v2
hold the same. Linkability is unchanged: one `policyHash` per wallet is revealed at spend
time, as `spend_pub` is today.

### 6.4 Recovery-key derivation

- recovery seed = HKDF-SHA3-256(seedMaster, `discrete-pq-recovery-root-v1`);
- SK.seed, SK.prf and PK.seed (3 × 24 bytes) are expanded from it with SHAKE256 for
  SLH-DSA-SHAKE-192s;
- the existing mnemonic yields the recovery key without a new backup. This diversifies
  algorithms, not secrets, which is enough against cryptanalysis.

### 6.5 Protecting new outputs from seed theft

An independent recovery key protects against theft of the main seed only if all four hold:

1. **Independent secret:** a separate mnemonic on a separate device. A key from
   `recovery-root-v1` of the same seed is stolen with the seed. Mining sends seedMaster to
   the daemon, so a mining machine is always hot.
2. **The recovery key is needed on the normal path:** VAULT or GUARDED. RECOVERABLE does
   not help: the thief simply spends with the main key.
3. **No bypass:** ξ-rescue never applies to policy outputs, and the keys behind an H-I-A-C
   number cannot be changed with the main key alone. The registry is immutable today;
   this is a binding rule for any future rotation.
4. **Everything under the same policy:** change and deposit addresses use the same
   recovery key.

Not protected: outputs created before switching to a vault, privacy (the thief holds the
view key), and simultaneous theft of both secrets.

## 7. Spending

### 7.1 Input fields

| Field | Size | When |
|---|---|---|
| `prevTxid`, `prevOutIndex` | 32 + LE32 | always |
| `form` | 1 | `0x01` LEGACY, `0x02` POLICY |
| `path` | 1 | `0x00` NORMAL, `0x01` RECOVERY |
| `policy` | 70 | `form = POLICY` |
| `primaryPub` | suite-defined (1952 for ML-DSA-65, 48 for SLH-DSA-192s) | NORMAL |
| `recoveryPub` | suite-defined (48) | RECOVERY, and NORMAL for VAULT |
| `rho` | 32 | always |
| `sigPrimary` | suite-defined (3309 for ML-DSA-65, 16 224 for SLH-DSA-192s) | NORMAL |
| `sigRecovery` | suite-defined (16 224) | RECOVERY, and NORMAL for VAULT |

### 7.2 Digest v3 and nullifier v2

`discrete-pq-tx-sign-v2` already exists in `PqDerive.cpp` (chainId, v1 body, per-input
`keyRef` and `inputIndex`) and is gated by `PQ_TRANSCRIPT_V2_HEIGHT`, still unscheduled.
Digest v3 uses domain `discrete-pq-tx-sign-v3`, builds on v2 and adds per input `form`,
`path`, `policyHash`, hashes of revealed keys and `rho`. `keyRef` grouping is kept:
policy inputs with the same `policyHash` share the first group input's signatures.
Signature fields are excluded. In VAULT both signatures sign the same digest.

```
nullifier_v2 = SHA3-256("discrete-pq-nullifier-v2" || policyHash || rho || prevTxid || LE32(prevOutIndex))
```

Every outpoint has exactly one nullifier, fixed by the form of its output (legacy → v1,
policy → v2), whatever path spends it, including rescue reveals and sweeps.

### 7.3 Policy input verification

```cpp
bool verifyPolicyInput(const PqInputV3& in, const Output& prev, uint32_t h,
                       const Hash& digest, const Tx& tx) {
    Policy p = parsePolicy(in.policy);             // version 1, template in {1, 2, 4, 5}
    Hash ph = sha3("discrete-pq-policy-v1", in.policy);
    require(sha3("discrete-pq-policy-commit-v1", ph, in.rho) == prev.spendCommit);

    SuiteState st = suiteState(p.primarySuite, h);
    if (in.path == NORMAL) {
        bool fresh = prev.creationHeight >= deprecationHeight(p.primarySuite);
        require(st == ACTIVE || (st == DEPRECATED && !fresh));
        require(keyHash(in.primaryPub) == p.primaryKeyHash);
        require(verifySig(p.primarySuite, in.primaryPub, digest, in.sigPrimary));
        if (p.tmpl == VAULT) {
            require(recoveryKeyHash(in.recoveryPub) == p.recoveryKeyHash);
            require(verifySig(p.recoverySuite, in.recoveryPub, digest, in.sigRecovery));
        }
        if (p.tmpl == GUARDED) require(allOutputsAreUnvaulting(tx, p, h));
    } else {                                        // RECOVERY
        require(p.tmpl != SINGLE && st == RECOVERY_ONLY);   // SINGLE has no recovery key
        require(suiteState(p.recoverySuite, h) == ACTIVE);
        require(recoveryKeyHash(in.recoveryPub) == p.recoveryKeyHash);
        require(verifySig(p.recoverySuite, in.recoveryPub, digest, in.sigRecovery));
        require(allOutputsUseActiveDeliverySuites(tx, h));
    }
    return true;
}
```

A LEGACY input verifies as today, plus: suite `0x0001` is `ACTIVE`, or `DEPRECATED` with
the output created below the deprecation height, and no RecoveryBinding exists for its
`spend_pub`.

## 8. Rescue of legacy outputs (ξ-rescue)

### 8.1 Which outputs can be rescued

Verified against `master` `a39f0c2`: `deriveSpendSeed` = HKDF-SHA3-256(seedMaster,
`discrete-pq-spend-root-v1`), passed as ξ to `OQS_SIG_ml_dsa_65_keypair_derand`; the
patched `crypto_sign_keypair_derand` in vendored liboqs 0.13.0 computes
ρ = SHAKE256(ξ ‖ 6 ‖ 5). Every keygen call site in `src/` goes through `PqSeed`.

| Outputs | ξ reproducible | Why |
|---|---|---|
| ordinary wallet outputs (main key) | yes, from the mnemonic or wallet file | one `spend_pub` per wallet |
| Spec-1 deposit addresses | yes, one ξ per index | HKDF(seedMaster, `deposit-spend-v1` ‖ LE32(index)) |
| SingleKeyIndex deposits | yes | on the main key |
| coinbase | yes | `deriveMinerPqKeys` always uses the wallet's main key |
| genesis Treasury Reserve | yes, if the offline mnemonics are kept | `admin-tools` uses the same derivation |
| third-party wallet keys | unknown | depends on their derivation; needs the vectors in 5.1 |
| keys from random keygen | — | no random spend-key path exists since PR #9 |
| lost seed | no | lost without any break too |

Many outputs on one key is the norm: all non-deposit outputs and all coinbase of a wallet
share one `spend_pub`.

### 8.2 Protocol

1. **Commit.** C = SHA3-256(`discrete-pq-rescue-commit-v1` ‖ chainId ‖ root ‖ D), where
   root is the Merkle root over pairs (ξ_i, H(spend_pub_i)) for the main and deposit keys
   and D is the destination `policyHash` (SINGLE on `0x0101`). Tree:
   `leaf_i = SHA3-256("discrete-pq-rescue-leaf-v1" || xi_i || SHA3-256(spend_pub_i))`,
   `node = SHA3-256("discrete-pq-rescue-node-v1" || left || right)`, an odd node is
   promoted unchanged (never duplicated), and
   `root = SHA3-256("discrete-pq-rescue-root-v1" || LE32(n) || treeRoot)`. While the suite is
   `ACTIVE`, a commit rides as an extra-field tag in an ordinary fee-paying transaction.
   A standalone `TX_RESCUE_COMMIT` (`0x05`) with no inputs and `TX_FREE_REG`-style PoW is
   accepted only in `RECOVERY_ONLY`, when the owner has no spendable coins. Node state per
   commit: 32-byte hash and height. Committing early, long before any crisis, removes the
   race entirely.
2. **Finality.** A reveal is valid only when both the commit and the `RECOVERY_ONLY`
   activation (canary block or manual activation height) are at depth ≥ K =
   2 × `CRYPTONOTE_FINALITY_DEPTH` = 20. No node accepts a reorg deeper than 10 blocks, so
   neither can disappear. Nodes do not relay premature reveals; wallets never build them.
3. **Reveal.** `TX_RESCUE_REVEAL` (`0x06`) carries the commit's block id, a Merkle proof,
   ξ_i, `spend_pub_i` and the legacy outpoints with their `rho`. Consensus checks
   ρ = SHAKE256(ξ_i ‖ 6 ‖ 5)[0..32], depth, that the commit block is on this chain, and
   each input's legacy `spendCommit`. Each input yields exactly one RescueOutput.
4. **RecoveryBinding.** A confirmed reveal creates an immutable binding
   H(spend_pub) → D, a consensus state separate from the UTXO set. The earliest commit
   (block height, then position in block) followed by a valid reveal wins; a reveal citing
   a later commit is invalid. If a reorg drops the reveal itself, anyone may re-include the
   same transaction: its outputs are fully determined and pay D. Once bound, the normal
   path for that `spend_pub` is disabled forever, whatever the suite state, because ξ
   yields the full secret key. Later key rotation follows D's policy, never a new reveal.
5. **Sweep.** Remaining outputs of a bound key can be moved by anyone holding their
   opening data: `rho_C` is public for coinbase; for ordinary outputs only the owner (or
   whoever broke ML-KEM) knows `rho`. The result can only be RescueOutputs paying D, so a
   sweep can neither steal nor bury coins.
6. **RescueOutput** (type `0x12`, no KEM delivery, like coinbase):
   `rho = SHA3-256("discrete-pq-rescue-output-v1" || chainId || legacyOutpoint || D)`,
   with `legacyOutpoint = prevTxid || LE32(prevOutIndex)` as in `inputsHash` and the nullifier,
   `spendCommit = SHA3-256("discrete-pq-policy-commit-v1" || D || rho)`,
   `unlockHeight = 0`, amount = input amount minus a fee under a consensus cap. Owners find
   these outputs without KEM scanning, so rescue works even if ML-KEM is broken too.
   Privacy deliberately yields to guaranteed delivery.
7. **Legacy only.** ξ-rescue never applies to policy outputs; otherwise a seed thief could
   bypass a vault.
8. **No expiry.**

Network splits: K protects only within the finality rule. If the network splits deeper
than 10 blocks and is stitched manually, bindings whose commit lies in the common prefix
are preserved. Only an owner who both committed and revealed after the split is at risk:
ξ is public and the other branch may see an attacker commit first. Hence wallets do not
reveal while their node sees a competing branch, and commits should be made early.

Phase 2 outputs additionally carry amount openings or a balance proof in a sweep.

## 9. Canaries

A valid signature under a canary key is a proof of break that consensus can check by
itself. Only that may switch a primitive to `RECOVERY_ONLY` automatically. Automation is
safe here because the trigger confiscates nothing, it only enables rescue, and it cannot
be faked without a real break. The idea follows BitMEX Research's canary for Bitcoin; the
difference is that in Discrete the trigger enables rescue, not a freeze.

### 9.1 NUMS canary (first release)

```
rho_c = SHAKE256("discrete-pq-canary-nums-v1" || chainId || 0x00)[0..32]
t1_c  = SHAKE256("discrete-pq-canary-nums-v1" || chainId || 0x01)[0..1920]
pk_c  = rho_c || t1_c   (1952 bytes, ML-DSA-65 encoding)
```

Any 1920-byte string is a valid packed t1 (6 × 256 ten-bit coefficients), so no rejection sampling is needed. chainId (the genesis id, as in `txSigningDigestV2`) makes mainnet and testnet canaries distinct. Nobody knows a secret for `pk_c`; a short secret almost surely does not exist. A valid
signature implies forgery (SelfTargetMSIS) or a SHAKE break.

Consensus rules:

1. Canary keys are derived from chainId as above and are therefore distinct per network.
2. A canary output is an ordinary legacy output with
   `spendCommit = SHA3-256("discrete-pq-spend-commit-v1" || pk_c || rho_out)` and public
   `rho_out`. Anyone may fund it; the treasury may seed a bounty.
3. If the block at height h contains a valid spend of a canary output, its primitive
   enters `RECOVERY_ONLY` from h + 1, atomically for all suites on it. Until that block is
   at depth K the activation is not final and reveals are forbidden.
4. Manual activation by hard fork remains for breaks the canary does not catch.

### 9.2 Limits

- A stealthy attacker steals instead of claiming the bounty. The canary catches public
  breakthroughs (a lab or researcher publishing), not silent ones.
- Key-recovery (MLWE) attacks, the class of the Anthropic result of 2026-11-30, do not
  help against a NUMS key: there is nothing to recover.
- An ML-KEM break is not caught; it exposes privacy but cannot steal coins.

### 9.3 Ceremony canary (research)

n participants with a common ρ_c publish t_i = A·s1_i + s2_i and destroy s_i;
t = Σ t_i, then Power2Round. This would catch MLWE key recovery. Open: the summed secret
has norm up to n·η, outside the standard ML-DSA distribution, so it must be shown that a
valid signature can be produced from it and that one honest participant suffices; a
malicious participant could also silently turn it into a NUMS key without a proof that
t_i is well formed (lattice ZK, e.g. LaZer).

## 10. Coinbase, DiscretePower and hidden amounts

**Coinbase.** Today coinbase `spendCommit` derives from `signerSpendPub` and a
deterministic `rho_C`. Option A: coinbase extra tag `0x08` carries the producer's policy
(70 bytes); consensus requires `primaryKeyHash = H(signerSpendPub)` while ML-DSA is
`ACTIVE`, and in `RECOVERY_ONLY` accepts any policy on an `ACTIVE` suite (e.g. SLH-DSA),
bound to the block by the block signature over extra. Option B: keep coinbase legacy and
rescue it by sweep to D after a binding.

**DiscretePower.** Block signatures are ML-DSA-65 over the DiscretePower digest. Block and
coinbase validity do not depend on suite state; `RECOVERY_ONLY` restricts spends only, so
mining continues. A forgeable block signature makes outsourcing and pools possible
(non-outsourceability and the rev D delegation tiers stop holding), but yespower stays
intact. Block signing gets its own registry entry and migration spec.

**Hidden amounts (Phase 2).** Ownership is orthogonal to amounts: Phase 2 outputs are
born as policy outputs; `discrete-pq-ct-mask-v1` stays separate. Amount commitments get a
third axis, a commitment suite with the same states; the `alreadyGeneratedCoins` reserve
cap becomes its invariant. Turnstile: leaving a commitment suite that is `DEPRECATED` or
`RECOVERY_ONLY` requires opening the amount or proving it under an independent suite, so
the old pool's supply is audited exactly when its cryptography is in doubt. Inflation
already circulating inside the pool is detected and bounded, not undone.

## 11. Sizes

Dormant rules cost nothing until they fire. Approximate, from digest fields, without
framing:

| Case | Unspent output | Input |
|---|---|---|
| legacy, today | 1176 B | ≈ 5329 B |
| RECOVERABLE, normal | 1176 B | ≈ 5401 B |
| RECOVERABLE or VAULT, recovery | 1176 B | ≈ 16 412 B |
| VAULT, normal | 1176 B | ≈ 21 673 B |
| ξ-rescue | — | commit ≈ 32 B (+ PoW in `RECOVERY_ONLY`); reveal ≈ 1984 B + 68 B per outpoint |

SLH-DSA-192s verification is much slower than ML-DSA-65; vault fee and DoS rules need
benchmarks. SLH-DSA-SHAKE-192s is recommended (category 3, matching ML-DSA-65, one hash
family); SHAKE-128s halves the signature (7856 B) at category 1.

## 12. Open questions

### 12.1 Decided layering (2026-12-16)

Rescue is built in layers, each covering what the previous one cannot:

1. **ξ commit-reveal** (section 8) in the Phase 1 dormant hard fork. It needs only hashes
   and covers every output back to genesis.
2. **Wallets commit early by default** (12.2), so in practice no owner is exposed to the
   reveal race when a break comes.
3. **RECOVERABLE policy outputs for new coins** (section 6) next. A break then costs one
   SLH-DSA signature, ξ is never revealed and the key is not burned. Legacy outputs still
   need layer 1.

A hash-based STARK proof of knowledge of ξ (one transaction, ξ stays secret) stays a
research item and is not scheduled. Rejected: always-on hybrid ML-DSA + SLH-DSA
signatures (about 16 KB more per input, forever), stateful hash signatures such as
XMSS/LMS (state reuse after a wallet restore leaks the key), and any freeze of legacy
outputs (contradicts "no confiscation").

### 12.2 Default early commit

- **Timing.** The wallet adds its rescue commit to its first ordinary outgoing
  transaction, and again whenever its key set grows past what the last commit covers. The
  earliest commit for a key wins (8.2 step 4), so the first commit for a key is effectively
  final. Its destination D must therefore be final too: SLH-DSA key derivation from
  `discrete-pq-recovery-root-v1` (6.4) and the SINGLE policy encoding (6.1) must be frozen
  before any wallet commits.
- **Key coverage.** One root covers the main key and deposit keys `0..N-1`, with N above
  the wallet's highest used index plus its lookahead window. A key outside every commit
  needs a new commit, and no earlier commit can exist for it, so a later commit is safe.
- **Encoding before the fork.** `parseTransactionExtra` has no default case: an unknown
  tag byte is consumed and parsing resumes at the next byte, so the payload after a bare
  `0x09` would be read as further tags. Depending on the payload bytes that fails the
  parse, which drops a real payment id, or invents a fake public key, nonce or payment id.
  A bare `0x09` therefore must not appear on chain before Phase 1. Before the fork a
  commit can ride in `TX_EXTRA_NONCE` (`0x02`, length-prefixed, ignored by today's
  parsers), with its own nonce sub-tag. It must not use sub-tag `0x00`, which is the
  payment id. Phase 1 then accepts commits found in blocks before the fork, provided the
  carrier is frozen first. Open: freeze the nonce carrier now and let wallets commit
  before Phase 1, or wait for a length-prefixed `0x09` that Phase 1 defines.
- **Cost and privacy.** About 35 bytes in an ordinary transaction, inside the 3200-byte
  free extra allowance, so no extra fee. The commit is a hash and reveals nothing. It marks
  a transaction as "made by a committing wallet", which says little once every wallet does
  it.

### 12.3 Addresses after a binding

Once a reveal binds `H(spend_pub)` to D, the legacy key is public and dead for normal use.

- **Payments that arrive later** at the bound key can be swept only to D (8.2 step 5).
  The sender knows the output's `rho` and can sweep it too, but only to D, so nothing is
  lost. The fee cap applies.
- **Account numbers.** An H-I-A-C record keeps pointing at the bound key, because the
  registry is immutable. Open: should resolution of a bound key return D's address v2, or
  should wallets refuse to pay it? Either way, nothing may let the bound key's holder change
  the record (6.5 rule 3).
- **Wallets** switch receiving to the policy address for D after a reveal, refuse to build
  outputs to a bound key, and from `RECOVERY_ONLY` onwards refuse to build outputs to any
  legacy-suite address.

### 12.4 Other open questions


- How `TX_PQ_V2` / transcript v2 map onto the activation table.
- Final K and the relation to first-seen finality.
- Coinbase option A or B.
- RescueOutput fee cap and minimum amount.
- SLH-DSA-SHAKE-192s or 128s.
- Do the LaZer/LNP22 parameters for hidden amounts grow the ring degree n? The Anthropic
  result scales along that axis.
- Ceremony canary (9.3), a canary ladder with reduced (k, l), and whether to add a
  BitMEX-style look-back window before a trigger.
- Hash-based STARK proof of knowledge of ξ as a future alternative to commit-reveal: no
  reveal of ξ, one transaction, no prior commit.
- Inheritance template `0x03`.

## 13. Roadmap

| Phase | Content | Consensus change |
|---|---|---|
| 0 (this branch) | hash-anchor guard and tests (merged in PR #9); this spec; registry scaffolding with every primitive and suite `ACTIVE`; NUMS canary key derivation; rescue commit/reveal and RescueOutput construction as a library with test vectors, not wired into validation | none |
| 1 | dormant hard fork together with `PQ_TRANSCRIPT_V2_HEIGHT`: registry, `RECOVERY_ONLY`, `TX_RESCUE_COMMIT`/`REVEAL`, RescueOutput `0x12`, SINGLE on `0x0101`, NUMS canary | yes, dormant |
| 2 | wallet `rescue` command and default early commit (12.2); testnet drill with forced activation; emergency release kit where manual activation is a height choice | none |
| next | RECOVERABLE policy outputs for new coins (12.1 layer 3) | yes |
| later | VAULT and GUARDED policy outputs, STARK proof of knowledge of ξ (research), ceremony canary, Phase 2 with commitment suite and turnstile | yes |

## References

- NIST FIPS 204, ML-DSA: https://doi.org/10.6028/NIST.FIPS.204
- NIST FIPS 205, SLH-DSA: https://doi.org/10.6028/NIST.FIPS.205
- BitMEX Research, "Avoiding An Unnecessary Quantum Freeze": https://www.bitmex.com/blog/Avoiding-An-Unnecessary-Quantum-Freeze
- CIRG, "Initial Assessment of Anthropic's Findings on Lattice Cryptography" (2026-11-30): https://cirg.org
- Discrete PQ wire format and ownership model: https://docs.discrete.cash
