# Codex task: auth-resilience phase 0 (no consensus change)

Base: `discretecoin/discrete` `master` (`231cbb8` or newer) with PR #9 applied. Spec:
`docs/auth-resilience/DISCRETE-AUTH-SPEC-001.md` (read sections 4, 5, 8 and 9 first).

## Goal

Land everything from the spec that can ship **without changing consensus**: library code,
constants and tests that the dormant hard fork (phase 1) will later wire into validation.
After this phase, a node built from this branch must accept and reject exactly the same
blocks and transactions as `master`.

## Already done (PR #9, cherry-picked onto discretecoin master)

- `dsa_keygen_from_seed` checks ρ = SHAKE256(ξ ‖ 6 ‖ 5)[0..32] in
  `detail::validate_dsa_keygen_seed`, clears the secret key and throws on mismatch;
- the random `dsa_keygen()` is removed; tests use seeded keys;
- `PqDomainsTests`: `SpendKeyRhoIsHashOfXi`, `DepositKeyRhoIsHashOfXi`,
  `SpendKeyHashAnchorKnownAnswer`, `SpendKeyHashAnchorRejectsMismatchedPublicKey`;
- `PqDomainsTests` runs in the CI security job.

Do not weaken or re-pin those tests, and do not add a random keygen path back.

## Tasks

### 1. Primitive and suite registry scaffolding

A first draft of `src/crypto_pq/PqSuites.h/.cpp` is on the branch (syntax-checked, not
yet built or tested). Review it against this list, then add the tests:

- `enum class PrimitiveId : uint8_t { MlDsa65 = 0x01, SlhDsaShake192s = 0x02, MlKem768 = 0x03 };`
- `enum class SuiteId : uint16_t { LegacyMlDsa65 = 0x0001, MlDsa65 = 0x0002, SlhDsaShake192s = 0x0101 };`
- `enum class SuiteState : uint8_t { Active, Deprecated, RecoveryOnly };` (ownership; no
  `Retired`, see spec 4.3)
- `PrimitiveId primitiveOf(SuiteId)`; block signing maps to `MlDsa65`.
- An activation table type (`{primitive or suite, state, height}`) and
  `SuiteState suiteState(SuiteId, uint32_t height, const ActivationTable&)` returning the
  worst of the primitive state and the suite's scheduled state.
- The mainnet/testnet activation tables are **empty** in this phase, so every query
  returns `Active`.
- Do **not** call this from `Blockchain`, `PqValidation` or the mempool yet.

Tests (`tests/test_pq_suites.cpp`, new target `PqSuitesTests`): empty table → `Active`
for all suites at any height; a primitive transition applies to every suite on that
primitive; transitions never go backwards (constructing a table with a backward
transition is rejected); state at `height - 1` vs `height` around an activation entry.

### 2. Reserved identifiers

Follow the existing convention for the permanently reserved subtype `0x02`: reserved
values get **no named constant**, only a comment, so nothing can treat them as known.

- Tx subtypes `0x05` (rescue commit) and `0x06` (rescue reveal): add a comment in
  `include/PqTxType.h`. Tests in `tests/test_pq_validation.cpp`, next to
  `ReservedSubtype0x02Rejected`: `checkPqTransactionSemantic` rejects both and
  `Currency::isPqTransferTypeAllowedAt(0x05/0x06, h)` is false before and after the
  delivery-v2 height. Also extend the comments in `tests/test_pq_domains.cpp`
  (`TxSubtypes`) and `tests/test_pq_extra.cpp` (`SubtypeEnumValues`).
- Output tag `0x12` (RescueOutput): comment in `CryptoNoteSerialization.cpp` where tags
  `0x10`/`0x11` are parsed. The deserializer already throws "Unknown transaction output
  tag" for it; add a test in `tests/test_pq_wire.cpp`: serialize a coinbase tx whose
  `CoinbaseOutput.spendCommit` is a known pattern, flip the `0x11` byte that precedes
  that pattern to `0x12`, and assert `fromBinaryArray` fails.
- Extra tags `0x08` (coinbase policy) and `0x09` (rescue commit): comment only, in
  `TransactionExtra.h`. Note: `parseTransactionExtra` currently skips unknown tags and
  TX_PQ extra is not validated, so these are **not** rejected today. Do not change that
  in phase 0; no rejection test for them.

### 3. New domain strings

Add, in one place (follow how `PqDerive.h`/`PqSeed.h` hold `kDomain*`):

```
discrete-pq-policy-v1            discrete-pq-policy-commit-v1
discrete-pq-policy-key-v1        discrete-pq-recovery-key-v1
discrete-pq-recovery-root-v1     discrete-pq-nullifier-v2
discrete-pq-tx-sign-v3
discrete-pq-rescue-commit-v1     discrete-pq-rescue-leaf-v1
discrete-pq-rescue-node-v1       discrete-pq-rescue-root-v1
discrete-pq-rescue-output-v1     discrete-pq-canary-nums-v1
```

Pin every one byte-for-byte in `tests/test_pq_domains.cpp`, like the existing pins, and
check they are pairwise distinct and distinct from all existing domains.

### 4. NUMS canary key

`DsaPublicKey canaryNumsPublicKey(const Hash256& chainId)` per spec 9.1:
ρ_c = SHAKE256(domain ‖ chainId ‖ 0x00)[0..32], t1_c = SHAKE256(domain ‖ chainId ‖
0x01)[0..1920], pk = ρ_c ‖ t1_c.

Tests: deterministic; mainnet and testnet keys differ; the key is accepted by the
ML-DSA-65 verify API as a well-formed public key (verification of arbitrary messages with
random or all-zero signatures fails); a known-answer vector for a fixed chainId.

### 5. Rescue library (not wired into validation)

New `src/crypto_pq/PqRescue.h/.cpp`:

- `Hash256 rescueLeaf(const DsaKeypairSeed& xi, const DsaPublicKey& spendPub)`
- `Hash256 rescueRoot(const std::vector<Hash256>& leaves)` and
  `std::vector<Hash256> rescueProof(leaves, index)` / `bool verifyRescueProof(...)`,
  using the tree in spec 8.2 (domain-separated leaf/node, odd node promoted unchanged,
  never duplicated, root binds the leaf count).
- `Hash256 rescueCommit(const Hash256& chainId, const Hash256& root, const Hash256& destPolicyHash)`
- `bool xiMatchesSpendPub(const DsaKeypairSeed& xi, const DsaPublicKey& spendPub)`:
  SHAKE256(ξ ‖ 6 ‖ 5)[0..32] == spendPub[0..32].
- `Hash256 rescueOutputRho(const Hash256& chainId, const Hash256& prevTxid, uint32_t prevOutIndex, const Hash256& destPolicyHash)`
  and `Hash256 policySpendCommit(const Hash256& policyHash, const Hash256& rho)`.
- A `RecoveryBinding { Hash256 legacyKeyId; Hash256 destPolicyHash; uint32_t commitHeight; uint32_t commitIndex; }`
  value type with the ordering rule from spec 8.2 step 4 (earliest commit by height, then
  position) as a pure comparison function.

Tests (`tests/test_pq_rescue.cpp`, target `PqRescueTests`):

- `xiMatchesSpendPub` is true for spend and deposit keys from `deriveSpendKeys` /
  `deriveDepositSpendKeys` and false for a flipped ξ or a key from a different seed.
- Merkle: proofs verify for every index with n = 1, 2, 3, 4, 5, 8, 9; a proof for the
  wrong index, a tampered sibling, or a different n fails; a tree with a duplicated last
  leaf has a different root (no CVE-2012-2459-style ambiguity).
- `rescueCommit` changes when any of chainId, root or D changes.
- `rescueOutputRho` is unique per outpoint and per D.
- Known-answer vectors for leaf, root (n = 3), commit, and rescue rho, computed
  **independently** in Python (`hashlib.sha3_256`, `hashlib.shake_256`). Commit the script
  as `tests/vectors/auth_resilience_vectors.py` and paste its output into the tests.

### 6. Build and CI

- Register `PqSuitesTests` and `PqRescueTests` in `tests/CMakeLists.txt` and add them to
  the security job in `.github/workflows/check.yml` (target list and `ctest -R` regex).
- CI's apt Boost needs `-D DISCRETE_BOOST_PREFER_MODULE=ON` (see `check.yml`); use the
  same flags locally.

## Constraints

- No consensus or wire-format behaviour change. Nothing new is called from block or
  transaction validation, the mempool, mining or the wallet send path.
- Do not change existing domain strings, sizes, pinned vectors or `CRYPTONOTE_FINALITY_DEPTH`.
- No new third-party dependencies; use `PqHash` (SHA3/SHAKE/HKDF) and the vendored liboqs.
- Keep code style consistent with `src/crypto_pq/` (namespace `CryptoPQ`, `Hash256`,
  fixed-size `std::array` types, comments that explain why).
- Small, reviewable commits, one per task above.

## Acceptance

```
cmake -S . -B build -G Ninja -D CMAKE_BUILD_TYPE=Release -D BUILD_TESTS=ON \
      -D OQS_BUILD_ONLY_LIB=ON -D DISCRETE_BOOST_PREFER_MODULE=ON
ninja -C build PqDomainsTests PqSuitesTests PqRescueTests PqSeedAddressTests \
               PqPrimitivesTests PqOutputBuilderTests PqDeriveTests PqChainTests UnitTests
ctest --test-dir build --output-on-failure
```

All tests pass, including the existing chain and wallet tests, and `git diff master` shows
no change to validation code paths other than the new rejection tests.

## Out of scope (phase 1 and later)

Wiring the registry into validation, accepting rescue transactions, RescueOutput
validation, canary-triggered activation, digest v3 and nullifier v2 in the signing path,
policy outputs, the wallet `rescue` command, the ceremony canary and any hidden-amount
work.
