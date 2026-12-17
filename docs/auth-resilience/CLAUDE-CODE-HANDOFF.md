# Handoff: auth-resilience phase 0 → discretecoin/discrete master

Paste the prompt below into Claude Code (or Codex) opened on a local clone of
`discretecoin/discrete`.

## State at handoff (2026-12-16)

- `discretecoin/discrete` `master` = `231cbb8` (transcript v2 is live on testnet at
  height 100, still `UINT32_MAX` on mainnet).
- PR #9 (spend-key hash anchor guard, by Matthew Freeman) was merged into `aivve/discrete`
  only. It is cherry-picked onto discretecoin master on branch
  `aivve/discrete:phase0/no-fork`, with the one CI conflict resolved (the security job
  now builds the five PQ hard-fork suites plus `PqDomainsTests`).
- Same branch: the spec and task docs in `docs/auth-resilience/`, and a draft of
  `src/crypto_pq/PqSuites.h/.cpp` (syntax-checked only).
- Not done: everything in `docs/auth-resilience/CODEX-PHASE-0.md`, tasks 1 to 6.

## Prompt

```
You are working on Discrete (C++17, CryptoNote-derived, post-quantum: ML-DSA-65,
ML-KEM-768, SHA3/SHAKE). Goal: land "auth-resilience phase 0" on discretecoin/discrete
master. Phase 0 must not change consensus: a node built from the result accepts and
rejects exactly the same blocks and transactions as current master.

1. Start from discretecoin master. Fetch the prepared branch and rebase it if master moved:
     git remote add aivve https://github.com/aivve/discrete
     git fetch aivve phase0/no-fork
     git checkout -b phase0/no-fork aivve/phase0/no-fork
     git rebase origin/master
   It holds: PR #9 cherry-picked (author Matthew Freeman), the spec and task docs in
   docs/auth-resilience/, and a draft src/crypto_pq/PqSuites.h/.cpp.

2. Read docs/auth-resilience/DISCRETE-AUTH-SPEC-001.md (sections 4, 5, 8, 9) and do every
   task in docs/auth-resilience/CODEX-PHASE-0.md, one commit per task:
   registry scaffolding + tests, reserved identifiers + tests, new domain strings pinned in
   test_pq_domains.cpp, the NUMS canary key, the rescue library (Merkle tree, commit,
   xi check, RescueOutput rho, RecoveryBinding ordering) with test vectors computed
   independently in Python (tests/vectors/auth_resilience_vectors.py), and CMake/CI
   registration of PqSuitesTests and PqRescueTests.

3. Hard rules:
   - Do not wire anything new into Blockchain, PqValidation, Core::check_tx, the mempool,
     mining or the wallet send path.
   - Do not change existing domain strings, sizes, pinned vectors, tx types, output tags
     or CRYPTONOTE_FINALITY_DEPTH. Do not re-pin the PR #9 vectors.
   - Reserved values (tx subtypes 0x05/0x06, output tag 0x12, extra tags 0x08/0x09) get
     comments, not named constants, like the existing reserved subtype 0x02. Unknown extra
     tags are skipped today and must stay that way.
   - No random ML-DSA keygen path; keys come from dsa_keygen_from_seed.
   - No new third-party dependencies; use PqHash (SHA3/SHAKE/HKDF) and vendored liboqs.

4. Verify with the CI configuration:
     cmake -S . -B build -G Ninja -D ARCH=default -D CMAKE_BUILD_TYPE=Release \
       -D BUILD_TESTS=ON -D OQS_BUILD_ONLY_LIB=ON -D DISCRETE_BOOST_PREFER_MODULE=ON
     cmake --build build -j
     ctest --test-dir build --output-on-failure
   Every test must pass, including PqChainTests, PqValidationTests, PqWireTests,
   PqDomainsTests and UnitTests. Then show `git diff origin/master --stat` and confirm no
   validation code path changed except new tests.

5. Open a pull request into discretecoin/discrete master titled
   "auth-resilience phase 0: hash-anchor guard, suite registry, rescue library (no
   consensus change)". Keep Matthew Freeman as author of the PR #9 commit. Do not push
   straight to master unless I say so after reviewing the PR and its CI.
```

## Afterwards

- Update `docs/auth-resilience/CODEX-PHASE-0.md`: mark tasks done and note any deviations.
- Phase 1 (dormant hard fork) starts from the open questions in spec section 12. A design
  question thread with Dado's assistant on quackle is pending.
