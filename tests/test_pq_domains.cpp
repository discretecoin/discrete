// Copyright (c) 2026, The Discrete developers
//
// Pinning test for every consensus-critical constant in the Discrete PQ
// transaction family.  Any change to a value below is a hard fork.
//
// ── HOW THIS TEST WORKS ──────────────────────────────────────────────────────
// Each EXPECT_STREQ / EXPECT_EQ compares the live C++ constant against a
// string literal embedded in this file.  Renaming the constant, typo-editing
// its value, OR editing the literal here both cause a CI failure — the two
// sides are independent witnesses that must agree.
//
// The static_asserts fire at compile time; the gtest assertions provide a
// human-readable failure message at run time.
// ─────────────────────────────────────────────────────────────────────────────

#include "gtest/gtest.h"

#include "crypto_pq/PqDerive.h"   // kDomain*, kReservedCtMask
#include "crypto_pq/PqSeed.h"     // kDomainViewRoot, kDomainSpendRoot, derive*Spend*
#include "crypto_pq/PqAuthDomains.h" // DISCRETE-AUTH-SPEC-001 kDomain*
#include "crypto_pq/PqHash.h"     // shake256, sha3_256
#include "CryptoNoteCore/PqValidation.h" // FREE_REG_POW_DOMAIN
#include "CryptoNoteCore/CryptoNoteFormatUtils.h" // DISCRETE_POWER_*_DOMAIN
#include "CryptoNote.h"           // PQ_*_SIZE
#include "CryptoNoteConfig.h"     // TRANSACTION_VERSION_1
#include "PqTxType.h"             // TX_COINBASE, TX_PQ, TX_FREE_REG

#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <string>

using namespace CryptoPQ;
using namespace CryptoNote;

static_assert(parameters::MAX_TRANSACTION_SIZE_LIMIT == parameters::MAX_PQ_TX_SIZE,
              "node admission tx size cap must equal TX_PQ consensus cap");

// ===========================================================================
// Compile-time guards (fire immediately on any change)
// ===========================================================================

static_assert(PQ_KEM_CIPHERTEXT_SIZE == 1088,
              "PQ_KEM_CIPHERTEXT_SIZE changed — hard fork");
static_assert(PQ_ENC_PAYLOAD_SIZE    == 56,
              "PQ_ENC_PAYLOAD_SIZE changed — hard fork");
static_assert(PQ_AUTH_PUB_SIZE       == 1952,
              "PQ_AUTH_PUB_SIZE changed — hard fork");
static_assert(PQ_RHO_SIZE            == 32,
              "PQ_RHO_SIZE changed — hard fork");
static_assert(PQ_SIGNATURE_SIZE      == 3309,
              "PQ_SIGNATURE_SIZE changed — hard fork");

static_assert(TRANSACTION_VERSION_1 == 1,
              "TRANSACTION_VERSION_1 changed — hard fork");

static_assert(TX_COINBASE == 0x00, "TX_COINBASE changed — hard fork");
static_assert(TX_PQ       == 0x01, "TX_PQ changed — hard fork");
// 0x02 is permanently reserved (never-deployed legacy bridge subtype); it has no
// named constant and consensus rejects it as an unknown PQ subtype.
static_assert(TX_FREE_REG == 0x03, "TX_FREE_REG changed — hard fork");

// ===========================================================================
// Run-time byte-exact pins for domain strings
// ===========================================================================

TEST(PqDomains, DeriveDomainStrings) {
    // kDomainInputsHash — used in inputsHash()
    EXPECT_STREQ(kDomainInputsHash,  "discrete-pq-inputs-hash-v1");
    EXPECT_EQ(std::strlen(kDomainInputsHash), 26u);

    // kDomainOutContext — LEGACY, used only by legacyOutContextV1() now
    EXPECT_STREQ(kDomainOutContext,  "discrete-pq-out-context-v1");
    EXPECT_EQ(std::strlen(kDomainOutContext), 26u);

    // kDomainOutContextV2 — used in outContext(); current, T-independent
    EXPECT_STREQ(kDomainOutContextV2, "discrete-pq-out-context-v2");
    EXPECT_EQ(std::strlen(kDomainOutContextV2), 26u);

    // kDomainAeadKey — used in deriveAeadKey()
    EXPECT_STREQ(kDomainAeadKey,     "discrete-pq-aead-key-v1");
    EXPECT_EQ(std::strlen(kDomainAeadKey), 23u);

    // kDomainSpendCommit — used in spendCommit()
    EXPECT_STREQ(kDomainSpendCommit, "discrete-pq-spend-commit-v1");
    EXPECT_EQ(std::strlen(kDomainSpendCommit), 27u);

    // kDomainNullifier — used in nullifier()
    EXPECT_STREQ(kDomainNullifier,   "discrete-pq-nullifier-v1");
    EXPECT_EQ(std::strlen(kDomainNullifier), 24u);

    // kDomainTxSign — used in txSigningDigest()
    EXPECT_STREQ(kDomainTxSign,      "discrete-pq-tx-sign-v1");
    EXPECT_EQ(std::strlen(kDomainTxSign), 22u);

    // kDomainCoinbaseRho — used in coinbaseRho() (identity-bound mining)
    EXPECT_STREQ(kDomainCoinbaseRho, "discrete-coinbase-rho-v1");
    EXPECT_EQ(std::strlen(kDomainCoinbaseRho), 24u);
}

TEST(PqDomains, SeedDomainStrings) {
    // kDomainViewRoot — HKDF info for view keypair seed derivation
    EXPECT_STREQ(kDomainViewRoot,    "discrete-pq-view-root-v1");
    EXPECT_EQ(std::strlen(kDomainViewRoot), 24u);

    // kDomainSpendRoot — HKDF info for spend keypair seed derivation
    EXPECT_STREQ(kDomainSpendRoot,   "discrete-pq-spend-root-v1");
    EXPECT_EQ(std::strlen(kDomainSpendRoot), 25u);

    // kDomainDepositSpendRoot — HKDF info prefix for the Spec-1 deposit spend-key
    // family (followed by LE32(index)). CEMENTED recovery contract.
    EXPECT_STREQ(kDomainDepositSpendRoot, "discrete-pq-deposit-spend-v1");
    EXPECT_EQ(std::strlen(kDomainDepositSpendRoot), 28u);
}

TEST(PqDomains, FreeRegistrationPowDomain) {
    // Consensus-critical anti-spam preimage prefix. The remaining preimage is
    // viewPub || spendPub || refBlockHash || LE64(nonce).
    EXPECT_STREQ(FREE_REG_POW_DOMAIN, "discrete-pq-free-reg-pow-v1");
    EXPECT_EQ(std::strlen(FREE_REG_POW_DOMAIN), 27u);
}

TEST(PqDomains, DiscretePowerDomains) {
    // DiscretePower (revision D) consensus domains. See
    // https://docs.discrete.cash/#/consensus/pow and CryptoNoteFormatUtils.h.
    EXPECT_STREQ(DISCRETE_POWER_HEADER_DOMAIN,   "DiscretePower/v2/header");
    EXPECT_STREQ(DISCRETE_POWER_MEMORY_DOMAIN,   "DiscretePower/v2/memory");
    EXPECT_STREQ(DISCRETE_POWER_SIGN_DOMAIN,     "DiscretePower/v2/sign");
    EXPECT_STREQ(DISCRETE_POWER_FINAL_DOMAIN,    "DiscretePower/v2/final");
    EXPECT_STREQ(DISCRETE_POWER_WITNESS_DOMAIN,  "DiscretePower/v2/witness");
    EXPECT_STREQ(DISCRETE_POWER_BLOCK_ID_DOMAIN, "DiscretePower/v2/block-id");

    EXPECT_EQ(std::strlen(DISCRETE_POWER_HEADER_DOMAIN),   23u);
    EXPECT_EQ(std::strlen(DISCRETE_POWER_MEMORY_DOMAIN),   23u);
    EXPECT_EQ(std::strlen(DISCRETE_POWER_SIGN_DOMAIN),     21u);
    EXPECT_EQ(std::strlen(DISCRETE_POWER_FINAL_DOMAIN),    22u);
    EXPECT_EQ(std::strlen(DISCRETE_POWER_WITNESS_DOMAIN),  24u);
    EXPECT_EQ(std::strlen(DISCRETE_POWER_BLOCK_ID_DOMAIN), 25u);
}

TEST(PqDomains, ReservedCtMaskNotReused) {
    // kReservedCtMask is reserved for Phase 2 and must never collide with any
    // Phase 1 tag.  This test is belt-and-braces over the existing check in
    // test_pq_derive.cpp::ReservedCtMaskNamespaceUnused.
    EXPECT_STREQ(kReservedCtMask, "discrete-pq-ct-mask-v1");
    EXPECT_EQ(std::strlen(kReservedCtMask), 22u);

    const char* phase1[] = {
        kDomainInputsHash, kDomainOutContext, kDomainOutContextV2, kDomainAeadKey,
        kDomainSpendCommit, kDomainNullifier, kDomainTxSign,
        kDomainCoinbaseRho, kDomainViewRoot, kDomainSpendRoot,
        FREE_REG_POW_DOMAIN, DISCRETE_POWER_HEADER_DOMAIN,
        DISCRETE_POWER_MEMORY_DOMAIN, DISCRETE_POWER_SIGN_DOMAIN,
        DISCRETE_POWER_FINAL_DOMAIN, DISCRETE_POWER_WITNESS_DOMAIN,
        DISCRETE_POWER_BLOCK_ID_DOMAIN,
    };
    for (const char* tag : phase1) {
        EXPECT_STRNE(tag, kReservedCtMask) << "collision with reserved tag: " << tag;
    }
}

TEST(PqDomains, ReservedShieldedSerialNotReused) {
    // kReservedShieldedSerial is reserved for Phase 3 (shielded-spend serials).
    // The serial S = H_lat(s) shares the unified spent-marker set with Phase-1
    // nullifiers, separated ONLY by this derivation domain — so this no-collision
    // guarantee is precisely what stops a serial from ever being replayable as a
    // plain nullifier (or vice versa). Must also stay distinct from the Phase-2
    // reserved CT mask.
    EXPECT_STREQ(kReservedShieldedSerial, "discrete-pq-serial-v1");
    EXPECT_EQ(std::strlen(kReservedShieldedSerial), 21u);

    const char* phase12[] = {
        kDomainInputsHash, kDomainOutContext, kDomainOutContextV2, kDomainAeadKey,
        kDomainSpendCommit, kDomainNullifier, kDomainTxSign,
        kDomainCoinbaseRho, kDomainViewRoot, kDomainSpendRoot,
        kDomainDepositSpendRoot, FREE_REG_POW_DOMAIN,
        DISCRETE_POWER_HEADER_DOMAIN, DISCRETE_POWER_MEMORY_DOMAIN,
        DISCRETE_POWER_SIGN_DOMAIN, DISCRETE_POWER_FINAL_DOMAIN,
        DISCRETE_POWER_WITNESS_DOMAIN, DISCRETE_POWER_BLOCK_ID_DOMAIN,
        kReservedCtMask,
    };
    for (const char* tag : phase12) {
        EXPECT_STRNE(tag, kReservedShieldedSerial)
            << "collision with reserved serial tag: " << tag;
    }
}

TEST(PqDomains, AuthResilienceDomainStrings) {
    // DISCRETE-AUTH-SPEC-001 tags (PqAuthDomains.h). Not yet used by consensus;
    // pinned now so wallets and independent implementations can rely on them.
    EXPECT_STREQ(kDomainPolicy,       "discrete-pq-policy-v1");
    EXPECT_EQ(std::strlen(kDomainPolicy), 21u);
    EXPECT_STREQ(kDomainPolicyCommit, "discrete-pq-policy-commit-v1");
    EXPECT_EQ(std::strlen(kDomainPolicyCommit), 28u);
    EXPECT_STREQ(kDomainPolicyKey,    "discrete-pq-policy-key-v1");
    EXPECT_EQ(std::strlen(kDomainPolicyKey), 25u);
    EXPECT_STREQ(kDomainRecoveryKey,  "discrete-pq-recovery-key-v1");
    EXPECT_EQ(std::strlen(kDomainRecoveryKey), 27u);
    EXPECT_STREQ(kDomainRecoveryRoot, "discrete-pq-recovery-root-v1");
    EXPECT_EQ(std::strlen(kDomainRecoveryRoot), 28u);
    EXPECT_STREQ(kDomainNullifierV2,  "discrete-pq-nullifier-v2");
    EXPECT_EQ(std::strlen(kDomainNullifierV2), 24u);
    EXPECT_STREQ(kDomainTxSignV3,     "discrete-pq-tx-sign-v3");
    EXPECT_EQ(std::strlen(kDomainTxSignV3), 22u);
    EXPECT_STREQ(kDomainRescueCommit, "discrete-pq-rescue-commit-v1");
    EXPECT_EQ(std::strlen(kDomainRescueCommit), 28u);
    EXPECT_STREQ(kDomainRescueLeaf,   "discrete-pq-rescue-leaf-v1");
    EXPECT_EQ(std::strlen(kDomainRescueLeaf), 26u);
    EXPECT_STREQ(kDomainRescueNode,   "discrete-pq-rescue-node-v1");
    EXPECT_EQ(std::strlen(kDomainRescueNode), 26u);
    EXPECT_STREQ(kDomainRescueRoot,   "discrete-pq-rescue-root-v1");
    EXPECT_EQ(std::strlen(kDomainRescueRoot), 26u);
    EXPECT_STREQ(kDomainRescueOutput, "discrete-pq-rescue-output-v1");
    EXPECT_EQ(std::strlen(kDomainRescueOutput), 28u);
    EXPECT_STREQ(kDomainCanaryNums,   "discrete-pq-canary-nums-v1");
    EXPECT_EQ(std::strlen(kDomainCanaryNums), 26u);
}

TEST(PqDomains, AuthResilienceDomainsAreDistinct) {
    const char* added[] = {
        kDomainPolicy,
        kDomainPolicyCommit,
        kDomainPolicyKey,
        kDomainRecoveryKey,
        kDomainRecoveryRoot,
        kDomainNullifierV2,
        kDomainTxSignV3,
        kDomainRescueCommit,
        kDomainRescueLeaf,
        kDomainRescueNode,
        kDomainRescueRoot,
        kDomainRescueOutput,
        kDomainCanaryNums,
    };
    const char* existing[] = {
        kDomainInputsHash, kDomainOutContext, kDomainOutContextV2, kDomainAeadKey,
        kDomainSpendCommit, kDomainNullifier, kDomainTxSign, kDomainTxSignV2,
        kDomainCoinbaseRho, kDomainViewRoot, kDomainSpendRoot,
        kDomainDepositSpendRoot, FREE_REG_POW_DOMAIN,
        DISCRETE_POWER_HEADER_DOMAIN, DISCRETE_POWER_MEMORY_DOMAIN,
        DISCRETE_POWER_SIGN_DOMAIN, DISCRETE_POWER_FINAL_DOMAIN,
        DISCRETE_POWER_WITNESS_DOMAIN, DISCRETE_POWER_BLOCK_ID_DOMAIN,
        kReservedCtMask, kReservedShieldedSerial,
    };
    const size_t n = sizeof(added) / sizeof(added[0]);
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = i + 1; j < n; ++j) {
            EXPECT_STRNE(added[i], added[j]) << "duplicate new tag: " << added[i];
        }
        for (const char* tag : existing) {
            EXPECT_STRNE(added[i], tag) << "new tag collides with existing tag: " << tag;
        }
    }
}

TEST(PqDomains, SizeConstants) {
    EXPECT_EQ(PQ_KEM_CIPHERTEXT_SIZE, 1088u);
    EXPECT_EQ(PQ_ENC_PAYLOAD_SIZE,      56u);
    EXPECT_EQ(PQ_AUTH_PUB_SIZE,       1952u);
    EXPECT_EQ(PQ_RHO_SIZE,              32u);
    EXPECT_EQ(PQ_SIGNATURE_SIZE,       3309u);
}

TEST(PqDomains, TransactionSizeCap) {
    EXPECT_EQ(parameters::MAX_PQ_TX_SIZE, 256u * 1024u);
    EXPECT_EQ(parameters::MAX_TRANSACTION_SIZE_LIMIT, parameters::MAX_PQ_TX_SIZE);
}

TEST(PqDomains, TransactionVersion) {
    EXPECT_EQ(static_cast<unsigned>(TRANSACTION_VERSION_1), 1u);
}

TEST(PqDomains, TxSubtypes) {
    EXPECT_EQ(static_cast<unsigned>(TX_COINBASE), 0x00u);
    EXPECT_EQ(static_cast<unsigned>(TX_PQ),       0x01u);
    // 0x02 stays reserved (no named constant; consensus rejects it as unknown).
    EXPECT_EQ(static_cast<unsigned>(TX_FREE_REG), 0x03u);
    // 0x05 (rescue commit) and 0x06 (rescue reveal) are reserved the same way
    // for DISCRETE-AUTH-SPEC-001; PqValidationTests pins their rejection.
}

TEST(PqDomains, AeadParameters) {
    // The AEAD instantiation is normative: any change is a wire-format break.
    // Plaintext = rho (32) || LE64(T) (8) = 40 bytes -> ciphertext 40 bytes + 16-byte tag = 56.
    constexpr std::size_t kRhoBytes     = 32;
    constexpr std::size_t kTBytes       = 8;
    constexpr std::size_t kTagBytes     = 16;
    constexpr std::size_t kNonceBytes   = 12;
    constexpr std::size_t kAadBytes     = 40;  // outContext (32) || LE64(amount) (8)

    EXPECT_EQ(kRhoBytes + kTBytes + kTagBytes, PQ_ENC_PAYLOAD_SIZE);
    EXPECT_EQ(kNonceBytes, 12u);
    EXPECT_EQ(kAadBytes,   40u);
}

// ===========================================================================
// Spend-key hash anchor
// ===========================================================================
// FIPS 204 encodes rho as the first 32 bytes of an ML-DSA public key.
// The primary and deposit key fixtures pin both the seed derivation and
// the public keys, which must stay reproducible for wallet restoration.

namespace {

constexpr uint8_t kMlDsa65K = 6;
constexpr uint8_t kMlDsa65L = 5;

Hash256 expectedRho(const DsaKeypairSeed& xi) {
  uint8_t in[34];
  std::memcpy(in, xi.data(), 32);
  in[32] = kMlDsa65K;
  in[33] = kMlDsa65L;
  Hash256 rho{};
  shake256(in, sizeof(in), rho.data(), rho.size());
  return rho;
}

std::string toHex(const uint8_t* p, std::size_t n) {
  static const char* digits = "0123456789abcdef";
  std::string s;
  s.reserve(2 * n);
  for (std::size_t i = 0; i < n; ++i) {
    s.push_back(digits[p[i] >> 4]);
    s.push_back(digits[p[i] & 0x0F]);
  }
  return s;
}

SeedMaster seedFromByte(uint8_t first) {
  SeedMaster sm{};
  for (std::size_t i = 0; i < sm.size(); ++i) {
    sm[i] = static_cast<uint8_t>(first + i * 37);
  }
  return sm;
}

}  // namespace

TEST(PqDomains, SpendKeyRhoIsHashOfXi) {
  for (int s = 0; s < 8; ++s) {
    const SeedMaster sm = seedFromByte(static_cast<uint8_t>(s * 29 + 1));
    const DsaKeypairSeed xi = deriveSpendSeed(sm);
    const auto keys = deriveSpendKeys(sm);
    const Hash256 rho = expectedRho(xi);
    EXPECT_EQ(0, std::memcmp(keys.first.data(), rho.data(), rho.size()))
        << "spend pub[0..32] != SHAKE256(xi||6||5) for seed #" << s;
  }
}

TEST(PqDomains, DepositKeyRhoIsHashOfXi) {
  const uint32_t indices[] = {0u, 1u, 7u, 1000u, 0xFFFFFFFEu, 0xFFFFFFFFu};
  for (int s = 0; s < 3; ++s) {
    const SeedMaster sm = seedFromByte(static_cast<uint8_t>(s * 53 + 5));
    for (uint32_t idx : indices) {
      const DsaKeypairSeed xi = deriveDepositSpendSeed(sm, idx);
      const auto keys = deriveDepositSpendKeys(sm, idx);
      const Hash256 rho = expectedRho(xi);
      EXPECT_EQ(0, std::memcmp(keys.first.data(), rho.data(), rho.size()))
          << "deposit pub[0..32] != SHAKE256(xi||6||5), seed #" << s << " index " << idx;
    }
  }
}

TEST(PqDomains, SpendKeyHashAnchorKnownAnswer) {
  // seedMaster = 00 01 02 ... 1f. The xi and rho values were computed
  // independently with HKDF-SHA3-256 and SHAKE256. The full public-key
  // hashes were also cross-checked with OpenSSL's ML-DSA-65 backend.
  SeedMaster sm{};
  for (std::size_t i = 0; i < sm.size(); ++i) sm[i] = static_cast<uint8_t>(i);

  const DsaKeypairSeed xi = deriveSpendSeed(sm);
  const auto spend = deriveSpendKeys(sm);
  EXPECT_EQ(toHex(xi.data(), xi.size()),
            "56e791279e5d6af0ffd876fb54bc739d8ea53c59f15a9bdb3c587c333a92c17a");
  EXPECT_EQ(toHex(spend.first.data(), 32),
            "05cdbf2bc06e0c0c1e11efd24b4defe7253055512d80479a7a09884c484cea27");
  const Hash256 pubHash = sha3_256(spend.first.data(), spend.first.size());
  EXPECT_EQ(toHex(pubHash.data(), pubHash.size()),
            "c1e326f1c0134e10c5314ad5047138b6fcf76b9f1ab71458e6806ae4428691b1");

  const DsaKeypairSeed xd = deriveDepositSpendSeed(sm, 7);
  const auto deposit = deriveDepositSpendKeys(sm, 7);
  EXPECT_EQ(toHex(xd.data(), xd.size()),
            "e7e984ab361ae47440fb5e7842cf5112165c90e1915a4805eea51c669c123d68");
  EXPECT_EQ(toHex(deposit.first.data(), 32),
            "133ac8cf3eff208063bf0705f8e09f74ca32fa26a9943ed93654eb7aefecb10d");
  const Hash256 depHash = sha3_256(deposit.first.data(), deposit.first.size());
  EXPECT_EQ(toHex(depHash.data(), depHash.size()),
            "39e9d6002d3391edd1e2037d5454b38358d4996d75ea5260d1015536f81c597a");
}

TEST(PqDomains, SpendKeyHashAnchorRejectsMismatchedPublicKey) {
  const SeedMaster sm{};
  const DsaKeypairSeed xi = deriveSpendSeed(sm);
  auto spend = deriveSpendKeys(sm);

  const DsaSecretKey originalSecret = spend.second;
  ASSERT_NE(originalSecret, DsaSecretKey{});
  EXPECT_NO_THROW(CryptoPQ::detail::validate_dsa_keygen_seed(xi, spend.first, spend.second));
  EXPECT_EQ(spend.second, originalSecret);

  spend.first[0] ^= 0x01;
  EXPECT_THROW(CryptoPQ::detail::validate_dsa_keygen_seed(xi, spend.first, spend.second),
               std::runtime_error);
  EXPECT_EQ(spend.second, DsaSecretKey{});
}

int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
