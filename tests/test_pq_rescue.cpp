// Copyright (c) 2026, The Discrete developers
//
// This file is part of Discrete.
//
// Discrete is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Discrete is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with Discrete.  If not, see <http://www.gnu.org/licenses/>.

// Auth-resilience phase 0 library: NUMS canary (spec 9.1) and the xi-rescue
// building blocks (spec 8.2). Nothing here is wired into validation yet.
//
// Known-answer values come from tests/vectors/auth_resilience_vectors.py, which
// computes them with Python's hashlib only, independently of this code base.

#include "gtest/gtest.h"

#include "crypto_pq/PqCanary.h"
#include "crypto_pq/PqDsa.h"
#include "crypto_pq/PqHash.h"
#include "crypto_pq/PqRescue.h"
#include "crypto_pq/PqSeed.h"
#include "CryptoNoteCore/Currency.h"
#include "Logging/ConsoleLogger.h"

#include <cstdint>
#include <cstring>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

using namespace CryptoPQ;

namespace {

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

template <std::size_t N>
std::string toHex(const std::array<uint8_t, N>& a) {
  return toHex(a.data(), a.size());
}

// start, start+1, ... (mod 256); matches counting() in the vector script.
Hash256 counting(uint8_t start) {
  Hash256 h{};
  for (std::size_t i = 0; i < h.size(); ++i) h[i] = static_cast<uint8_t>(start + i);
  return h;
}

SeedMaster seedFromByte(uint8_t first) {
  SeedMaster sm{};
  for (std::size_t i = 0; i < sm.size(); ++i) sm[i] = static_cast<uint8_t>(first + i * 37);
  return sm;
}

std::vector<Hash256> fixedLeaves(std::size_t n) {
  std::vector<Hash256> leaves;
  for (std::size_t i = 0; i < n; ++i) {
    const uint8_t tag = static_cast<uint8_t>(i);
    leaves.push_back(sha3_256(&tag, 1));
  }
  return leaves;
}

Hash256 genesisId(bool testnet) {
  Logging::ConsoleLogger logger(Logging::ERROR);
  const CryptoNote::Currency currency = CryptoNote::CurrencyBuilder(logger).testnet(testnet).currency();
  Hash256 id{};
  std::memcpy(id.data(), currency.genesisBlockHash().data, id.size());
  return id;
}

}  // namespace

// ===========================================================================
// NUMS canary key (spec 9.1)
// ===========================================================================

TEST(PqCanary, Deterministic) {
  const Hash256 chainId = counting(0x00);
  EXPECT_EQ(canaryNumsPublicKey(chainId), canaryNumsPublicKey(chainId));
  Hash256 other = chainId;
  other[31] ^= 0x01;
  EXPECT_NE(canaryNumsPublicKey(chainId), canaryNumsPublicKey(other));
}

TEST(PqCanary, MainnetAndTestnetDiffer) {
  const Hash256 mainnet = genesisId(false);
  const Hash256 testnet = genesisId(true);
  ASSERT_NE(mainnet, testnet);
  const DsaPublicKey pkMain = canaryNumsPublicKey(mainnet);
  const DsaPublicKey pkTest = canaryNumsPublicKey(testnet);
  EXPECT_NE(pkMain, pkTest);
  // Both halves differ, not just one: rho and t1 are separate squeezes.
  EXPECT_NE(0, std::memcmp(pkMain.data(), pkTest.data(), 32));
  EXPECT_NE(0, std::memcmp(pkMain.data() + 32, pkTest.data() + 32, kDsaPublicKeyBytes - 32));
}

TEST(PqCanary, WellFormedForVerifyApi) {
  // The verify API takes any 1952-byte string as a public key (every packed t1
  // is valid), so the canary is usable as-is. Without a forgery, no signature
  // verifies: neither all-zero, nor random-looking, nor a real signature made
  // under some other key.
  const DsaPublicKey pk = canaryNumsPublicKey(genesisId(false));
  const char msg[] = "discrete canary probe";

  DsaSignature zero{};
  EXPECT_FALSE(dsa_verify(pk, msg, sizeof(msg) - 1, zero));

  DsaSignature pseudo{};
  shake256(msg, sizeof(msg) - 1, pseudo.data(), pseudo.size());
  EXPECT_FALSE(dsa_verify(pk, msg, sizeof(msg) - 1, pseudo));

  DsaKeypairSeed xi{};
  for (std::size_t i = 0; i < xi.size(); ++i) xi[i] = static_cast<uint8_t>(0x5A ^ i);
  const auto keys = dsa_keygen_from_seed(xi);
  const DsaSignature real = dsa_sign(keys.second, msg, sizeof(msg) - 1);
  ASSERT_TRUE(dsa_verify(keys.first, msg, sizeof(msg) - 1, real));
  EXPECT_FALSE(dsa_verify(pk, msg, sizeof(msg) - 1, real));
}

TEST(PqCanary, KnownAnswer) {
  // chainId = 00 01 ... 1f; values from auth_resilience_vectors.py.
  const DsaPublicKey pk = canaryNumsPublicKey(counting(0x00));
  EXPECT_EQ(toHex(pk.data(), 32),
            "29c0139a707ef8ac9a7fb76822712b7407d8526b639cec27fd51909e56bdc1c0");
  EXPECT_EQ(toHex(pk.data() + 32, 32),
            "de2e2695003fd4c2ba779a77dbdbb5470aafbf0ef86466cfedc8e0d9ef0d15ff");
  EXPECT_EQ(toHex(pk.data() + pk.size() - 32, 32),
            "ead51328d8445e350be64044c49a45481995c013076c40cb56b97a6800a55f62");
  EXPECT_EQ(toHex(sha3_256(pk.data(), pk.size())),
            "ab49e71e5644a159fb8558fbf459b2eb457a7cf74a9e075b1f97faca4c971490");
}

// ===========================================================================
// xi check (spec 8.2 step 3)
// ===========================================================================

TEST(PqRescue, XiMatchesSpendAndDepositKeys) {
  for (int s = 0; s < 4; ++s) {
    const SeedMaster sm = seedFromByte(static_cast<uint8_t>(s * 41 + 3));
    const DsaKeypairSeed xi = deriveSpendSeed(sm);
    const DsaPublicKey pub = deriveSpendKeys(sm).first;
    EXPECT_TRUE(xiMatchesSpendPub(xi, pub)) << "seed #" << s;

    for (uint32_t idx : {0u, 7u, 0xFFFFFFFFu}) {
      const DsaKeypairSeed xd = deriveDepositSpendSeed(sm, idx);
      const DsaPublicKey dpub = deriveDepositSpendKeys(sm, idx).first;
      EXPECT_TRUE(xiMatchesSpendPub(xd, dpub)) << "seed #" << s << " deposit " << idx;
      // The deposit xi does not open the main key, nor the other way round.
      EXPECT_FALSE(xiMatchesSpendPub(xd, pub));
      EXPECT_FALSE(xiMatchesSpendPub(xi, dpub));
    }
  }
}

TEST(PqRescue, XiRejectsFlippedSeedAndForeignKey) {
  const SeedMaster sm = seedFromByte(11);
  const DsaKeypairSeed xi = deriveSpendSeed(sm);
  const DsaPublicKey pub = deriveSpendKeys(sm).first;
  for (std::size_t byte : {std::size_t{0}, std::size_t{15}, std::size_t{31}}) {
    DsaKeypairSeed flipped = xi;
    flipped[byte] ^= 0x01;
    EXPECT_FALSE(xiMatchesSpendPub(flipped, pub)) << byte;
  }
  const DsaPublicKey other = deriveSpendKeys(seedFromByte(12)).first;
  EXPECT_FALSE(xiMatchesSpendPub(xi, other));

  // Only the rho prefix is checked: a public key whose t1 part was changed
  // still matches. Binding the whole key is the job of H(spend_pub) in the
  // leaf and the legacy spendCommit, which commit to all 1952 bytes.
  DsaPublicKey t1Changed = pub;
  t1Changed[100] ^= 0x01;
  EXPECT_TRUE(xiMatchesSpendPub(xi, t1Changed));
  EXPECT_NE(rescueLeaf(xi, t1Changed), rescueLeaf(xi, pub));
}

// ===========================================================================
// Merkle tree (spec 8.2 step 1)
// ===========================================================================

TEST(PqRescue, ProofsVerifyForEveryIndex) {
  for (std::size_t n : {1u, 2u, 3u, 4u, 5u, 8u, 9u}) {
    const std::vector<Hash256> leaves = fixedLeaves(n);
    const Hash256 root = rescueRoot(leaves);
    for (uint32_t i = 0; i < n; ++i) {
      const std::vector<Hash256> proof = rescueProof(leaves, i);
      EXPECT_TRUE(verifyRescueProof(root, leaves[i], i, static_cast<uint32_t>(n), proof))
          << "n=" << n << " i=" << i;
    }
  }
}

TEST(PqRescue, ProofFailsForWrongIndexSiblingOrCount) {
  for (std::size_t n : {2u, 3u, 4u, 5u, 8u, 9u}) {
    const std::vector<Hash256> leaves = fixedLeaves(n);
    const Hash256 root = rescueRoot(leaves);
    const uint32_t N = static_cast<uint32_t>(n);
    for (uint32_t i = 0; i < n; ++i) {
      const std::vector<Hash256> proof = rescueProof(leaves, i);

      // Wrong index (every other index), and an index past the end.
      for (uint32_t j = 0; j < n; ++j) {
        if (j != i) EXPECT_FALSE(verifyRescueProof(root, leaves[i], j, N, proof)) << n << " " << i << "->" << j;
      }
      EXPECT_FALSE(verifyRescueProof(root, leaves[i], N, N, proof));

      // Tampered sibling.
      for (std::size_t k = 0; k < proof.size(); ++k) {
        std::vector<Hash256> bad = proof;
        bad[k][0] ^= 0x01;
        EXPECT_FALSE(verifyRescueProof(root, leaves[i], i, N, bad)) << n << " " << i << " sib " << k;
      }

      // Extra or missing sibling.
      std::vector<Hash256> longer = proof;
      longer.push_back(leaves[0]);
      EXPECT_FALSE(verifyRescueProof(root, leaves[i], i, N, longer));
      if (!proof.empty()) {
        std::vector<Hash256> shorter(proof.begin(), proof.end() - 1);
        EXPECT_FALSE(verifyRescueProof(root, leaves[i], i, N, shorter));
      }

      // A different leaf count, even where the proof shape happens to fit.
      for (uint32_t m : {N - 1, N + 1, 2 * N}) {
        if (m > i) EXPECT_FALSE(verifyRescueProof(root, leaves[i], i, m, proof)) << n << " as " << m;
      }

      // Wrong leaf.
      Hash256 wrongLeaf = leaves[i];
      wrongLeaf[31] ^= 0x80;
      EXPECT_FALSE(verifyRescueProof(root, wrongLeaf, i, N, proof));
    }
  }
  // A one-leaf tree has an empty proof, which must not verify for n = 0.
  const std::vector<Hash256> one = fixedLeaves(1);
  EXPECT_FALSE(verifyRescueProof(rescueRoot(one), one[0], 0, 0, {}));
}

TEST(PqRescue, DuplicatedLastLeafChangesRoot) {
  // CVE-2012-2459: a tree that duplicates the odd node gives [a, b, c] and
  // [a, b, c, c] the same root. Promotion plus the leaf count rule it out.
  for (std::size_t n : {1u, 3u, 5u, 9u}) {
    std::vector<Hash256> leaves = fixedLeaves(n);
    const Hash256 root = rescueRoot(leaves);
    leaves.push_back(leaves.back());
    EXPECT_NE(rescueRoot(leaves), root) << n;
  }
  // [a, b, c] and [node(a, b), c] have the same tree root node(node(a, b), c);
  // only the leaf count in the final wrap tells them apart. Without it an
  // inner node could be passed off as a leaf of a shorter tree.
  const std::vector<Hash256> abc = fixedLeaves(3);
  const std::vector<Hash256> ab = {abc[0], abc[1]};
  const std::vector<Hash256> folded = {rescueProof(abc, 2).front(), abc[2]};
  EXPECT_NE(rescueRoot(abc), rescueRoot(folded));
  EXPECT_NE(rescueRoot(ab), rescueRoot(abc));
}

TEST(PqRescue, LeafOrderMatters) {
  std::vector<Hash256> leaves = fixedLeaves(4);
  const Hash256 root = rescueRoot(leaves);
  std::swap(leaves[1], leaves[2]);
  EXPECT_NE(rescueRoot(leaves), root);
}

TEST(PqRescue, EmptyTreeAndBadIndexRejected) {
  EXPECT_THROW(rescueRoot({}), std::invalid_argument);
  EXPECT_THROW(rescueProof({}, 0), std::invalid_argument);
  EXPECT_THROW(rescueProof(fixedLeaves(3), 3), std::invalid_argument);
}

// ===========================================================================
// Commit, RescueOutput and RecoveryBinding (spec 8.2 steps 1, 4, 6)
// ===========================================================================

TEST(PqRescue, CommitBindsChainRootAndDestination) {
  const Hash256 chainId = counting(0x00);
  const Hash256 root = rescueRoot(fixedLeaves(3));
  const Hash256 d = counting(0xD0);
  const Hash256 c = rescueCommit(chainId, root, d);

  for (std::size_t byte : {std::size_t{0}, std::size_t{31}}) {
    Hash256 x = chainId; x[byte] ^= 1;
    EXPECT_NE(rescueCommit(x, root, d), c);
    Hash256 r = root; r[byte] ^= 1;
    EXPECT_NE(rescueCommit(chainId, r, d), c);
    Hash256 y = d; y[byte] ^= 1;
    EXPECT_NE(rescueCommit(chainId, root, y), c);
  }
  // The three fields are not interchangeable.
  EXPECT_NE(rescueCommit(root, chainId, d), c);
  EXPECT_NE(rescueCommit(chainId, d, root), c);
}

TEST(PqRescue, RescueOutputRhoUniquePerOutpointAndDestination) {
  const Hash256 chainId = counting(0x00);
  std::set<Hash256> seen;
  std::size_t count = 0;
  for (uint8_t t = 0; t < 3; ++t) {
    const Hash256 txid = counting(static_cast<uint8_t>(0x10 + t));
    for (uint32_t idx : {0u, 1u, 7u, 0xFFFFFFFFu}) {
      for (uint8_t dd = 0; dd < 3; ++dd) {
        const Hash256 d = counting(static_cast<uint8_t>(0xD0 + dd));
        seen.insert(rescueOutputRho(chainId, txid, idx, d));
        ++count;
      }
    }
  }
  EXPECT_EQ(seen.size(), count);

  // chainId separates networks too.
  Hash256 otherChain = chainId;
  otherChain[0] ^= 1;
  EXPECT_NE(rescueOutputRho(chainId, counting(0x10), 7, counting(0xD0)),
            rescueOutputRho(otherChain, counting(0x10), 7, counting(0xD0)));

  // The RescueOutput spendCommit follows D and rho.
  const Hash256 rho = rescueOutputRho(chainId, counting(0x10), 7, counting(0xD0));
  EXPECT_NE(policySpendCommit(counting(0xD0), rho), policySpendCommit(counting(0xD1), rho));
}

TEST(PqRescue, RecoveryBindingEarliestCommitWins) {
  const Hash256 key = counting(0x01);
  const RecoveryBinding a{key, counting(0xD0), 100, 5};
  const RecoveryBinding sameHeightLater{key, counting(0xD1), 100, 6};
  const RecoveryBinding laterHeight{key, counting(0xD2), 101, 0};
  const RecoveryBinding earlierHeightLaterPos{key, counting(0xD3), 99, 4000};

  EXPECT_TRUE(recoveryCommitPrecedes(a, sameHeightLater));
  EXPECT_FALSE(recoveryCommitPrecedes(sameHeightLater, a));
  EXPECT_TRUE(recoveryCommitPrecedes(a, laterHeight));
  EXPECT_FALSE(recoveryCommitPrecedes(laterHeight, a));
  // Height dominates position.
  EXPECT_TRUE(recoveryCommitPrecedes(earlierHeightLaterPos, a));

  // Strict: a commit does not precede itself, and the destination or key can
  // never break a tie.
  EXPECT_FALSE(recoveryCommitPrecedes(a, a));
  const RecoveryBinding sameSpotOtherD{counting(0x02), counting(0x00), 100, 5};
  EXPECT_FALSE(recoveryCommitPrecedes(a, sameSpotOtherD));
  EXPECT_FALSE(recoveryCommitPrecedes(sameSpotOtherD, a));
}

// ===========================================================================
// Known-answer vectors (tests/vectors/auth_resilience_vectors.py)
// ===========================================================================

TEST(PqRescue, KnownAnswerLeaves) {
  // seedMaster = 00 01 ... 1f: the spend-key fixtures of spec 5.1.
  SeedMaster sm{};
  for (std::size_t i = 0; i < sm.size(); ++i) sm[i] = static_cast<uint8_t>(i);
  const Hash256 leafMain = rescueLeaf(deriveSpendSeed(sm), deriveSpendKeys(sm).first);
  const Hash256 leafDep7 = rescueLeaf(deriveDepositSpendSeed(sm, 7), deriveDepositSpendKeys(sm, 7).first);
  EXPECT_EQ(toHex(leafMain), "663cc5e454080a31d99b1cde1ea5b9876cd0f5476140a203f1e9853cf8e6270d");
  EXPECT_EQ(toHex(leafDep7), "da02ea69d914bf19ccd9cfa763564bee4985720f1bda7ab401dcb251a6817516");
  EXPECT_EQ(toHex(rescueRoot({leafMain, leafDep7})),
            "af8f025f9fe0b37f022a56dd254ee9309a5dee283d7274a773f9a72d2a90f868");
}

TEST(PqRescue, KnownAnswerRoots) {
  const std::vector<Hash256> fixed = {counting(0x40), counting(0x60), counting(0x80),
                                      counting(0xA0), counting(0xC0)};
  auto first = [&](std::size_t n) { return std::vector<Hash256>(fixed.begin(), fixed.begin() + n); };
  EXPECT_EQ(toHex(rescueRoot(first(1))), "8e054ca12592c3291fc42f36c518521a786678e7be868730929ef2b3be03fd24");
  EXPECT_EQ(toHex(rescueRoot(first(2))), "69206efb94ac3239bd3f2b85cb0e0c1af6c58be5c07f331ec2abe24aa639e730");
  EXPECT_EQ(toHex(rescueRoot(first(3))), "b39a20bd30c2a5d7845db2bb4c447d38b6f5e018fe9b1bd2619eed520cf528fa");
  EXPECT_EQ(toHex(rescueRoot(first(5))), "fdada9a9e6b70a0dc37876a18ef697dd49dbd9885f1c0828c552f358cf3855de");
}

TEST(PqRescue, KnownAnswerCommitAndRescueOutput) {
  const Hash256 chainId = counting(0x00);
  const Hash256 d = counting(0xD0);
  const Hash256 root3 = rescueRoot({counting(0x40), counting(0x60), counting(0x80)});
  EXPECT_EQ(toHex(rescueCommit(chainId, root3, d)),
            "34a4a5bcfdfe07d9e2752e9bccb8dac5423bc8c945a36f54645c17ebd0fc19f2");

  const Hash256 rho = rescueOutputRho(chainId, counting(0x10), 7, d);
  EXPECT_EQ(toHex(rho), "987f6ffdb5a5b1413ff3aeb8b9b9a07533df2ff60dd866890c191d3e5a258ef1");
  EXPECT_EQ(toHex(policySpendCommit(d, rho)),
            "ddd8bcb4fbd5505f86fd8d66325c305c4f25bba9ceb8860e8a8803344b3bd3d0");
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
