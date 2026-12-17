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
#include "CryptoNoteCore/Currency.h"
#include "Logging/ConsoleLogger.h"

#include <cstdint>
#include <cstring>
#include <string>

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

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
