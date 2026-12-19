// Copyright (c) 2026, The Discrete developers
// The wallet hands the daemon its derived ML-DSA mining key, not its seed. The
// daemon must accept only a secret key that belongs to the public key it mines to.

#include "gtest/gtest.h"
#include "CryptoNoteCore/CryptoNoteFormatUtils.h"
#include "Common/DaemonTrust.h"

using namespace CryptoNote;

namespace {
Crypto::SecretKey seedOf(uint8_t b) {
  Crypto::SecretKey s;
  for (size_t i = 0; i < sizeof(s.data); ++i) s.data[i] = static_cast<uint8_t>(b + i);
  return s;
}
}  // namespace

TEST(MinerKeyHandoff, derivedKeysMatch) {
  CryptoPQ::KemPublicKey view;
  CryptoPQ::DsaPublicKey pub;
  CryptoPQ::DsaSecretKey sk;
  deriveMinerPqKeys(seedOf(1), view, pub, sk);
  EXPECT_TRUE(minerPqKeysMatch(pub, sk));
}

TEST(MinerKeyHandoff, keyOfAnotherWalletRejected) {
  CryptoPQ::KemPublicKey view;
  CryptoPQ::DsaPublicKey pubA, pubB;
  CryptoPQ::DsaSecretKey skA, skB;
  deriveMinerPqKeys(seedOf(1), view, pubA, skA);
  deriveMinerPqKeys(seedOf(2), view, pubB, skB);
  EXPECT_FALSE(minerPqKeysMatch(pubA, skB));
  EXPECT_FALSE(minerPqKeysMatch(pubB, skA));
}

TEST(MinerKeyHandoff, tamperedKeyRejected) {
  CryptoPQ::KemPublicKey view;
  CryptoPQ::DsaPublicKey pub;
  CryptoPQ::DsaSecretKey sk;
  deriveMinerPqKeys(seedOf(3), view, pub, sk);
  CryptoPQ::DsaSecretKey bad = sk;
  bad[0] ^= 1;  // rho: changes the matrix A
  EXPECT_FALSE(minerPqKeysMatch(pub, bad));
  CryptoPQ::DsaSecretKey zero{};
  EXPECT_FALSE(minerPqKeysMatch(pub, zero));
}

TEST(MinerKeyHandoff, walletSendsKeysOnlyToLoopback) {
  EXPECT_TRUE(Common::isLoopbackHost("localhost"));
  EXPECT_TRUE(Common::isLoopbackHost("127.0.0.1"));
  EXPECT_TRUE(Common::isLoopbackHost("::1"));
  EXPECT_FALSE(Common::isLoopbackHost("node.example.org"));
  EXPECT_FALSE(Common::isLoopbackHost("127.0.0.1.example.org"));
  EXPECT_FALSE(Common::isLoopbackHost("192.168.1.10"));
}
