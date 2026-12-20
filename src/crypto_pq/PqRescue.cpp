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

#include "PqRescue.h"

#include "PqAuthDomains.h"

#include <cstring>
#include <limits>
#include <stdexcept>

namespace CryptoPQ {

namespace {

// FIPS 204 ML-DSA-65: rho = SHAKE256(xi || k || l)[0..32] with (k, l) = (6, 5).
constexpr uint8_t kMlDsa65K = 6;
constexpr uint8_t kMlDsa65L = 5;

template <std::size_t N>
void appendDomain(std::vector<uint8_t>& buf, const char (&tag)[N]) {
  // N includes the NUL; hash N-1 bytes.
  buf.insert(buf.end(), tag, tag + N - 1);
}

void appendBytes(std::vector<uint8_t>& buf, const void* p, std::size_t n) {
  const auto* b = static_cast<const uint8_t*>(p);
  buf.insert(buf.end(), b, b + n);
}

void appendLe32(std::vector<uint8_t>& buf, uint32_t v) {
  for (int i = 0; i < 4; ++i) buf.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

Hash256 nodeHash(const Hash256& left, const Hash256& right) {
  std::vector<uint8_t> buf;
  buf.reserve(sizeof(kDomainRescueNode) + 64);
  appendDomain(buf, kDomainRescueNode);
  appendBytes(buf, left.data(), left.size());
  appendBytes(buf, right.data(), right.size());
  return sha3_256(buf.data(), buf.size());
}

Hash256 wrapRoot(uint32_t n, const Hash256& treeRoot) {
  std::vector<uint8_t> buf;
  buf.reserve(sizeof(kDomainRescueRoot) + 4 + 32);
  appendDomain(buf, kDomainRescueRoot);
  appendLe32(buf, n);
  appendBytes(buf, treeRoot.data(), treeRoot.size());
  return sha3_256(buf.data(), buf.size());
}

// One level up: pair neighbours, promote a trailing odd node unchanged.
std::vector<Hash256> parentLevel(const std::vector<Hash256>& level) {
  std::vector<Hash256> up;
  up.reserve((level.size() + 1) / 2);
  for (std::size_t i = 0; i + 1 < level.size(); i += 2) {
    up.push_back(nodeHash(level[i], level[i + 1]));
  }
  if (level.size() % 2 == 1) up.push_back(level.back());
  return up;
}

void checkLeafCount(std::size_t n) {
  if (n == 0) throw std::invalid_argument("rescue tree: no leaves");
  if (n > std::numeric_limits<uint32_t>::max()) throw std::invalid_argument("rescue tree: too many leaves");
}

}  // namespace

Hash256 legacyKeyId(const DsaPublicKey& spendPub) noexcept {
  return sha3_256(spendPub.data(), spendPub.size());
}

Hash256 rescueLeaf(const DsaKeypairSeed& xi, const DsaPublicKey& spendPub) noexcept {
  const Hash256 keyId = legacyKeyId(spendPub);
  std::vector<uint8_t> buf;
  buf.reserve(sizeof(kDomainRescueLeaf) + xi.size() + keyId.size());
  appendDomain(buf, kDomainRescueLeaf);
  appendBytes(buf, xi.data(), xi.size());
  appendBytes(buf, keyId.data(), keyId.size());
  return sha3_256(buf.data(), buf.size());
}

Hash256 rescueRoot(const std::vector<Hash256>& leaves) {
  checkLeafCount(leaves.size());
  std::vector<Hash256> level = leaves;
  while (level.size() > 1) level = parentLevel(level);
  return wrapRoot(static_cast<uint32_t>(leaves.size()), level.front());
}

std::vector<Hash256> rescueProof(const std::vector<Hash256>& leaves, uint32_t index) {
  checkLeafCount(leaves.size());
  if (index >= leaves.size()) throw std::invalid_argument("rescue tree: index out of range");

  std::vector<Hash256> proof;
  std::vector<Hash256> level = leaves;
  std::size_t pos = index;
  while (level.size() > 1) {
    const std::size_t sibling = pos ^ 1u;
    if (sibling < level.size()) proof.push_back(level[sibling]);  // else: promoted
    level = parentLevel(level);
    pos /= 2;
  }
  return proof;
}

bool verifyRescueProof(const Hash256& root, const Hash256& leaf, uint32_t index,
                       uint32_t leafCount, const std::vector<Hash256>& proof) {
  if (leafCount == 0 || index >= leafCount) return false;

  Hash256 acc = leaf;
  uint64_t pos = index;
  uint64_t width = leafCount;
  std::size_t used = 0;
  while (width > 1) {
    const uint64_t sibling = pos ^ 1u;
    if (sibling < width) {
      if (used == proof.size()) return false;
      acc = (pos % 2 == 0) ? nodeHash(acc, proof[used]) : nodeHash(proof[used], acc);
      ++used;
    }
    pos /= 2;
    width = (width + 1) / 2;
  }
  if (used != proof.size()) return false;
  return wrapRoot(leafCount, acc) == root;
}

Hash256 rescueCommit(const Hash256& chainId, const Hash256& root,
                     const Hash256& destPolicyHash) noexcept {
  std::vector<uint8_t> buf;
  buf.reserve(sizeof(kDomainRescueCommit) + 96);
  appendDomain(buf, kDomainRescueCommit);
  appendBytes(buf, chainId.data(), chainId.size());
  appendBytes(buf, root.data(), root.size());
  appendBytes(buf, destPolicyHash.data(), destPolicyHash.size());
  return sha3_256(buf.data(), buf.size());
}

bool xiMatchesSpendPub(const DsaKeypairSeed& xi, const DsaPublicKey& spendPub) noexcept {
  uint8_t in[kDsaKeypairSeedBytes + 2];
  std::memcpy(in, xi.data(), xi.size());
  in[kDsaKeypairSeedBytes] = kMlDsa65K;
  in[kDsaKeypairSeedBytes + 1] = kMlDsa65L;
  Hash256 rho{};
  shake256(in, sizeof(in), rho.data(), rho.size());
  // Accumulate instead of returning early: xi is secret until revealed.
  uint8_t diff = 0;
  for (std::size_t i = 0; i < rho.size(); ++i) diff |= static_cast<uint8_t>(rho[i] ^ spendPub[i]);
  return diff == 0;
}

Hash256 rescueOutputRho(const Hash256& chainId, const Hash256& prevTxid,
                        uint32_t prevOutIndex, const Hash256& destPolicyHash) noexcept {
  std::vector<uint8_t> buf;
  buf.reserve(sizeof(kDomainRescueOutput) + 32 + 32 + 4 + 32);
  appendDomain(buf, kDomainRescueOutput);
  appendBytes(buf, chainId.data(), chainId.size());
  appendBytes(buf, prevTxid.data(), prevTxid.size());
  appendLe32(buf, prevOutIndex);
  appendBytes(buf, destPolicyHash.data(), destPolicyHash.size());
  return sha3_256(buf.data(), buf.size());
}

Hash256 policySpendCommit(const Hash256& policyHash, const Hash256& rho) noexcept {
  std::vector<uint8_t> buf;
  buf.reserve(sizeof(kDomainPolicyCommit) + 64);
  appendDomain(buf, kDomainPolicyCommit);
  appendBytes(buf, policyHash.data(), policyHash.size());
  appendBytes(buf, rho.data(), rho.size());
  return sha3_256(buf.data(), buf.size());
}

bool recoveryCommitPrecedes(const RecoveryBinding& a, const RecoveryBinding& b) noexcept {
  if (a.commitHeight != b.commitHeight) return a.commitHeight < b.commitHeight;
  return a.commitIndex < b.commitIndex;
}

}  // namespace CryptoPQ
