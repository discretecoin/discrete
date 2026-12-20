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

#pragma once

// xi-rescue of legacy outputs: the hash-only building blocks of
// docs/auth-resilience/DISCRETE-AUTH-SPEC-001.md, section 8.2.
//
// Every legacy spend key is ML-DSA-65.KeyGen(xi) with xi derived from the wallet
// seed, and its public key starts with rho = SHAKE256(xi || 6 || 5)[0..32]
// (section 5). If ML-DSA-65 is broken, revealing xi proves seed ownership by
// hashing alone. The owner first commits to a Merkle root over (xi, H(spend_pub))
// pairs and a destination policy, then, once the commit and the RecoveryOnly
// activation are final, reveals one leaf and sweeps the key's outputs into
// RescueOutputs that can only pay the committed destination.
//
// PHASE 0: library only. Nothing in block or transaction validation, the
// mempool, mining or the wallet calls these functions.

#include <cstdint>
#include <vector>

#include "PqDsa.h"
#include "PqHash.h"

namespace CryptoPQ {

// H(spend_pub) = SHA3-256(spend_pub): the identity of a legacy key, used in the
// rescue leaf and as the RecoveryBinding key.
Hash256 legacyKeyId(const DsaPublicKey& spendPub) noexcept;

// leaf = SHA3-256(kDomainRescueLeaf || xi || SHA3-256(spend_pub))
Hash256 rescueLeaf(const DsaKeypairSeed& xi, const DsaPublicKey& spendPub) noexcept;

// Merkle root over `leaves` (spec 8.2 step 1):
//   node     = SHA3-256(kDomainRescueNode || left || right)
//   an odd node at the end of a level is promoted unchanged, never duplicated
//   root     = SHA3-256(kDomainRescueRoot || LE32(n) || treeRoot)
// Leaf and node use different domains, so a node can never pass as a leaf, and
// the root binds the leaf count n. Together with "promote, never duplicate"
// this rules out the CVE-2012-2459 ambiguity where [a, b, c] and [a, b, c, c]
// share a root. Throws std::invalid_argument for an empty or oversized list
// (n must fit in uint32).
Hash256 rescueRoot(const std::vector<Hash256>& leaves);

// Sibling path for leaves[index], bottom-up. Levels at which the node is
// promoted contribute no sibling, so the path length depends on (index, n).
// Throws std::invalid_argument if index >= leaves.size() or leaves is empty.
std::vector<Hash256> rescueProof(const std::vector<Hash256>& leaves, uint32_t index);

// Recomputes the root from (leaf, index, leafCount, proof). The proof must have
// exactly the length that (index, leafCount) implies; extra or missing siblings
// fail.
bool verifyRescueProof(const Hash256& root, const Hash256& leaf, uint32_t index,
                       uint32_t leafCount, const std::vector<Hash256>& proof);

// C = SHA3-256(kDomainRescueCommit || chainId || root || D), where D is the
// destination policyHash. chainId is the genesis block id.
Hash256 rescueCommit(const Hash256& chainId, const Hash256& root,
                     const Hash256& destPolicyHash) noexcept;

// SHAKE256(xi || 6 || 5)[0..32] == spendPub[0..32]: the check a reveal makes
// instead of verifying an ML-DSA signature (spec 8.2 step 3).
bool xiMatchesSpendPub(const DsaKeypairSeed& xi, const DsaPublicKey& spendPub) noexcept;

// RescueOutput rho (spec 8.2 step 6). The legacy outpoint is encoded as
// prevTxid || LE32(prevOutIndex), as in inputsHash and the nullifier:
//   rho = SHA3-256(kDomainRescueOutput || chainId || prevTxid || LE32(prevOutIndex) || D)
// Fully determined by public data, so anyone can re-include a dropped reveal and
// the owner finds the output without KEM scanning.
Hash256 rescueOutputRho(const Hash256& chainId, const Hash256& prevTxid,
                        uint32_t prevOutIndex, const Hash256& destPolicyHash) noexcept;

// spendCommit of a policy output, including a RescueOutput:
//   SHA3-256(kDomainPolicyCommit || policyHash || rho)
Hash256 policySpendCommit(const Hash256& policyHash, const Hash256& rho) noexcept;

// The consensus state a confirmed reveal creates (spec 8.2 step 4): legacy key
// H(spend_pub) is bound to destination D for good. commitHeight/commitIndex
// locate the commit the reveal cites (block height, then position in block).
struct RecoveryBinding {
  Hash256 legacyKeyId;
  Hash256 destPolicyHash;
  uint32_t commitHeight;
  uint32_t commitIndex;
};

// Ordering rule for competing commits on one legacy key: the earliest commit
// wins, by block height and then position in the block. True if `a` was
// committed strictly before `b`. Only the commit location takes part, so a key
// or destination can never be used to break a tie.
bool recoveryCommitPrecedes(const RecoveryBinding& a, const RecoveryBinding& b) noexcept;

}  // namespace CryptoPQ
