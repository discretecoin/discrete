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

// Domain-separation tags for authorization suites, policy outputs, recovery,
// rescue and canaries. See docs/auth-resilience/DISCRETE-AUTH-SPEC-001.md.
//
// PHASE 0: these strings are fixed now so that independent implementations and
// test vectors can be written against them, but no consensus path uses them
// yet. The rescue and canary tags are used only by the unwired library in
// PqRescue.h. tests/test_pq_domains.cpp pins every one byte for byte and checks
// that none collides with an existing tag.
//
// As in PqDerive.h, the bytes hashed are the string contents WITHOUT a trailing
// NUL, and the `-vN` suffix is part of the protocol constant.

namespace CryptoPQ {

// --- Policy outputs (spec 6, 7) ---------------------------------------------
// policyHash  = SHA3-256(kDomainPolicy || policy)
constexpr char kDomainPolicy[]       = "discrete-pq-policy-v1";
// spendCommit = SHA3-256(kDomainPolicyCommit || policyHash || rho); also the
// spendCommit of a RescueOutput (spec 8.2 step 6).
constexpr char kDomainPolicyCommit[] = "discrete-pq-policy-commit-v1";
// primaryKeyHash = SHA3-256(kDomainPolicyKey || primaryPub)
constexpr char kDomainPolicyKey[]    = "discrete-pq-policy-key-v1";
// recoveryKeyHash = SHA3-256(kDomainRecoveryKey || recoveryPub)
constexpr char kDomainRecoveryKey[]  = "discrete-pq-recovery-key-v1";
// recovery seed = HKDF-SHA3-256(seedMaster, kDomainRecoveryRoot). A wallet-side
// derivation: once wallets use it, it is a recovery contract like the spend root.
constexpr char kDomainRecoveryRoot[] = "discrete-pq-recovery-root-v1";
// nullifier_v2 = SHA3-256(kDomainNullifierV2 || policyHash || rho || prevTxid || LE32(prevOutIndex))
constexpr char kDomainNullifierV2[]  = "discrete-pq-nullifier-v2";
// Signing digest v3: v2 plus the per-input form (spec 7.2).
constexpr char kDomainTxSignV3[]     = "discrete-pq-tx-sign-v3";

// --- xi-rescue of legacy outputs (spec 8.2) ---------------------------------
// C = SHA3-256(kDomainRescueCommit || chainId || root || D)
constexpr char kDomainRescueCommit[] = "discrete-pq-rescue-commit-v1";
// leaf = SHA3-256(kDomainRescueLeaf || xi || SHA3-256(spend_pub))
constexpr char kDomainRescueLeaf[]   = "discrete-pq-rescue-leaf-v1";
// node = SHA3-256(kDomainRescueNode || left || right)
constexpr char kDomainRescueNode[]   = "discrete-pq-rescue-node-v1";
// root = SHA3-256(kDomainRescueRoot || LE32(n) || treeRoot)
constexpr char kDomainRescueRoot[]   = "discrete-pq-rescue-root-v1";
// RescueOutput rho = SHA3-256(kDomainRescueOutput || chainId || prevTxid || LE32(prevOutIndex) || D)
constexpr char kDomainRescueOutput[] = "discrete-pq-rescue-output-v1";

// --- Canaries (spec 9.1) ----------------------------------------------------
// NUMS canary public key: SHAKE256(kDomainCanaryNums || chainId || 0x00 / 0x01)
constexpr char kDomainCanaryNums[]   = "discrete-pq-canary-nums-v1";

}  // namespace CryptoPQ
