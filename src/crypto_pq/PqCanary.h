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

// NUMS ("nothing up my sleeve") canary key for ML-DSA-65.
// See docs/auth-resilience/DISCRETE-AUTH-SPEC-001.md, section 9.1.
//
// A valid ML-DSA-65 signature under this key is a proof of break that consensus
// can check by itself: the key is a hash output, so nobody knows a secret for it
// and a short secret almost surely does not exist. Phase 1 will let a spend of a
// canary output switch ML-DSA-65 to RecoveryOnly.
//
// PHASE 0: library function only. Nothing in validation, the mempool, mining or
// the wallet calls it.

#include "PqDsa.h"
#include "PqHash.h"

namespace CryptoPQ {

// pk_c = rho_c || t1_c, the 1952-byte ML-DSA-65 public-key encoding, with
//   rho_c = SHAKE256(kDomainCanaryNums || chainId || 0x00)[0..32]
//   t1_c  = SHAKE256(kDomainCanaryNums || chainId || 0x01)[0..1920]
// Every 1920-byte string is a valid packed t1 (6 x 256 ten-bit coefficients), so
// no rejection sampling is needed. chainId is the genesis block id, as in
// txSigningDigestV2, which makes the canary distinct per network.
DsaPublicKey canaryNumsPublicKey(const Hash256& chainId) noexcept;

}  // namespace CryptoPQ
