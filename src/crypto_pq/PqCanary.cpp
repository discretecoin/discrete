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

#include "PqCanary.h"

#include "PqAuthDomains.h"

#include <cstring>

namespace CryptoPQ {

namespace {

constexpr std::size_t kRhoBytes = 32;
constexpr std::size_t kT1Bytes = kDsaPublicKeyBytes - kRhoBytes;  // 1920
static_assert(kT1Bytes == 1920, "ML-DSA-65 packed t1 is 6 * 256 * 10 bits");

constexpr std::size_t kDomainLen = sizeof(kDomainCanaryNums) - 1;  // no NUL

// SHAKE256(kDomainCanaryNums || chainId || selector), squeezed to outLen bytes.
void canaryShake(const Hash256& chainId, uint8_t selector, uint8_t* out, std::size_t outLen) noexcept {
  uint8_t in[kDomainLen + 32 + 1];
  std::memcpy(in, kDomainCanaryNums, kDomainLen);
  std::memcpy(in + kDomainLen, chainId.data(), chainId.size());
  in[kDomainLen + 32] = selector;
  shake256(in, sizeof(in), out, outLen);
}

}  // namespace

DsaPublicKey canaryNumsPublicKey(const Hash256& chainId) noexcept {
  DsaPublicKey pk{};
  canaryShake(chainId, 0x00, pk.data(), kRhoBytes);
  canaryShake(chainId, 0x01, pk.data() + kRhoBytes, kT1Bytes);
  return pk;
}

}  // namespace CryptoPQ
