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

#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>

// ML-DSA-65 (FIPS 204) spend authorization. Wallets derive spending keys
// from wallet seeds, so key generation must reproduce the same keys.
// See external/liboqs/UPSTREAM.md for the vendored seeded keygen API.

namespace CryptoPQ {

constexpr std::size_t kDsaPublicKeyBytes  = 1952;
constexpr std::size_t kDsaSecretKeyBytes  = 4032;
constexpr std::size_t kDsaSignatureBytes  = 3309;
constexpr std::size_t kDsaKeypairSeedBytes = 32;  // FIPS 204 xi

using DsaPublicKey   = std::array<uint8_t, kDsaPublicKeyBytes>;
using DsaSecretKey   = std::array<uint8_t, kDsaSecretKeyBytes>;
using DsaSignature   = std::array<uint8_t, kDsaSignatureBytes>;
using DsaKeypairSeed = std::array<uint8_t, kDsaKeypairSeedBytes>;

// Deterministic keygen from a 32-byte seed (FIPS 204 xi). Checks that the
// public key starts with rho = SHAKE256(xi || k || l)[0:32].
std::pair<DsaPublicKey, DsaSecretKey> dsa_keygen_from_seed(const DsaKeypairSeed& seed);

namespace detail {
// Validate the backend result. Clear the generated secret key before throwing
// if the public key does not carry the expected seed binding.
void validate_dsa_keygen_seed(const DsaKeypairSeed& seed,
                             const DsaPublicKey& pub,
                             DsaSecretKey& sk);
}  // namespace detail

// Sign `msg` (any length) with `sk`. ML-DSA-65 signatures are always
// kDsaSignatureBytes = 3309 bytes long. The wrapper enforces this and
// throws on the (extraordinarily unlikely) mismatch path.
DsaSignature dsa_sign(const DsaSecretKey& sk, const void* msg, std::size_t msg_len);

// Verify `sig` over `msg` with `pub`. Returns true on a valid signature,
// false on any failure (bad signature, wrong key, malformed input).
bool dsa_verify(const DsaPublicKey& pub,
                const void* msg, std::size_t msg_len,
                const DsaSignature& sig) noexcept;

}  // namespace CryptoPQ
