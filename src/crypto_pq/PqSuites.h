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

// Registry of cryptographic primitives and ownership suites, and their lifecycle
// state by height. See docs/auth-resilience/DISCRETE-AUTH-SPEC-001.md, section 4.
//
// PHASE 0: scaffolding only. Nothing in block or transaction validation, the
// mempool, mining or the wallet reads this yet, and the network activation tables
// are empty, so every suite is Active at every height. The dormant hard fork
// (phase 1) wires it in.

#include <cstdint>
#include <vector>

namespace CryptoPQ {

// Cryptanalysis breaks primitives, not suites, so emergency transitions are keyed
// by primitive and apply to every suite built on it.
enum class PrimitiveId : uint8_t {
  MlDsa65         = 0x01,  // suites 0x0001, 0x0002 and DiscretePower block signatures
  SlhDsaShake192s = 0x02,  // suite 0x0101
  MlKem768        = 0x03,  // delivery suite of output type 0x10
};

// Ownership (spend-authorization) suites.
enum class SuiteId : uint16_t {
  LegacyMlDsa65   = 0x0001,  // every existing output: spendCommit over spend_pub
  MlDsa65         = 0x0002,  // primary key inside a policy output
  SlhDsaShake192s = 0x0101,  // rescue destination, recovery key, vault second key
};

// Ownership lifecycle. The numeric order is the only allowed direction of travel:
// a suite never moves to a lower value. RecoveryOnly is terminal. There is
// deliberately no Retired state for ownership: only the normal spend path is ever
// switched off, the right to rescue never lapses.
enum class SuiteState : uint8_t {
  Active       = 0,  // normal path accepted
  Deprecated   = 1,  // normal path only for outputs created below the deprecation height
  RecoveryOnly = 2,  // normal path rejected; recovery key or xi-rescue only
};

// DiscretePower block signatures use ML-DSA-65 (CryptoNoteFormatUtils).
constexpr PrimitiveId kBlockSigningPrimitive = PrimitiveId::MlDsa65;

PrimitiveId primitiveOf(SuiteId suite) noexcept;
bool isKnownPrimitive(uint8_t id) noexcept;
bool isKnownSuite(uint16_t id) noexcept;

struct ActivationEntry {
  enum class Target : uint8_t { Primitive, Suite };

  Target target;
  uint16_t id;       // a PrimitiveId or SuiteId value, per target
  SuiteState state;  // Deprecated or RecoveryOnly; Active is the implicit start
  uint32_t height;   // first height at which the state applies
};

class ActivationTable {
public:
  // Throws std::invalid_argument for an unknown id, an Active entry, or entries for
  // one target that do not strictly increase in both height and state (that is, a
  // repeated or backward transition).
  explicit ActivationTable(std::vector<ActivationEntry> entries = {});

  SuiteState primitiveState(PrimitiveId primitive, uint32_t height) const noexcept;
  SuiteState scheduledSuiteState(SuiteId suite, uint32_t height) const noexcept;

  // The effective state: the worse of the suite's own schedule and its primitive.
  SuiteState suiteState(SuiteId suite, uint32_t height) const noexcept;

  // First height at which suiteState(suite) is Deprecated or worse, or UINT32_MAX.
  // Outputs created at or above it can no longer use the normal path.
  uint32_t deprecationHeight(SuiteId suite) const noexcept;

  const std::vector<ActivationEntry>& entries() const noexcept { return m_entries; }

private:
  SuiteState stateFor(ActivationEntry::Target target, uint16_t id, uint32_t height) const noexcept;

  std::vector<ActivationEntry> m_entries;
};

// Free-function form used by the spec (section 4.1): the worst of the primitive's
// state and the suite's own scheduled state at `height`.
SuiteState suiteState(SuiteId suite, uint32_t height, const ActivationTable& table) noexcept;

// Network tables. Empty in phase 0: every suite is Active at every height.
const ActivationTable& mainnetActivationTable();
const ActivationTable& testnetActivationTable();

}  // namespace CryptoPQ
