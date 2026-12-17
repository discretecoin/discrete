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

#include "PqSuites.h"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <string>

namespace CryptoPQ {

PrimitiveId primitiveOf(SuiteId suite) noexcept {
  switch (suite) {
  case SuiteId::LegacyMlDsa65:
  case SuiteId::MlDsa65:
    return PrimitiveId::MlDsa65;
  case SuiteId::SlhDsaShake192s:
    return PrimitiveId::SlhDsaShake192s;
  }
  // Unreachable for a valid SuiteId; fail towards the primitive whose break would
  // be most consequential rather than silently towards a harmless one.
  return PrimitiveId::MlDsa65;
}

bool isKnownPrimitive(uint8_t id) noexcept {
  return id == static_cast<uint8_t>(PrimitiveId::MlDsa65) ||
         id == static_cast<uint8_t>(PrimitiveId::SlhDsaShake192s) ||
         id == static_cast<uint8_t>(PrimitiveId::MlKem768);
}

bool isKnownSuite(uint16_t id) noexcept {
  return id == static_cast<uint16_t>(SuiteId::LegacyMlDsa65) ||
         id == static_cast<uint16_t>(SuiteId::MlDsa65) ||
         id == static_cast<uint16_t>(SuiteId::SlhDsaShake192s);
}

ActivationTable::ActivationTable(std::vector<ActivationEntry> entries) : m_entries(std::move(entries)) {
  for (const ActivationEntry& e : m_entries) {
    const bool known = e.target == ActivationEntry::Target::Primitive
                           ? e.id <= 0xFF && isKnownPrimitive(static_cast<uint8_t>(e.id))
                           : isKnownSuite(e.id);
    if (!known) {
      throw std::invalid_argument("activation table: unknown id " + std::to_string(e.id));
    }
    if (e.state == SuiteState::Active) {
      throw std::invalid_argument("activation table: Active is the implicit start, not an entry");
    }
    if (e.state != SuiteState::Deprecated && e.state != SuiteState::RecoveryOnly) {
      throw std::invalid_argument("activation table: unknown state");
    }
  }

  // Per target, transitions must strictly increase in height and in state. A table
  // that could move a suite backwards, or apply the same state twice, is rejected
  // at construction so no query can ever observe it.
  std::vector<ActivationEntry> sorted = m_entries;
  std::stable_sort(sorted.begin(), sorted.end(), [](const ActivationEntry& a, const ActivationEntry& b) {
    if (a.target != b.target) return a.target < b.target;
    if (a.id != b.id) return a.id < b.id;
    return a.height < b.height;
  });
  for (std::size_t i = 1; i < sorted.size(); ++i) {
    const ActivationEntry& prev = sorted[i - 1];
    const ActivationEntry& cur = sorted[i];
    if (prev.target != cur.target || prev.id != cur.id) continue;
    if (cur.height == prev.height) {
      throw std::invalid_argument("activation table: two transitions at one height");
    }
    if (static_cast<uint8_t>(cur.state) <= static_cast<uint8_t>(prev.state)) {
      throw std::invalid_argument("activation table: transitions must not go backwards or repeat");
    }
  }
}

SuiteState ActivationTable::stateFor(ActivationEntry::Target target, uint16_t id, uint32_t height) const noexcept {
  SuiteState state = SuiteState::Active;
  for (const ActivationEntry& e : m_entries) {
    if (e.target == target && e.id == id && e.height <= height &&
        static_cast<uint8_t>(e.state) > static_cast<uint8_t>(state)) {
      state = e.state;
    }
  }
  return state;
}

SuiteState ActivationTable::primitiveState(PrimitiveId primitive, uint32_t height) const noexcept {
  return stateFor(ActivationEntry::Target::Primitive, static_cast<uint8_t>(primitive), height);
}

SuiteState ActivationTable::scheduledSuiteState(SuiteId suite, uint32_t height) const noexcept {
  return stateFor(ActivationEntry::Target::Suite, static_cast<uint16_t>(suite), height);
}

SuiteState ActivationTable::suiteState(SuiteId suite, uint32_t height) const noexcept {
  const SuiteState own = scheduledSuiteState(suite, height);
  const SuiteState prim = primitiveState(primitiveOf(suite), height);
  return static_cast<uint8_t>(own) >= static_cast<uint8_t>(prim) ? own : prim;
}

uint32_t ActivationTable::deprecationHeight(SuiteId suite) const noexcept {
  uint32_t best = std::numeric_limits<uint32_t>::max();
  const uint16_t suiteId = static_cast<uint16_t>(suite);
  const uint16_t primId = static_cast<uint8_t>(primitiveOf(suite));
  for (const ActivationEntry& e : m_entries) {
    const bool applies = (e.target == ActivationEntry::Target::Suite && e.id == suiteId) ||
                         (e.target == ActivationEntry::Target::Primitive && e.id == primId);
    if (applies) best = std::min(best, e.height);
  }
  return best;
}

SuiteState suiteState(SuiteId suite, uint32_t height, const ActivationTable& table) noexcept {
  return table.suiteState(suite, height);
}

const ActivationTable& mainnetActivationTable() {
  static const ActivationTable table{};
  return table;
}

const ActivationTable& testnetActivationTable() {
  static const ActivationTable table{};
  return table;
}

}  // namespace CryptoPQ
