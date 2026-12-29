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

// Primitive and suite registry (DISCRETE-AUTH-SPEC-001 section 4). Phase 0: the
// registry is not consulted by validation; these tests pin its semantics before
// phase 1 wires it in.

#include "gtest/gtest.h"

#include "crypto_pq/PqSuites.h"

#include <cstdint>
#include <limits>
#include <stdexcept>

using namespace CryptoPQ;

namespace {

constexpr SuiteId kAllSuites[] = {SuiteId::LegacyMlDsa65, SuiteId::MlDsa65, SuiteId::SlhDsaShake192s};
constexpr uint32_t kHeights[] = {0u, 1u, 100u, 131300u, 1000000u, std::numeric_limits<uint32_t>::max()};

ActivationEntry primitiveEntry(PrimitiveId p, SuiteState s, uint32_t h) {
  return {ActivationEntry::Target::Primitive, static_cast<uint16_t>(p), s, h};
}

ActivationEntry suiteEntry(SuiteId id, SuiteState s, uint32_t h) {
  return {ActivationEntry::Target::Suite, static_cast<uint16_t>(id), s, h};
}

}  // namespace

TEST(PqSuites, IdentifierValues) {
  // Registry identifiers are protocol constants (spec 4.1, 4.2).
  EXPECT_EQ(static_cast<unsigned>(PrimitiveId::MlDsa65), 0x01u);
  EXPECT_EQ(static_cast<unsigned>(PrimitiveId::SlhDsaShake192s), 0x02u);
  EXPECT_EQ(static_cast<unsigned>(PrimitiveId::MlKem768), 0x03u);
  EXPECT_EQ(static_cast<unsigned>(SuiteId::LegacyMlDsa65), 0x0001u);
  EXPECT_EQ(static_cast<unsigned>(SuiteId::MlDsa65), 0x0002u);
  EXPECT_EQ(static_cast<unsigned>(SuiteId::SlhDsaShake192s), 0x0101u);
  EXPECT_EQ(static_cast<unsigned>(SuiteState::Active), 0u);
  EXPECT_EQ(static_cast<unsigned>(SuiteState::Deprecated), 1u);
  EXPECT_EQ(static_cast<unsigned>(SuiteState::RecoveryOnly), 2u);
}

TEST(PqSuites, PrimitiveOfSuite) {
  EXPECT_EQ(primitiveOf(SuiteId::LegacyMlDsa65), PrimitiveId::MlDsa65);
  EXPECT_EQ(primitiveOf(SuiteId::MlDsa65), PrimitiveId::MlDsa65);
  EXPECT_EQ(primitiveOf(SuiteId::SlhDsaShake192s), PrimitiveId::SlhDsaShake192s);
  EXPECT_EQ(kBlockSigningPrimitive, PrimitiveId::MlDsa65);
}

TEST(PqSuites, KnownIdentifiers) {
  EXPECT_TRUE(isKnownPrimitive(0x01));
  EXPECT_TRUE(isKnownPrimitive(0x02));
  EXPECT_TRUE(isKnownPrimitive(0x03));
  EXPECT_FALSE(isKnownPrimitive(0x00));
  EXPECT_FALSE(isKnownPrimitive(0x04));
  EXPECT_FALSE(isKnownPrimitive(0xFF));

  EXPECT_TRUE(isKnownSuite(0x0001));
  EXPECT_TRUE(isKnownSuite(0x0002));
  EXPECT_TRUE(isKnownSuite(0x0101));
  // 0x0003-0x00FF and 0x0102-0x01FF are reserved ranges, not known suites.
  EXPECT_FALSE(isKnownSuite(0x0000));
  EXPECT_FALSE(isKnownSuite(0x0003));
  EXPECT_FALSE(isKnownSuite(0x00FF));
  EXPECT_FALSE(isKnownSuite(0x0100));
  EXPECT_FALSE(isKnownSuite(0x0102));
  EXPECT_FALSE(isKnownSuite(0xFFFF));
}

TEST(PqSuites, EmptyTableIsActiveEverywhere) {
  const ActivationTable empty;
  for (SuiteId s : kAllSuites) {
    for (uint32_t h : kHeights) {
      EXPECT_EQ(suiteState(s, h, empty), SuiteState::Active);
      EXPECT_EQ(empty.scheduledSuiteState(s, h), SuiteState::Active);
    }
    EXPECT_EQ(empty.deprecationHeight(s), std::numeric_limits<uint32_t>::max());
  }
  for (uint32_t h : kHeights) {
    EXPECT_EQ(empty.primitiveState(PrimitiveId::MlDsa65, h), SuiteState::Active);
    EXPECT_EQ(empty.primitiveState(PrimitiveId::SlhDsaShake192s, h), SuiteState::Active);
    EXPECT_EQ(empty.primitiveState(PrimitiveId::MlKem768, h), SuiteState::Active);
  }
}

TEST(PqSuites, NetworkTablesAreEmptyInPhase0) {
  // Phase 0 must not change consensus: no network schedules anything yet.
  EXPECT_TRUE(mainnetActivationTable().entries().empty());
  EXPECT_TRUE(testnetActivationTable().entries().empty());
  for (SuiteId s : kAllSuites) {
    for (uint32_t h : kHeights) {
      EXPECT_EQ(suiteState(s, h, mainnetActivationTable()), SuiteState::Active);
      EXPECT_EQ(suiteState(s, h, testnetActivationTable()), SuiteState::Active);
    }
  }
}

TEST(PqSuites, PrimitiveTransitionAppliesToEverySuiteOnIt) {
  const ActivationTable table({primitiveEntry(PrimitiveId::MlDsa65, SuiteState::RecoveryOnly, 500)});

  EXPECT_EQ(suiteState(SuiteId::LegacyMlDsa65, 500, table), SuiteState::RecoveryOnly);
  EXPECT_EQ(suiteState(SuiteId::MlDsa65, 500, table), SuiteState::RecoveryOnly);
  // A suite on another primitive is unaffected.
  EXPECT_EQ(suiteState(SuiteId::SlhDsaShake192s, 500, table), SuiteState::Active);
  // The suites' own schedules stay empty; only the effective state moves.
  EXPECT_EQ(table.scheduledSuiteState(SuiteId::MlDsa65, 500), SuiteState::Active);

  EXPECT_EQ(table.deprecationHeight(SuiteId::LegacyMlDsa65), 500u);
  EXPECT_EQ(table.deprecationHeight(SuiteId::MlDsa65), 500u);
  EXPECT_EQ(table.deprecationHeight(SuiteId::SlhDsaShake192s), std::numeric_limits<uint32_t>::max());
}

TEST(PqSuites, EffectiveStateIsWorstOfSuiteAndPrimitive) {
  const ActivationTable table({
      suiteEntry(SuiteId::LegacyMlDsa65, SuiteState::Deprecated, 100),
      primitiveEntry(PrimitiveId::MlDsa65, SuiteState::RecoveryOnly, 200),
  });

  EXPECT_EQ(suiteState(SuiteId::LegacyMlDsa65, 99, table), SuiteState::Active);
  EXPECT_EQ(suiteState(SuiteId::LegacyMlDsa65, 100, table), SuiteState::Deprecated);
  EXPECT_EQ(suiteState(SuiteId::LegacyMlDsa65, 199, table), SuiteState::Deprecated);
  EXPECT_EQ(suiteState(SuiteId::LegacyMlDsa65, 200, table), SuiteState::RecoveryOnly);

  // MlDsa65 has no schedule of its own but shares the primitive.
  EXPECT_EQ(suiteState(SuiteId::MlDsa65, 199, table), SuiteState::Active);
  EXPECT_EQ(suiteState(SuiteId::MlDsa65, 200, table), SuiteState::RecoveryOnly);

  // A suite's own later Deprecated never softens an earlier primitive RecoveryOnly.
  const ActivationTable table2({
      primitiveEntry(PrimitiveId::MlDsa65, SuiteState::RecoveryOnly, 50),
      suiteEntry(SuiteId::MlDsa65, SuiteState::Deprecated, 80),
  });
  EXPECT_EQ(suiteState(SuiteId::MlDsa65, 80, table2), SuiteState::RecoveryOnly);
  EXPECT_EQ(table2.deprecationHeight(SuiteId::MlDsa65), 50u);
}

TEST(PqSuites, StateAroundActivationHeight) {
  const uint32_t h = 131300;
  const ActivationTable table({
      suiteEntry(SuiteId::MlDsa65, SuiteState::Deprecated, h),
      suiteEntry(SuiteId::MlDsa65, SuiteState::RecoveryOnly, h + 1000),
  });

  EXPECT_EQ(suiteState(SuiteId::MlDsa65, h - 1, table), SuiteState::Active);
  EXPECT_EQ(suiteState(SuiteId::MlDsa65, h, table), SuiteState::Deprecated);
  EXPECT_EQ(suiteState(SuiteId::MlDsa65, h + 999, table), SuiteState::Deprecated);
  EXPECT_EQ(suiteState(SuiteId::MlDsa65, h + 1000, table), SuiteState::RecoveryOnly);
  EXPECT_EQ(suiteState(SuiteId::MlDsa65, std::numeric_limits<uint32_t>::max(), table),
            SuiteState::RecoveryOnly);
  EXPECT_EQ(table.deprecationHeight(SuiteId::MlDsa65), h);

  // Activation at height 0 applies from genesis.
  const ActivationTable genesis({suiteEntry(SuiteId::SlhDsaShake192s, SuiteState::Deprecated, 0)});
  EXPECT_EQ(suiteState(SuiteId::SlhDsaShake192s, 0, genesis), SuiteState::Deprecated);
}

TEST(PqSuites, EntryOrderDoesNotMatter) {
  const ActivationTable forward({
      suiteEntry(SuiteId::MlDsa65, SuiteState::Deprecated, 10),
      suiteEntry(SuiteId::MlDsa65, SuiteState::RecoveryOnly, 20),
  });
  const ActivationTable reversed({
      suiteEntry(SuiteId::MlDsa65, SuiteState::RecoveryOnly, 20),
      suiteEntry(SuiteId::MlDsa65, SuiteState::Deprecated, 10),
  });
  for (uint32_t h : {0u, 9u, 10u, 19u, 20u, 21u}) {
    EXPECT_EQ(suiteState(SuiteId::MlDsa65, h, forward), suiteState(SuiteId::MlDsa65, h, reversed)) << h;
  }
}

TEST(PqSuites, BackwardTransitionRejected) {
  // RecoveryOnly is terminal: a later Deprecated would move the suite backwards.
  EXPECT_THROW(ActivationTable({
                   suiteEntry(SuiteId::MlDsa65, SuiteState::RecoveryOnly, 10),
                   suiteEntry(SuiteId::MlDsa65, SuiteState::Deprecated, 20),
               }),
               std::invalid_argument);
  EXPECT_THROW(ActivationTable({
                   primitiveEntry(PrimitiveId::MlDsa65, SuiteState::RecoveryOnly, 10),
                   primitiveEntry(PrimitiveId::MlDsa65, SuiteState::Deprecated, 20),
               }),
               std::invalid_argument);
}

TEST(PqSuites, RepeatedOrSimultaneousTransitionRejected) {
  EXPECT_THROW(ActivationTable({
                   suiteEntry(SuiteId::MlDsa65, SuiteState::Deprecated, 10),
                   suiteEntry(SuiteId::MlDsa65, SuiteState::Deprecated, 20),
               }),
               std::invalid_argument);
  EXPECT_THROW(ActivationTable({
                   suiteEntry(SuiteId::MlDsa65, SuiteState::Deprecated, 10),
                   suiteEntry(SuiteId::MlDsa65, SuiteState::RecoveryOnly, 10),
               }),
               std::invalid_argument);
}

TEST(PqSuites, InvalidEntriesRejected) {
  // Active is the implicit start, never an entry (it could only be a backward step).
  EXPECT_THROW(ActivationTable({suiteEntry(SuiteId::MlDsa65, SuiteState::Active, 10)}),
               std::invalid_argument);
  // Unknown identifiers.
  EXPECT_THROW(ActivationTable({{ActivationEntry::Target::Suite, 0x0003, SuiteState::Deprecated, 10}}),
               std::invalid_argument);
  EXPECT_THROW(ActivationTable({{ActivationEntry::Target::Primitive, 0x04, SuiteState::Deprecated, 10}}),
               std::invalid_argument);
  // A suite id is not a primitive id: 0x0101 as a primitive is out of range.
  EXPECT_THROW(ActivationTable({{ActivationEntry::Target::Primitive, 0x0101, SuiteState::Deprecated, 10}}),
               std::invalid_argument);
  // Out-of-range state value.
  EXPECT_THROW(ActivationTable({{ActivationEntry::Target::Suite, 0x0002, static_cast<SuiteState>(3), 10}}),
               std::invalid_argument);
}

TEST(PqSuites, IndependentTargetsDoNotInterfere) {
  // Transitions on different targets are validated per target, so a suite
  // RecoveryOnly followed by a different suite's Deprecated is fine.
  EXPECT_NO_THROW(ActivationTable({
      suiteEntry(SuiteId::MlDsa65, SuiteState::RecoveryOnly, 10),
      suiteEntry(SuiteId::LegacyMlDsa65, SuiteState::Deprecated, 20),
      primitiveEntry(PrimitiveId::SlhDsaShake192s, SuiteState::Deprecated, 5),
  }));
}

int main(int argc, char** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
