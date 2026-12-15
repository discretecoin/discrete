#include "gtest/gtest.h"

#include "CryptoNoteCore/LMDBBlockchainDB.h"

#include <boost/filesystem.hpp>
#include <cstdint>
#include <vector>

namespace {

namespace fs = boost::filesystem;
constexpr size_t MIB = size_t{1} << 20;
constexpr size_t FIXTURE_MAP_SIZE = 16 * MIB;

size_t expectedMapAfterGrowth(size_t previous) {
#ifdef _WIN32
  return previous + 1024 * MIB;
#else
  return previous * 2;
#endif
}

class LMDBMapGrowth : public ::testing::Test {
protected:
  void SetUp() override {
    path = fs::temp_directory_path() / fs::unique_path("lmdb-map-%%%%-%%%%-%%%%");
    created = fs::create_directory(path);
    ASSERT_TRUE(created);
    ASSERT_TRUE(db.open(path.string()));
    ASSERT_EQ(MDB_SUCCESS, mdb_env_set_mapsize(db.getEnv(), FIXTURE_MAP_SIZE));

    const std::vector<uint8_t> history(14 * MIB, 0x42);
    db.beginWriteTxn();
    ASSERT_TRUE(db.putBlockData(1, history.data(), history.size()));
    db.commitTxn();
  }

  void TearDown() override {
    db.close();
    if (created) {
      boost::system::error_code error;
      fs::remove_all(path, error);
      EXPECT_FALSE(error) << error.message();
    }
  }

  void expectMapSize(size_t expected) {
    MDB_envinfo info{};
    ASSERT_EQ(MDB_SUCCESS, mdb_env_info(db.getEnv(), &info));
    EXPECT_EQ(expected, info.me_mapsize);
#ifdef _WIN32
    EXPECT_EQ(expected, fs::file_size(path / "data.mdb"));
#endif
  }

  fs::path path;
  bool created = false;
  CryptoNote::LMDBBlockchainDB db;
};

TEST_F(LMDBMapGrowth, PreemptiveGrowthLeavesRoomWithoutAnotherResize) {
  ASSERT_TRUE(db.growMapIfNeeded());
  const size_t grown = expectedMapAfterGrowth(FIXTURE_MAP_SIZE);
  expectMapSize(grown);

  ASSERT_TRUE(db.growMapIfNeeded());
  expectMapSize(grown);
#ifdef _WIN32
  // Satisfy the ratio check regardless of the fixture size. The absolute
  // headroom threshold must still prevent another disk allocation.
  ASSERT_TRUE(db.growMapIfNeeded(0.0));
  expectMapSize(grown);
#endif

  const uint8_t value = 0x15;
  db.beginWriteTxn();
  ASSERT_TRUE(db.putBlockData(2, &value, sizeof(value)));
  db.commitTxn();
  expectMapSize(grown);
}

TEST_F(LMDBMapGrowth, MapFullCanBeAbortedResizedAndRetried) {
  MDB_envinfo info{};
  MDB_stat stat{};
  ASSERT_EQ(MDB_SUCCESS, mdb_env_info(db.getEnv(), &info));
  ASSERT_EQ(MDB_SUCCESS, mdb_env_stat(db.getEnv(), &stat));
  const size_t full = (info.me_last_pgno + 1) * stat.ms_psize;
  ASSERT_EQ(MDB_SUCCESS, mdb_env_set_mapsize(db.getEnv(), full));

  const std::vector<uint8_t> payload(MIB, 0x15);
  db.beginWriteTxn();
  EXPECT_THROW(db.putBlockData(2, payload.data(), payload.size()), CryptoNote::LMDBMapFullException);
  db.abortTxn();
  std::vector<uint8_t> read;
  EXPECT_FALSE(db.getBlockData(2, read));

  ASSERT_TRUE(db.resizeMap());
  expectMapSize(expectedMapAfterGrowth(full));
  db.beginWriteTxn();
  ASSERT_TRUE(db.putBlockData(2, payload.data(), payload.size()));
  db.commitTxn();

  db.close();
  ASSERT_TRUE(db.open(path.string()));
  ASSERT_TRUE(db.getBlockData(2, read));
  EXPECT_EQ(payload, read);
  ASSERT_TRUE(db.getBlockData(1, read));
  EXPECT_EQ(14 * MIB, read.size());
}

TEST_F(LMDBMapGrowth, TimestampIndexSurvivesGrowthAndReopen) {
  Crypto::Hash first{};
  first.data[0] = 1;
  Crypto::Hash second{};
  second.data[0] = 2;

  db.beginWriteTxn();
  ASSERT_TRUE(db.putTimestamp(100, first));
  db.commitTxn();

  db.beginWriteTxn();
  ASSERT_TRUE(db.putTimestamp(101, second));
  db.abortTxn();

  std::vector<Crypto::Hash> hashes;
  uint32_t count = 0;
  ASSERT_TRUE(db.getBlockHashesByTimestampRange(100, 101, 2, hashes, count));
  EXPECT_EQ(1u, count);
  EXPECT_EQ(std::vector<Crypto::Hash>{first}, hashes);

  ASSERT_TRUE(db.growMapIfNeeded());
  db.beginWriteTxn();
  ASSERT_TRUE(db.putTimestamp(101, second));
  db.commitTxn();

  db.close();
  ASSERT_TRUE(db.open(path.string()));
  hashes.clear();
  ASSERT_TRUE(db.getBlockHashesByTimestampRange(100, 101, 2, hashes, count));
  EXPECT_EQ(2u, count);
  EXPECT_EQ((std::vector<Crypto::Hash>{first, second}), hashes);
}

#ifdef _WIN64
TEST_F(LMDBMapGrowth, RejectedWindowsResizePreservesTheOpenMap) {
  // The sign bit makes the Win32 file offset invalid, regardless of free space.
  constexpr size_t invalidSize = size_t{1} << 63;
  const int resizeError = mdb_env_set_mapsize(db.getEnv(), invalidSize);
  ASSERT_NE(MDB_SUCCESS, resizeError);
  ASSERT_NE(MDB_PANIC, resizeError);
  expectMapSize(FIXTURE_MAP_SIZE);

  std::vector<uint8_t> read;
  ASSERT_TRUE(db.getBlockData(1, read));
  EXPECT_EQ(std::vector<uint8_t>(14 * MIB, 0x42), read);

  ASSERT_TRUE(db.growMapIfNeeded());
  expectMapSize(expectedMapAfterGrowth(FIXTURE_MAP_SIZE));
  const uint8_t value = 0x15;
  db.beginWriteTxn();
  ASSERT_TRUE(db.putBlockData(2, &value, sizeof(value)));
  db.commitTxn();

  db.close();
  ASSERT_TRUE(db.open(path.string()));
  ASSERT_TRUE(db.getBlockData(2, read));
  EXPECT_EQ(std::vector<uint8_t>{value}, read);
}
#endif

} // namespace
