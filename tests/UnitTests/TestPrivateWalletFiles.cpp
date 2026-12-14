#include "Common/PrivateFile.h"
#include "Common/WalletInput.h"
#include <boost/filesystem.hpp>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>

namespace {
namespace fs = std::filesystem;
class PrivateWalletFiles : public ::testing::Test {
protected:
  fs::path dir;
  void SetUp() override {
    dir = fs::temp_directory_path() / boost::filesystem::unique_path("wallet-file-test-%%%%-%%%%-%%%%").string();
    ASSERT_TRUE(fs::create_directory(dir));
  }
  void TearDown() override {
    std::error_code ec;
    fs::remove_all(dir, ec);
  }
};

TEST(WalletExportName, PreservesPortableNamesAndRejectsDeviceOrPathSyntax) {
  for (const char* name : {"saved.wallet", "personal backup.wallet", "COMP.wallet", "lptr.wallet"})
    EXPECT_TRUE(Common::isWalletExportName(name)) << name;
  for (const char* name : {"", ".", "..", "part/name", "part\\\\name", "name:stream",
                           "CoM3.wallet", "LPT9", "NUL", "name.", "name "})
    EXPECT_FALSE(Common::isWalletExportName(name)) << name;
}

TEST_F(PrivateWalletFiles, PublishesOwnerOnlyWithoutReplacingPriorOutput) {
  const auto path = (dir / "fixture.txt").u8string();
  Common::writeNewPrivateFile(path, [](std::ostream& out) { out << "synthetic"; });
  bool restricted = false;
  EXPECT_EQ("synthetic", Common::readWalletFile(path, restricted));
  EXPECT_TRUE(restricted);
  EXPECT_THROW(Common::writeNewPrivateFile(path, [](std::ostream& out) { out << "second"; }), std::exception);
  EXPECT_EQ("synthetic", Common::readWalletFile(path, restricted));
}

TEST_F(PrivateWalletFiles, WriterFailureLeavesFinalPathFreeForRetry) {
  const auto path = (dir / "fixture.txt").u8string();
  EXPECT_THROW(Common::writeNewPrivateFile(path, [](std::ostream& out) {
    out << "partial";
    throw std::runtime_error("interrupted fixture");
  }), std::runtime_error);
  EXPECT_TRUE(fs::is_empty(dir));
  EXPECT_NO_THROW(Common::writeNewPrivateFile(path, [](std::ostream& out) { out << "complete"; }));
}

TEST_F(PrivateWalletFiles, ContainerExportPreservesOrphanBackupAndExistingOutput) {
  const auto path = (dir / "fixture.wallet").u8string();
  const std::string backup = path + ".bak";
  Common::writeNewPrivateFile(backup, [](std::ostream& out) { out << "saved"; });
  int calls = 0;
  const auto writer = [&](const std::string& temp) {
    ++calls;
    std::ofstream stream(fs::u8path(temp), std::ios::binary);
    stream << "complete";
    stream.close();
    ASSERT_TRUE(stream.good());
  };
  EXPECT_THROW(Common::exportNewWalletFile(path, writer), std::exception);
  EXPECT_EQ(0, calls);
  bool restricted;
  EXPECT_EQ("saved", Common::readWalletFile(backup, restricted));
  ASSERT_TRUE(fs::remove(fs::u8path(backup)));
  EXPECT_NO_THROW(Common::exportNewWalletFile(path, writer));
  EXPECT_EQ("complete", Common::readWalletFile(path, restricted));
  EXPECT_THROW(Common::exportNewWalletFile(path, writer), std::exception);
  EXPECT_EQ(1, calls);
}

TEST_F(PrivateWalletFiles, AcceptsSecretConfigurationFromPrivateFile) {
  boost::program_options::options_description options;
  options.add_options()("rpc-password", boost::program_options::value<std::string>());
  const auto path = (dir / "fixture.conf").u8string();
  Common::writeNewPrivateFile(path, [](std::ostream& out) { out << "rpc-password=fixture\n"; });
  EXPECT_TRUE(Common::carriesWalletSecret(Common::parseWalletConfig(path, options)));
#ifndef _WIN32
  fs::permissions(fs::u8path(path), fs::perms::group_read, fs::perm_options::add);
  EXPECT_THROW(Common::parseWalletConfig(path, options), std::runtime_error);
#endif
}
}
