#include "Common/PrivateFile.h"
#include "Common/WalletInput.h"
#include <boost/filesystem.hpp>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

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

// Captures stderr, where the warnings go.
class StderrCapture {
public:
  StderrCapture() : previous(std::cerr.rdbuf(buffer.rdbuf())) {}
  ~StderrCapture() { std::cerr.rdbuf(previous); }
  bool warned() const { return buffer.str().find("Warning:") != std::string::npos; }
private:
  std::ostringstream buffer;
  std::streambuf* previous;
};

boost::program_options::options_description secretOptions() {
  boost::program_options::options_description options;
  for (const char* name : {"password", "container-password", "change-password", "rpc-password",
                           "view-key", "spend-key", "mnemonic-seed", "wallet-file"})
    options.add_options()(name, boost::program_options::value<std::string>());
  return options;
}

// A plain file made next to the fixture: not owner-only on either platform.
std::string writeSharedFile(const fs::path& path, const std::string& text) {
  std::ofstream(path) << text;
#ifndef _WIN32
  fs::permissions(path, fs::perms::group_read | fs::perms::others_read, fs::perm_options::add);
#endif
  return path.u8string();
}

TEST_F(PrivateWalletFiles, ConfigurationFileWarnsForPasswordsAndRefusesKeysWhenShared) {
  const auto options = secretOptions();
  const auto owned = (dir / "owned.conf").u8string();
  Common::writeNewPrivateFile(owned, [](std::ostream& out) { out << "rpc-password=fixture\nspend-key=fixture\n"; });
  {
    StderrCapture err;
    const auto parsed = Common::parseWalletConfig(owned, options);
    EXPECT_TRUE(Common::carriesWalletPassword(parsed));
    EXPECT_TRUE(Common::carriesWalletKey(parsed));
    EXPECT_FALSE(err.warned());
  }
  {
    const auto shared = writeSharedFile(dir / "password.conf", "rpc-password=fixture\n");
    bool restricted = true;
    Common::readWalletFile(shared, restricted);
    if (restricted) return;  // the temp folder itself is owner-only here
    StderrCapture err;
    EXPECT_TRUE(Common::carriesWalletPassword(Common::parseWalletConfig(shared, options)));
    EXPECT_TRUE(err.warned());
  }
  for (const char* key : {"view-key", "spend-key", "mnemonic-seed"}) {
    const auto shared = writeSharedFile(dir / key, std::string(key) + "=fixture\n");
    EXPECT_THROW(Common::parseWalletConfig(shared, options), std::runtime_error) << key;
  }
}

TEST(WalletCommandLine, WarnsForPasswordsAndRefusesKeys) {
  const auto options = secretOptions();
  const auto check = [&](const std::string& name) {
    const auto parsed = boost::program_options::command_line_parser(
        std::vector<std::string>{"--" + name, "fixture"}).options(options).run();
    Common::checkCommandLineSecrets(parsed, "--config-file");
  };
  for (const char* name : {"password", "container-password", "change-password", "rpc-password"}) {
    StderrCapture err;
    EXPECT_NO_THROW(check(name)) << name;
    EXPECT_TRUE(err.warned()) << name;
  }
  for (const char* name : {"view-key", "spend-key", "mnemonic-seed"})
    EXPECT_THROW(check(name), std::runtime_error) << name;
  StderrCapture err;
  EXPECT_NO_THROW(check("wallet-file"));
  EXPECT_FALSE(err.warned());
}
}
