#pragma once

#include "Common/PrivateFile.h"
#include <boost/program_options.hpp>
#include <sstream>
#include <stdexcept>

namespace Common {

inline bool carriesWalletSecret(const boost::program_options::parsed_options& options) {
  for (const auto& option : options.options) {
    if (option.value.empty() || option.value.front().empty()) continue;
    for (const char* name : {"password", "container-password", "change-password", "rpc-password",
                             "view-key", "spend-key", "mnemonic-seed"}) {
      if (option.string_key == name) return true;
    }
  }
  return false;
}

inline boost::program_options::parsed_options parseWalletConfig(
    const std::string& path, const boost::program_options::options_description& description,
    bool allowUnregistered = false) {
  bool privateAccess;
  std::istringstream input(readWalletFile(path, privateAccess));
  auto parsed = boost::program_options::parse_config_file(input, description, allowUnregistered);
  if (!privateAccess && carriesWalletSecret(parsed))
    throw std::runtime_error("Wallet secrets require an owner-only configuration file");
  return parsed;
}

}
