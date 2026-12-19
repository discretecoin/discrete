#pragma once

#include "Common/PrivateFile.h"
#include <boost/program_options.hpp>
#include <initializer_list>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace Common {

inline bool carriesOption(const boost::program_options::parsed_options& options,
                          std::initializer_list<const char*> names) {
  for (const auto& option : options.options) {
    if (option.value.empty() || option.value.front().empty()) continue;
    for (const char* name : names) {
      if (option.string_key == name) return true;
    }
  }
  return false;
}

// Keys and seeds: whoever reads one has the wallet for good, without its file.
inline bool carriesWalletKey(const boost::program_options::parsed_options& options) {
  return carriesOption(options, {"view-key", "spend-key", "mnemonic-seed"});
}

// Passwords: of use only together with the wallet file or a running service.
inline bool carriesWalletPassword(const boost::program_options::parsed_options& options) {
  return carriesOption(options, {"password", "container-password", "change-password", "rpc-password"});
}

// Process arguments show up in the process list and the shell history. Keys are
// refused there; a password is the operator's call, so it only gets a warning.
inline void checkCommandLineSecrets(const boost::program_options::parsed_options& options,
                                    const char* configOption) {
  if (carriesWalletKey(options)) {
    throw std::runtime_error(std::string("Use the wallet prompt or ") + configOption +
                             " with an owner-only file for wallet keys and seeds");
  }
  if (carriesWalletPassword(options)) {
    std::cerr << "Warning: a password on the command line is visible in the process list and shell history. "
              << "The wallet prompt or " << configOption << " avoids this." << std::endl;
  }
}

inline boost::program_options::parsed_options parseWalletConfig(
    const std::string& path, const boost::program_options::options_description& description,
    bool allowUnregistered = false) {
  bool privateAccess;
  std::istringstream input(readWalletFile(path, privateAccess));
  auto parsed = boost::program_options::parse_config_file(input, description, allowUnregistered);
  if (!privateAccess && carriesWalletKey(parsed))
    throw std::runtime_error("Wallet keys and seeds require an owner-only configuration file");
  if (!privateAccess && carriesWalletPassword(parsed))
    std::cerr << "Warning: the configuration file holds a password and other users may be able to read it: "
              << path << std::endl;
  return parsed;
}

}
