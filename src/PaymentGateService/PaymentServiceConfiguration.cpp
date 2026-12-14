// Copyright (c) 2012-2016, The CryptoNote developers, The Bytecoin developers
// Copyright (c) 2014 - 2017 XDN - project developers
// Copyright (c) 2018, The TurtleCoin Developers
// Copyright (c) 2018-2026 The Karbo developers
//
// This file is part of Karbo.
//
// Karbo is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Karbo is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with Karbo.  If not, see <http://www.gnu.org/licenses/>.

#include "PaymentServiceConfiguration.h"

#include <iostream>
#include <algorithm>
#include <boost/program_options.hpp>

#include "Logging/ILogger.h"
#include "Common/PasswordContainer.cpp"
#include "CryptoNoteConfig.h"

namespace po = boost::program_options;

namespace PaymentService {

Configuration::Configuration() {
  generateNewContainer = false;
  generateDeterministic = false;
  daemonize = false;
  registerService = false;
  unregisterService = false;
  containerPassword = "";
  newContainerPassword = "";
  changePassword = false;
  logFile = "walletd.log";
  testnet = false;
  printAddresses = false;
  logLevel = Logging::INFO;
  m_bind_address = "";
  m_bind_port = 0;
  m_bind_port_ssl = 0;
  m_rpcUser = "";
  m_rpcPassword = "";
  secretViewKey = "";
  secretSpendKey = "";
  mnemonicSeed = "";
  m_enable_ssl = false;
  m_chain_file = "";
  m_key_file = "";
  scanHeight = 0;
  restoreAddressCount = 1;
  pqDepositScheme = CryptoNote::PqDepositScheme::AggregatedMultikey;
}

void Configuration::initOptions(po::options_description& desc) {
  desc.add_options()
      ("bind-address", po::value<std::string>()->default_value("127.0.0.1"), "payment service bind address")
      ("bind-port", po::value<uint16_t>()->default_value((uint16_t) CryptoNote::GATE_RPC_DEFAULT_PORT), "payment service bind port")
      ("bind-port-ssl", po::value<uint16_t>()->default_value((uint16_t) CryptoNote::GATE_RPC_DEFAULT_SSL_PORT), "payment service bind port ssl")
      ("rpc-user", po::value<std::string>(), "Basic Auth username for the wallet RPC server")
      ("rpc-password", po::value<std::string>(), "Basic Auth password for the wallet RPC server (configuration file)")
      ("rpc-ssl-enable", po::bool_switch(), "Enable SSL for RPC service")
      ("rpc-chain-file", po::value<std::string>()->default_value(std::string(CryptoNote::RPC_DEFAULT_CHAIN_FILE)), "SSL chain file")
      ("rpc-key-file", po::value<std::string>()->default_value(std::string(CryptoNote::RPC_DEFAULT_KEY_FILE)), "SSL key file")
      ("container-file,w", po::value<std::string>(), "container file")
      ("container-password,p", po::value<std::string>(), "container password")
      ("change-password", po::value<std::string>(), "change container password and exit")
      ("generate-container,g", "generate new container file with one wallet and exit")
      ("view-key", po::value<std::string>(), "generate a VIEW-ONLY container from this 'pqview1:' tracking key (exported from the spending wallet). The container scans the account and issues further H-I-A-T-C deposit numbers under the account number that wallet registered, but it cannot spend. Requires --single-key-index; pass --restore-address-count to restate how many deposit indices were already issued.")
      ("spend-key", po::value<std::string>(), "generate a container with this secret spend key")
      ("mnemonic-seed", po::value<std::string>(), "generate a container with this mnemonic seed")
      ("deterministic", "generate a container with deterministic keys. View key is generated from spend key of the first address")
      ("restore-address-count", po::value<uint32_t>(), "number of addresses to create when generating or restoring a container (total incl. the primary; deposits are regenerated from the seed, or re-reserved by index for a --view-key container)")
      ("daemon,d", "run as daemon in Unix or as service in Windows")
#ifdef _WIN32
      ("register-service", "register service and exit (Windows only)")
      ("unregister-service", "unregister service and exit (Windows only)")
#endif
      ("log-file,l", po::value<std::string>(), "log file")
      ("server-root", po::value<std::string>(), "server root. The service will use it as working directory. Don't set it if don't want to change it")
      ("log-level", po::value<size_t>(), "log level")
      ("scan-height", po::value<uint32_t>(), "The height to begin scanning a wallet from")
      ("aggregated-multikey", "deposit-wallet scheme = Spec 1 (custodial web-wallet): one shared ML-KEM view key plus a separate ML-DSA spend key per deposit, giving per-deposit spend isolation. DEFAULT. Valid only with --generate-container; immutable after creation. Mutually exclusive with --single-key-index.")
      ("single-key-index", "deposit-wallet scheme = Spec 2 / H-I-A-T-C (exchange): one view + one spend key; deposits are distinguished by an integer subaddress index (no per-deposit key, no per-deposit registration). NO per-deposit spend isolation — a spend-key compromise exposes every deposit. Valid only with --generate-container; immutable after creation. Mutually exclusive with --aggregated-multikey.")
      ("address", "print wallet addresses and exit");
}

void Configuration::init(const po::variables_map& options) {
  if (options.count("daemon") != 0) {
    daemonize = true;
  }

  if (options.count("register-service") != 0) {
    registerService = true;
  }

  if (options.count("unregister-service") != 0) {
    unregisterService = true;
  }

  if (registerService && unregisterService) {
    throw ConfigurationError("It's impossible to use both \"register-service\" and \"unregister-service\" at the same time");
  }

  if (options["testnet"].as<bool>()) {
    testnet = true;
  }

  if (options.count("log-file") != 0) {
    logFile = options["log-file"].as<std::string>();
  }

  if (options.count("log-level") != 0) {
    logLevel = options["log-level"].as<size_t>();
    if (logLevel > Logging::TRACE) {
      std::string error = "log-level option must be in " + std::to_string(Logging::FATAL) +  ".." + std::to_string(Logging::TRACE) + " interval";
      throw ConfigurationError(error.c_str());
    }
  }

  if (options.count("scan-height") != 0) {
    scanHeight = options["scan-height"].as<uint32_t>();
  }

  if (options.count("server-root") != 0) {
    serverRoot = options["server-root"].as<std::string>();
  }

  if (options.count("bind-address") != 0 && (!options["bind-address"].defaulted() || m_bind_address.empty())) {
    m_bind_address = options["bind-address"].as<std::string>();
  }

  if (options.count("bind-port") != 0 && (!options["bind-port"].defaulted() || m_bind_port == 0)) {
    m_bind_port = options["bind-port"].as<uint16_t>();
  }

  if (options.count("bind-port-ssl") != 0 && (!options["bind-port-ssl"].defaulted() || m_bind_port_ssl == 0)) {
    m_bind_port_ssl = options["bind-port-ssl"].as<uint16_t>();
  }

  if (options.count("rpc-user") != 0) {
    m_rpcUser = options["rpc-user"].as<std::string>();
  }

  if (options.count("rpc-password") != 0) {
    m_rpcPassword = options["rpc-password"].as<std::string>();
  }

  if (options["rpc-ssl-enable"].as<bool>()){
    m_enable_ssl = true;
  }

  if (options.count("rpc-chain-file") != 0 && (!options["rpc-chain-file"].defaulted() || m_chain_file.empty())) {
    m_chain_file = options["rpc-chain-file"].as<std::string>();
  }

  if (options.count("rpc-key-file") != 0 && (!options["rpc-key-file"].defaulted() || m_key_file.empty())) {
    m_key_file = options["rpc-key-file"].as<std::string>();
  }

  if (options.count("container-file") != 0) {
    containerFile = options["container-file"].as<std::string>();
  }

  if (options.count("container-password") != 0) {
    containerPassword = options["container-password"].as<std::string>();
  }

  if (options.count("change-password") != 0) {
    changePassword = true;
    newContainerPassword = options["change-password"].as<std::string>();
  }

  if (options.count("generate-container") != 0) {
    generateNewContainer = true;
  }

  {
    bool agg = options.count("aggregated-multikey") != 0;
    bool single = options.count("single-key-index") != 0;
    if (agg || single) {
      if (!generateNewContainer) {
        throw ConfigurationError("--aggregated-multikey / --single-key-index are valid only with generate-container");
      }
      if (agg && single) {
        throw ConfigurationError("--aggregated-multikey and --single-key-index are mutually exclusive");
      }
      pqDepositScheme = single ? CryptoNote::PqDepositScheme::SingleKeyIndex
                               : CryptoNote::PqDepositScheme::AggregatedMultikey;
    }
  }

  if (options.count("deterministic") != 0) {
    generateDeterministic = true;
  }

  if (options.count("restore-address-count") != 0) {
    if (!generateNewContainer) {
      throw ConfigurationError("generate-container parameter is required");
    }

    restoreAddressCount = options["restore-address-count"].as<uint32_t>();
    if (restoreAddressCount == 0) {
      throw ConfigurationError("restore-address-count must be greater than zero");
    }
  }

  if (options.count("view-key") != 0) {
    if (!generateNewContainer) {
      throw ConfigurationError("generate-container parameter is required");
    }
    if (options.count("spend-key") != 0) {
      throw ConfigurationError("Cannot specify import via both a tracking key and a spend key");
    }
    // A view-only container has no master seed, so it can only issue deposits that
    // are a subaddress index under the account's single key pair.
    if (pqDepositScheme != CryptoNote::PqDepositScheme::SingleKeyIndex) {
      throw ConfigurationError("--view-key requires --single-key-index");
    }
    secretViewKey = options["view-key"].as<std::string>();
  }

  if (options.count("spend-key") != 0) {
    if (!generateNewContainer) {
      throw ConfigurationError("generate-container parameter is required");
    }
    secretSpendKey = options["spend-key"].as<std::string>();
  }

  if (options.count("mnemonic-seed") != 0) {
    if (!generateNewContainer) {
      throw ConfigurationError("generate-container parameter is required");
    }
    else if (options.count("spend-key") != 0 || options.count("view-key") != 0) {
      throw ConfigurationError("Cannot specify import via both mnemonic seed and private keys");
    }
    mnemonicSeed = options["mnemonic-seed"].as<std::string>();
  }

  // A view-only container is exactly the case that NEEDS the count restated: the
  // tracking credential carries no record of how many deposit indices were issued.
  if (options.count("restore-address-count") != 0 && !secretSpendKey.empty()) {
    throw ConfigurationError("restore-address-count can only be used with HD generated containers, mnemonic restores or tracking-key containers");
  }

  if (options.count("address") != 0) {
    printAddresses = true;
  }

  const bool startsRpc = !generateNewContainer && !changePassword &&
                         !printAddresses && !registerService &&
                         !unregisterService;
  if (startsRpc) {
    const auto& bind = m_bind_address;
    if (bind != "127.0.0.1" && bind != "::1" && bind != "localhost") {
      throw ConfigurationError("walletd RPC must bind to loopback; use an authenticated TLS tunnel for remote access");
    }
    if (m_rpcUser.empty() || m_rpcPassword.empty() ||
        m_rpcUser.find(':') != std::string::npos) {
      throw ConfigurationError("walletd RPC requires a username and password in the wallet configuration file");
    }
  }

  if (!registerService && !unregisterService) {
    if (containerFile.empty() && containerPassword.empty()) {
      throw ConfigurationError("Both container-file and container-password parameters are required");
    }
    if (containerPassword.empty()) {
      if (pwd_container.read_password()) {
        containerPassword = pwd_container.password();
      }
    }
  }
}

} //namespace PaymentService
