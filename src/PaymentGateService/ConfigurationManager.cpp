// Copyright (c) 2012-2016, The CryptoNote developers, The Bytecoin developers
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

#include "ConfigurationManager.h"

#include <fstream>
#include <boost/program_options.hpp>

#include "Common/CommandLine.h"
#include "Common/WalletInput.h"
#include "Common/Util.h"
#include "CryptoNoteConfig.h"
#include "version.h"

namespace PaymentService {

namespace po = boost::program_options;

ConfigurationManager::ConfigurationManager() {
  startInprocess = false;
}

bool ConfigurationManager::init(int argc, char** argv) {
  po::options_description cmdGeneralOptions("Common Options");

  cmdGeneralOptions.add_options()
      ("config,c", po::value<std::string>(), "configuration file");

  po::options_description confGeneralOptions;
  confGeneralOptions.add(cmdGeneralOptions).add_options()
      ("testnet", po::bool_switch(), "")
      ("local", po::bool_switch(), "");

  cmdGeneralOptions.add_options()
      ("help,h", "produce this help message and exit")
      ("local", po::bool_switch(), "start with local node (remote is default)")
      ("testnet", po::bool_switch(), "testnet mode")
      ("version", "Output version information");

  command_line::add_arg(cmdGeneralOptions, command_line::arg_data_dir, Tools::getDefaultDataDirectory());
  command_line::add_arg(confGeneralOptions, command_line::arg_data_dir, Tools::getDefaultDataDirectory());

  Configuration::initOptions(cmdGeneralOptions);
  Configuration::initOptions(confGeneralOptions);

  po::options_description netNodeOptions("Local Node Options");
  CryptoNote::NetNodeConfig::initOptions(netNodeOptions);
  CryptoNote::CoreConfig::initOptions(netNodeOptions);

  po::options_description remoteNodeOptions("Remote Node Options");
  RpcNodeConfiguration::initOptions(remoteNodeOptions);

  po::options_description cmdOptionsDesc;
  cmdOptionsDesc.add(cmdGeneralOptions).add(remoteNodeOptions).add(netNodeOptions);

  po::options_description confOptionsDesc;
  confOptionsDesc.add(confGeneralOptions).add(remoteNodeOptions).add(netNodeOptions);

  po::variables_map cmdOptions;
  const auto parsedCommand = po::parse_command_line(argc, argv, cmdOptionsDesc);
  if (Common::carriesWalletSecret(parsedCommand)) {
    throw ConfigurationError("Use the wallet prompt or an owner-only --config file for wallet secrets");
  }
  po::store(parsedCommand, cmdOptions);
  po::variables_map walletOptions;
  po::store(parsedCommand, walletOptions);
  po::notify(cmdOptions);

  if (cmdOptions.count("help")) {
    std::cout << cmdOptionsDesc << std::endl;
    return false;
  }

  if (cmdOptions.count("version") > 0) {
    std::cout << "walletd v" << PROJECT_VERSION_LONG;
    return false;
  }

  // Options left at their defaults take the testnet ones under --testnet: its
  // own data folder (never mainnet's blockchain.lmdb) and its own ports.
  auto useTestnetDefaults = [](po::variables_map& options) {
    command_line::replace_default(options, command_line::arg_data_dir.name, Tools::getDefaultTestnetDataDirectory());
    command_line::replace_default(options, "bind-port", static_cast<uint16_t>(CryptoNote::TESTNET_GATE_RPC_DEFAULT_PORT));
    command_line::replace_default(options, "bind-port-ssl", static_cast<uint16_t>(CryptoNote::TESTNET_GATE_RPC_DEFAULT_SSL_PORT));
    command_line::replace_default(options, "daemon-port", static_cast<uint16_t>(CryptoNote::TESTNET_RPC_DEFAULT_PORT));
    command_line::replace_default(options, "p2p-bind-port", static_cast<uint16_t>(CryptoNote::TESTNET_P2P_DEFAULT_PORT));
  };
  bool testnet = cmdOptions["testnet"].as<bool>();

  if (cmdOptions.count("config")) {
    po::variables_map confOptions;
    const auto parsedConfig = Common::parseWalletConfig(cmdOptions["config"].as<std::string>(), confOptionsDesc);
    po::store(parsedConfig, confOptions);
    po::store(parsedConfig, walletOptions);
    po::notify(confOptions);

    testnet = testnet || confOptions["testnet"].as<bool>();
    if (testnet) {
      useTestnetDefaults(confOptions);
    }

    netNodeConfig.init(confOptions);
    coreConfig.init(confOptions);
    remoteNodeConfig.init(confOptions);

    netNodeConfig.setTestnet(confOptions["testnet"].as<bool>());
    startInprocess = confOptions["local"].as<bool>();
  }

  if (testnet) {
    useTestnetDefaults(cmdOptions);
    useTestnetDefaults(walletOptions);
  }

  //command line options should override options from config file
  // Validate interdependent settings once, including secrets supplied in the file
  // and operation flags supplied on the command line. Explicit CLI values win.
  po::notify(walletOptions);
  gateConfiguration.init(walletOptions);
  netNodeConfig.init(cmdOptions);
  coreConfig.init(cmdOptions);
  remoteNodeConfig.init(cmdOptions);

  if (cmdOptions["testnet"].as<bool>()) {
    netNodeConfig.setTestnet(true);
  }

  if (cmdOptions["local"].as<bool>()) {
    startInprocess = true;
  }

  if (gateConfiguration.containerFile.empty()) {
    throw ConfigurationError("Сontainer file not set");
  }


  return true;
}

} //namespace PaymentService
