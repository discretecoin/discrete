// Copyright (c) 2026, The Discrete developers

#pragma once

#include <boost/asio/ssl/context.hpp>
#include <boost/filesystem/path.hpp>
#include <cstdint>
#include <memory>
#include <string>

namespace CryptoNote {

struct LocalMiningTlsIdentity {
  std::unique_ptr<boost::asio::ssl::context> context;
  std::string certificate;
};

struct LocalMiningTlsTarget {
  uint16_t port;
  std::string certificate;
};

LocalMiningTlsIdentity createLocalMiningTlsIdentity();
void publishLocalMiningTlsTarget(const boost::filesystem::path& directory, uint16_t rpcPort,
                                const LocalMiningTlsTarget& target);
LocalMiningTlsTarget readLocalMiningTlsTarget(uint16_t rpcPort);

}
