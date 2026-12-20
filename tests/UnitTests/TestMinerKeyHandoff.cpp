// Copyright (c) 2026, The Discrete developers
// The wallet hands the daemon its derived ML-DSA mining key, not its seed. The
// daemon must accept only a secret key that belongs to the public key it mines to.

#include "gtest/gtest.h"
#include "CryptoNoteCore/CryptoNoteFormatUtils.h"
#include "CryptoNoteCore/Core.h"
#include "CryptoNoteCore/Currency.h"
#include "CryptoNoteCore/Miner.h"
#include "CryptoNoteProtocol/CryptoNoteProtocolHandler.h"
#include "HTTP/HttpClient.h"
#include "ICryptoNoteProtocolQueryStub.h"
#include "P2p/NetNode.h"
#include "Rpc/JsonRpc.h"
#include "Rpc/MinerKeyHandoff.h"
#include "Rpc/RpcServer.h"
#include "Rpc/RpcServerConfig.h"
#include <Logging/LoggerGroup.h>
#include <System/Dispatcher.h>
#include <boost/program_options.hpp>
#include <memory>

using namespace CryptoNote;

namespace {
Crypto::SecretKey seedOf(uint8_t b) {
  Crypto::SecretKey s;
  for (size_t i = 0; i < sizeof(s.data); ++i) s.data[i] = static_cast<uint8_t>(b + i);
  return s;
}
bool noKeys(const COMMAND_RPC_START_MINING::request& req) {
  return req.miner_pq_view_pub.empty() && req.miner_pq_spend_pub.empty() && req.miner_pq_spend_sk.empty();
}
}  // namespace

TEST(MinerKeyHandoff, derivedKeysMatch) {
  CryptoPQ::KemPublicKey view;
  CryptoPQ::DsaPublicKey pub;
  CryptoPQ::DsaSecretKey sk;
  deriveMinerPqKeys(seedOf(1), view, pub, sk);
  EXPECT_TRUE(minerPqKeysMatch(pub, sk));
}

TEST(MinerKeyHandoff, keyOfAnotherWalletRejected) {
  CryptoPQ::KemPublicKey view;
  CryptoPQ::DsaPublicKey pubA, pubB;
  CryptoPQ::DsaSecretKey skA, skB;
  deriveMinerPqKeys(seedOf(1), view, pubA, skA);
  deriveMinerPqKeys(seedOf(2), view, pubB, skB);
  EXPECT_FALSE(minerPqKeysMatch(pubA, skB));
  EXPECT_FALSE(minerPqKeysMatch(pubB, skA));
}

TEST(MinerKeyHandoff, tamperedKeyRejected) {
  CryptoPQ::KemPublicKey view;
  CryptoPQ::DsaPublicKey pub;
  CryptoPQ::DsaSecretKey sk;
  deriveMinerPqKeys(seedOf(3), view, pub, sk);
  CryptoPQ::DsaSecretKey bad = sk;
  bad[0] ^= 1;  // rho: changes the matrix A
  EXPECT_FALSE(minerPqKeysMatch(pub, bad));
  CryptoPQ::DsaSecretKey zero{};
  EXPECT_FALSE(minerPqKeysMatch(pub, zero));
}

TEST(MinerKeyHandoff, walletSendsKeysOnlyToLoopback) {
  AccountKeys keys{};
  keys.spendSecretKey = seedOf(4);
  for (const char* host : {"localhost", "127.0.0.1", "::1"}) {
    COMMAND_RPC_START_MINING::request req;
    EXPECT_EQ("", fillMinerKeys(keys, host, req)) << host;
    EXPECT_FALSE(req.miner_pq_spend_sk.empty()) << host;
  }
  for (const char* host : {"node.example.org", "127.0.0.1.example.org", "192.168.1.10"}) {
    COMMAND_RPC_START_MINING::request req;
    EXPECT_NE("", fillMinerKeys(keys, host, req)) << host;
    EXPECT_TRUE(noKeys(req)) << host;
  }
}

// A tracking wallet's seed is a zero placeholder. Mining with keys derived from it
// would pay an identity anyone can derive.
TEST(MinerKeyHandoff, trackingWalletRefused) {
  COMMAND_RPC_START_MINING::request req;
  EXPECT_NE("", fillMinerKeys(AccountKeys{}, "127.0.0.1", req));
  EXPECT_TRUE(noKeys(req));
}

// The wallet's request through the real HTTP client and the daemon's RPC server.
// The node is not synchronized, so an accepted request arms the miner.
TEST(MinerKeyHandoff, rpcRefusesBadRequestsAndAcceptsTheWallets) {
  Logging::LoggerGroup log;
  System::Dispatcher dispatcher;
  const Currency currency = CurrencyBuilder(log).testnet(true).currency();
  Core core(currency, nullptr, log, dispatcher);
  CryptoNoteProtocolHandler protocol(currency, dispatcher, core, nullptr, log);
  NodeServer p2p(dispatcher, protocol, log);
  ICryptoNoteProtocolQueryStub query;

  namespace po = boost::program_options;
  std::unique_ptr<RpcServer> server;
  uint16_t port = 39870;
  for (; port < 39890; ++port) {
    po::options_description desc;
    RpcServerConfig::initOptions(desc);
    po::variables_map vm;
    po::store(po::command_line_parser(std::vector<std::string>{
        "--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port", std::to_string(port)}).options(desc).run(), vm);
    po::notify(vm);
    static RpcServerConfig config;
    config.init(vm);
    server.reset(new RpcServer(config, dispatcher, log, core, p2p, query));
    try { server->start(); break; } catch (const std::exception&) { server.reset(); }
  }
  ASSERT_TRUE(server != nullptr) << "no free port";

  const auto send = [&](const COMMAND_RPC_START_MINING::request& req) {
    HttpClient client(dispatcher, "127.0.0.1", port);
    COMMAND_RPC_START_MINING::response res;
    JsonRpc::invokeJsonCommand(client, "/start_mining", req, res);
    return res.status;
  };

  AccountKeys keys{}, other{};
  keys.spendSecretKey = seedOf(5);
  other.spendSecretKey = seedOf(6);
  COMMAND_RPC_START_MINING::request good, foreign;
  ASSERT_EQ("", fillMinerKeys(keys, "127.0.0.1", good));
  ASSERT_EQ("", fillMinerKeys(other, "127.0.0.1", foreign));
  good.threads_count = 1;

  const auto refused = [&](const COMMAND_RPC_START_MINING::request& req, const char* reason) {
    const std::string status = send(req);
    EXPECT_NE(std::string::npos, status.find(reason)) << status;
    EXPECT_FALSE(core.get_miner().pqKeysLoaded()) << reason;
  };

  auto req = good;
  req.threads_count = 0;
  refused(req, "thread count");
  req = COMMAND_RPC_START_MINING::request();  // what an older wallet's request looks like
  req.threads_count = 1;
  refused(req, "Update simplewallet");
  req = good;
  req.miner_pq_spend_pub.resize(10);
  refused(req, "public keys");
  req = good;
  req.miner_pq_spend_sk.resize(req.miner_pq_spend_sk.size() - 2);
  refused(req, "spend key");
  req = good;
  req.miner_pq_spend_sk = foreign.miner_pq_spend_sk;
  refused(req, "does not match");

  EXPECT_EQ(CORE_RPC_STATUS_OK, send(good));
  EXPECT_TRUE(core.get_miner().pqKeysLoaded());
  core.get_miner().stop();
  EXPECT_TRUE(core.get_miner().pqSpendSecretCleared());
  server->stop();
}
