// Copyright (c) 2026, The Discrete developers

#include "gtest/gtest.h"
#include "CryptoNoteCore/Core.h"
#include "CryptoNoteCore/Currency.h"
#include "CryptoNoteCore/Miner.h"
#include "CryptoNoteProtocol/CryptoNoteProtocolHandler.h"
#include "HTTP/HttpClient.h"
#include "ICryptoNoteProtocolQueryStub.h"
#include "P2p/NetNode.h"
#include "Rpc/RpcServer.h"
#include "Rpc/RpcServerConfig.h"
#include <Logging/LoggerGroup.h>
#include <System/Dispatcher.h>
#include <boost/program_options.hpp>
#include <memory>

using namespace CryptoNote;

TEST(MiningRpc, retiredStartRouteRejectsRequestsWithoutArmingMiner) {
  Logging::LoggerGroup log;
  System::Dispatcher dispatcher;
  const Currency currency = CurrencyBuilder(log).testnet(true).currency();
  Core core(currency, nullptr, log, dispatcher);
  CryptoNoteProtocolHandler protocol(currency, dispatcher, core, nullptr, log);
  NodeServer p2p(dispatcher, protocol, log);
  ICryptoNoteProtocolQueryStub query;

  namespace po = boost::program_options;
  RpcServerConfig config;
  std::unique_ptr<RpcServer> server;
  uint16_t port = 39870;
  for (; port < 39890; ++port) {
    po::options_description desc;
    RpcServerConfig::initOptions(desc);
    po::variables_map vm;
    po::store(po::command_line_parser(std::vector<std::string>{
        "--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port", std::to_string(port)}).options(desc).run(), vm);
    po::notify(vm);
    config.init(vm);
    server.reset(new RpcServer(config, dispatcher, log, core, p2p, query));
    try {
      server->start();
      break;
    } catch (const std::exception&) {
      server.reset();
    }
  }
  ASSERT_TRUE(server != nullptr) << "no free port";

  HttpClient client(dispatcher, "127.0.0.1", port);
  HttpRequest request;
  HttpResponse response;
  request.setMethod("POST");
  request.setUrl("/start_mining");
  request.addHeader("Content-Type", "application/json");

  for (const char* body : {"{}", R"({"miner_spend_key":"unused","threads_count":1})",
                           R"({"miner_pq_spend_sk":"unused","threads_count":1})", "{"}) {
    request.setBody(body);
    client.request(request, response);
    EXPECT_EQ(HttpResponse::STATUS_404, response.getStatus());
    EXPECT_FALSE(core.get_miner().is_mining_requested());
    EXPECT_TRUE(core.get_miner().pqSpendSecretCleared());
  }

  request.setUrl("/stop_mining");
  request.setBody("{}");
  client.request(request, response);
  EXPECT_EQ(HttpResponse::STATUS_200, response.getStatus());
  EXPECT_NE(std::string::npos, response.getBody().find("Not mining - nothing to stop"));
  server->stop();
}
