// Copyright (c) 2026, The Discrete developers
//
// This file is part of Discrete.

#pragma once

#include <string>

#include "Common/DaemonTrust.h"
#include "Common/SecureMemory.h"
#include "Common/StringTools.h"
#include "CryptoNoteCore/CryptoNoteBasic.h"
#include "CryptoNoteCore/CryptoNoteFormatUtils.h"
#include "Rpc/CoreRpcServerCommandsDefinitions.h"

namespace CryptoNote {

// Fills the key fields of a start_mining request from the wallet's keys. Returns
// why the handoff is refused, or an empty string. A refused request carries no keys.
//
// Only the two public keys and the ML-DSA spend secret key the daemon signs
// blocks with are handed over; the master seed, and the view secret derived from
// it, stay in the wallet. The spend key still authorizes spending, so it goes
// only to a daemon on this machine.
inline std::string fillMinerKeys(const AccountKeys& keys, const std::string& daemonHost,
                                 COMMAND_RPC_START_MINING::request& req) {
  // A view-only wallet holds a zero placeholder instead of the seed. Keys derived
  // from it match each other, so the daemon would accept them and mine to an
  // identity that anyone can spend from.
  if (keys.spendSecretKey == NULL_SECRET_KEY) {
    return "This is a tracking wallet. It has no spend key, so it cannot mine.";
  }
  if (!Common::isLoopbackHost(daemonHost)) {
    return "start_mining hands the daemon this wallet's spend key, so it works only "
           "with a daemon on this machine (localhost or 127.0.0.1). To mine with a "
           "remote node, run the daemon there with --mining-wallet.";
  }

  CryptoPQ::KemPublicKey viewPub;
  CryptoPQ::DsaPublicKey spendPub;
  CryptoPQ::DsaSecretKey spendSk;
  Tools::SecretLock skGuard(spendSk.data(), spendSk.size());
  deriveMinerPqKeys(keys.spendSecretKey, viewPub, spendPub, spendSk);
  req.miner_pq_view_pub = Common::toHex(viewPub.data(), viewPub.size());
  req.miner_pq_spend_pub = Common::toHex(spendPub.data(), spendPub.size());
  req.miner_pq_spend_sk = Common::toHex(spendSk.data(), spendSk.size());
  return std::string();
}

}  // namespace CryptoNote
