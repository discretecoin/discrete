// Copyright (c) 2012-2016, The CryptoNote developers, The Bytecoin developers
// Copyright (c) 2016-2022, The Karbo developers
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

#pragma once

#include <atomic>
#include <list>
#include <mutex>
#include <thread>

#include "CryptoNoteCore/CryptoNoteBasic.h"
#include "CryptoNoteCore/Currency.h"
#include "CryptoNoteCore/Difficulty.h"
#include "CryptoNoteCore/IMinerHandler.h"
#include "CryptoNoteCore/MinerConfig.h"
#include "CryptoNoteCore/OnceInInterval.h"
#include "crypto_pq/PqDsa.h"
#include "crypto_pq/PqKem.h"

#include <Logging/LoggerRef.h>

#include "Serialization/ISerializer.h"

namespace CryptoNote {
  class miner {
  public:
    miner(const Currency& currency, IMinerHandler& handler, Logging::ILogger& log);
    ~miner();

    bool init(const MinerConfig& config);
    static bool validThreadCount(uint64_t count);
    bool set_block_template(const Block& bl, const Difficulty& diffic);
    bool on_block_chain_update();
    // PQ native start: miner provides ML-KEM view pub + ML-DSA spend keypair.
    bool startPq(const CryptoPQ::KemPublicKey& viewPub,
                 const CryptoPQ::DsaPublicKey& spendPub,
                 const CryptoPQ::DsaSecretKey& spendSk,
                 size_t threads_count);
    // Arm the PQ miner without spawning threads: the keys and thread count are
    // stored and on_synchronized() starts the actual mining once the node has
    // caught up with the network. Mining an unsynchronized chain only produces
    // work on a stale tip, so every automatic start goes through here.
    bool startPqWhenSynchronized(const CryptoPQ::KemPublicKey& viewPub,
                                 const CryptoPQ::DsaPublicKey& spendPub,
                                 const CryptoPQ::DsaSecretKey& spendSk,
                                 size_t threads_count);
    // True once armed, whether or not the threads are running yet.
    bool is_mining_requested() const { return m_do_mining; }
    // Legacy ECC start stub (not functional in Discrete — logs error).
    bool start(const AccountKeys& acc, size_t threads_count);
    uint64_t get_speed();
    void send_stop_signal();
    bool stop(bool keepMiningRequested = false);

    // Zero the ML-DSA spend secret and clear the armed flag. Called from stop()
    // when mining is not meant to resume, from a failed start, and from the
    // destructor.
    void clearPqKeys();

    // Mining-credential state. Neither ever exposes the secret; they let the
    // daemon report whether credentials are loaded and let tests assert that the
    // spend secret does not outlive mining.
    bool pqKeysLoaded() const { return m_pq_keys_set; }
    bool pqSpendSecretCleared() const;
    bool is_mining();
    bool on_idle();
    void on_synchronized();
    void pause();
    void resume();
    void do_print_hashrate(bool do_hr);

  private:
    bool startLocked(const AccountKeys& account, size_t threads);
    void joinStoppedWorkersLocked();
    bool worker_thread(uint32_t th_local_index);
    bool request_block_template();
    void merge_hr(bool do_log = false);

    struct miner_config
    {
      uint64_t current_extra_message_index;
      void serialize(ISerializer& s) {
        KV_MEMBER(current_extra_message_index)
      }
    };

    const Currency& m_currency;
    Logging::LoggerRef logger;

    std::atomic<bool> m_stop;
    std::mutex m_template_lock;
    Block m_template;
    std::atomic<uint32_t> m_template_no;
    std::atomic<uint32_t> m_starter_nonce;
    Difficulty m_diffic;

    std::atomic<uint32_t> m_threads_total;
    std::atomic<int32_t> m_pausers_count;
    std::mutex m_miners_count_lock;

    std::list<std::thread> m_threads;
    std::mutex m_threads_lock;
    IMinerHandler& m_handler;
    AccountKeys m_mine_account;  // Kept for ABI; unused in Discrete (ECC path is dead).
    // PQ miner credentials set by startPq(). m_pq_spend_sk is the wallet's
    // long-lived ML-DSA spend secret: it can sign spends, not just blocks, so it
    // is wiped by clearPqKeys() as soon as mining is not running rather than left
    // sitting in the daemon's address space (and its swap) until the process
    // ends.
    CryptoPQ::KemPublicKey  m_pq_view_pub{};
    CryptoPQ::DsaPublicKey  m_pq_spend_pub{};
    CryptoPQ::DsaSecretKey  m_pq_spend_sk{};
    bool m_pq_keys_set = false;
    OnceInInterval m_update_block_template_interval;
    OnceInInterval m_update_merge_hr_interval;
    OnceInInterval m_update_log_hr_interval;

    std::vector<BinaryArray> m_extra_messages;
    miner_config m_config;
    std::string m_config_folder_path;
    std::atomic<uint64_t> m_last_hr_merge_time;
    std::atomic<uint64_t> m_hashes;
    std::atomic<uint64_t> m_current_hash_rate;
    std::mutex m_last_hash_rates_lock;
    std::list<uint64_t> m_last_hash_rates;
    bool m_do_print_hashrate;
    bool m_do_log_hashrate;
    std::atomic<bool> m_do_mining;
  };
}
