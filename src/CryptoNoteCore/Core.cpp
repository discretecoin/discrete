// Copyright (c) 2012-2016, The CryptoNote developers, The Bytecoin developers
// Copyright (c) 2016-2026, The Karbo developers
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

#include "Core.h"

#include <algorithm>
#include <ctime>
#include <sstream>
#include <unordered_set>
#include <boost/utility/value_init.hpp>
#include <boost/range/combine.hpp>
#include "../CryptoNoteConfig.h"
#include "../Common/CommandLine.h"
#include "../Common/Util.h"
#include "../Common/Math.h"
#include "../Common/ScopeExit.h"
#include "../Common/StringTools.h"
#include "../crypto/crypto.h"
#include "../crypto/yespower.h"
#include "../CryptoNoteProtocol/CryptoNoteProtocolDefinitions.h"
#include "../Logging/LoggerRef.h"
#include "../Rpc/CoreRpcServerCommandsDefinitions.h"
#include "CryptoNoteFormatUtils.h"
#include "CryptoNoteTools.h"
#include "PqValidation.h"
#include "PqTxType.h"
#include "CryptoNoteStatInfo.h"
#include "Miner.h"
#include "TransactionExtra.h"
#include "IBlock.h"

#undef ERROR

using namespace Logging;
#include "CryptoNoteCore/CoreConfig.h"

using namespace  Common;

namespace CryptoNote {

class BlockWithTransactions : public IBlock {
public:
  virtual const Block& getBlock() const override {
    return block;
  }

  virtual size_t getTransactionCount() const override {
    return transactions.size();
  }

  virtual const Transaction& getTransaction(size_t index) const override {
    assert(index < transactions.size());
    return transactions[index];
  }

private:
  Block block;
  std::vector<Transaction> transactions;

  friend class Core;
};

Core::Core(const Currency& currency, i_cryptonote_protocol* pprotocol, Logging::ILogger& logger, System::Dispatcher& dispatcher) :
  m_dispatcher(dispatcher),
  m_currency(currency),
  logger(logger, "Core"),
  m_mempool(currency, m_blockchain, *this, m_timeProvider, logger),
  m_blockchain(currency, m_mempool, logger),
  m_miner(new miner(currency, *this, logger)),
  m_checkpoints(logger) {
    set_cryptonote_protocol(pprotocol);
    m_blockchain.addObserver(this);
    m_mempool.addObserver(this);
  }
  //-----------------------------------------------------------------------------------------------
  Core::~Core() {
  m_blockchain.removeObserver(this);
}

void Core::set_cryptonote_protocol(i_cryptonote_protocol* pprotocol) {
  if (pprotocol)
    m_pprotocol = pprotocol;
  else
    m_pprotocol = &m_protocol_stub;
}
//-----------------------------------------------------------------------------------
void Core::set_checkpoints(Checkpoints&& chk_pts) {
  m_blockchain.setCheckpoints(std::move(chk_pts));
  m_checkpoints = std::move(chk_pts);
}
//-----------------------------------------------------------------------------------
void Core::init_options(boost::program_options::options_description& /*desc*/) {
}

bool Core::handle_command_line(const boost::program_options::variables_map& vm) {
  m_config_folder = command_line::get_arg(vm, command_line::arg_data_dir);
  return true;
}

uint32_t Core::getCurrentBlockchainHeight() {
  return m_blockchain.getCurrentBlockchainHeight();
}

uint8_t Core::getCurrentBlockMajorVersion() {
  assert(m_blockchain.getCurrentBlockchainHeight() > 0);
  return m_blockchain.getBlockMajorVersionForHeight(m_blockchain.getCurrentBlockchainHeight());
}

uint8_t Core::getBlockMajorVersionForHeight(uint32_t height) {
  assert(m_blockchain.getCurrentBlockchainHeight() > 0);
  return m_blockchain.getBlockMajorVersionForHeight(height);
}

void Core::get_blockchain_top(uint32_t& height, Crypto::Hash& top_id) {
  assert(m_blockchain.getCurrentBlockchainHeight() > 0);
  top_id = m_blockchain.getTailId(height);
}

bool Core::get_blocks(uint32_t start_offset, uint32_t count, std::list<Block>& blocks, std::list<Transaction>& txs) {
  return m_blockchain.getBlocks(start_offset, count, blocks, txs);
}

bool Core::get_blocks(uint32_t start_offset, uint32_t count, std::list<Block>& blocks) {
  return m_blockchain.getBlocks(start_offset, count, blocks);
}  
void Core::getTransactions(const std::vector<Crypto::Hash>& txs_ids, std::list<Transaction>& txs, std::list<Crypto::Hash>& missed_txs, bool checkTxPool) {
  m_blockchain.getTransactions(txs_ids, txs, missed_txs, checkTxPool);
}

bool Core::getTransactionsWithOutputGlobalIndexes(const std::vector<Crypto::Hash>& txs_ids, std::list<Crypto::Hash>& missed_txs, std::vector<std::pair<Transaction, std::vector<uint32_t>>>& txs) {
  return m_blockchain.getTransactionsWithOutputGlobalIndexes(txs_ids, missed_txs, txs);
}

bool Core::getTransaction(const Crypto::Hash& id, Transaction& tx, bool checkTxPool) {
  std::vector<Crypto::Hash> txs_ids;
  std::list<Transaction> txs;
  std::list<Crypto::Hash> missed_txs;

  txs_ids.push_back(id);
  m_blockchain.getTransactions(txs_ids, txs, missed_txs, checkTxPool);

  if (missed_txs.empty() && !txs.empty() && txs.size() == 1) {
    tx = txs.front();
    return true;
  }

  return false;
}

bool Core::getTransactionHeight(const Crypto::Hash &txId, uint32_t& blockHeight) {
  return m_blockchain.getTransactionHeight(txId, blockHeight);
}

bool Core::get_alternative_blocks(std::list<Block>& blocks) {
  return m_blockchain.getAlternativeBlocks(blocks);
}

size_t Core::getAlternativeBlocksCount() {
  return m_blockchain.getAlternativeBlocksCount();
}

bool Core::getblockEntry(uint32_t height, uint64_t& block_cumulative_size, Difficulty& difficulty, uint64_t& already_generated_coins, uint64_t& reward, uint64_t& transactions_count, uint64_t& timestamp) {
  return m_blockchain.getblockEntry(static_cast<size_t>(height), block_cumulative_size, difficulty, already_generated_coins, reward, transactions_count, timestamp);
}

bool Core::getBlockStats(uint32_t startHeight, uint32_t endHeight, std::vector<BlockStatsEntry>& stats) {
  return m_blockchain.getBlockStats(startHeight, endHeight, stats);
}

bool Core::getBlockStats(const std::vector<uint32_t>& heights, std::vector<BlockStatsEntry>& stats) {
  return m_blockchain.getBlockStats(heights, stats);
}

std::time_t Core::getStartTime() const {
  return start_time;
}

//-----------------------------------------------------------------------------------------------
bool Core::init(const CoreConfig& config, const MinerConfig& minerConfig, bool load_existing) {
  m_config_folder = config.configFolder;
  bool r = m_mempool.init(m_config_folder);
  if (!(r)) { logger(ERROR, BRIGHT_RED) << "Failed to initialize memory pool"; return false; }

  r = m_blockchain.init(m_config_folder, load_existing);
  if (!(r)) { logger(ERROR, BRIGHT_RED) << "Failed to initialize blockchain storage"; return false; }

  r = m_miner->init(minerConfig);
  if (!(r)) { logger(ERROR, BRIGHT_RED) << "Failed to initialize miner"; return false; }

  start_time = std::time(nullptr);

  return load_state_data();
}

bool Core::set_genesis_block(const Block& b) {
  return m_blockchain.resetAndSetGenesisBlock(b);
}

bool Core::load_state_data() {
  // may be some code later
  return true;
}

bool Core::deinit() {
  m_miner->stop();
  m_mempool.deinit();
  m_blockchain.deinit();
  return true;
}

size_t Core::addChain(const std::vector<const IBlock*>& chain) {
  size_t blocksCounter = 0;

  for (const IBlock* block : chain) {
    bool allTransactionsAdded = true;
    for (size_t txNumber = 0; txNumber < block->getTransactionCount(); ++txNumber) {
      const Transaction& tx = block->getTransaction(txNumber);

      Crypto::Hash txHash = NULL_HASH;
      size_t blobSize = 0;
      getObjectHash(tx, txHash, blobSize);
      tx_verification_context tvc = boost::value_initialized<tx_verification_context>();

      if (!handleIncomingTransaction(tx, txHash, blobSize, tvc, true, get_block_height(block->getBlock()))) {
        logger(ERROR, BRIGHT_RED) << "Core::addChain() failed to handle transaction " << txHash << " from block " << blocksCounter << "/" << chain.size();
        allTransactionsAdded = false;
        break;
      }
    }

    if (!allTransactionsAdded) {
      break;
    }

    block_verification_context bvc = boost::value_initialized<block_verification_context>();
    m_blockchain.addNewBlock(block->getBlock(), bvc);
    if (bvc.m_marked_as_orphaned || bvc.m_verification_failed) {
      logger(ERROR, BRIGHT_RED) << "Core::addChain() failed to handle incoming block " << get_block_hash(block->getBlock()) <<
        ", " << blocksCounter << "/" << chain.size();
      break;
    }

    ++blocksCounter;
    m_dispatcher.yield();
  }

  return blocksCounter;
}

bool Core::handle_incoming_tx(const BinaryArray& tx_blob, tx_verification_context& tvc, bool keeped_by_block) { //Deprecated. Should be removed with CryptoNoteProtocolHandler.
  tvc = boost::value_initialized<tx_verification_context>();
  //want to process all transactions sequentially

  // Discrete enforces the tx size cap from genesis (v1); it was historically
  // gated to block v4+.
  if (tx_blob.size() > m_currency.maxTransactionSizeLimit()) {
    logger(INFO) << "WRONG TRANSACTION BLOB, too big size " << tx_blob.size() << ", rejected";
    tvc.m_verification_failed = true;
    return false;
  }

  Crypto::Hash tx_hash = NULL_HASH;
  Crypto::Hash tx_prefixt_hash = NULL_HASH;
  Transaction tx;

  if (!parse_tx_from_blob(tx, tx_hash, tx_prefixt_hash, tx_blob)) {
    logger(INFO) << "WRONG TRANSACTION BLOB, Failed to parse, rejected";
    tvc.m_verification_failed = true;
    return false;
  }
  //std::cout << "!"<< tx.inputs.size() << std::endl;

  Crypto::Hash blockId;
  uint32_t blockHeight;
  bool ok = getBlockContainingTx(tx_hash, blockId, blockHeight);
  if (!ok) blockHeight = this->getCurrentBlockchainHeight();
  return handleIncomingTransaction(tx, tx_hash, tx_blob.size(), tvc, keeped_by_block, blockHeight);
}

bool Core::get_stat_info(core_stat_info& st_inf) {
  st_inf.mining_speed = m_miner->get_speed();
  st_inf.alternative_blocks = m_blockchain.getAlternativeBlocksCount();
  st_inf.blockchain_height = m_blockchain.getCurrentBlockchainHeight();
  st_inf.tx_pool_size = m_mempool.get_transactions_count();
  st_inf.top_block_id_str = Common::podToHex(m_blockchain.getTailId());
  return true;
}

bool Core::check_tx_input_privacy_model(const Transaction& /*tx*/, const Crypto::Hash& /*txHash*/, uint32_t /*height*/) {
  // PQ inputs have no decoy set; the old ECC input privacy check is not applicable.
  return true;
}

bool Core::check_tx_fee(const Transaction& tx, const Crypto::Hash& txHash, size_t blobSize, tx_verification_context& tvc, uint32_t height) {
  const uint8_t blockMajorVersion = m_blockchain.getBlockMajorVersionForHeight(height);
  const bool isPqTx = tx.version >= TRANSACTION_VERSION_1;
  const bool isFreeRegTransaction = isPqTx && tx.txType == TX_FREE_REG;
  if (isPqTx && isPqTransfer(tx.txType)) {
    return true;
  }

  uint64_t inputs_amount = 0;
  if (!get_inputs_money_amount(tx, inputs_amount)) {
    tvc.m_verification_failed = true;
    return false;
  }

  uint64_t outputs_amount = get_outs_money_amount(tx);

  if (outputs_amount > inputs_amount) {
    logger(DEBUGGING) << "transaction use more money then it has: use " << m_currency.formatAmount(outputs_amount) <<
      ", have " << m_currency.formatAmount(inputs_amount);
    tvc.m_verification_failed = true;
    return false;
  }

  const uint64_t fee = inputs_amount - outputs_amount;
  if (isFreeRegTransaction && fee == 0) {
    return true;
  }

  if (!m_checkpoints.is_in_checkpoint_zone(height)) {
    uint64_t min = getMinimalFee(height);
    uint64_t extraSize = (uint64_t)tx.extra.size();
    min += m_currency.getFeePerByte(extraSize, min);

    if (fee < min) {
      tvc.m_verification_failed = true;
      tvc.m_tx_fee_too_small = true;
      logger(DEBUGGING) << "Transaction fee too small for tx " << Common::podToHex(txHash);
      return false;
    }
  }

  return true;
}

bool Core::check_tx_classical_output_amounts(const Transaction& tx, const Crypto::Hash& txHash, uint32_t /*height*/) {
  for (const auto& out : tx.outputs) {
    if (!is_valid_decomposed_amount(out.amount)) {
      logger(ERROR) << "Invalid decomposed output amount " << out.amount << " for tx id= " << Common::podToHex(txHash);
      return false;
    }
  }
  return true;
}

bool Core::check_tx_semantic(const Transaction& tx, const Crypto::Hash& txHash, bool keeped_by_block) {
  // PQ (v2) transactions. Every Discrete tx is PQ-native: TX_PQ has a fully
  // self-contained pipeline, TX_FREE_REG is a zero-fee registration; any other
  // subtype (including the permanently-reserved 0x02) is rejected.
  if (tx.version >= TRANSACTION_VERSION_1) {
    std::string pqErr;
    if (isPqTransfer(tx.txType)) {
      if (!checkPqTransactionSemantic(tx, &pqErr)) {
        logger(ERROR) << "PQ tx semantic check failed (" << pqErr << ") for tx id= " << Common::podToHex(txHash);
        return false;
      }
      return true;
    } else if (tx.txType == TX_FREE_REG) {
      // Shape only. Verifying the memory-hard anti-spam proof is the most
      // expensive step in admission, so it runs last, in checkFreeRegInputs(),
      // once every cheaper check has passed.
      if (!checkFreeRegTransactionShape(tx, &pqErr)) {
        logger(ERROR) << "free-reg tx semantic check failed (" << pqErr << ") for tx id= " << Common::podToHex(txHash);
        return false;
      }
      // RELAY POLICY, deliberately not applied to transactions arriving inside a
      // block: block validity must stay exactly as it was, or upgraded and old
      // nodes would disagree about a block.
      //
      // The field-level checks above run on parsed fields, which do not capture
      // the exact byte encoding. Requiring the canonical form keeps one
      // registration proof to one transaction id.
      if (!keeped_by_block && !isCanonicalFreeRegExtra(tx.extra)) {
        logger(INFO) << "free-reg tx has non-canonical extra, not relayed: " << Common::podToHex(txHash);
        return false;
      }
      return true;
    } else {
      logger(ERROR) << "unknown PQ tx subtype " << static_cast<int>(tx.txType)
                    << " for tx id= " << Common::podToHex(txHash);
      return false;
    }
  }

  if (!tx.inputs.size()) {
    logger(ERROR) << "tx with empty inputs, rejected for tx id= " << Common::podToHex(txHash);
    return false;
  }

  // PQ inputs carry their own signatures; no separate tx.signatures[] needed.

  if (!check_inputs_types_supported(tx)) {
    logger(ERROR) << "unsupported input types for tx id= " << Common::podToHex(txHash);
    return false;
  }

  std::string errmsg;
  if (!check_outs_valid(tx, &errmsg)) {
    logger(ERROR) << "tx with invalid outputs, rejected for tx id= " << Common::podToHex(txHash) << ": " << errmsg;
    return false;
  }

  if (!check_money_overflow(tx)) {
    logger(ERROR) << "tx have money overflow, rejected for tx id= " << Common::podToHex(txHash);
    return false;
  }

  uint64_t amount_in = 0;
  get_inputs_money_amount(tx, amount_in);
  uint64_t amount_out = get_outs_money_amount(tx);

  if (amount_in < amount_out) {
    logger(ERROR) << "tx with wrong amounts: ins " << amount_in << ", outs " << amount_out << ", rejected for tx id= " << Common::podToHex(txHash);
    return false;
  }

  //check if tx use different key images
  if (!check_tx_inputs_keyimages_diff(tx)) {
    logger(ERROR) << "tx has a few inputs with identical keyimages";
    return false;
  }

  // Validate account registration tx extra
  {
    TransactionExtraAccountRegistration reg;
    if (getAccountRegistrationFromExtra(tx.extra, reg)) {
      if (!isWellFormedAccountRegistration(tx.extra)) {
        logger(ERROR) << "malformed account registration, rejected for tx id= " << Common::podToHex(txHash);
        return false;
      }
    }
  }

  return true;
}

bool Core::check_tx_inputs_keyimages_diff(const Transaction& tx) {
  std::unordered_set<Crypto::KeyImage> ki;
  for (const auto& input : tx.inputs) {
    if (input.type() == typeid(PqInput)) {
      const auto ki_val = pqInputNullifierAsKeyImage(boost::get<PqInput>(input));
      if (!ki.insert(ki_val).second) {
        logger(ERROR) << "Transaction has duplicate PQ nullifiers";
        return false;
      }
    }
  }
  return true;
}

size_t Core::getBlockchainTotalTransactions() {
  return m_blockchain.getTotalTransactions();
}

//bool Core::get_outs(uint64_t amount, std::list<Crypto::PublicKey>& pkeys)
//{
//  return m_blockchain.get_outs(amount, pkeys);
//}

bool Core::add_new_tx(const Transaction& tx, const Crypto::Hash& tx_hash, size_t blob_size, tx_verification_context& tvc, bool keeped_by_block) {
  //Locking on m_mempool and m_blockchain closes possibility to add tx to memory pool which is already in blockchain 
  std::lock_guard<decltype(m_mempool)> lk(m_mempool);
  LockedBlockchainStorage lbs(m_blockchain);

  if (m_blockchain.haveTransaction(tx_hash)) {
    logger(TRACE) << "tx " << tx_hash << " is already in blockchain";
    return true;
  }

  if (m_mempool.have_tx(tx_hash)) {
    logger(TRACE) << "tx " << tx_hash << " is already in transaction pool";
    return true;
  }

  return m_mempool.add_tx(tx, tx_hash, blob_size, tvc, keeped_by_block);
}

bool Core::get_block_template_pq(Block& b, const CryptoPQ::KemPublicKey& /*viewPub*/,
                                  const CryptoPQ::DsaPublicKey& spendPub,
                                  Difficulty& diffic, uint32_t& height,
                                  const BinaryArray& ex_nonce) {
  size_t median_size;
  uint64_t already_generated_coins;

  {
    LockedBlockchainStorage blockchainLock(m_blockchain);
    height = m_blockchain.getCurrentBlockchainHeight();
    b = boost::value_initialized<Block>();
    b.majorVersion = BLOCK_MAJOR_VERSION_1;
    b.minorVersion = BLOCK_MINOR_VERSION_0;
    b.previousBlockHash = get_tail_id();
    const uint64_t localTimestamp = static_cast<uint64_t>(time(nullptr));
    const uint64_t parentTimestamp = height > 0
      ? m_blockchain.getBlockTimestamp(height - 1)
      : 0;
    b.timestamp = std::max(localTimestamp, parentTimestamp);
    diffic = m_blockchain.getDifficultyForNextBlock(b.previousBlockHash);
    if (!diffic) {
      logger(ERROR, BRIGHT_RED) << "difficulty overhead.";
      return false;
    }

    if (height >= m_currency.timestampCheckWindow(b.majorVersion)) {
      std::vector<uint64_t> timestamps;
      for (uint32_t offset = height - static_cast<uint32_t>(m_currency.timestampCheckWindow(b.majorVersion));
           offset < height; ++offset) {
        timestamps.push_back(m_blockchain.getBlockTimestamp(offset));
      }
      uint64_t median_ts = Common::medianValue(timestamps);
      if (b.timestamp < median_ts) {
        b.timestamp = median_ts;
      }
    }

    median_size = m_blockchain.getCurrentCumulativeBlocksizeLimit() / 2;
    already_generated_coins = m_blockchain.getCoinsInCirculation();
  }

  const size_t max_cumulative_size = m_currency.maxBlockCumulativeSize(height);
  size_t transaction_selection_limit = max_cumulative_size;

  // The generic pool selector reserves CRYPTONOTE_COINBASE_BLOB_RESERVED_SIZE,
  // but a PQ coinbase carries an ML-DSA public key and is substantially larger.
  // Select, construct, and measure the real payload; if it is oversized, reduce
  // the selector's budget by the exact overflow and rebuild. This avoids coupling
  // consensus safety to a hard-coded estimate of the PQ coinbase size.
  for (size_t selection_try = 0; selection_try != 10; ++selection_try) {
    size_t txs_size;
    uint64_t fee;
    if (!m_mempool.fill_block_template(b, median_size, transaction_selection_limit,
                                       already_generated_coins, txs_size, fee)) {
      return false;
    }

    bool r = m_currency.constructMinerTxPq(b.majorVersion, height, median_size,
      already_generated_coins, txs_size, fee, spendPub, b.baseTransaction, ex_nonce);
    if (!r) {
      logger(ERROR, BRIGHT_RED) << "Failed to construct PQ miner tx (first chance)";
      return false;
    }

    size_t cumulative_size = txs_size + getObjectBinarySize(b.baseTransaction);
    bool size_stabilized = false;
    for (size_t coinbase_try = 0; coinbase_try != 10; ++coinbase_try) {
      r = m_currency.constructMinerTxPq(b.majorVersion, height, median_size,
        already_generated_coins, cumulative_size, fee, spendPub, b.baseTransaction, ex_nonce);
      if (!r) {
        logger(ERROR, BRIGHT_RED) << "Failed to construct PQ miner tx (retry)";
        return false;
      }

      const size_t measured_size = txs_size + getObjectBinarySize(b.baseTransaction);
      if (measured_size == cumulative_size) {
        size_stabilized = true;
        break;
      }
      cumulative_size = measured_size;
    }

    if (!size_stabilized) {
      logger(ERROR, BRIGHT_RED) << "Failed to stabilize PQ coinbase size after 10 tries";
      return false;
    }

    if (cumulative_size <= max_cumulative_size) {
      return true;
    }

    const size_t overflow = cumulative_size - max_cumulative_size;
    if (overflow >= transaction_selection_limit) {
      logger(ERROR, BRIGHT_RED) << "PQ block template exceeds the cumulative size limit even without transactions";
      return false;
    }

    transaction_selection_limit -= overflow;
    logger(DEBUGGING) << "PQ block template exceeded the cumulative size limit by " << overflow
      << " bytes; rebuilding with transaction selection limit " << transaction_selection_limit;
  }

  logger(ERROR, BRIGHT_RED) << "Failed to fit PQ block template within the cumulative size limit after 10 tries";
  return false;
}

std::vector<Crypto::Hash> Core::findBlockchainSupplement(const std::vector<Crypto::Hash>& remoteBlockIds, size_t maxCount,
  uint32_t& totalBlockCount, uint32_t& startBlockIndex) {

  assert(!remoteBlockIds.empty());
  assert(remoteBlockIds.back() == m_blockchain.getBlockIdByHeight(0));

  return m_blockchain.findBlockchainSupplement(remoteBlockIds, maxCount, totalBlockCount, startBlockIndex);
}

void Core::print_blockchain(uint32_t start_index, uint32_t end_index) {
  m_blockchain.print_blockchain(start_index, end_index);
}

void Core::print_blockchain_index() {
  m_blockchain.print_blockchain_index();
}

void Core::print_blockchain_outs(const std::string& file) {
  m_blockchain.print_blockchain_outs(file);
}

bool Core::get_tx_outputs_gindexs(const Crypto::Hash& tx_id, std::vector<uint32_t>& indexs) {
  return m_blockchain.getTransactionOutputGlobalIndexes(tx_id, indexs);
}

void Core::pause_mining() {
  m_miner->pause();
}

void Core::stop_mining_for_no_peers() {
  if (m_miner->stop(true)) {
    logger(WARNING, BRIGHT_YELLOW) << "Mining stopped because all peers disconnected";
  }
}

void Core::update_block_template_and_resume_mining() {
  if (update_miner_block_template()) {
    m_miner->resume();
    logger(DEBUGGING) << "updated block template and resumed mining";
  }
  else {
    logger(ERROR) << "updating block template failed, mining not resumed";
    m_miner->stop();
  }
}

bool Core::handle_block_found(Block& b) {
  block_verification_context bvc = boost::value_initialized<block_verification_context>();
  handle_incoming_block(b, bvc, true, true);

  if (bvc.m_verification_failed) {
    logger(ERROR) << "mined block failed verification";
  }

  if (bvc.m_added_to_main_chain) {
    // Notify observers that OUR miner found this block (per-rig attribution the
    // wallet's coinbase view cannot give). Reward = sum of the coinbase outputs.
    uint64_t reward = 0;
    for (const auto& out : b.baseTransaction.outputs) {
      reward += out.amount;
    }
    m_observerManager.notify(&ICoreObserver::blockFoundByMiner, reward);
  }

  return bvc.m_added_to_main_chain;
}

void Core::on_synchronized() {
  m_miner->on_synchronized();
}

bool Core::getPoolChanges(const Crypto::Hash& tailBlockId, const std::vector<Crypto::Hash>& knownTxsIds,
                          std::vector<Transaction>& addedTxs, std::vector<Crypto::Hash>& deletedTxsIds) {
  getPoolChanges(knownTxsIds, addedTxs, deletedTxsIds);
  return tailBlockId == m_blockchain.getTailId();
}

bool Core::getPoolChangesLite(const Crypto::Hash& tailBlockId, const std::vector<Crypto::Hash>& knownTxsIds,
        std::vector<TransactionPrefixInfo>& addedTxs, std::vector<Crypto::Hash>& deletedTxsIds) {
  std::vector<Transaction> added;
  bool returnStatus = getPoolChanges(tailBlockId, knownTxsIds, added, deletedTxsIds);

  for (const auto& tx: added) {
    TransactionPrefixInfo tpi;
    tpi.txPrefix = tx;
    tpi.txHash = getObjectHash(tx);

    addedTxs.push_back(std::move(tpi));
  }

  return returnStatus;
}

void Core::getPoolChanges(const std::vector<Crypto::Hash>& knownTxsIds, std::vector<Transaction>& addedTxs,
                          std::vector<Crypto::Hash>& deletedTxsIds) {
  std::vector<Crypto::Hash> addedTxsIds;
  auto guard = m_mempool.obtainGuard();
  m_mempool.get_difference(knownTxsIds, addedTxsIds, deletedTxsIds);
  std::vector<Crypto::Hash> misses;
  m_mempool.getTransactions(addedTxsIds, addedTxs, misses);
  assert(misses.empty());
}

bool Core::handle_incoming_block_blob(const BinaryArray& block_blob, block_verification_context& bvc, bool control_miner, bool relay_block) {
  if (block_blob.size() > m_currency.maxBlockBlobSize()) {
    logger(INFO) << "WRONG BLOCK BLOB, too big size " << block_blob.size() << ", rejected";
    bvc.m_verification_failed = true;
    return false;
  }

  Block b;
  if (!fromBinaryArray(b, block_blob)) {
    logger(INFO) << "Failed to parse and validate new block";
    bvc.m_verification_failed = true;
    return false;
  }

  return handle_incoming_block(b, bvc, control_miner, relay_block);
}

bool Core::handle_incoming_block(const Block& b, block_verification_context& bvc, bool control_miner, bool relay_block) {
  return handle_incoming_block_impl(b, nullptr, bvc, control_miner, relay_block);
}

bool Core::prevalidateBlockProofOfWork(const Block& b, PrevalidatedBlockProof& proof) const {
  if (!get_block_hash(b, proof.blockHash)) {
    return false;
  }
  return m_blockchain.prevalidateBlockProofOfWork(b, proof.proofOfWork);
}

void Core::cleanupBlockPowPrevalidationThread() noexcept {
  (void)yespower_discrete_tls_free();
}

bool Core::handle_incoming_block_prevalidated(const Block& b, const PrevalidatedBlockProof& proof,
    block_verification_context& bvc, bool control_miner, bool relay_block) {
  return handle_incoming_block_impl(b, &proof, bvc, control_miner, relay_block);
}

void Core::acceptNetworkBlock(const Block& block, const std::vector<BinaryArray>& transactions,
    const PrevalidatedBlockProof* proof, block_verification_context& result, bool controlMiner) {
  if (block.transactionHashes.size() != transactions.size()) {
    result.m_verification_failed = true;
    return;
  }
  bool paused = false;
  Tools::ScopeExit resume([&] { if (paused) update_block_template_and_resume_mining(); });
  bool notifyPool = false;
  {
    std::lock_guard<decltype(m_mempool)> poolLock(m_mempool);
    std::vector<Crypto::Hash> inserted;
    inserted.reserve(transactions.size());
    Tools::ScopeExit rollback([&] {
      for (const auto& id : inserted) m_mempool.eraseTransaction(id);
    });
    for (size_t i = 0; i < transactions.size(); ++i) {
      const auto& blob = transactions[i];
      const auto& expected = block.transactionHashes[i];
      Transaction tx;
      Crypto::Hash id, prefix;
      if (blob.size() > m_currency.maxTransactionSizeLimit() ||
          !parse_tx_from_blob(tx, id, prefix, blob) || id != expected) {
        result.m_verification_failed = true;
        return;
      }
      // Register for rollback before insertion, including exceptional exits.
      if (!m_mempool.have_tx(id)) inserted.push_back(id);
      tx_verification_context txResult{};
      if (!admitTransaction(tx, id, blob.size(), txResult, true, get_block_height(block), false) ||
          txResult.m_verification_failed) {
        result.m_verification_failed = true;
        return;
      }
    }
    if (controlMiner) {
      pause_mining();
      paused = true;
    }
    const bool accepted = m_blockchain.addNewBlockWithoutNotification(block, result, proof);
    if (!accepted || result.m_marked_as_orphaned || result.m_already_exists) {
      if (!accepted && !result.m_already_exists && !result.m_storage_retry) {
        result.m_verification_failed = true;
      }
      return;
    }
    rollback.cancel();
    // The pool supplies transaction bodies for accepted alternative branches
    // until a reorganization. Main-chain transactions have already been erased.
    notifyPool = !result.m_added_to_main_chain && !inserted.empty();
  }
  if (result.m_added_to_main_chain) m_blockchain.notifyBlockchainUpdated();
  if (notifyPool) poolUpdated();
}

bool Core::handle_incoming_block_impl(const Block& b, const PrevalidatedBlockProof* proof,
    block_verification_context& bvc, bool control_miner, bool relay_block) {
  if (control_miner) {
    pause_mining();
  }

  m_blockchain.addNewBlock(b, bvc, proof);

  if (control_miner) {
    update_block_template_and_resume_mining();
  }

  if (relay_block && bvc.m_added_to_main_chain) {
    std::list<Crypto::Hash> missed_txs;
    std::list<Transaction> txs;
    m_blockchain.getTransactions(b.transactionHashes, txs, missed_txs);
    if (!missed_txs.empty() && getBlockIdByHeight(get_block_height(b)) != get_block_hash(b)) {
      logger(INFO) << "Block added, but it seems that reorganize just happened after that, do not relay this block";
    } else {
      if (!(txs.size() == b.transactionHashes.size() && missed_txs.empty())) {
        logger(ERROR, BRIGHT_RED) << "can't find some transactions in found block:" <<
          get_block_hash(b) << " txs.size()=" << txs.size() << ", b.transactionHashes.size()=" << b.transactionHashes.size() << ", missed_txs.size()" << missed_txs.size(); return false;
      }

      NOTIFY_NEW_BLOCK::request arg;
      arg.hop = 0;
      arg.current_blockchain_height = m_blockchain.getCurrentBlockchainHeight();
      BinaryArray blockBa;
      bool r = toBinaryArray(b, blockBa);
      if (!(r)) { logger(ERROR, BRIGHT_RED) << "failed to serialize block"; return false; }
      arg.b.block = asString(blockBa);
      for (auto& tx : txs) {
        arg.b.txs.push_back(asString(toBinaryArray(tx)));
      }

      m_pprotocol->relay_block(arg);
    }
  }

  return true;
}

Crypto::Hash Core::get_tail_id() {
  return m_blockchain.getTailId();
}

size_t Core::getPoolTransactionsCount() {
  return m_mempool.get_transactions_count();
}

bool Core::have_block(const Crypto::Hash& id) {
  return m_blockchain.haveBlock(id);
}

bool Core::haveTransaction(const Crypto::Hash& id) {
  if (m_blockchain.haveTransaction(id)) {
    return true;
  }

  if (m_mempool.have_tx(id)) {
    return true;
  }

  return false;
}

bool Core::parse_tx_from_blob(Transaction& tx, Crypto::Hash& tx_hash, Crypto::Hash& tx_prefix_hash, const BinaryArray& blob) {
  return parseAndValidateTransactionFromBinaryArray(blob, tx, tx_hash, tx_prefix_hash);
}

bool Core::check_tx_syntax(const Transaction& tx, const Crypto::Hash& tx_hash) {
  return true;
}

std::vector<Transaction> Core::getPoolTransactions() {
  std::list<Transaction> txs;
  m_mempool.get_transactions(txs);

  std::vector<Transaction> result;
  for (auto& tx : txs) {
    result.emplace_back(std::move(tx));
  }
  return result;
}

bool Core::getPoolTransaction(const Crypto::Hash& tx_hash, Transaction& transaction) {
  if (!m_mempool.have_tx(tx_hash)) {
    return false;
  }

  return m_mempool.getTransaction(tx_hash, transaction);
}

std::list<CryptoNote::tx_memory_pool::TransactionDetails> Core::getMemoryPool() const {
  //std::list<CryptoNote::tx_memory_pool::TransactionDetails> txs;
  //m_mempool.getMemoryPool(txs);
  //return txs;
  return m_mempool.getMemoryPool();
}

std::vector<Crypto::Hash> Core::buildSparseChain() {
  assert(m_blockchain.getCurrentBlockchainHeight() != 0);
  return m_blockchain.buildSparseChain();
}

std::vector<Crypto::Hash> Core::buildSparseChain(const Crypto::Hash& startBlockId) {
  LockedBlockchainStorage lbs(m_blockchain);
  assert(m_blockchain.haveBlock(startBlockId));
  return m_blockchain.buildSparseChain(startBlockId);
}

bool Core::handle_get_objects(NOTIFY_REQUEST_GET_OBJECTS::request& arg, NOTIFY_RESPONSE_GET_OBJECTS::request& rsp) { //Deprecated. Should be removed with CryptoNoteProtocolHandler.
  return m_blockchain.handleGetObjects(arg, rsp);
}

Crypto::Hash Core::getBlockIdByHeight(uint32_t height) {
  LockedBlockchainStorage lbs(m_blockchain);
  if (height < m_blockchain.getCurrentBlockchainHeight()) {
    return m_blockchain.getBlockIdByHeight(height);
  } else {
    return NULL_HASH;
  }
}

bool Core::getBlockByHash(const Crypto::Hash &h, Block &blk) {
  return m_blockchain.getBlockByHash(h, blk);
}

bool Core::getBlockHeight(const Crypto::Hash& blockId, uint32_t& blockHeight) {
  return m_blockchain.getBlockHeight(blockId, blockHeight);
}

bool Core::getBlockLongHash(Crypto::cn_context &context, const Block& b, Crypto::Hash& res) {
  (void)context;
  return get_block_longhash(b, res);
}

//void Core::get_all_known_block_ids(std::list<Crypto::Hash> &main, std::list<Crypto::Hash> &alt, std::list<Crypto::Hash> &invalid) {
//  m_blockchain.get_all_known_block_ids(main, alt, invalid);
//}

std::string Core::print_pool(bool short_format) {
  return m_mempool.print_pool(short_format);
}

bool Core::update_miner_block_template() {
  return m_miner->on_block_chain_update();
}

bool Core::on_idle() {
  m_miner->on_idle();
  m_mempool.on_idle();
  return true;
}

bool Core::addObserver(ICoreObserver* observer) {
  return m_observerManager.add(observer);
}

bool Core::removeObserver(ICoreObserver* observer) {
  return m_observerManager.remove(observer);
}

void Core::blockchainUpdated() {
  m_observerManager.notify(&ICoreObserver::blockchainUpdated);
}

void Core::txDeletedFromPool() {
  poolUpdated();
}

void Core::poolUpdated() {
  m_observerManager.notify(&ICoreObserver::poolUpdated);
}

bool Core::queryBlocks(const std::vector<Crypto::Hash>& knownBlockIds, uint64_t timestamp,
  uint32_t& resStartHeight, uint32_t& resCurrentHeight, uint32_t& resFullOffset, std::vector<BlockFullInfo>& entries) {

  LockedBlockchainStorage lbs(m_blockchain);

  uint32_t currentHeight = lbs->getCurrentBlockchainHeight();
  uint32_t startOffset = 0;
  uint32_t startFullOffset = 0;

  if (!findStartAndFullOffsets(knownBlockIds, timestamp, startOffset, startFullOffset)) {
    return false;
  }

  resFullOffset = startFullOffset;
  std::vector<Crypto::Hash> blockIds = findIdsForShortBlocks(startOffset, startFullOffset);
  entries.reserve(blockIds.size());

  for (const auto& id : blockIds) {
    entries.push_back(BlockFullInfo());
    entries.back().block_id = id;
  }

  resCurrentHeight = currentHeight;
  resStartHeight = startOffset;

  uint32_t blocksLeft = static_cast<uint32_t>(std::min(BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT - entries.size(), size_t(BLOCKS_SYNCHRONIZING_DEFAULT_COUNT)));

  if (blocksLeft == 0) {
    return true;
  }

  std::list<Block> blocks;
  lbs->getBlocks(startFullOffset, blocksLeft, blocks);

  for (auto& b : blocks) {
    BlockFullInfo item;

    item.block_id = get_block_hash(b);

    if (b.timestamp >= timestamp) {
      // query transactions
      std::list<Transaction> txs;
      std::list<Crypto::Hash> missedTxs;
      lbs->getTransactions(b.transactionHashes, txs, missedTxs);

      // fill data
      block_complete_entry& completeEntry = item;
      completeEntry.block = asString(toBinaryArray(b));
      for (auto& tx : txs) {
        completeEntry.txs.push_back(asString(toBinaryArray(tx)));
      }
    }

    entries.push_back(std::move(item));
  }

  return true;
}

bool Core::findStartAndFullOffsets(const std::vector<Crypto::Hash>& knownBlockIds, uint64_t timestamp, uint32_t& startOffset, uint32_t& startFullOffset) {
  LockedBlockchainStorage lbs(m_blockchain);

  if (knownBlockIds.empty()) {
    logger(ERROR, BRIGHT_RED) << "knownBlockIds is empty";
    return false;
  }

  if (knownBlockIds.back() != m_blockchain.getBlockIdByHeight(0)) {
    // Client-side condition (e.g. a wallet holding a stale/foreign chain): the sparse
    // history it sent ends in a genesis we don't recognize. Not a daemon error, and it
    // repeats on every sync attempt, so keep it at debug level to avoid log spam.
    logger(DEBUGGING) << "knownBlockIds doesn't end with genesis block hash: " << knownBlockIds.back();
    return false;
  }

  startOffset = lbs->findBlockchainSupplement(knownBlockIds);
  if (!lbs->getLowerBound(timestamp, startOffset, startFullOffset)) {
    startFullOffset = startOffset;
  }

  return true;
}

std::vector<Crypto::Hash> Core::findIdsForShortBlocks(uint32_t startOffset, uint32_t startFullOffset) {
  assert(startOffset <= startFullOffset);

  LockedBlockchainStorage lbs(m_blockchain);

  std::vector<Crypto::Hash> result;
  if (startOffset < startFullOffset) {
    result = lbs->getBlockIds(startOffset, std::min(static_cast<uint32_t>(BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT), startFullOffset - startOffset));
  }

  return result;
}

bool Core::queryBlocksLite(const std::vector<Crypto::Hash>& knownBlockIds, uint64_t timestamp, uint32_t& resStartHeight,
  uint32_t& resCurrentHeight, uint32_t& resFullOffset, std::vector<BlockShortInfo>& entries) {
  LockedBlockchainStorage lbs(m_blockchain);

  resCurrentHeight = lbs->getCurrentBlockchainHeight();
  resStartHeight = 0;
  resFullOffset = 0;

  if (!findStartAndFullOffsets(knownBlockIds, timestamp, resStartHeight, resFullOffset)) {
    return false;
  }

  std::vector<Crypto::Hash> blockIds = findIdsForShortBlocks(resStartHeight, resFullOffset);
  entries.reserve(blockIds.size());

  for (const auto& id : blockIds) {
    entries.push_back(BlockShortInfo());
    entries.back().blockId = id;
  }

  uint32_t blocksLeft = static_cast<uint32_t>(std::min(BLOCKS_IDS_SYNCHRONIZING_DEFAULT_COUNT - entries.size(), size_t(BLOCKS_SYNCHRONIZING_DEFAULT_COUNT)));

  if (blocksLeft == 0) {
    return true;
  }

  std::list<Block> blocks;
  lbs->getBlocks(resFullOffset, blocksLeft, blocks);

  for (auto& b : blocks) {
    BlockShortInfo item;

    item.blockId = get_block_hash(b);

    if (b.timestamp >= timestamp) {
      std::list<Transaction> txs;
      std::list<Crypto::Hash> missedTxs;
      lbs->getTransactions(b.transactionHashes, txs, missedTxs);

      b.majorVersion = BLOCK_MAJOR_VERSION_4; // Workaround backward compatible with old wallets, i.e. serialize without signature

      item.block = asString(toBinaryArray(b));

      for (const auto& tx: txs) {
        TransactionPrefixInfo info;
        info.txPrefix = tx;
        info.txHash = getObjectHash(tx);

        item.txPrefixes.push_back(std::move(info));
      }
    }

    entries.push_back(std::move(item));
  }

  return true;
}

bool Core::getWalletSyncBlocks(uint32_t startHeight, uint32_t blockCount,
                               uint32_t& currentHeight,
                               std::vector<WalletSyncBlockInfo>& blocks) {
  return m_blockchain.getWalletSyncBlocks(startHeight, blockCount, currentHeight, blocks);
}

bool Core::getBackwardBlocksSizes(uint32_t fromHeight, std::vector<size_t>& sizes, size_t count) {
  return m_blockchain.getBackwardBlocksSize(fromHeight, sizes, count);
}

bool Core::getBlockSize(const Crypto::Hash& hash, size_t& size) {
  return m_blockchain.getBlockSize(hash, size);
}

bool Core::getAlreadyGeneratedCoins(const Crypto::Hash& hash, uint64_t& generatedCoins) {
  return m_blockchain.getAlreadyGeneratedCoins(hash, generatedCoins);
}

bool Core::getBlockReward(uint8_t blockMajorVersion, size_t medianSize, size_t currentBlockSize, uint64_t alreadyGeneratedCoins, uint64_t fee,
                          uint64_t& reward, int64_t& emissionChange) {
  return m_currency.getBlockReward(blockMajorVersion, medianSize, currentBlockSize, alreadyGeneratedCoins, fee, reward, emissionChange);
}

bool Core::scanOutputkeysForIndices(const KeyInput& /*txInToKey*/, std::list<std::pair<Crypto::Hash, size_t>>& /*outputReferences*/) {
  // KeyInput not supported in Discrete.
  return false;
}

bool Core::getBlockTimestamp(uint32_t height, uint64_t& timestamp) {
  if (height > getCurrentBlockchainHeight()) {
    return false;
  }

  timestamp = m_blockchain.getBlockTimestamp(height);
  return true;
}

bool Core::getBlockDifficulty(uint32_t height, Difficulty& difficulty) {
  difficulty = m_blockchain.blockDifficulty(height);
  return true;
}

bool Core::getBlockCumulativeDifficulty(uint32_t height, Difficulty& difficulty) {
  difficulty = m_blockchain.blockCumulativeDifficulty(height);
  return true;
}

bool Core::getBlockContainingTx(const Crypto::Hash& txId, Crypto::Hash& blockId, uint32_t& blockHeight) {
  return m_blockchain.getBlockContainingTransaction(txId, blockId, blockHeight);
}

bool Core::getGeneratedTransactionsNumber(uint32_t height, uint64_t& generatedTransactions) {
  return m_blockchain.getGeneratedTransactionsNumber(height, generatedTransactions);
}

bool Core::getOrphanBlocksByHeight(uint32_t height, std::vector<Block>& blocks) {
  std::vector<Crypto::Hash> blockHashes;
  if (!m_blockchain.getOrphanBlockIdsByHeight(height, blockHashes)) {
    return false;
  }
  for (const Crypto::Hash& hash : blockHashes) {
    Block blk;
    if (!getBlockByHash(hash, blk)) {
      return false;
    }
    blocks.push_back(std::move(blk));
  }
  return true;
}

bool Core::getBlocksByTimestamp(uint64_t timestampBegin, uint64_t timestampEnd, uint32_t blocksNumberLimit, std::vector<Block>& blocks, uint32_t& blocksNumberWithinTimestamps) {
  std::vector<Crypto::Hash> blockHashes;
  if (!m_blockchain.getBlockIdsByTimestamp(timestampBegin, timestampEnd, blocksNumberLimit, blockHashes, blocksNumberWithinTimestamps)) {
    return false;
  }
  for (const Crypto::Hash& hash : blockHashes) {
    Block blk;
    if (!getBlockByHash(hash, blk)) {
      return false;
    }
    blocks.push_back(std::move(blk));
  }
  return true;
}

bool Core::getPoolTransactionsByTimestamp(uint64_t timestampBegin, uint64_t timestampEnd, uint32_t transactionsNumberLimit, std::vector<Transaction>& transactions, uint64_t& transactionsNumberWithinTimestamps) {
  std::vector<Crypto::Hash> poolTransactionHashes;
  if (!m_mempool.getTransactionIdsByTimestamp(timestampBegin, timestampEnd, transactionsNumberLimit, poolTransactionHashes, transactionsNumberWithinTimestamps)) {
    return false;
  }
  std::list<Transaction> txs;
  std::list<Crypto::Hash> missed_txs;

  getTransactions(poolTransactionHashes, txs, missed_txs, true);
  if (missed_txs.size() > 0) {
    return false;
  }

  transactions.insert(transactions.end(), txs.begin(), txs.end());
  return true;
}

bool Core::getTransactionsByPaymentId(const Crypto::Hash& paymentId, std::vector<Transaction>& transactions) {
  std::vector<Crypto::Hash> blockchainTransactionHashes;
  m_blockchain.getTransactionIdsByPaymentId(paymentId, blockchainTransactionHashes);

  std::vector<Crypto::Hash> poolTransactionHashes;
  m_mempool.getTransactionIdsByPaymentId(paymentId, poolTransactionHashes);

  std::list<Transaction> txs;
  std::list<Crypto::Hash> missed_txs;

  if (!poolTransactionHashes.empty()) {
    blockchainTransactionHashes.insert(blockchainTransactionHashes.end(), poolTransactionHashes.begin(), poolTransactionHashes.end());
  }

  if (blockchainTransactionHashes.empty()) {
    return false;
  }

  getTransactions(blockchainTransactionHashes, txs, missed_txs, true);
    if (missed_txs.size() > 0) {
      return false;
  }

  transactions.insert(transactions.end(), txs.begin(), txs.end());
  return true;
}

std::vector<Crypto::Hash> Core::getTransactionHashesByPaymentId(const Crypto::Hash& paymentId) {
  logger(DEBUGGING) << "getTransactionHashesByPaymentId request with paymentId " << paymentId;

  std::vector<Crypto::Hash> blockchainTransactionHashes;
  m_blockchain.getTransactionIdsByPaymentId(paymentId, blockchainTransactionHashes);

  std::vector<Crypto::Hash> poolTransactionHashes;
  m_mempool.getTransactionIdsByPaymentId(paymentId, poolTransactionHashes);

  blockchainTransactionHashes.reserve(blockchainTransactionHashes.size() + poolTransactionHashes.size());
  std::move(poolTransactionHashes.begin(), poolTransactionHashes.end(), std::back_inserter(blockchainTransactionHashes));

  return blockchainTransactionHashes;
}

uint64_t Core::getMinimalFee(const uint32_t height) {
  return m_currency.getMinimalFee(height);
}

uint64_t Core::getMinimalFee() {
  return getMinimalFee(getCurrentBlockchainHeight() - 1);
}

std::error_code Core::executeLocked(const std::function<std::error_code()>& func) {
  std::lock_guard<decltype(m_mempool)> lk(m_mempool);
  LockedBlockchainStorage lbs(m_blockchain);

  return func();
}

uint64_t Core::getNextBlockDifficulty() {
  return m_blockchain.getDifficultyForNextBlock(get_tail_id());
}

uint64_t Core::getTotalGeneratedAmount() {
  return m_blockchain.getCoinsInCirculation();
}

bool Core::getPqTransactionFee(const Transaction& tx, uint64_t& fee) {
  return m_blockchain.getPqTransactionFee(tx, fee);
}

uint8_t Core::getBlockMajorVersionForHeight(uint32_t height) const {
  return m_blockchain.getBlockMajorVersionForHeight(height);
}

bool Core::getPaymentId(const Transaction& transaction, Crypto::Hash& paymentId) {
  std::vector<TransactionExtraField> txExtraFields;
  parseTransactionExtra(transaction.extra, txExtraFields);
  TransactionExtraNonce extraNonce;
  if (!findTransactionExtraFieldByType(txExtraFields, extraNonce)) {
    return false;
  }
  return getPaymentIdFromTransactionExtraNonce(extraNonce.nonce, paymentId);
}

bool Core::handleIncomingTransaction(const Transaction& tx, const Crypto::Hash& txHash, size_t blobSize, tx_verification_context& tvc, bool keptByBlock, uint32_t height) {
  return admitTransaction(tx, txHash, blobSize, tvc, keptByBlock, height, true);
}

bool Core::admitTransaction(const Transaction& tx, const Crypto::Hash& txHash, size_t blobSize,
    tx_verification_context& tvc, bool keptByBlock, uint32_t height, bool notify) {
  if (!check_tx_syntax(tx, txHash)) {
    logger(INFO) << "WRONG TRANSACTION BLOB, Failed to check tx " << txHash << " syntax, rejected";
    tvc.m_verification_failed = true;
    return false;
  }

  if (blobSize > m_currency.maxTransactionSizeLimit()) {
    logger(INFO) << "Transaction verification failed: too big size " << blobSize << " of transaction " << txHash << ", rejected";
    tvc.m_verification_failed = true;
    return false;
  }

  // Legacy fee/accounting reads classical KeyInput amounts and decoy-set sizes.
  // TX_PQ has neither; its fee floor (flat MINIMUM_FEE + tx_extra surcharge) and
  // the value balance are enforced in checkPqTransactionInputs.
  const bool pqOnlyInputs = tx.version >= TRANSACTION_VERSION_1 && isPqTransfer(tx.txType);
  // The decomposed-amount rule is a classical-output rule; PQ outputs carry
  // arbitrary plain amounts.
  const bool hasPqOutputs = tx.version >= TRANSACTION_VERSION_1;

  if (!pqOnlyInputs) {
    if (!check_tx_fee(tx, txHash, blobSize, tvc, height)) {
      tvc.m_verification_failed = true;
      return false;
    }

    if (!check_tx_input_privacy_model(tx, txHash, height)) {
      logger(INFO) << "Transaction verification failed: legacy input privacy model rejected transaction " << txHash;
      tvc.m_verification_failed = true;
      return false;
    }
  }

  if (!hasPqOutputs) {
    if (!check_tx_classical_output_amounts(tx, txHash, height)) {
      logger(ERROR) << "Transaction verification failed: invalid classical output amount in transaction " << txHash << ", rejected";
      tvc.m_verification_failed = true;
      return false;
    }
  }

  // Discrete: unlock_height is height-only. Timestamps are not accepted.
  if (tx.unlockHeight > m_currency.maxBlockHeight()) {
    logger(ERROR) << "Transaction verification failed: unlock_height " << tx.unlockHeight
                  << " exceeds max block height for transaction " << txHash << ", rejected";
    tvc.m_verification_failed = true;
    return false;
  }

  if (!check_tx_semantic(tx, txHash, keptByBlock)) {
    logger(INFO) << "WRONG TRANSACTION BLOB, Failed to check tx " << txHash << " semantic, rejected";
    tvc.m_verification_failed = true;
    return false;
  }

  // Phase one of TX_FREE_REG admission, deliberately BEFORE add_new_tx(), which
  // takes the mempool lock and the recursive blockchain lock and holds both for
  // the entire insertion. The registration proof is memory-hard -- milliseconds
  // of CPU and 16 MiB apiece -- so evaluating it under those locks lets one peer
  // stall every unrelated transaction, block, and template on the node for as
  // long as it takes. Phase two (Blockchain::checkFreeRegInputs) re-checks the
  // chain state under the locks and reuses this verdict.
  //
  // Skipped for transactions arriving inside a block: those are not admission
  // decisions, the caller may already hold the chain lock, and phase two still
  // performs the full check.
  if (!keptByBlock && tx.version >= TRANSACTION_VERSION_1 && tx.txType == TX_FREE_REG) {
    if (!m_blockchain.precheckFreeRegPow(tx)) {
      logger(INFO) << "free-reg registration proof rejected for tx " << txHash;
      tvc.m_verification_failed = true;
      return false;
    }
  }

  bool r = add_new_tx(tx, txHash, blobSize, tvc, keptByBlock);
  if (tvc.m_verification_failed) {
    if (!tvc.m_tx_fee_too_small) {
      logger(ERROR) << "Transaction verification failed: " << txHash;
    } else {
      logger(INFO) << "Transaction verification failed: " << txHash;
    }
  } else if (tvc.m_verifivation_impossible) {
    logger(ERROR) << "Transaction verification impossible: " << txHash;
  }

  if (tvc.m_added_to_pool && notify) {
    logger(DEBUGGING) << "Transaction added to pool: " << txHash;
    poolUpdated();
  }

  return r;
}

std::unique_ptr<IBlock> Core::getBlock(const Crypto::Hash& blockId) {
  std::lock_guard<decltype(m_mempool)> lk(m_mempool);
  LockedBlockchainStorage lbs(m_blockchain);

  std::unique_ptr<BlockWithTransactions> blockPtr(new BlockWithTransactions());
  if (!lbs->getBlockByHash(blockId, blockPtr->block)) {
    logger(DEBUGGING) << "Can't find block: " << blockId;
    return std::unique_ptr<BlockWithTransactions>(nullptr);
  }

  blockPtr->transactions.reserve(blockPtr->block.transactionHashes.size());
  std::vector<Crypto::Hash> missedTxs;
  lbs->getTransactions(blockPtr->block.transactionHashes, blockPtr->transactions, missedTxs, true);
  assert(missedTxs.empty() || !lbs->isBlockInMainChain(blockId)); //if can't find transaction for blockchain block -> error

  if (!missedTxs.empty()) {
    logger(DEBUGGING) << "Can't find transactions for block: " << blockId;
    return std::unique_ptr<BlockWithTransactions>(nullptr);
  }

  return blockPtr;
}

bool Core::resolvePqAccountNumber(uint32_t blockHeight, uint32_t txIndex,
                                  std::array<uint8_t, TX_EXTRA_PQ_VIEW_PUBKEY_SIZE>& viewPub,
                                  std::array<uint8_t, TX_EXTRA_PQ_SPEND_PUBKEY_SIZE>& spendPub) {
  return m_blockchain.resolvePqAccountNumber(blockHeight, txIndex, viewPub, spendPub);
}

bool Core::getPqAccountNumber(const Crypto::Hash& accountId,
                              uint32_t& blockHeight, uint32_t& txIndex) {
  return m_blockchain.getPqAccountNumber(accountId, blockHeight, txIndex);
}

bool Core::getCanonicalAccountRegistrationsCount(uint64_t& count) {
  return m_blockchain.getCanonicalAccountRegistrationsCount(count);
}

bool Core::is_key_image_spent(const Crypto::KeyImage& key_im) {
  return m_blockchain.have_spend_tag_as_spent(key_im);
}

bool Core::is_key_image_spent(const Crypto::KeyImage& key_im, uint32_t height) {
  return m_blockchain.checkIfSpent(key_im, height);
}

bool Core::is_tx_spendheight_unlocked(uint64_t unlock_height) {
  return m_blockchain.is_tx_spendheight_unlocked(unlock_height);
}

bool Core::is_tx_spendheight_unlocked(uint64_t unlock_height, uint32_t height) {
  return m_blockchain.is_tx_spendheight_unlocked(unlock_height, height);
}

bool Core::tryGetCheckpoint(uint32_t height, Crypto::Hash& hash) const {
  return m_checkpoints.tryGetCheckpoint(height, hash);
}

bool Core::isInCheckpointZone(uint32_t height) const {
  return m_checkpoints.is_in_checkpoint_zone(height);
}

bool Core::addMessageQueue(MessageQueue<BlockchainMessage>& messageQueue) {
  return m_blockchain.addMessageQueue(messageQueue);
}

bool Core::removeMessageQueue(MessageQueue<BlockchainMessage>& messageQueue) {
  return m_blockchain.removeMessageQueue(messageQueue);
}

void Core::rollbackBlockchain(const uint32_t height) {
  logger(INFO, BRIGHT_YELLOW) << "Rewinding blockchain to height: " << height;
  m_blockchain.rollbackBlockchainTo(height);
}

}
