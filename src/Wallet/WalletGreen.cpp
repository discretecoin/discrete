// Copyright (c) 2012-2016, The CryptoNote developers, The Bytecoin developers
// Copyright (c) 2018, The BBSCoin Developers
// Copyright (c) 2018-2019, The TurtleCoin Developers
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

#include "WalletGreen.h"

#include <algorithm>
#include <ctime>
#include <cassert>
#include <fstream>
#include <future>
#include <limits>
#include <numeric>
#include <set>
#include <tuple>
#include <unordered_set>
#include <utility>
#include <vector>

#include <System/EventLock.h>
#include <System/RemoteContext.h>
#ifdef USE_LITE_WALLET
#include <boost/date_time/posix_time/posix_time.hpp>
#include <boost/filesystem.hpp>
#endif

#include "ITransaction.h"

#include "Common/Base58.h"
#include "Common/ScopeExit.h"
#include "Common/SecureMemory.h"
#include "Common/ShuffleGenerator.h"
#include "Common/StdInputStream.h"
#include "Common/StdOutputStream.h"
#include "Common/StreamTools.h"
#include "Common/StringOutputStream.h"
#include "Common/StringTools.h"
#include "crypto/crypto-util.h"
#include "CryptoNoteCore/Account.h"
#include "CryptoNoteCore/Currency.h"
#include "CryptoNoteCore/CryptoNoteBasicImpl.h"
#include "CryptoNoteCore/CryptoNoteFormatUtils.h"
#include "CryptoNoteCore/CryptoNoteSerialization.h"
#include "Wallet/PqWallet.h"
#include "Wallet/PqTransactionBuilder.h"
#include "Wallet/PqRecipient.h"
#include "AccountNumber.h"
#include "CryptoNoteCore/CryptoNoteTools.h"
#include "CryptoNoteCore/PqValidation.h"
#include "CryptoNoteCore/TransactionApi.h"
#include "CryptoNoteCore/TransactionExtra.h"
#include "crypto/crypto.h"
#include "crypto/random.h"
#include "PqHistoryMapping.h"
#include "WalletSerializationV2.h"
#include "WalletErrors.h"
#include "WalletUtils.h"

#undef ERROR

using namespace Common;
using namespace Crypto;
using namespace CryptoNote;
using namespace Logging;

namespace {

void asyncRequestCompletion(System::Event& requestFinished) {
  requestFinished.set();
}

CryptoNote::WalletEvent makeTransactionUpdatedEvent(size_t id) {
  CryptoNote::WalletEvent event;
  event.type = CryptoNote::WalletEventType::TRANSACTION_UPDATED;
  event.transactionUpdated.transactionIndex = id;

  return event;
}

CryptoNote::WalletEvent makeTransactionCreatedEvent(size_t id) {
  CryptoNote::WalletEvent event;
  event.type = CryptoNote::WalletEventType::TRANSACTION_CREATED;
  event.transactionCreated.transactionIndex = id;

  return event;
}

CryptoNote::WalletEvent makeMoneyUnlockedEvent() {
  CryptoNote::WalletEvent event;
  event.type = CryptoNote::WalletEventType::BALANCE_UNLOCKED;

  return event;
}

CryptoNote::WalletEvent makeSyncProgressUpdatedEvent(uint32_t current, uint32_t total) {
  CryptoNote::WalletEvent event;
  event.type = CryptoNote::WalletEventType::SYNC_PROGRESS_UPDATED;
  event.synchronizationProgressUpdated.processedBlockCount = current;
  event.synchronizationProgressUpdated.totalBlockCount = total;

  return event;
}

CryptoNote::WalletEvent makeSyncCompletedEvent() {
  CryptoNote::WalletEvent event;
  event.type = CryptoNote::WalletEventType::SYNC_COMPLETED;

  return event;
}

size_t getTransactionSize(const ITransactionReader& transaction) {
  return transaction.getTransactionData().size();
}

uint64_t calculateDonationAmount(uint64_t freeAmount, uint64_t donationThreshold, uint64_t dustThreshold) {
  std::vector<uint64_t> decomposedAmounts;
  decomposeAmount(freeAmount, dustThreshold, decomposedAmounts);

  std::sort(decomposedAmounts.begin(), decomposedAmounts.end(), std::greater<uint64_t>());

  uint64_t donationAmount = 0;
  for (auto amount: decomposedAmounts) {
    if (amount > donationThreshold - donationAmount) {
      continue;
    }

    donationAmount += amount;
  }

  assert(donationAmount <= freeAmount);
  return donationAmount;
}

}

namespace CryptoNote {

WalletGreen::WalletGreen(System::Dispatcher& dispatcher, const Currency& currency, INode& node, Logging::ILogger& logger, uint32_t transactionSoftLockTime) :
  m_dispatcher(dispatcher),
  m_currency(currency),
  m_node(node),
  m_logger(logger, "WalletGreen/empty"),
  m_stopped(false),
  m_blockchainSynchronizerStarted(false),
  m_blockchainSynchronizer(node, logger, currency.genesisBlockHash()),
  m_eventOccurred(m_dispatcher),
  m_readyEvent(m_dispatcher),
  m_state(WalletState::NOT_INITIALIZED),
  m_addressGenerationMode(AddressGenerationMode::INDEPENDENT_SPEND_KEYS),
  m_deterministicSeed(NULL_SECRET_KEY),
  m_nextDeterministicIndex(0),
  m_transactionSoftLockTime(transactionSoftLockTime)
{
  m_upperTransactionSizeLimit = m_currency.maxTransactionSizeLimit();
  m_readyEvent.set();
}

WalletGreen::~WalletGreen() {
  if (m_state == WalletState::INITIALIZED) {
    doShutdown();
  }
  // Also covers the half-open cases: load() derives the container key before the
  // state flips, so a load that threw part-way would otherwise leave the key
  // resident for the rest of the process's life.
  wipeSecrets();

  m_dispatcher.yield(); //let remote spawns finish
}

void WalletGreen::initialize(const std::string& path, const std::string& password) {
  // PQ-native: a fresh container has no addresses yet; the caller mints the primary
  // master seed (record 0) via createAddress().
  initContainer(path, password);
  m_logger(INFO, BRIGHT_WHITE) << "New container initialized";
}

void WalletGreen::initializeWithViewKey(const std::string& path, const std::string& password, const Crypto::SecretKey& /*viewSecretKey*/) {
  // PQ has no classical view key; the argument is ignored. The wallet's audit
  // capability is the PQ tracking key (see initializeWithPqTrackingKey).
  initContainer(path, password);
  m_logger(INFO, BRIGHT_WHITE) << "Container initialized";
}

void WalletGreen::initializeWithViewKey(const std::string& path, const std::string& password, const Crypto::SecretKey& /*viewSecretKey*/, const uint64_t& /*creationTimestamp*/) {
  initContainer(path, password);
  m_logger(INFO, BRIGHT_WHITE) << "Container initialized";
}

void WalletGreen::initializeWithViewKey(const std::string& path, const std::string& password, const Crypto::SecretKey& /*viewSecretKey*/, const uint32_t /*scanHeight*/) {
  initContainer(path, password);
  m_logger(INFO, BRIGHT_WHITE) << "Container initialized";
}

void WalletGreen::initializeWithPqTrackingKey(const std::string& path, const std::string& password,
                                              const PqTrackingKeys& pqTrackingKeys) {
  initializeWithPqTrackingKey(path, password, pqTrackingKeys, static_cast<uint64_t>(time(nullptr)));
}

void WalletGreen::initializeWithPqTrackingKey(const std::string& path, const std::string& password,
                                              const PqTrackingKeys& pqTrackingKeys,
                                              const uint32_t scanHeight) {
  // Same semantics as importing a spend key at a scan height: the height is turned
  // into the creation timestamp the synchronizer starts from.
  initializeWithPqTrackingKey(path, password, pqTrackingKeys, scanHeightToTimestamp(scanHeight));
}

void WalletGreen::initializeWithPqTrackingKey(const std::string& path, const std::string& password,
                                              const PqTrackingKeys& pqTrackingKeys,
                                              const uint64_t& creationTimestamp) {
  initContainer(path, password);
  m_pqTrackingKeys.reset(new PqTrackingKeys(pqTrackingKeys));

  // Audit-only record 0: an all-zero master seed marks the wallet as tracking; the
  // scanning consumer is built from the imported PQ tracking credential.
  doCreateAddress(CryptoPQ::SeedMaster{}, true, creationTimestamp);

  m_logger(INFO, BRIGHT_WHITE) << "Container initialized with tracking key";
}

void WalletGreen::shutdown() {
  throwIfNotInitialized();
  doShutdown();

  m_dispatcher.yield(); //let remote spawns finish
  m_logger(INFO, BRIGHT_WHITE) << "Container shut down";
  m_logger = Logging::LoggerRef(m_logger.getLogger(), "WalletGreen/empty");
}

void WalletGreen::doShutdown() {
  stopBlockchainSynchronizer();
  m_blockchainSynchronizer.removeObserver(this);

  m_containerStorage.close();
  // Scrub before dropping: the container key, the password, and the master seeds
  // in the address records would otherwise stay in freed heap (and in swap) for
  // the rest of the process's life.
  wipeSecrets();
  m_walletsContainer.clear();
  m_addressGenerationMode = AddressGenerationMode::INDEPENDENT_SPEND_KEYS;
  m_deterministicSeed = NULL_SECRET_KEY;
  m_nextDeterministicIndex = 0;
  m_pqTrackingKeys.reset();
  m_pqState.clear();
  // Operator recovery scope belongs to one live wallet session. reset() saves
  // and restores it explicitly around its internal shutdown; an ordinary
  // shutdown must not leak the range into another container loaded by the same
  // WalletGreen object.
  m_pqLegacyTWindowMaxT = 0;
  // Chain cache and payer-created proof records have different lifetimes. Drop the
  // in-memory mirror when closing a wallet; its archive is reloaded on the next load.
  m_sentPayments.clear();
  clearCaches(true, true);

  std::queue<WalletEvent> noEvents;
  std::swap(m_events, noEvents);

  m_state = WalletState::NOT_INITIALIZED;
}

void WalletGreen::clearCaches(bool /*clearTransactions*/, bool clearCachedData) {
  if (clearCachedData) {
    // Drop the PQ ledger + block list so the next sync rescans from scratch. The
    // consumer is recreated by initPqConsumerForPrimary() on the following load.
    if (m_pqConsumer) {
      m_blockchainSynchronizer.removeConsumer(m_pqConsumer.get());
      m_pqConsumer.reset();
    }

    m_blockchain.clear();
    m_pqNotifiedTxCount = 0;
  }
}

const ContainerStoragePrefix& WalletGreen::containerHeader() const {
  return *reinterpret_cast<const ContainerStoragePrefix*>(m_containerStorage.prefix());
}

bool WalletGreen::decryptSeed(const EncryptedWalletRecord& cipher, CryptoPQ::SeedMaster& seedMaster,
                              uint64_t& creationTimestamp) const {
  return decryptSeedRecord(cipher, seedMaster, creationTimestamp, m_key, containerHeader());
}

EncryptedWalletRecord WalletGreen::encryptSeed(const CryptoPQ::SeedMaster& seedMaster,
                                               uint64_t creationTimestamp) const {
  return encryptSeedRecord(seedMaster, creationTimestamp, m_key, containerHeader());
}

CryptoPQ::SeedMaster WalletGreen::primarySeedMaster() const {
  const auto& index = m_walletsContainer.get<RandomAccessIndex>();
  if (index.empty()) {
    throw std::system_error(make_error_code(error::WRONG_PARAMETERS), "wallet has no addresses");
  }
  return index.front().seedMaster;
}




void WalletGreen::initContainer(const std::string& path, const std::string& password) {
  if (m_state != WalletState::NOT_INITIALIZED) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to initialize: already initialized. Current state: " << m_state;
    throw std::system_error(make_error_code(CryptoNote::error::ALREADY_INITIALIZED));
  }

  throwIfStopped();

  ContainerStorage newStorage(path, Common::FileMappedVectorOpenMode::CREATE, sizeof(ContainerStoragePrefix));
  ContainerStoragePrefix* prefix = reinterpret_cast<ContainerStoragePrefix*>(newStorage.prefix());
  // A fresh salt per wallet, so this container's key is unrelated to the key any
  // other wallet derives from the same password.
  *prefix = makeContainerHeader();

  if (!deriveContainerKey(password, *prefix, m_key)) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to initialize: password key derivation failed";
    throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR),
                            "Password key derivation failed");
  }

  newStorage.flush();
  m_containerStorage.swap(newStorage);

  m_password = password;
  m_path = path;

  assert(m_blockchain.empty());
  m_blockchain.push_back(m_currency.genesisBlockHash());

  m_blockchainSynchronizer.addObserver(this);

  m_state = WalletState::INITIALIZED;
}

void WalletGreen::save(WalletSaveLevel saveLevel, const std::string& extra) {
  m_logger(INFO, BRIGHT_WHITE) << "Saving container...";

  throwIfNotInitialized();
  throwIfStopped();

  stopBlockchainSynchronizer();

  try {
    saveWalletCache(m_containerStorage, m_key, saveLevel, extra);
  } catch (const std::exception& e) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to save container: " << e.what();
    startBlockchainSynchronizer();
    throw;
  }

  startBlockchainSynchronizer();
  m_logger(INFO, BRIGHT_WHITE) << "Container saved";
}

void WalletGreen::exportWallet(const std::string& path, bool encrypt, WalletSaveLevel saveLevel, const std::string& extra) {
  m_logger(INFO, BRIGHT_WHITE) << "Exporting container...";

  throwIfNotInitialized();
  throwIfStopped();

  stopBlockchainSynchronizer();

  try {
    bool storageCreated = false;
    Tools::ScopeExit failExitHandler([path, &storageCreated] {
      // Don't delete file if it has existed
      if (storageCreated) {
        boost::system::error_code ignore;
        boost::filesystem::remove(path, ignore);
      }
    });

    ContainerStorage newStorage(path, FileMappedVectorOpenMode::CREATE, sizeof(ContainerStoragePrefix));
    storageCreated = true;

    // The export is a container in its own right: its own salt, so its key is
    // unrelated to this wallet's even when the password is the same, and its own
    // header, which every record and the cache blob are authenticated against.
    ContainerStoragePrefix* exportHeader =
        reinterpret_cast<ContainerStoragePrefix*>(newStorage.prefix());
    *exportHeader = makeContainerHeader();

    chacha8_key newStorageKey;
    if (!deriveContainerKey(encrypt ? m_password : std::string(), *exportHeader, newStorageKey)) {
      throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR),
                              "Password key derivation failed");
    }
    Tools::SecretLock scrubExportKey(&newStorageKey, sizeof(newStorageKey));

    copyContainerStorageKeys(m_containerStorage, m_key, newStorage, newStorageKey, *exportHeader);
    saveWalletCache(newStorage, newStorageKey, saveLevel, extra);

    failExitHandler.cancel();

    m_logger(DEBUGGING) << "Container export finished";
  } catch (const std::exception& e) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to export container: " << e.what();
    startBlockchainSynchronizer();
    throw;
  }

  startBlockchainSynchronizer();
  m_logger(INFO, BRIGHT_WHITE) << "Container exported";
}

void WalletGreen::load(const std::string& path, const std::string& password, std::string& extra) {
  m_logger(INFO, BRIGHT_WHITE) << "Loading container...";

  if (m_state != WalletState::NOT_INITIALIZED) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to load: already initialized. Current state: " << m_state;
    throw std::system_error(make_error_code(error::WRONG_STATE));
  }

  throwIfStopped();

  stopBlockchainSynchronizer();

  // Armed once the container is open (below); until then nothing secret exists
  // and the early failures have nothing to clean up.
  std::unique_ptr<Tools::ScopeExit> loadGuard;

  std::ifstream walletFileStream(path, std::ios_base::binary);
  int version = walletFileStream.peek();
  if (version == EOF) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to read wallet version";
    throw std::system_error(make_error_code(error::WRONG_VERSION), "Failed to read wallet version");
  }

  if (version < WalletSerializerV2::MIN_VERSION) {
    // A simplewallet (single-identity) file starts with its varint
    // serialization version (1 or 2), below the first container format
    // version (6) — point the user at the right product instead of the
    // generic legacy-wallet error.
    if (version < 6) {
      walletFileStream.close();
      m_logger(ERROR, BRIGHT_RED) << "The file is a simplewallet wallet, not a container: " << path;
      throw std::system_error(make_error_code(error::SIMPLE_WALLET_FILE));
    }
    convertAndLoadWalletFile(path, std::move(walletFileStream));
  } else {
    walletFileStream.close();

    if (version > WalletSerializerV2::SERIALIZATION_VERSION) {
      m_logger(ERROR, BRIGHT_RED) << "Unsupported wallet version: " << version;
      throw std::system_error(make_error_code(error::WRONG_VERSION), "Unsupported wallet version");
    }

    // A version-9 file has no salt and no authentication tags. Rewrite it in the
    // current format first; the original is kept until the rewritten file has
    // been reopened and its records have authenticated.
    if (version == WALLET_CONTAINER_VERSION_LEGACY) {
      try {
        migrateLegacyContainer(path, password);
      } catch (const std::exception& e) {
        m_logger(ERROR, BRIGHT_RED) << "Failed to upgrade wallet file: " << e.what();
        // Deliberately no startBlockchainSynchronizer() here: no wallet is loaded
        // at this point, so there is nothing for it to synchronize, and starting
        // it would leave a thread running against a NOT_INITIALIZED object.
        throw;
      }
    }

    loadContainerStorage(path, password);

    // From here on the container key and the master seeds are resident. Every
    // remaining step can throw — restoring the cache, building the PQ consumer,
    // seeding the blockchain, starting the synchronizer — and until the very end
    // of this function the wallet is still NOT_INITIALIZED, so nothing else would
    // ever clean it up. One guard covers all of it; it is dismissed only once the
    // state invariants are actually established.
    loadGuard.reset(new Tools::ScopeExit([this] { abortLoad(); }));

    if (loadFaultInjector()) {
      loadFaultInjector()();  // test-only; never set in production
    }

    if (m_containerStorage.suffixSize() > 0) {
      try {
        std::unordered_set<Crypto::PublicKey> addedSpendKeys;
        std::unordered_set<Crypto::PublicKey> deletedSpendKeys;
        loadWalletCache(addedSpendKeys, deletedSpendKeys, extra);

        if (!addedSpendKeys.empty()) {
          m_logger(WARNING, BRIGHT_YELLOW) << "Found addresses not saved in container cache. Resynchronize container";
          clearCaches(false, true);
        }

        if (!deletedSpendKeys.empty()) {
          m_logger(WARNING, BRIGHT_YELLOW) << "Found deleted addresses saved in container cache. Remove its transactions";
          deleteOrphanTransactions(deletedSpendKeys);
        }

        // Upgrade wallet file to current version if needed, or if key sets changed.
        const uint8_t loadedVersion =
          reinterpret_cast<const ContainerStoragePrefix*>(m_containerStorage.prefix())->version;
        bool needUpgradeSave = !addedSpendKeys.empty() || !deletedSpendKeys.empty()
          || loadedVersion < WalletSerializerV2::SERIALIZATION_VERSION;

        if (needUpgradeSave) {
          saveWalletCache(m_containerStorage, m_key, WalletSaveLevel::SAVE_ALL, extra);
        }
      } catch (const std::exception& e) {
        m_logger(ERROR, BRIGHT_RED) << "Failed to load cache: " << e.what() << ", reset wallet data";
        clearCaches(true, true);
      }
    }
  }

  initPqConsumerForPrimary();

  m_blockchainSynchronizer.addObserver(this);

  assert(m_blockchain.empty());
  if (m_walletsContainer.get<RandomAccessIndex>().size() != 0) {
    initBlockchain();

    startBlockchainSynchronizer();
  } else {
    m_blockchain.push_back(m_currency.genesisBlockHash());
    m_logger(DEBUGGING) << "Add genesis block hash to blockchain";
  }

  m_password = password;
  m_path = path;
  m_extra = extra;

  m_state = WalletState::INITIALIZED;
  if (loadGuard) {
    loadGuard->cancel();
  }
  m_logger(INFO, BRIGHT_WHITE) << "Container loaded, wallet count " << m_walletsContainer.size() <<
    ", balance " << m_currency.formatAmount(getActualBalance());
}

void WalletGreen::load(const std::string& path, const std::string& password) {
  std::string extra;
  load(path, password, extra);
}

void WalletGreen::migrateLegacyContainer(const std::string& path, const std::string& password) {
  m_logger(INFO, BRIGHT_WHITE) << "Upgrading wallet file to the authenticated format";

  // 1. Read the old container with the legacy unsalted key. Nothing is written
  //    until the password has been shown to be right, so a wrong password never
  //    touches the file.
  Crypto::chacha8_key legacyKey;
  {
    Crypto::cn_context cnContext;
    if (!Crypto::generate_chacha8_key(cnContext, password, legacyKey)) {
      throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR),
                              "Password key derivation failed");
    }
  }
  Tools::SecretLock scrubLegacyKey(&legacyKey, sizeof(legacyKey));

  struct LegacyRecord {
    CryptoPQ::SeedMaster seed{};
    uint64_t creationTimestamp = 0;
  };
  std::vector<LegacyRecord> records;
  BinaryArray cache;

  {
    ContainerStorageV1 legacy;
    legacy.open(path, FileMappedVectorOpenMode::OPEN, sizeof(ContainerStoragePrefixV1));

    const auto* legacyPrefix =
        reinterpret_cast<const ContainerStoragePrefixV1*>(legacy.prefix());
    if (legacyPrefix->version != WALLET_CONTAINER_VERSION_LEGACY) {
      throw std::system_error(make_error_code(error::WRONG_VERSION), "Unsupported wallet version");
    }

    records.reserve(legacy.size());
    for (size_t i = 0; i < legacy.size(); ++i) {
      LegacyRecord record;
      if (!decryptSeedRecordV1(legacy[i], record.seed, record.creationTimestamp, legacyKey)) {
        throw std::system_error(make_error_code(error::WRONG_PASSWORD), "Wrong password");
      }
      records.push_back(record);
    }

    if (legacy.suffixSize() > 0) {
      Common::MemoryInputStream suffixStream(legacy.suffix(), legacy.suffixSize());
      BinaryInputStreamSerializer suffixSerializer(suffixStream);
      Crypto::chacha8_iv suffixIv;
      BinaryArray encryptedCache;
      suffixSerializer(suffixIv, "suffixIv");
      suffixSerializer(encryptedCache, "encryptedContainer");

      cache.resize(encryptedCache.size());
      if (!cache.empty()) {
        chacha8(encryptedCache.data(), encryptedCache.size(), legacyKey, suffixIv,
                reinterpret_cast<char*>(cache.data()));
      }
    }
    legacy.close();
  }

  Tools::ScopeExit scrubRecords([&records, &cache] {
    for (auto& record : records) {
      sodium_memzero(record.seed.data(), record.seed.size());
    }
    if (!cache.empty()) {
      sodium_memzero(cache.data(), cache.size());
    }
  });

  // 2. Write the upgraded container beside the original, never over it.
  const std::string upgradedPath = path + ".upgraded";
  boost::system::error_code ignore;
  boost::filesystem::remove(upgradedPath, ignore);
  // How many pre-upgrade copies we will keep alongside a wallet before refusing
  // to make another. Generous: each is small, and the cost of one too many is a
  // message, while the cost of one too few is a destroyed seed.
  constexpr unsigned kMaxWalletBackupCopies = 64;

  const ContainerStoragePrefix header = makeContainerHeader();
  Crypto::chacha8_key newKey;
  if (!deriveContainerKey(password, header, newKey)) {
    throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR),
                            "Password key derivation failed");
  }
  Tools::SecretLock scrubNewKey(&newKey, sizeof(newKey));

  Tools::ScopeExit removeUpgraded([&upgradedPath] {
    boost::system::error_code ec;
    boost::filesystem::remove(upgradedPath, ec);
  });

  {
    ContainerStorage upgraded(upgradedPath, FileMappedVectorOpenMode::CREATE,
                              sizeof(ContainerStoragePrefix));
    *reinterpret_cast<ContainerStoragePrefix*>(upgraded.prefix()) = header;

    upgraded.reserve(records.size());
    for (const auto& record : records) {
      upgraded.push_back(
          encryptSeedRecord(record.seed, record.creationTimestamp, newKey, header));
    }
    if (!cache.empty()) {
      encryptAndSaveContainerData(upgraded, newKey, cache.data(), cache.size());
    }
    upgraded.flush();
    upgraded.close();
  }

  // 3. Reopen and authenticate before the original is allowed to go away. If the
  //    upgraded file does not read back correctly the wallet is untouched.
  {
    ContainerStorage verify;
    verify.open(upgradedPath, FileMappedVectorOpenMode::OPEN, sizeof(ContainerStoragePrefix));

    const ContainerStoragePrefix& verifyHeader =
        *reinterpret_cast<const ContainerStoragePrefix*>(verify.prefix());
    if (verifyHeader.version != WALLET_CONTAINER_VERSION || verify.size() != records.size()) {
      throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR),
                              "Upgraded wallet file did not read back correctly");
    }

    for (size_t i = 0; i < verify.size(); ++i) {
      CryptoPQ::SeedMaster seed{};
      uint64_t creationTimestamp = 0;
      if (!decryptSeedRecord(verify[i], seed, creationTimestamp, newKey, verifyHeader)) {
        throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR),
                                "Upgraded wallet file failed authentication");
      }
      const bool matches = seed == records[i].seed &&
                           creationTimestamp == records[i].creationTimestamp;
      sodium_memzero(seed.data(), seed.size());
      if (!matches) {
        throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR),
                                "Upgraded wallet file does not match the original");
      }
    }

    if (!cache.empty()) {
      BinaryArray roundTripped;
      loadAndDecryptContainerData(verify, newKey, roundTripped);
      const bool matches = roundTripped == cache;
      if (!roundTripped.empty()) {
        sodium_memzero(roundTripped.data(), roundTripped.size());
      }
      if (!matches) {
        throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR),
                                "Upgraded wallet cache does not match the original");
      }
    }
    verify.close();
  }

  // 4. Only now replace the original, keeping it as a backup.
  //
  // Never over an existing backup. The v9 format authenticates nothing beyond a
  // four-byte magic, so a single flipped ciphertext bit yields a different seed
  // that still migrates successfully and still "verifies" in step 3 -- every
  // check above compares the upgraded copy against what was read, not against
  // what was originally written. The older .v9 may therefore be the only intact
  // copy of the real seed, and deleting it to make room is the one action that
  // turns a recoverable corruption into an unrecoverable one.
  //
  // So: take the first free name, and if every name is taken, refuse and let the
  // operator decide. An existing backup is evidence of an earlier migration --
  // something worth a person looking at, not something to tidy away.
  std::string backupPath = path + ".v9";
  if (boost::filesystem::exists(backupPath)) {
    backupPath.clear();
    for (unsigned n = 1; n <= kMaxWalletBackupCopies; ++n) {
      const std::string candidate = path + ".v9." + std::to_string(n);
      if (!boost::filesystem::exists(candidate)) {
        backupPath = candidate;
        break;
      }
    }
    if (backupPath.empty()) {
      throw std::system_error(
          make_error_code(error::INTERNAL_WALLET_ERROR),
          "Refusing to upgrade: " + path + ".v9 and its numbered copies all exist. "
          "Move them somewhere safe first -- they may hold the only intact copy of "
          "this wallet's seed, and none of them will be overwritten.");
    }
    m_logger(WARNING, BRIGHT_YELLOW)
        << "A previous wallet backup already exists; keeping it and writing this one to "
        << backupPath;
  }
  boost::filesystem::rename(path, backupPath);

  boost::system::error_code renameError;
  boost::filesystem::rename(upgradedPath, path, renameError);
  if (renameError) {
    boost::filesystem::rename(backupPath, path, ignore);
    throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR),
                            "Failed to replace the wallet file with its upgraded copy");
  }

  removeUpgraded.cancel();
  m_logger(INFO, BRIGHT_WHITE) << "Wallet file upgraded; the previous file is kept at "
                               << backupPath;
}

bool WalletGreen::hasResidentSecrets() const {
  const auto* keyBytes = reinterpret_cast<const uint8_t*>(&m_key);
  if (std::any_of(keyBytes, keyBytes + sizeof(m_key), [](uint8_t b) { return b != 0; })) {
    return true;
  }
  if (!m_password.empty()) {
    return true;
  }
  for (const auto& record : m_walletsContainer.get<RandomAccessIndex>()) {
    if (std::any_of(record.seedMaster.begin(), record.seedMaster.end(),
                    [](uint8_t b) { return b != 0; })) {
      return true;
    }
  }
  return false;
}

std::function<void()>& WalletGreen::loadFaultInjector() {
  static std::function<void()> injector;
  return injector;
}

void WalletGreen::abortLoad() {
  // Order mirrors doShutdown(): stop anything running, detach from the
  // synchronizer, close the file, and only then scrub. Each step is written to
  // be a no-op if that stage was never reached, because this runs for failures
  // anywhere between opening the container and the final state assignment.
  try {
    stopBlockchainSynchronizer();
  } catch (const std::exception& e) {
    m_logger(DEBUGGING) << "Ignoring synchronizer stop failure during load cleanup: " << e.what();
  }

  try {
    if (m_pqConsumer) {
      m_blockchainSynchronizer.removeConsumer(m_pqConsumer.get());
    }
    m_blockchainSynchronizer.removeObserver(this);
  } catch (const std::exception& e) {
    m_logger(DEBUGGING) << "Ignoring synchronizer detach failure during load cleanup: " << e.what();
  }
  m_pqConsumer.reset();

  try {
    m_containerStorage.close();
  } catch (const std::exception& e) {
    m_logger(DEBUGGING) << "Ignoring container close failure during load cleanup: " << e.what();
  }

  // Secrets last, so nothing above can fault and leave them behind.
  wipeSecrets();
  m_walletsContainer.clear();
  m_addressGenerationMode = AddressGenerationMode::INDEPENDENT_SPEND_KEYS;
  m_deterministicSeed = NULL_SECRET_KEY;
  m_nextDeterministicIndex = 0;
  m_pqTrackingKeys.reset();
  m_pqState.clear();
  m_sentPayments.clear();
  m_blockchain.clear();
  m_pqNotifiedTxCount = 0;
  m_extra.clear();
  m_path.clear();

  std::queue<WalletEvent> noEvents;
  std::swap(m_events, noEvents);

  m_state = WalletState::NOT_INITIALIZED;
}

void WalletGreen::wipeSecrets() {
  sodium_memzero(&m_key, sizeof(m_key));
  if (!m_password.empty()) {
    sodium_memzero(&m_password[0], m_password.size());
  }
  m_password.clear();

  sodium_memzero(&m_deterministicSeed, sizeof(m_deterministicSeed));

  // The address records hold master seeds. multi_index gives out const
  // references, so scrub through modify() rather than dropping the container and
  // trusting the allocator.
  auto& index = m_walletsContainer.get<RandomAccessIndex>();
  for (auto it = index.begin(); it != index.end(); ++it) {
    index.modify(it, [](WalletRecord& record) {
      sodium_memzero(record.seedMaster.data(), record.seedMaster.size());
    });
  }
}

void WalletGreen::loadContainerStorage(const std::string& path, const std::string& password) {
  try {
    m_containerStorage.open(path, FileMappedVectorOpenMode::OPEN, sizeof(ContainerStoragePrefix));

    ContainerStoragePrefix* prefix = reinterpret_cast<ContainerStoragePrefix*>(m_containerStorage.prefix());
    if (prefix->version != WALLET_CONTAINER_VERSION) {
      throw std::system_error(make_error_code(error::WRONG_VERSION), "Unsupported wallet version");
    }
    if (prefix->kdf != WALLET_KDF_YESPOWER_SALTED) {
      throw std::system_error(make_error_code(error::WRONG_VERSION), "Unsupported wallet key derivation");
    }

    // The key comes from THIS file's salt, so the same password opens different
    // wallets with different keys. Deriving it here also means a header edited
    // on disk changes the key and fails every record's tag.
    if (!deriveContainerKey(password, *prefix, m_key)) {
      throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR),
                              "Password key derivation failed");
    }

    // The password is verified inside loadSpendKeys: a wrong one fails record 0's
    // authentication tag.
    loadSpendKeys();

    m_logger(DEBUGGING) << "Container keys were successfully loaded";
  } catch (const std::exception& e) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to load container keys: " << e.what();

    // A wrong password still derived a key, and a partially loaded container
    // still holds master seeds. Neither may outlive the failed open.
    wipeSecrets();
    m_walletsContainer.clear();
    m_containerStorage.close();

    throw;
  }
}

void WalletGreen::loadWalletCache(std::unordered_set<Crypto::PublicKey>& addedKeys, std::unordered_set<Crypto::PublicKey>& deletedKeys, std::string& extra) {
  assert(m_containerStorage.isOpened());

  BinaryArray contanerData;
  loadAndDecryptContainerData(m_containerStorage, m_key, contanerData);

  WalletSerializerV2 s(
    m_addressGenerationMode,
    m_deterministicSeed,
    m_nextDeterministicIndex,
    m_walletsContainer,
    extra,
    m_transactionSoftLockTime,
    m_pqState
  );

  Common::MemoryInputStream containerStream(contanerData.data(), contanerData.size());
  s.load(containerStream, reinterpret_cast<const ContainerStoragePrefix*>(m_containerStorage.prefix())->version);
  addedKeys = std::move(s.addedKeys());
  deletedKeys = std::move(s.deletedKeys());

  // The PQ consumer was (re)created during key/balance load; restore its sync
  // cursor + owned outputs from the persisted blob so it resumes instead of
  // rescanning from genesis. No-op when there is no PQ state or no consumer.
  restorePqStateBlob();

  m_logger(DEBUGGING) << "Container cache loaded";
}

void WalletGreen::saveWalletCache(ContainerStorage& storage, const Crypto::chacha8_key& key, WalletSaveLevel saveLevel,
                                  const std::string& extra, bool includeSentPayments) {
  m_logger(DEBUGGING) << "Saving cache...";

  // Capture the current PQ consumer cursor + owned outputs so they persist.
  buildPqStateBlob(includeSentPayments);

  std::string containerData;
  Common::StringOutputStream containerStream(containerData);

  WalletSerializerV2 s(
    m_addressGenerationMode,
    m_deterministicSeed,
    m_nextDeterministicIndex,
    m_walletsContainer,
    const_cast<std::string&>(extra),
    m_transactionSoftLockTime,
    m_pqState
  );

  s.save(containerStream, saveLevel);

  // The header is authenticated, so it must not be edited behind the body's
  // back: an older container is converted by migrateLegacyContainer() during
  // load, and by the time anything is saved the header already says v10.
  const ContainerStoragePrefix* pfx =
      reinterpret_cast<const ContainerStoragePrefix*>(storage.prefix());
  if (pfx->version != WALLET_CONTAINER_VERSION) {
    throw std::system_error(make_error_code(error::WRONG_VERSION),
                            "Refusing to save into a container that was not upgraded");
  }

  encryptAndSaveContainerData(storage, key, containerData.data(), containerData.size());
  storage.flush();

  m_extra = extra;

  m_logger(DEBUGGING) << "Container saving finished";
}

void WalletGreen::copyContainerStorageKeys(ContainerStorage& src, const chacha8_key& srcKey,
                                           ContainerStorage& dst, const chacha8_key& dstKey,
                                           const ContainerStoragePrefix& dstHeader) {
  dst.reserve(src.size());

  dst.setAutoFlush(false);
  Tools::ScopeExit exitHandler([&dst] {
    dst.setAutoFlush(true);
    dst.flush();
  });

  const ContainerStoragePrefix& srcHeader =
      *reinterpret_cast<const ContainerStoragePrefix*>(src.prefix());

  for (auto& encryptedSeed : src) {
    CryptoPQ::SeedMaster seed{};
    uint64_t creationTimestamp = 0;
    if (!decryptSeedRecord(encryptedSeed, seed, creationTimestamp, srcKey, srcHeader)) {
      throw std::system_error(make_error_code(error::WRONG_PASSWORD), "Wrong password");
    }
    Tools::SecretLock scrubSeed(seed.data(), seed.size());

    // Re-encrypted under the DESTINATION header, so a record cannot be lifted
    // from one container into another.
    dst.push_back(encryptSeedRecord(seed, creationTimestamp, dstKey, dstHeader));
  }
}

void WalletGreen::encryptAndSaveContainerData(ContainerStorage& storage,
                                              const Crypto::chacha8_key& key,
                                              const void* containerData, size_t containerDataSize) {
  const ContainerStoragePrefix& header =
      *reinterpret_cast<const ContainerStoragePrefix*>(storage.prefix());

  // nonce || ciphertext || tag, with the header as associated data. The nonce is
  // drawn fresh on every save; the cache is rewritten under an unchanged key
  // constantly, and a repeat would leak plaintext.
  const std::vector<uint8_t> sealed =
      encryptContainerBlob(containerData, containerDataSize, key, header);

  storage.resizeSuffix(sealed.size());
  std::copy(sealed.begin(), sealed.end(), storage.suffix());
}

void WalletGreen::loadAndDecryptContainerData(ContainerStorage& storage,
                                              const Crypto::chacha8_key& key,
                                              BinaryArray& containerData) {
  const ContainerStoragePrefix& header =
      *reinterpret_cast<const ContainerStoragePrefix*>(storage.prefix());

  std::vector<uint8_t> plain;
  if (!decryptContainerBlob(storage.suffix(), storage.suffixSize(), key, header, plain)) {
    throw std::system_error(make_error_code(error::WRONG_PASSWORD),
                            "Wallet cache failed authentication");
  }
  containerData.assign(plain.begin(), plain.end());
}

void WalletGreen::deleteOrphanTransactions(const std::unordered_set<Crypto::PublicKey>& /*deletedKeys*/) {
  // No classical per-address transaction/transfer state exists on a PQ chain, so
  // there are no orphaned transactions to prune when a key is removed.
}

void WalletGreen::loadSpendKeys() {
  bool isTrackingMode = false;
  for (size_t i = 0; i < m_containerStorage.size(); ++i) {
    WalletRecord wallet;
    uint64_t creationTimestamp = 0;
    CryptoPQ::SeedMaster seed{};
    if (!decryptSeed(m_containerStorage[i], seed, creationTimestamp)) {
      throw std::system_error(make_error_code(error::WRONG_PASSWORD), "Wrong password");
    }
    wallet.seedMaster = seed;
    wallet.tracking = (seed == CryptoPQ::SeedMaster{});  // all-zero seed = audit-only
    wallet.creationTimestamp = static_cast<time_t>(creationTimestamp);

    if (i == 0) {
      isTrackingMode = wallet.tracking;
    } else if (wallet.tracking != isTrackingMode) {
      throw std::system_error(make_error_code(error::BAD_ADDRESS), "All addresses must be whether tracking or not");
    }

    wallet.actualBalance = 0;
    wallet.pendingBalance = 0;

    m_walletsContainer.emplace_back(std::move(wallet));
  }
}

void WalletGreen::convertAndLoadWalletFile(const std::string& path, std::ifstream&& walletFileStream) {
  // Pre-v6 (classical Karbo) wallet files have no place on a post-quantum-from-genesis
  // chain: they hold ECC keys and a classical TransfersSyncronizer cache that the PQ
  // engine cannot use. The old WalletSerializerV1 import path is therefore retired.
  walletFileStream.close();
  m_logger(ERROR, BRIGHT_RED) << "Unsupported legacy wallet file: " << path;
  throw std::system_error(make_error_code(error::WRONG_VERSION),
    "Legacy (pre-v6) wallet files are not supported by the post-quantum wallet");
}

void WalletGreen::changePassword(const std::string& oldPassword, const std::string& newPassword) {
  throwIfNotInitialized();
  throwIfStopped();

  if (m_password.compare(oldPassword)) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to change password: the old password is wrong";
    throw std::system_error(make_error_code(error::WRONG_PASSWORD));
  }

  if (oldPassword == newPassword) {
    return;
  }

  // A new password gets a new salt, so the rewritten container shares no derived
  // material with the old one.
  const ContainerStoragePrefix newHeader = makeContainerHeader();

  Crypto::chacha8_key newKey;
  // Derive before touching the container: a KDF failure must leave the existing
  // wallet file untouched rather than half-rewritten under an unusable key.
  if (!deriveContainerKey(newPassword, newHeader, newKey)) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to change password: password key derivation failed";
    throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR),
                            "Password key derivation failed");
  }
  Tools::SecretLock scrubNewKey(&newKey, sizeof(newKey));

  m_containerStorage.atomicUpdate([this, &newKey, &newHeader](ContainerStorage& newStorage) {
    // atomicUpdate copies the old prefix in first; overwrite it with the new
    // header before anything is authenticated against it.
    *reinterpret_cast<ContainerStoragePrefix*>(newStorage.prefix()) = newHeader;

    copyContainerStorageKeys(m_containerStorage, m_key, newStorage, newKey, newHeader);

    if (m_containerStorage.suffixSize() > 0) {
      BinaryArray containerData;
      loadAndDecryptContainerData(m_containerStorage, m_key, containerData);
      encryptAndSaveContainerData(newStorage, newKey, containerData.data(), containerData.size());
      sodium_memzero(containerData.data(), containerData.size());
    }
  });

  sodium_memzero(&m_key, sizeof(m_key));
  m_key = newKey;
  sodium_memzero(&m_password[0], m_password.size());
  m_password = newPassword;

  m_logger(INFO, BRIGHT_WHITE) << "Container password changed";
}

bool WalletGreen::pqRegistrationCoords(uint32_t& height, uint32_t& txIndex) const {
  if (m_pqRegResolved) {
    height = m_pqRegHeight;
    txIndex = m_pqRegTxIndex;
    return true;
  }
  std::string viewHex, spendHex;
  if (!getPqRegistrationKeysHex(viewHex, spendHex)) {
    return false;  // tracking wallet
  }
  // These coordinates are not internal bookkeeping: every caller turns them into
  // an H-I-A-T-C deposit number for someone else to pay. A daemon that answers
  // with coordinates of its own choosing therefore chooses who gets paid, so the
  // same trust boundary applies here as on the payer side. Failure is not fatal
  // anywhere -- callers fall back to the full address, which needs no daemon.
  uint32_t h = 0, i = 0;
  const PqAccountPublication status = lookupOwnPqAccount(m_node, viewHex, spendHex, h, i);
  if (status != PqAccountPublication::Ok) {
    m_logger(DEBUGGING) << "Account-number coordinates unavailable: "
                        << pqAccountPublicationMessage(status);
    return false;
  }
  m_pqRegResolved = true;
  m_pqRegHeight = h;
  m_pqRegTxIndex = i;
  height = h;
  txIndex = i;
  return true;
}

size_t WalletGreen::getAddressCount() const {
  throwIfNotInitialized();
  throwIfStopped();

  // PQ-native address space: the primary address plus every issued deposit. A
  // container with no PQ identity yet (no consumer) exposes no addresses.
  if (!m_pqConsumer) {
    return 0;
  }
  return static_cast<size_t>(1) + getPqDepositCount();
}

AccountPublicAddress WalletGreen::getAccountPublicAddress(size_t index) const {
  throwIfNotInitialized();
  throwIfStopped();

  if (index >= m_walletsContainer.get<RandomAccessIndex>().size()) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to get address: invalid address index " << index;
    throw std::system_error(make_error_code(std::errc::invalid_argument));
  }

  // PQ wallets have no classical account address; callers use getAddress()/getPqAddress().
  (void)m_walletsContainer.get<RandomAccessIndex>()[index];
  return AccountPublicAddress{};
}

std::string WalletGreen::getAddress(size_t index) const {
  // PQ-native: index 0 is the wallet's own PQ address; index i>0 is the (i-1)-th
  // ISSUED deposit, whose deposit index is offset by the scheme's first issuable
  // one (1 under SingleKeyIndex, where T=0 is the primary address).
  if (index == 0) {
    return getPqAddress();
  }
  uint32_t ordinal = static_cast<uint32_t>(index - 1);
  if (ordinal >= getPqDepositCount()) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to get address: invalid address index " << index;
    throw std::system_error(make_error_code(std::errc::invalid_argument));
  }
  const uint32_t depositIndex = getPqDepositIndexAt(ordinal);
  uint32_t regH = 0, regI = 0;
  if (m_pqDepositScheme == PqDepositScheme::SingleKeyIndex && !pqRegistrationCoords(regH, regI)) {
    // H-I-A-T-C needs the account's on-chain coords; surface that it isn't ready.
    throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR),
                            "single-key-index deposit address requires a confirmed registration");
  }
  return pqDepositAddress(depositIndex, regH, regI);
}

KeyPair WalletGreen::getAddressSpendKey(size_t index) const {
  throwIfNotInitialized();
  throwIfStopped();

  if (index >= m_walletsContainer.get<RandomAccessIndex>().size()) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to get address spend key: invalid address index " << index;
    throw std::system_error(make_error_code(std::errc::invalid_argument));
  }

  const WalletRecord& wallet = m_walletsContainer.get<RandomAccessIndex>()[index];
  // The exportable secret is the PQ master seed; the "public key" is a non-secret
  // identifier (a hash of the seed), not a classical key.
  KeyPair kp{};
  std::memcpy(kp.secretKey.data, wallet.seedMaster.data(), sizeof(kp.secretKey.data));
  Crypto::cn_fast_hash(wallet.seedMaster.data(), wallet.seedMaster.size(),
                       reinterpret_cast<Crypto::Hash&>(kp.publicKey));
  return kp;
}

KeyPair WalletGreen::getAddressSpendKey(const std::string& address) const {
  throwIfNotInitialized();
  throwIfStopped();

  // PQ addresses are not classical CryptoNote addresses. The wallet's PQ identity
  // and every deposit subaddress derive from the single classical spend key at
  // index 0, so map any of our own PQ addresses back to it.
  uint32_t bucket = 0;
  if (pqResolveAddressBucket(address, bucket)) {
    return getAddressSpendKey(0);
  }

  m_logger(ERROR, BRIGHT_RED) << "Failed to get address spend key: address not found " << address;
  throw std::system_error(make_error_code(error::OBJECT_NOT_FOUND));
}

KeyPair WalletGreen::getViewKey() const {
  throwIfNotInitialized();
  throwIfStopped();

  // PQ wallets have no classical view key; the audit credential is the PQ tracking
  // key (getPqTrackingKeys / encodePqTrackingKey).
  return KeyPair{};
}

AddressGenerationMode WalletGreen::getAddressGenerationMode() const {
  throwIfNotInitialized();
  throwIfStopped();

  return m_addressGenerationMode;
}

Crypto::SecretKey WalletGreen::getDeterministicSeed() const {
  throwIfNotInitialized();
  throwIfStopped();

  // The wallet's PQ master seed (record 0) IS the deterministic backup seed; the
  // same 32 bytes recover the entire PQ identity (and back the mnemonic).
  CryptoPQ::SeedMaster seed = primarySeedMaster();
  Crypto::SecretKey out;
  std::memcpy(out.data, seed.data(), sizeof(out.data));
  return out;
}

void WalletGreen::setAddressGenerationMode(AddressGenerationMode mode, const Crypto::SecretKey& deterministicSeed) {
  throwIfNotInitialized();
  throwIfStopped();

  if (!m_walletsContainer.get<RandomAccessIndex>().empty()) {
    m_logger(ERROR, BRIGHT_RED) << "Address generation mode can only be set before addresses are added";
    throw std::system_error(make_error_code(error::WRONG_PARAMETERS));
  }

  if (mode == AddressGenerationMode::HD_DETERMINISTIC) {
    if (deterministicSeed == NULL_SECRET_KEY) {
      m_logger(ERROR, BRIGHT_RED) << "HD deterministic mode requires a non-null seed";
      throw std::system_error(make_error_code(error::WRONG_PARAMETERS));
    }

    // The 32 seed bytes become the PQ master seed for the primary address (record 0).
    m_addressGenerationMode = AddressGenerationMode::HD_DETERMINISTIC;
    m_deterministicSeed = deterministicSeed;
    m_nextDeterministicIndex = 0;
    return;
  }

  if (mode == AddressGenerationMode::INDEPENDENT_SPEND_KEYS) {
    m_addressGenerationMode = AddressGenerationMode::INDEPENDENT_SPEND_KEYS;
    m_deterministicSeed = NULL_SECRET_KEY;
    m_nextDeterministicIndex = 0;
    return;
  }

  m_logger(ERROR, BRIGHT_RED) << "Unknown address generation mode";
  throw std::system_error(make_error_code(error::WRONG_PARAMETERS));
}

CryptoPQ::SeedMaster WalletGreen::createHdAddressData(uint64_t creationTimestamp) {
  (void)creationTimestamp;
  // The PQ wallet is single-identity: the "HD" master seed (set via
  // setAddressGenerationMode) is the primary seed; additional addresses are derived
  // deposits, not independent HD keys. Bootstrap from the deterministic seed bytes
  // if present, otherwise mint a fresh CSPRNG seed.
  if (m_deterministicSeed != NULL_SECRET_KEY) {
    CryptoPQ::SeedMaster seed{};
    std::memcpy(seed.data(), m_deterministicSeed.data, seed.size());
    return seed;
  }
  return generatePqSeedMaster();
}

std::string WalletGreen::createAddress() {
  // The first address bootstraps the wallet's primary spend secret (the seed the
  // PQ identity derives from); once that exists (the PQ consumer is live) every
  // further "create address" mints a PQ deposit (a fresh ML-DSA spend key under
  // AggregatedMultikey, or the next subaddress index T under SingleKeyIndex).
  if (m_pqConsumer) {
    uint32_t depositIndex = reservePqDepositIndex();
    return getAddress(static_cast<size_t>(depositIndex) + 1);
  }

  uint64_t creationTimestamp = static_cast<uint64_t>(time(nullptr));
  return doCreateAddress(createHdAddressData(creationTimestamp), false, creationTimestamp);
}

std::string WalletGreen::createAddress(uint32_t scanHeight) {
  // See createAddress(): bootstrap the primary, or mint a deposit once it exists.
  if (m_pqConsumer) {
    uint32_t depositIndex = reservePqDepositIndex();
    return getAddress(static_cast<size_t>(depositIndex) + 1);
  }
  const uint64_t creationTimestamp = scanHeightToTimestamp(scanHeight);
  return doCreateAddress(createHdAddressData(creationTimestamp), false, creationTimestamp);
}

namespace {
// Treat 32 imported secret bytes as a PQ master seed (used by the from-key /
// from-mnemonic restore paths).
CryptoPQ::SeedMaster seedFromSecret(const Crypto::SecretKey& secret) {
  CryptoPQ::SeedMaster seed{};
  std::memcpy(seed.data(), secret.data, seed.size());
  return seed;
}
[[noreturn]] void throwClassicalImportUnsupported() {
  throw std::system_error(make_error_code(std::errc::function_not_supported),
    "Importing a classical public spend key is not supported on the post-quantum wallet");
}
}  // namespace

std::string WalletGreen::createAddress(const Crypto::SecretKey& spendSecretKey, bool reset) {
  uint64_t creationTimestamp = reset ? 0 : static_cast<uint64_t>(time(nullptr));
  return doCreateAddress(seedFromSecret(spendSecretKey), false, creationTimestamp);
}

std::string WalletGreen::createAddress(const Crypto::SecretKey& spendSecretKey, const uint64_t& creationTimestamp) {
  return doCreateAddress(seedFromSecret(spendSecretKey), false, creationTimestamp);
}

std::string WalletGreen::createAddress(const Crypto::PublicKey&, bool) {
  throwClassicalImportUnsupported();
}

std::string WalletGreen::createAddress(const Crypto::PublicKey&, const uint64_t&) {
  throwClassicalImportUnsupported();
}

std::string WalletGreen::createAddress(const Crypto::SecretKey& spendSecretKey, const uint32_t scanHeight) {
  return doCreateAddress(seedFromSecret(spendSecretKey), false, scanHeightToTimestamp(scanHeight));
}

std::string WalletGreen::createAddress(const Crypto::PublicKey&, const uint32_t) {
  throwClassicalImportUnsupported();
}

std::string WalletGreen::doCreateAddress(const CryptoPQ::SeedMaster& seedMaster, bool tracking, uint64_t creationTimestamp, uint32_t hdIndex) {
  assert(creationTimestamp <= std::numeric_limits<uint64_t>::max() - m_currency.blockFutureTimeLimit());

  std::vector<NewAddressData> addressDataList;
  addressDataList.push_back(NewAddressData{ seedMaster, tracking, creationTimestamp, hdIndex });
  std::vector<std::string> addresses = doCreateAddressList(addressDataList);
  assert(addresses.size() == 1);

  return addresses.front();
}

std::vector<std::string> WalletGreen::doCreateAddressList(const std::vector<NewAddressData>& addressDataList) {
  throwIfNotInitialized();
  throwIfStopped();

  stopBlockchainSynchronizer();

  std::vector<std::string> addresses;
  try {
    uint64_t minCreationTimestamp = std::numeric_limits<uint64_t>::max();

    {
      if (addressDataList.size() > 1) {
        m_containerStorage.setAutoFlush(false);
      }

      Tools::ScopeExit exitHandler([this] {
        if (!m_containerStorage.getAutoFlush()) {
          m_containerStorage.setAutoFlush(true);
          m_containerStorage.flush();
        }
      });

      for (auto& addressData : addressDataList) {
        assert(addressData.creationTimestamp <= std::numeric_limits<uint64_t>::max() - m_currency.blockFutureTimeLimit());
        std::string address = addWallet(addressData.seedMaster, addressData.tracking, addressData.creationTimestamp, addressData.hdIndex);
        m_logger(INFO, BRIGHT_WHITE) << "New wallet added " << address << ", creation timestamp " << addressData.creationTimestamp;
        addresses.push_back(std::move(address));

        minCreationTimestamp = std::min(minCreationTimestamp, addressData.creationTimestamp);
      }
    }

    m_containerStorage.setAutoFlush(true);
    auto currentTime = static_cast<uint64_t>(time(nullptr));
    if (minCreationTimestamp + m_currency.blockFutureTimeLimit() < currentTime) {
      m_logger(DEBUGGING) << "Reset is required";
      // The reset deliberately drops the SCANNED state (that is the whole point: the
      // new address predates the current sync point, so history must be rescanned),
      // and SAVE_KEYS_AND_TRANSACTIONS therefore omits the PQ state blob. But that
      // blob also carries IDENTITY, not just cache: the tracking credential is the
      // only thing that can rebuild a view-only container's scanning consumer, and
      // the deposit scheme/cursor decide how deposits are attributed. Losing those
      // here left the reloaded container with a key record and no consumer, so the
      // restart failed with "no consumers". Carry them across by hand — shutdown()
      // clears them, and load() must see the credential BEFORE it recreates the
      // consumer.
      std::unique_ptr<PqTrackingKeys> trackingKeys;
      if (m_pqTrackingKeys) {
        trackingKeys.reset(new PqTrackingKeys(*m_pqTrackingKeys));
      }
      const PqDepositScheme depositScheme = m_pqDepositScheme;
      const bool depositSchemeChosen = m_pqDepositSchemeChosen;
      const uint32_t nextDepositIndex = m_pqNextDepositIndex;

      // shutdown() scrubs m_password, so take the reopen credentials first.
      const std::string reopenPath = m_path;
      const std::string reopenPassword = m_password;

      save(WalletSaveLevel::SAVE_KEYS_AND_TRANSACTIONS, m_extra);
      shutdown();
      m_pqTrackingKeys = std::move(trackingKeys);
      load(reopenPath, reopenPassword);

      // Only reinstate what the reloaded blob did not already carry, so a container
      // that DID persist its deposit metadata keeps the on-disk truth.
      if (!m_pqDepositSchemeChosen && depositSchemeChosen) {
        m_pqDepositScheme = depositScheme;
        m_pqDepositSchemeChosen = true;
        m_pqNextDepositIndex = nextDepositIndex;
        normalizePqDepositCursor();
        syncPqDepositConfigToState();
      }
    }
  } catch (const std::exception& e) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to add wallets: " << e.what();
    startBlockchainSynchronizer();
    throw;
  }

  startBlockchainSynchronizer();

  return addresses;
}

std::string WalletGreen::addWallet(const CryptoPQ::SeedMaster& seedMaster, bool tracking, uint64_t creationTimestamp, uint32_t hdIndex) {
  auto& index = m_walletsContainer.get<RandomAccessIndex>();

  // Persist the encrypted seed record, then register the in-memory record.
  m_containerStorage.push_back(encryptSeed(seedMaster, creationTimestamp));

  try {
    WalletRecord wallet;
    wallet.seedMaster = seedMaster;
    wallet.tracking = tracking;
    wallet.creationTimestamp = static_cast<time_t>(creationTimestamp);
    wallet.hdIndex = hdIndex;

    index.push_back(std::move(wallet));
    m_logger(DEBUGGING) << "Wallet count " << m_walletsContainer.size();

    if (index.size() == 1) {
      // The PQ identity derives from the primary record's master seed. Create the
      // consumer first so the block list (m_blockchain) can be seeded from it.
      SynchronizationStart syncStart;
      syncStart.height = 0;
      syncStart.timestamp = std::max(creationTimestamp, ACCOUNT_CREATE_TIME_ACCURACY) - ACCOUNT_CREATE_TIME_ACCURACY;
      initPqConsumer(seedMaster, syncStart);
      initBlockchain();
    }

    std::string address = getPqAddress();
    m_logger(DEBUGGING) << "Wallet added " << address << ", creation timestamp " << creationTimestamp;
    return address;
  } catch (const std::exception& e) {
    m_logger(ERROR) << "Failed to add wallet: " << e.what();

    try {
      m_containerStorage.pop_back();
    } catch (...) {
      m_logger(ERROR) << "Failed to rollback adding wallet to storage";
    }

    throw;
  }
}

uint64_t WalletGreen::getBlockTimestamp(const uint32_t blockHeight) {
  uint64_t timestamp = 0;

  auto getBlockTimestampCompleted = std::promise<std::error_code>();
  auto getBlockTimestampWaitFuture = getBlockTimestampCompleted.get_future();

  m_node.getBlockTimestamp(blockHeight, std::ref(timestamp),
    [&getBlockTimestampCompleted](std::error_code ec) {
    auto detachedPromise = std::move(getBlockTimestampCompleted);
    detachedPromise.set_value(ec);
  });

  std::error_code ec = getBlockTimestampWaitFuture.get();

  return timestamp;
}

uint64_t WalletGreen::scanHeightToTimestamp(const uint32_t scanHeight) {
  if (scanHeight == 0) {
    return 0;
  }

  /* Get the block timestamp from the node if the node has it */
  uint64_t timestamp = getBlockTimestamp(scanHeight);

  if (timestamp != 0) {
    return timestamp;
  }

  /* Get the amount of seconds since the blockchain launched */
  uint64_t secondsSinceLaunch = scanHeight * CryptoNote::parameters::DIFFICULTY_TARGET;

  /* Add a bit of a buffer in case of difficulty weirdness, blocks coming
     out too fast */
  secondsSinceLaunch = static_cast<uint64_t>(secondsSinceLaunch * 0.95);

  /* Get the genesis block timestamp and add the time since launch */
  timestamp = UINT64_C(1464595534) + secondsSinceLaunch;

  /* Timestamp in the future */
  if (timestamp >= static_cast<uint64_t>(std::time(nullptr))) {
    return getCurrentTimestampAdjusted();
  }

  return timestamp;
}

uint64_t WalletGreen::getCurrentTimestampAdjusted() {
  /* Get the current time as a unix timestamp */
  std::time_t time = std::time(nullptr);

  /* Take the amount of time a block can potentially be in the past/future */
  std::initializer_list<uint64_t> limits = {
    CryptoNote::parameters::CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT,
    CryptoNote::parameters::CRYPTONOTE_BLOCK_FUTURE_TIME_LIMIT_V1
  };

  /* Get the largest adjustment possible */
  uint64_t adjust = std::max(limits);

  /* Take the earliest timestamp that will include all possible blocks */
  return time - adjust;
}

void WalletGreen::rescan(const uint64_t scanHeight)
{
    rebuildFromBlockchain(scanHeight, true);
}

void WalletGreen::reset(const uint64_t scanHeight)
{
    rebuildFromBlockchain(scanHeight, false);
}

void WalletGreen::rebuildFromBlockchain(const uint64_t scanHeight, const bool preserveSentPayments)
{
    throwIfNotInitialized();
    throwIfStopped();

    /* Preserve the volatile operator recovery scope only across this reset's
       internal shutdown/load cycle. A normal shutdown clears it. */
    const uint32_t legacyTWindowMaxT = m_pqLegacyTWindowMaxT;

    /* Stop so things can't be added to the container as we're looping */
    stop();
    stopBlockchainSynchronizer();

    uint64_t newTimestamp = scanHeightToTimestamp((uint32_t) scanHeight);

    /* Re-encrypt every seed record with the new creation timestamp so we rescan from
       here when we relaunch (the PQ container has no classical view key in the prefix). */
    for (auto& encryptedSeed : m_containerStorage)
    {
        CryptoPQ::SeedMaster seed{};
        uint64_t oldTimestamp = 0;
        if (decryptSeed(encryptedSeed, seed, oldTimestamp))
        {
            encryptedSeed = encryptSeed(seed, newTimestamp);
        }
    }

    /* Both operations discard the scan cursor/ledger. PQ identity metadata is
       required wallet authority and always survives. A rescan also preserves
       payer-created recipient/proof metadata; a destructive reset omits only
       that local-history section from the durable container. */
    clearCaches(true, true);

    /* Start again so the normal container write can proceed. Call the private
       writer directly: save() would try to restart synchronization before the
       consumer is reconstructed by load(). */
    start();
    try {
      saveWalletCache(m_containerStorage, m_key, CryptoNote::WalletSaveLevel::SAVE_ALL,
                      m_extra, preserveSentPayments);
    } catch (...) {
      // Leave the live object usable if the reset write itself fails.
      initPqConsumerForPrimary();
      startBlockchainSynchronizer();
      throw;
    }

    /* Stop and shutdown */
    stop();

    /* shutdown() scrubs m_password, so take the reopen credentials first. */
    const std::string reopenPath = m_path;
    const std::string reopenPassword = m_password;

    /* Shutdown the wallet */
    shutdown();

    m_pqLegacyTWindowMaxT = legacyTWindowMaxT;
    start();

    /* Reopen from truncated storage */
    load(reopenPath, reopenPassword);
}

void WalletGreen::deleteAddress(const std::string& address) {
  throwIfNotInitialized();
  throwIfStopped();

  // PQ addresses (the primary identity and every deposit subaddress) are derived
  // from the wallet's single spend secret, not independent records that can be
  // individually removed. There is nothing to delete.
  (void)address;
  m_logger(ERROR, BRIGHT_RED) << "deleteAddress is not supported on a post-quantum wallet";
  throw std::system_error(make_error_code(std::errc::function_not_supported),
                          "Deleting addresses is not supported on the post-quantum wallet");
}

// Build a native WalletTransaction from a PQ ledger history row. WalletLedger's
// UNCONFIRMED_HEIGHT equals WALLET_UNCONFIRMED_TRANSACTION_HEIGHT (both uint32 max),
// so the height maps through directly.
WalletTransaction pqRowToWalletTx(const PqWalletTransaction& h) {
  WalletTransaction tx;
  tx.state = WalletTransactionState::SUCCEEDED;
  tx.timestamp = h.timestamp;
  tx.blockHeight = h.height;
  tx.hash = h.txid;
  tx.totalAmount = h.netAmount;
  tx.fee = h.fee;
  tx.creationTime = h.timestamp;
  tx.unlockHeight = 0;
  tx.extra.clear();
  // A payment id captured at scan time is re-encoded as the classic tx_extra
  // nonce so existing consumers (walletd listings/filters) parse it as before.
  if (h.paymentId != Crypto::Hash{}) {
    BinaryArray extraNonce;
    setPaymentIdToTransactionExtraNonce(extraNonce, h.paymentId);
    std::vector<uint8_t> extraVec;
    addExtraNonceToTransactionExtra(extraVec, extraNonce);
    tx.extra.assign(extraVec.begin(), extraVec.end());
  }
  // A row that credits a mined (TX_COINBASE) output is the block's base
  // transaction; IWallet consumers (walletd getTransaction(s), integrations
  // telling mining rewards from transfers) read that off isBase.
  tx.isBase = h.coinbase;
  return tx;
}

bool WalletGreen::pqResolveAddressBucket(const std::string& address, uint32_t& depositIndex) const {
  if (!m_pqConsumer) {
    return false;
  }
  if (address == getPqAddress()) {
    depositIndex = PQ_PRIMARY_DEPOSIT;
    return true;
  }
  // SingleKeyIndex: every deposit shares this wallet's own spend key, and T
  // travels in the string itself, so it resolves entirely locally — no node
  // call, no dependence on how many deposit indices this container has
  // locally reserved. The 20-bit fingerprint match is what proves the string
  // names OUR account (same trust level as the existing reorg failsafe); a
  // fingerprint mismatch or bad checksum falls through to "not ours".  This
  // keeps the balance/index RPC surface consistent with scanning: outContext-v2
  // already finds funds at any T without enumerating issued indices, so this
  // is what makes that guarantee actually hold for callers that address a
  // deposit by its H-I-A-T-C string rather than an already-known local index.
  if (m_pqDepositScheme == PqDepositScheme::SingleKeyIndex) {
    CryptoNote::AccountNumber parsed{};
    uint32_t subaddrIndex = 0;
    uint32_t fingerprint = 0;
    if (CryptoNote::AccountNumber::fromStringWithIndex(address, parsed, subaddrIndex, fingerprint) &&
        fingerprint == pqAccountFingerprint()) {
      depositIndex = subaddrIndex;
      return true;
    }
  }
  const uint32_t issued = getPqDepositCount();
  for (uint32_t ordinal = 0; ordinal < issued; ++ordinal) {
    if (address == getAddress(static_cast<size_t>(ordinal) + 1)) {
      depositIndex = getPqDepositIndexAt(ordinal);
      return true;
    }
  }
  return false;
}

uint32_t WalletGreen::pqSigningHeight() const {
  return m_node.getLocalBlockCount();
}

std::string WalletGreen::pqBucketAddress(uint32_t bucket) const {
  if (bucket == PQ_PRIMARY_DEPOSIT) {
    return getPqAddress();
  }
  // The sentinel is not a deposit index and must never be fed to the deposit
  // address derivation: doing so would mint a well-formed address for a deposit
  // 4294967294 that does not exist, and a history row or API response carrying it
  // would be indistinguishable from a real one. The funds are the wallet's own,
  // so the wallet's own identity is the honest thing to show.
  if (bucket == PQ_UNATTRIBUTED_DEPOSIT) {
    return getPqAddress();
  }
  // Deliberately NOT getAddress(): that bounds the index to the deposits THIS
  // container issued, but SingleKeyIndex scanning recognizes funds at any T
  // (outContext-v2 reads T out of the payload), so a bucket outside the issued
  // range is normal for a restored or second container. A history row must still
  // render an address; fall back to the primary identity when the deposit form
  // cannot be built (e.g. the account is not registered yet).
  uint32_t regH = 0, regI = 0;
  if (m_pqDepositScheme == PqDepositScheme::SingleKeyIndex && !pqRegistrationCoords(regH, regI)) {
    return getPqAddress();
  }
  std::string address = pqDepositAddress(bucket, regH, regI);
  return address.empty() ? getPqAddress() : address;
}

std::vector<WalletTransfer> WalletGreen::pqTransfersForTx(const Crypto::Hash& txid, int64_t fallbackNet) const {
  std::vector<WalletTransfer> transfers;
  if (m_pqConsumer) {
    // One transfer per OUR address the tx touched (primary + any deposits). External
    // counterparties aren't recoverable from owned-output scanning, by PQ design.
    for (const auto& kv : m_pqConsumer->lockLedger()->transfersByDeposit(txid)) {
      transfers.push_back(
          WalletTransfer{WalletTransferType::USUAL, pqBucketAddress(kv.first), kv.second});
    }
  }
  if (transfers.empty()) {
    transfers.push_back(WalletTransfer{WalletTransferType::USUAL, getPqAddress(), fallbackNet});
  }
  return transfers;
}

uint64_t WalletGreen::getActualBalance() const {
  throwIfNotInitialized();
  throwIfStopped();

  // IWallet's "actual" balance is the amount available to send now. Keep it
  // identical to the input selector: confirmed and past every output lock.
  return m_pqConsumer ? m_pqConsumer->lockLedger()->spendableBalance() : 0;
}

uint64_t WalletGreen::getActualBalance(const std::string& address) const {
  throwIfNotInitialized();
  throwIfStopped();

  // Map a PQ address to its bucket; "actual" means spendable now. Unknown -> 0.
  uint32_t bucket = 0;
  if (!pqResolveAddressBucket(address, bucket)) {
    return 0;
  }
  return m_pqConsumer->lockLedger()->depositSpendableBalance(bucket);
}

uint64_t WalletGreen::getPendingBalance() const {
  throwIfNotInitialized();
  throwIfStopped();

  if (!m_pqConsumer) {
    return 0;
  }
  const auto ledger = m_pqConsumer->lockLedger();
  const uint64_t total = ledger->balance();
  const uint64_t available = ledger->spendableBalance();
  return total >= available ? total - available : 0;
}

uint64_t WalletGreen::getPendingBalance(const std::string& address) const {
  throwIfNotInitialized();
  throwIfStopped();

  // Per-bucket pending/locked remainder: mempool plus immature/timelocked funds.
  uint32_t bucket = 0;
  if (!pqResolveAddressBucket(address, bucket)) {
    return 0;
  }
  const auto ledger = m_pqConsumer->lockLedger();
  const uint64_t total = ledger->depositBalance(bucket);
  const uint64_t available = ledger->depositSpendableBalance(bucket);
  return total >= available ? total - available : 0;
}

size_t WalletGreen::getTransactionCount() const {
  throwIfNotInitialized();
  throwIfStopped();

  return m_pqConsumer ? m_pqConsumer->lockLedger()->historyCount() : 0;
}

WalletTransaction WalletGreen::getTransaction(size_t transactionIndex) const {
  throwIfNotInitialized();
  throwIfStopped();

  const auto row = m_pqConsumer ? m_pqConsumer->historyEntry(transactionIndex) : std::nullopt;
  if (!row) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to get transaction: invalid index " << transactionIndex
                                << ". Number of transactions: " << (m_pqConsumer ? m_pqConsumer->lockLedger()->historyCount() : 0);
    throw std::system_error(make_error_code(CryptoNote::error::INDEX_OUT_OF_RANGE));
  }
  return pqRowToWalletTx(*row);
}

size_t WalletGreen::getTransactionTransferCount(size_t transactionIndex) const {
  throwIfNotInitialized();
  throwIfStopped();

  // A PQ history row reports one transfer per OUR address the tx touched (primary +
  // deposits); counterparties aren't recoverable from owned-output scanning.
  const auto row = m_pqConsumer ? m_pqConsumer->historyEntry(transactionIndex) : std::nullopt;
  return row ? pqTransfersForTx(row->txid, row->netAmount).size() : 0;
}

WalletTransfer WalletGreen::getTransactionTransfer(size_t transactionIndex, size_t transferIndex) const {
  throwIfNotInitialized();
  throwIfStopped();

  const auto row = m_pqConsumer ? m_pqConsumer->historyEntry(transactionIndex) : std::nullopt;
  if (row) {
    std::vector<WalletTransfer> transfers = pqTransfersForTx(row->txid, row->netAmount);
    if (transferIndex < transfers.size()) {
      return transfers[transferIndex];
    }
  }

  m_logger(ERROR, BRIGHT_RED) << "Failed to get transfer: invalid transfer index " << transferIndex
                              << ". Transaction index " << transactionIndex;
  throw std::system_error(make_error_code(std::errc::invalid_argument));
}

size_t WalletGreen::transfer(const TransactionParameters& transactionParameters, Crypto::SecretKey& txSecretKey) {
  // Note: no wallet lock is held here. Recipient resolution hits the node (for
  // account numbers) and must not pin the wallet's event loop, and sendPqTransfer
  // does its own short-lived locking around the ledger read + reservation.
  throwIfNotInitialized();
  throwIfTrackingMode();
  throwIfStopped();

  m_logger(INFO, BRIGHT_WHITE) << "transfer" <<
    ", to " << WalletOrderListFormatter(m_currency, transactionParameters.destinations) <<
    ", fee " << m_currency.formatAmount(transactionParameters.fee) <<
    ", unlockHeightstamp " << transactionParameters.unlockHeightstamp;

  // PQ is the native ledger: resolve the destinations as PQ recipients and build,
  // sign and relay through the common sender. The classical ECC coin-selection path
  // is gone (every output on this chain is post-quantum).
  std::vector<PqSendOutput> recipients;
  recipients.reserve(transactionParameters.destinations.size());
  for (const auto& dst : transactionParameters.destinations) {
    CryptoPQ::KemPublicKey viewPub;
    CryptoPQ::DsaPublicKey spendPub;
    uint64_t subaddrT = 0;
    if (!resolvePqRecipient(m_node, m_currency.isTestnet(), dst.address, viewPub, spendPub, subaddrT)) {
      m_logger(ERROR, BRIGHT_RED) << "Invalid recipient: " << dst.address;
      throw std::system_error(make_error_code(error::BAD_ADDRESS));
    }
    recipients.push_back(PqSendOutput{viewPub, spendPub, dst.amount, subaddrT});
  }

  std::vector<uint8_t> extra(transactionParameters.extra.begin(), transactionParameters.extra.end());
  std::vector<std::string> recipientAddresses;
  recipientAddresses.reserve(transactionParameters.destinations.size());
  for (const auto& destination : transactionParameters.destinations)
    recipientAddresses.push_back(destination.address);
  PqSendResult result = sendPqTransfer(recipients, transactionParameters.fee,
                                       transactionParameters.unlockHeightstamp, extra,
                                       {}, {}, recipientAddresses);
  txSecretKey = NULL_SECRET_KEY;  // PQ transactions carry no per-tx secret key

  // The tx was registered in the ledger (as unconfirmed) by sendPqTransfer; return
  // its native history index.
  size_t id = pqHistoryIndex(getObjectHash(result.tx));
  m_logger(INFO, BRIGHT_WHITE) << "Transaction sent, hash " << getObjectHash(result.tx) <<
    ", amount " << m_currency.formatAmount(result.sent) <<
    ", fee " << m_currency.formatAmount(result.fee);
  return id;
}

uint64_t WalletGreen::getBalanceMinusDust(const std::vector<std::string>& /*addresses*/)
{
  // Every PQ output amount is spendable as-is (the atomic unit is 0.01 XDS and the
  // fee is flat), so there is no unspendable "dust"; only mempool/lock state can
  // make funds unavailable.
  return pqSpendableBalance();
}

WalletTransactionWithTransfers WalletGreen::getTransaction(const Crypto::Hash& transactionHash) const {
  throwIfNotInitialized();
  throwIfStopped();

  const auto row = m_pqConsumer ? m_pqConsumer->historyEntry(transactionHash) : std::nullopt;
  if (!row) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to get transaction: not found. Transaction hash " << transactionHash;
    throw std::system_error(make_error_code(error::OBJECT_NOT_FOUND), "Transaction not found");
  }
  WalletTransactionWithTransfers w;
  w.transaction = pqRowToWalletTx(*row);
  w.transfers = pqTransfersForTx(row->txid, row->netAmount);
  return w;
}

std::vector<TransactionsInBlockInfo> WalletGreen::getTransactions(const Crypto::Hash& blockHash, size_t count) const {
  throwIfNotInitialized();
  throwIfStopped();

  auto& hashIndex = m_blockchain.get<BlockHashIndex>();
  auto it = hashIndex.find(blockHash);
  if (it == hashIndex.end()) {
    return std::vector<TransactionsInBlockInfo>();
  }

  auto heightIt = m_blockchain.project<BlockHeightIndex>(it);

  uint32_t blockIndex = static_cast<uint32_t>(std::distance(m_blockchain.get<BlockHeightIndex>().begin(), heightIt));
  return getTransactionsInBlocks(blockIndex, count);
}

std::vector<TransactionsInBlockInfo> WalletGreen::getTransactions(uint32_t blockIndex, size_t count) const {
  throwIfNotInitialized();
  throwIfStopped();

  return getTransactionsInBlocks(blockIndex, count);
}

std::vector<Crypto::Hash> WalletGreen::getBlockHashes(uint32_t blockIndex, size_t count) const {
  throwIfNotInitialized();
  throwIfStopped();

  auto& index = m_blockchain.get<BlockHeightIndex>();

  if (blockIndex >= index.size()) {
    return std::vector<Crypto::Hash>();
  }

  auto start = std::next(index.begin(), blockIndex);
  auto end = std::next(index.begin(), std::min(index.size(), blockIndex + count));
  return std::vector<Crypto::Hash>(start, end);
}

uint32_t WalletGreen::getBlockCount() const {
  throwIfNotInitialized();
  throwIfStopped();

  uint32_t blockCount = static_cast<uint32_t>(m_blockchain.size());
  assert(blockCount != 0);

  return blockCount;
}

std::vector<WalletTransactionWithTransfers> WalletGreen::getUnconfirmedTransactions() const {
  throwIfNotInitialized();
  throwIfStopped();

  std::vector<WalletTransactionWithTransfers> result;
  if (!m_pqConsumer) {
    return result;
  }
  for (const auto& row : m_pqConsumer->historySnapshot()) {
    if (row.height != WalletLedger::UNCONFIRMED_HEIGHT) {
      continue;
    }
    WalletTransactionWithTransfers w;
    w.transaction = pqRowToWalletTx(row);
    w.transfers = pqTransfersForTx(row.txid, row.netAmount);
    result.push_back(std::move(w));
  }
  return result;
}

std::vector<TransactionOutputInformation> WalletGreen::getTransfers(size_t /*index*/, uint32_t /*flags*/) const {
  throwIfNotInitialized();
  throwIfStopped();
  throwIfTrackingMode();

  // Classical per-address output enumeration is gone; PQ outputs live in the
  // WalletLedger (queried via pqSpendableInputs / the deposit-balance accessors).
  return std::vector<TransactionOutputInformation>();
}

std::string WalletGreen::signMessage(const std::string &message, const std::string& address) {
  throwIfNotInitialized();
  throwIfTrackingMode();
  throwIfStopped();

  // Discrete signs with the wallet's post-quantum (ML-DSA) spend key, derived
  // from the raw master seed exactly as the address publishes it, so the
  // signature verifies against that address.
  CryptoPQ::SeedMaster seed = primarySeedMaster();
  if (seed == CryptoPQ::SeedMaster{}) {
    throw std::system_error(make_error_code(CryptoNote::error::BAD_ADDRESS),
                            "wallet has no spend key to sign with");
  }
  PqWalletKeys keys = derivePqWalletKeys(seed);

  // Per-subaddress signing: under AggregatedMultikey each deposit publishes its OWN
  // spend key, so signing FOR a deposit address uses that deposit's key — the verifier
  // checks the signature against the deposit address's spend pubkey. Under SingleKeyIndex
  // every address shares the one key; an empty selector signs as the primary. `address`
  // must be one of ours.
  CryptoPQ::DsaSecretKey signSk = keys.spendSk;
  if (!address.empty()) {
    uint32_t bucket = PQ_PRIMARY_DEPOSIT;
    if (!pqResolveAddressBucket(address, bucket)) {
      throw std::system_error(make_error_code(CryptoNote::error::BAD_ADDRESS),
                              "cannot sign for an address that is not owned by this wallet: " + address);
    }
    if (m_pqDepositScheme == PqDepositScheme::AggregatedMultikey && bucket != PQ_PRIMARY_DEPOSIT) {
      signSk = CryptoPQ::deriveDepositSpendKeys(keys.seedMaster, bucket).second;
    }
  }
  return CryptoNote::signMessagePq(message, signSk);
}

bool WalletGreen::verifyMessage(const std::string &message, const std::string& address, const std::string &signature) {
  throwIfNotInitialized();
  throwIfStopped();

  try {
    // The signer is identified by its PQ (ML-DSA) spend key. Accept a raw PQ
    // address or an H-I-A-C / H-I-A-T-C account number (resolved via the node), the
    // same surface simplewallet and greenwallet accept.
    CryptoPQ::KemPublicKey viewPub;
    CryptoPQ::DsaPublicKey spendPub;
    uint64_t subaddrT = 0;
    if (!CryptoNote::resolvePqRecipient(m_node, m_currency.isTestnet(), address, viewPub, spendPub, subaddrT)) {
      m_logger(ERROR, BRIGHT_RED) << "Failed to verify message: not an address / account number: " << address;
      return false;
    }
    return CryptoNote::verifyMessagePq(message, spendPub, signature);
  }
  catch (const std::exception& e) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to verify message: " << e.what();
  }

  return false;
}

void WalletGreen::start() {
  m_logger(INFO, BRIGHT_WHITE) << "Starting container";
  m_stopped = false;
}

void WalletGreen::stop() {
  m_logger(INFO, BRIGHT_WHITE) << "Stopping container";
  m_stopped = true;
  m_eventOccurred.set();
}

WalletEvent WalletGreen::getEvent() {
  throwIfNotInitialized();
  throwIfStopped();

  while (m_events.empty()) {
    m_eventOccurred.wait();
    m_eventOccurred.clear();
    throwIfStopped();
  }

  WalletEvent event = std::move(m_events.front());
  m_events.pop();

  return event;
}

void WalletGreen::throwIfNotInitialized() const {
  if (m_state != WalletState::INITIALIZED) {
    m_logger(ERROR, BRIGHT_RED) << "WalletGreen is not initialized. Current state: " << m_state;
    throw std::system_error(make_error_code(CryptoNote::error::NOT_INITIALIZED));
  }
}

void WalletGreen::synchronizationProgressUpdated(uint32_t processedBlockCount, uint32_t totalBlockCount) {
  m_dispatcher.remoteSpawn([processedBlockCount, totalBlockCount, this]() { onSynchronizationProgressUpdated(processedBlockCount, totalBlockCount); });
}

void WalletGreen::synchronizationCompleted(std::error_code result) {
  m_dispatcher.remoteSpawn([this]() { onSynchronizationCompleted(); });
}

void WalletGreen::onSynchronizationProgressUpdated(uint32_t processedBlockCount, uint32_t totalBlockCount) {
  assert(processedBlockCount > 0);

  System::EventLock lk(m_readyEvent);

  m_logger(TRACE) << "onSynchronizationProgressUpdated processedBlockCount " << processedBlockCount << ", totalBlockCount " << totalBlockCount;

  if (m_state == WalletState::NOT_INITIALIZED) {
    return;
  }

  // The PQ scan appends history rows as it processes blocks; announce them so the
  // txid->index map walletd builds from these events stays current.
  pushNewTransactionEvents();
  pushEvent(makeSyncProgressUpdatedEvent(processedBlockCount, totalBlockCount));
}

void WalletGreen::onSynchronizationCompleted() {
  System::EventLock lk(m_readyEvent);

  m_logger(TRACE) << "onSynchronizationCompleted";

  if (m_state == WalletState::NOT_INITIALIZED) {
    return;
  }

  // The pool path (onPoolUpdated) reports only through synchronizationCompleted, so
  // newly received mempool transactions are announced here.
  pushNewTransactionEvents();
  pushEvent(makeSyncCompletedEvent());
}

void WalletGreen::pushNewTransactionEvents() {
  if (!m_pqConsumer) {
    return;
  }

  size_t count = m_pqConsumer->lockLedger()->historyCount();

  // A reorg or a dropped mempool transaction removes rows and re-indexes the rest,
  // shrinking the history. Re-baseline to the current size; nothing new to announce.
  if (m_pqNotifiedTxCount > count) {
    m_pqNotifiedTxCount = count;
    return;
  }

  for (size_t id = m_pqNotifiedTxCount; id < count; ++id) {
    pushEvent(makeTransactionCreatedEvent(id));
  }
  m_pqNotifiedTxCount = count;
}

void WalletGreen::blocksAdded(const std::vector<Crypto::Hash>& blockHashes) {
  System::EventLock lk(m_readyEvent);

  if (m_state == WalletState::NOT_INITIALIZED) {
    return;
  }

  m_blockchain.insert(m_blockchain.end(), blockHashes.begin(), blockHashes.end());
}

void WalletGreen::blocksRollback(uint32_t blockIndex) {
  System::EventLock lk(m_readyEvent);

  m_logger(TRACE) << "blocksRollback " << blockIndex;

  if (m_state == WalletState::NOT_INITIALIZED) {
    return;
  }

  auto& blockHeightIndex = m_blockchain.get<BlockHeightIndex>();
  blockHeightIndex.erase(std::next(blockHeightIndex.begin(), blockIndex), blockHeightIndex.end());
}

// IBlockchainConsumerObserver: block list + reorgs straight from the PQ consumer.
void WalletGreen::onBlocksAdded(IBlockchainConsumer* /*consumer*/, const std::vector<Crypto::Hash>& blockHashes) {
  m_dispatcher.remoteSpawn([this, blockHashes] () { blocksAdded(blockHashes); } );
}

void WalletGreen::onBlockchainDetach(IBlockchainConsumer* /*consumer*/, uint32_t blockIndex) {
  m_dispatcher.remoteSpawn([this, blockIndex] () { blocksRollback(blockIndex); } );
}

void WalletGreen::pushEvent(const WalletEvent& event) {
  m_events.push(event);
  m_eventOccurred.set();
}

void WalletGreen::initPqConsumer(const CryptoPQ::SeedMaster& seedMaster,
                                 const SynchronizationStart& syncStart) {
  if (m_pqConsumer) {
    return;  // already created
  }
  if (seedMaster == CryptoPQ::SeedMaster{}) {  // all-zero => tracking (audit-only) wallet
    if (m_pqTrackingKeys) {
      initPqConsumer(*m_pqTrackingKeys, syncStart);
    }
    return;
  }
  PqWalletKeys pqKeys = derivePqWalletKeys(seedMaster);
  m_pqConsumer.reset(new WalletLedgerConsumer(pqKeys, syncStart, m_logger.getLogger()));
  m_pqConsumer->lockLedger()->setMaturityPolicy(m_currency);
  m_blockchainSynchronizer.addConsumer(m_pqConsumer.get());
  m_pqConsumer->addObserver(this);  // m_blockchain (block list) is fed from here
  syncPqDepositConfigToState();
  // Deposit scheme/count are deliberately NOT logged here: on the load path this
  // runs before the deposit metadata has been read back, so anything printed would
  // be the default, not the container's. restorePqStateBlob() reports them once the
  // real values are in hand.
  m_logger(INFO) << "PQ ledger initialized: mode full, sync height " << syncStart.height
                 << ", sync timestamp " << syncStart.timestamp;
}

void WalletGreen::initPqConsumer(const PqTrackingKeys& pqTrackingKeys,
                                 const SynchronizationStart& syncStart) {
  if (m_pqConsumer) {
    return;
  }
  m_pqConsumer.reset(new WalletLedgerConsumer(pqTrackingKeys, syncStart, m_logger.getLogger()));
  m_pqConsumer->lockLedger()->setMaturityPolicy(m_currency);
  m_blockchainSynchronizer.addConsumer(m_pqConsumer.get());
  m_pqConsumer->addObserver(this);  // m_blockchain (block list) is fed from here
  syncPqDepositConfigToState();
  m_logger(INFO) << "PQ ledger initialized: mode tracking, sync height " << syncStart.height
                 << ", sync timestamp " << syncStart.timestamp;
}

void WalletGreen::initPqConsumerForPrimary() {
  if (m_pqConsumer || m_walletsContainer.get<RandomAccessIndex>().empty()) {
    return;
  }

  const auto& primary = m_walletsContainer.get<RandomAccessIndex>().front();
  SynchronizationStart syncStart;
  syncStart.height = 0;
  syncStart.timestamp = std::max(static_cast<uint64_t>(primary.creationTimestamp),
                                 ACCOUNT_CREATE_TIME_ACCURACY) - ACCOUNT_CREATE_TIME_ACCURACY;
  initPqConsumer(primary.seedMaster, syncStart);
}

void WalletGreen::syncPqDepositConfigToState() {
  if (m_pqConsumer) {
    // The ledger's count is the number of AggregatedMultikey deposit spend keys to
    // derive, i.e. indices [0, next). SingleKeyIndex ignores it (T comes out of the
    // decrypted payload), so passing the cursor is correct for both.
    const auto ledger = m_pqConsumer->lockLedger();
    ledger->setDepositConfig(m_pqDepositScheme, m_pqNextDepositIndex);
    ledger->setLegacyTWindowRescan(m_pqLegacyTWindowMaxT);
  }
}

void WalletGreen::enableLegacyDepositRescan(uint32_t maxT) {
  throwIfNotInitialized();
  throwIfStopped();
  m_pqLegacyTWindowMaxT = maxT;
  if (m_pqConsumer) {
    m_pqConsumer->lockLedger()->setLegacyTWindowRescan(maxT);
  }
}

// Deposit-metadata format version, written as a trailing byte. Absent (a 5-byte
// section) means <=v0.9.6, whose LE32 was a deposit COUNT rather than the next
// index to issue. See buildPqStateBlob().
static constexpr uint8_t kPqDepositMetaVersion = 2;

void WalletGreen::buildPqStateBlob(const bool includeSentPayments) {
  m_pqState.clear();
  if (!m_pqConsumer && !m_pqTrackingKeys &&
      !m_pqDepositSchemeChosen && (!includeSentPayments || m_sentPayments.empty())) {
    return;
  }
  std::string consumerBlob;
  if (m_pqConsumer) {
    if (auto* consumerState = m_blockchainSynchronizer.getConsumerState(m_pqConsumer.get())) {
      std::stringstream consumerStream;
      consumerState->save(consumerStream);
      consumerBlob = consumerStream.str();
    }
  }

  std::stringstream stateStream;
  if (m_pqConsumer) {
    m_pqConsumer->lockLedger()->save(stateStream);
  }
  std::string stateBlob = stateStream.str();

  // Frame: [u64 len || bytes] x4 (consumer sync cursor, WalletLedger, deposit
  // metadata, PQ tracking credential). The third and fourth sections are
  // append-only, so older blobs still load with defaults.
  std::stringstream out;
  auto writeSection = [&out](const std::string& s) {
    uint64_t len = s.size();
    out.write(reinterpret_cast<const char*>(&len), sizeof(len));
    if (len) out.write(s.data(), static_cast<std::streamsize>(s.size()));
  };
  writeSection(consumerBlob);
  writeSection(stateBlob);

  // Deposit metadata: [u8 scheme][LE32 next deposit index][u8 version].
  //
  // <=v0.9.6 wrote only the first 5 bytes and the LE32 was a COUNT, not a cursor.
  // For SingleKeyIndex the two are not interchangeable — cursor 1 means "nothing
  // issued yet", count 1 means "T=0 was issued" — and the value alone cannot tell
  // them apart. The trailing version byte does: its presence marks cursor semantics.
  std::string depositBlob;
  depositBlob.push_back(static_cast<char>(static_cast<uint8_t>(m_pqDepositScheme)));
  for (int i = 0; i < 4; ++i) {
    depositBlob.push_back(static_cast<char>((m_pqNextDepositIndex >> (8 * i)) & 0xFF));
  }
  depositBlob.push_back(static_cast<char>(kPqDepositMetaVersion));
  writeSection(depositBlob);
  writeSection(m_pqTrackingKeys ? encodePqTrackingKey(*m_pqTrackingKeys) : std::string());
  std::string sentPayments;
  if (includeSentPayments && !m_sentPayments.empty()) {
    std::stringstream sent;
    m_sentPayments.save(sent);
    sentPayments = sent.str();
  }
  writeSection(sentPayments);

  m_pqState = out.str();
  if (m_pqConsumer) {
    const auto ledger = m_pqConsumer->lockLedger();
    m_logger(DEBUGGING) << "PQ ledger state serialized: bytes " << m_pqState.size()
                        << ", height " << ledger->lastScannedHeight()
                        << ", owned outputs " << ledger->ownedCount()
                        << ", history rows " << ledger->historyCount();
  }
}

void WalletGreen::restorePqStateBlob() {
  if (m_pqState.empty()) {
    initPqConsumerForPrimary();
    return;
  }
  std::stringstream in(m_pqState);
  auto readSection = [&in, this](std::string& s) -> bool {
    uint64_t len = 0;
    in.read(reinterpret_cast<char*>(&len), sizeof(len));
    if (!in) return false;
    const std::streampos position = in.tellg();
    if (position < 0) return false;
    const uint64_t consumed = static_cast<uint64_t>(position);
    if (consumed > m_pqState.size()) return false;
    const uint64_t remaining = static_cast<uint64_t>(m_pqState.size()) - consumed;
    if (len > remaining ||
        len > static_cast<uint64_t>((std::numeric_limits<std::streamsize>::max)())) {
      return false;
    }
    s.resize(static_cast<std::size_t>(len));
    if (len) in.read(&s[0], static_cast<std::streamsize>(len));
    return static_cast<bool>(in);
  };
  std::string consumerBlob, stateBlob, depositBlob, trackingBlob, sentPaymentsBlob;
  try {
    if (!readSection(consumerBlob)) {
      initPqConsumerForPrimary();
      return;
    }
    readSection(stateBlob);
    readSection(depositBlob);
    if (readSection(trackingBlob) && !trackingBlob.empty()) {
      PqTrackingKeys trackingKeys;
      if (decodePqTrackingKey(trackingBlob, trackingKeys)) {
        m_pqTrackingKeys.reset(new PqTrackingKeys(trackingKeys));
      }
    }
    if (readSection(sentPaymentsBlob) && !sentPaymentsBlob.empty()) {
      std::stringstream sent(sentPaymentsBlob);
      SentPaymentsStore cached;
      std::string sentPaymentsError;
      if (!cached.load(sent, &sentPaymentsError)) {
        m_logger(WARNING) << "Rejected sent-payments cache: " << sentPaymentsError;
      } else {
        for (const auto& item : cached.records()) {
          if (!m_sentPayments.recordChecked(item.first, item.second))
            m_logger(WARNING) << "Conflicting cached payment-proof record ignored for "
                              << Common::podToHex(item.first);
        }
      }
    }

    initPqConsumerForPrimary();

    if (!m_pqConsumer) {
      return;
    }

    auto* cursor = m_blockchainSynchronizer.getConsumerState(m_pqConsumer.get());
    if (!cursor || !m_pqConsumer->restoreScanCache(*cursor, consumerBlob, stateBlob)) {
      m_logger(WARNING) << "Discarded incomplete PQ scan checkpoint; wallet will rescan.";
    }
    // Deposit metadata (third section; absent on pre-deposit containers).
    if (depositBlob.size() >= 5) {
      m_pqDepositScheme = static_cast<PqDepositScheme>(static_cast<uint8_t>(depositBlob[0]));
      uint32_t value = 0;
      for (int i = 0; i < 4; ++i) {
        value |= static_cast<uint32_t>(static_cast<uint8_t>(depositBlob[1 + i])) << (8 * i);
      }
      m_pqNextDepositIndex = value;
      m_pqDepositSchemeChosen = true;  // an existing container's scheme is fixed

      // No version byte => <=v0.9.6, where the value was a COUNT and SingleKeyIndex
      // deposits were issued from T=0. Reading that count as a cursor keeps every
      // deposit at T>=1 on its original number and simply drops the legacy T=0 one,
      // which is the only honest outcome: an output at T=0 is what a payment to the
      // primary address / base H-I-A-C number also produces, so it can never be
      // attributed to a deposit.
      const bool legacyCount = depositBlob.size() < 6;
      if (legacyCount && m_pqDepositScheme == PqDepositScheme::SingleKeyIndex && value >= 1) {
        m_logger(WARNING, BRIGHT_YELLOW)
            << "This container issued deposit number T=0 under v0.9.6 or earlier. T=0 is the "
               "primary address, so funds received there are indistinguishable from ordinary "
               "payments to this account and are now reported against the primary address, not "
               "a deposit. Re-issue that depositor a new number; deposits T>=1 are unaffected.";
      }
      normalizePqDepositCursor();
    }
  } catch (const std::exception& e) {
    m_logger(WARNING) << "Failed to restore PQ state (" << e.what() << "); will rescan.";
  }
  // The scanner needs the restored scheme + count to attribute deposits.
  syncPqDepositConfigToState();

  // History rows already on disk are this wallet's past (walletd seeds its txid
  // index from them at load); baseline the announce cursor so they are not
  // re-announced. Rows discovered during this session's sync fire TRANSACTION_CREATED.
  m_pqNotifiedTxCount = m_pqConsumer ? m_pqConsumer->lockLedger()->historyCount() : 0;
  if (m_pqConsumer) {
    m_logger(INFO) << "PQ deposit scheme "
                   << (m_pqDepositScheme == PqDepositScheme::SingleKeyIndex ? "single-key-index"
                                                                            : "aggregated-multikey")
                   << ", deposits issued " << getPqDepositCount()
                   << ", next index " << m_pqNextDepositIndex;
    const auto ledger = m_pqConsumer->lockLedger();
    m_logger(INFO) << "PQ ledger restored: height " << ledger->lastScannedHeight()
                   << ", owned outputs " << ledger->ownedCount()
                   << ", unspent " << ledger->unspentCount()
                   << ", spendable inputs " << ledger->spendableInputs().size()
                   << ", history rows " << ledger->historyCount();
  }
}

uint64_t WalletGreen::pqActualBalance() const {
  return m_pqConsumer ? m_pqConsumer->lockLedger()->balance() : 0;
}

bool WalletGreen::isTestnet() const {
  return m_currency.isTestnet();
}

uint64_t WalletGreen::pqSpendableBalance() const {
  return m_pqConsumer ? m_pqConsumer->lockLedger()->spendableBalance() : 0;
}

uint64_t WalletGreen::pqActualBalance(const std::string& address) const {
  uint32_t bucket = 0;
  if (!pqResolveAddressBucket(address, bucket) || !m_pqConsumer) {
    return 0;
  }
  return m_pqConsumer->lockLedger()->depositBalance(bucket);
}

uint64_t WalletGreen::pqSpendableBalance(const std::string& address) const {
  uint32_t bucket = 0;
  if (!pqResolveAddressBucket(address, bucket) || !m_pqConsumer) {
    return 0;
  }
  return m_pqConsumer->lockLedger()->depositSpendableBalance(bucket);
}

PqBatchBalanceSnapshot WalletGreen::pqBalances(const std::vector<std::string>& addresses) const {
  if (!m_pqConsumer) {
    throw std::invalid_argument("Balance snapshot unavailable");
  }
  std::vector<uint32_t> buckets;
  std::unordered_set<uint32_t> unique;
  buckets.reserve(addresses.size());
  unique.reserve(addresses.size());
  for (const auto& address : addresses) {
    uint32_t bucket = 0;
    if (!pqResolveAddressBucket(address, bucket) || !unique.insert(bucket).second) {
      throw std::system_error(make_error_code(error::BAD_ADDRESS), "Unknown or duplicate balance address");
    }
    buckets.push_back(bucket);
  }
  return m_pqConsumer->batchBalanceSnapshot(buckets);
}

std::vector<PqSpendInput> WalletGreen::pqSpendableInputs() const {
  return m_pqConsumer ? m_pqConsumer->lockLedger()->spendableInputs() : std::vector<PqSpendInput>{};
}

uint32_t WalletGreen::pqSyncedHeight() const {
  return m_pqConsumer ? m_pqConsumer->lockLedger()->lastScannedHeight() : 0;
}

std::string WalletGreen::getPqAddress() const {
  throwIfNotInitialized();
  throwIfStopped();
  PqTrackingKeys keys;
  if (!getPqTrackingKeys(keys)) {
    return std::string();
  }
  PqAddress addr = pqWalletAddress(keys, CryptoNote::parameters::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX);
  return encodePqAddress(addr, pqBech32Hrp(m_currency.isTestnet()));
}

bool WalletGreen::getPqTrackingKeys(PqTrackingKeys& keys) const {
  throwIfNotInitialized();
  throwIfStopped();
  if (m_pqTrackingKeys) {
    keys = *m_pqTrackingKeys;
    return true;
  }
  if (getAddressCount() == 0) {
    return false;
  }
  CryptoPQ::SeedMaster seed = primarySeedMaster();
  if (seed == CryptoPQ::SeedMaster{}) {
    return false;  // tracking wallet without a stored credential
  }
  keys = pqTrackingKeys(derivePqWalletKeys(seed));
  return true;
}

bool WalletGreen::getPqRegistrationKeysHex(std::string& viewHex, std::string& spendHex) const {
  throwIfNotInitialized();
  throwIfStopped();
  // A registration is looked up by the account's PUBLIC key pair, so a tracking
  // wallet can resolve its own registration coords (H, I) just as well as a
  // spending one — it just cannot create the registration in the first place.
  PqTrackingKeys keys;
  if (!getPqTrackingKeys(keys)) {
    return false;
  }
  viewHex = Common::toHex(keys.viewPub.data(), keys.viewPub.size());
  spendHex = Common::toHex(keys.spendPub.data(), keys.spendPub.size());
  return true;
}

PqSendResult WalletGreen::sendPqTransfer(const std::vector<PqSendOutput>& recipients,
                                         uint64_t fee, uint64_t unlockHeight,
                                         const std::vector<uint8_t>& extra,
                                         const std::vector<std::string>& sourceAddresses,
                                         const std::string& changeAddress,
                                         const std::vector<std::string>& recipientAddresses) {
  throwIfNotInitialized();
  throwIfStopped();
  if (!pqEnabled()) {
    throw std::runtime_error("Spending is unavailable for this wallet");
  }
  CryptoPQ::SeedMaster seed = primarySeedMaster();
  if (seed == CryptoPQ::SeedMaster{}) {
    throw std::runtime_error("tracking wallet cannot spend");
  }
  PqWalletKeys keys = derivePqWalletKeys(seed);

  PqSendRequest req;
  req.recipients = recipients;
  req.explicitFee = fee;
  req.unlockHeight = unlockHeight;
  req.extra = extra;
  std::memcpy(req.genesisId.data(), m_currency.genesisBlockHash().data,
              req.genesisId.size());
  req.signingHeight = pqSigningHeight();
  req.deliveryV2Height = m_currency.pqDeliveryV2Height();
  req.upgradeHeights = m_currency.pqUpgradeHeights();
  // The scheme drives per-input key selection inside buildPqSend (the one key vs a
  // per-deposit derived key for AggregatedMultikey deposit inputs).
  req.scheme = m_pqDepositScheme;
  // Restrict the spend to the requested source addresses (each resolved to a bucket).
  // Each must be one of our own addresses; an unknown one is rejected.
  for (const auto& a : sourceAddresses) {
    uint32_t bucket = 0;
    if (!pqResolveAddressBucket(a, bucket)) {
      throw std::system_error(make_error_code(error::BAD_ADDRESS),
                              "source address is not owned by this wallet: " + a);
    }
    req.sourceBuckets.push_back(bucket);
  }
  // Change destination (empty = primary). Must be one of our own addresses; route any
  // change there so it re-scans into that bucket.
  if (!changeAddress.empty()) {
    uint32_t changeBucket = 0;
    if (!pqResolveAddressBucket(changeAddress, changeBucket)) {
      throw std::system_error(make_error_code(error::CHANGE_ADDRESS_NOT_FOUND),
                              "change address is not owned by this wallet: " + changeAddress);
    }
    req.hasChangeDest = true;
    req.changeDest = pqChangeTemplate(changeBucket);
  }

  // Build + reserve under the wallet lock: reading the spendable set and registering
  // the tx (which marks its inputs spent and records the change/history) must be
  // atomic w.r.t. the sync thread, which mutates the ledger under the same lock.
  // Registering before relay also reserves the inputs so a second send can't reuse
  // them, mirroring the classical addUnconfirmedTransaction-before-relay.
  PqSendResult result;
  Crypto::Hash txid;
  std::size_t availableInputCount = 0;
  try {
    System::EventLock lk(m_readyEvent);
    std::vector<PqSpendInput> spendable = m_pqConsumer->lockLedger()->spendableInputs();
    availableInputCount = spendable.size();
    m_logger(INFO) << "Building PQ transaction: recipients " << recipients.size()
                   << ", available inputs " << availableInputCount
                   << ", source buckets " << req.sourceBuckets.size()
                   << ", requested fee atomic units " << fee
                   << ", extra bytes " << extra.size();
    result = buildPqSend(spendable, keys, req);
    txid = getObjectHash(result.tx);
    auto reader = createTransactionPrefix(result.tx);
    m_pqConsumer->addUnconfirmedTransaction(*reader);
  } catch (const PqSendError& e) {
    m_logger(WARNING, BRIGHT_YELLOW) << "PQ transaction build rejected: " << e.what()
                                    << ", available inputs " << availableInputCount;
    throw;
  }

  m_logger(INFO) << "PQ transaction built and reserved: hash " << Common::podToHex(txid)
                 << ", inputs " << result.tx.inputs.size()
                 << ", outputs " << result.tx.outputs.size()
                 << ", bytes " << toBinaryArray(result.tx).size()
                 << ", sent atomic units " << result.sent
                 << ", fee atomic units " << result.fee
                 << ", change atomic units " << result.change;

  try {
    if (!recipientAddresses.empty() && recipientAddresses.size() != recipients.size())
      throw std::runtime_error("payment-proof recipient label count mismatch");
    PqPaymentProofTransaction proofTx = makePqPaymentProofTransaction(result.tx);
    SentPaymentRecord sent;
    sent.recipients.reserve(recipients.size());
    for (std::size_t i = 0; i < recipients.size(); ++i) {
      ResolvedRecipient recipient{recipients[i].recipientViewPub,
                                  recipients[i].recipientSpendPub,
                                  recipients[i].subaddrIndexT};
      if (i >= result.proofs.size() ||
          verifyPqPaymentProof(result.proofs[i], req.genesisId, proofTx, recipient) != recipients[i].amount)
        throw std::runtime_error("payment-proof final verification failed");
      std::string address;
      if (!recipientAddresses.empty()) address = recipientAddresses[i];
      else address = encodePqAddress(makePqAddress(
          parameters::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX,
          recipients[i].recipientViewPub, recipients[i].recipientSpendPub),
          pqBech32Hrp(m_currency.isTestnet()));
      sent.recipients.push_back(SentPaymentEntry{
          std::move(address), recipients[i].amount,
          encodePqPaymentProof(result.proofs[i], m_currency.isTestnet())});
    }
    {
      System::EventLock lk(m_readyEvent);
      if (!m_sentPayments.recordChecked(txid, sent))
        throw std::runtime_error("conflicting in-wallet payment-proof record");
    }
  } catch (...) {
    System::EventLock lk(m_readyEvent);
    m_pqConsumer->removeUnconfirmedTransaction(txid);
    throw;
  }

  // Relay OUTSIDE the lock: the network round-trip must not pin the wallet's event
  // loop / sync. On failure, roll the reservation back (un-spend inputs, drop the
  // unconfirmed change + history) — the classical add-before-relay / delete-on-fail.
  std::promise<std::error_code> promise;
  auto future = promise.get_future();
  m_node.relayTransaction(result.tx, [&promise](std::error_code ec) { promise.set_value(ec); });
  std::error_code ec = future.get();
  if (ec) {
    m_logger(ERROR, BRIGHT_RED) << "PQ transaction relay failed: hash " << Common::podToHex(txid)
                                << ", error " << ec.message() << " (" << ec.value()
                                << "); rolling back ledger reservation";
    System::EventLock lk(m_readyEvent);
    m_pqConsumer->removeUnconfirmedTransaction(txid);
    throw std::system_error(ec, "failed to relay transaction");
  }
  m_logger(INFO) << "PQ transaction relay accepted: " << Common::podToHex(txid);
  return result;
}

PqConsolidationRequest WalletGreen::pqConsolidationRequest(
    const std::vector<std::string>& sourceAddresses, const std::string& destinationAddress,
    uint64_t fee) const {
  PqConsolidationRequest req;
  req.explicitFee = fee;
  std::memcpy(req.genesisId.data(), m_currency.genesisBlockHash().data,
              req.genesisId.size());
  req.signingHeight = pqSigningHeight();
  req.deliveryV2Height = m_currency.pqDeliveryV2Height();
  req.upgradeHeights = m_currency.pqUpgradeHeights();
  req.scheme = m_pqDepositScheme;
  for (const auto& a : sourceAddresses) {
    uint32_t bucket = 0;
    if (!pqResolveAddressBucket(a, bucket)) {
      throw std::system_error(make_error_code(error::BAD_ADDRESS),
                              "source address is not owned by this wallet: " + a);
    }
    req.sourceBuckets.push_back(bucket);
  }
  if (!destinationAddress.empty()) {
    uint32_t destinationBucket = 0;
    if (!pqResolveAddressBucket(destinationAddress, destinationBucket)) {
      throw std::system_error(make_error_code(error::CHANGE_ADDRESS_NOT_FOUND),
                              "destination address is not owned by this wallet: " + destinationAddress);
    }
    req.hasDestination = true;
    req.destination = pqChangeTemplate(destinationBucket);
  }
  return req;
}

PqConsolidationPlan WalletGreen::pqConsolidationPlan(const std::vector<std::string>& sourceAddresses,
                                                     uint64_t fee) const {
  throwIfNotInitialized();
  throwIfStopped();
  if (!pqEnabled()) {
    throw std::runtime_error("Spending is unavailable for this wallet");
  }
  const PqConsolidationRequest req = pqConsolidationRequest(sourceAddresses, {}, fee);
  System::EventLock lk(m_readyEvent);
  const auto inputs = m_pqConsumer->lockLedger()->spendableInputs();
  return planPqConsolidation(inputs, req);
}

PqConsolidationResult WalletGreen::consolidatePqOutputs(const std::vector<std::string>& sourceAddresses,
                                                        const std::string& destinationAddress,
                                                        uint64_t fee) {
  throwIfNotInitialized();
  throwIfStopped();
  if (!pqEnabled()) {
    throw std::runtime_error("Spending is unavailable for this wallet");
  }
  CryptoPQ::SeedMaster seed = primarySeedMaster();
  if (seed == CryptoPQ::SeedMaster{}) {
    throw std::runtime_error("tracking wallet cannot spend");
  }
  PqWalletKeys keys = derivePqWalletKeys(seed);
  const PqConsolidationRequest req = pqConsolidationRequest(sourceAddresses, destinationAddress, fee);

  // Build + reserve under the wallet lock, exactly like sendPqTransfer: the
  // spendable set is read and the transaction registered (inputs marked spent)
  // atomically with respect to the sync thread.
  PqConsolidationResult result;
  Crypto::Hash txid;
  std::size_t availableInputCount = 0;
  try {
    System::EventLock lk(m_readyEvent);
    std::vector<PqSpendInput> spendable = m_pqConsumer->lockLedger()->spendableInputs();
    availableInputCount = spendable.size();
    m_logger(INFO) << "Building PQ consolidation: available inputs " << availableInputCount
                   << ", source buckets " << req.sourceBuckets.size()
                   << ", requested fee atomic units " << fee;
    result = buildPqConsolidation(spendable, keys, req);
    txid = getObjectHash(result.transaction.tx);
    auto reader = createTransactionPrefix(result.transaction.tx);
    m_pqConsumer->addUnconfirmedTransaction(*reader);
  } catch (const PqSendError& e) {
    m_logger(WARNING, BRIGHT_YELLOW) << "PQ consolidation rejected: " << e.what()
                                    << ", available inputs " << availableInputCount;
    throw;
  }

  m_logger(INFO) << "PQ consolidation built and reserved: hash " << Common::podToHex(txid)
                 << ", inputs " << result.plan.selectedInputs
                 << ", outputs " << result.plan.resultingOutputs
                 << ", bytes " << toBinaryArray(result.transaction.tx).size()
                 << ", amount atomic units " << result.plan.amount
                 << ", fee atomic units " << result.plan.fee;

  // Relay OUTSIDE the lock; on failure roll the reservation back.
  std::promise<std::error_code> promise;
  auto future = promise.get_future();
  m_node.relayTransaction(result.transaction.tx,
                          [&promise](std::error_code ec) { promise.set_value(ec); });
  std::error_code ec = future.get();
  if (ec) {
    m_logger(ERROR, BRIGHT_RED) << "PQ consolidation relay failed: hash " << Common::podToHex(txid)
                                << ", error " << ec.message() << " (" << ec.value()
                                << "); rolling back ledger reservation";
    System::EventLock lk(m_readyEvent);
    m_pqConsumer->removeUnconfirmedTransaction(txid);
    throw std::system_error(ec, "failed to relay consolidation transaction");
  }
  m_logger(INFO) << "PQ consolidation relay accepted: " << Common::podToHex(txid);
  return result;
}

PqSendResult WalletGreen::preparePqTransfer(const std::vector<PqSendOutput>& recipients,
                                            uint64_t fee, uint64_t unlockHeight,
                                            const std::vector<uint8_t>& extra,
                                            const std::vector<std::string>& sourceAddresses,
                                            const std::string& changeAddress) {
  throwIfNotInitialized();
  throwIfStopped();
  if (!pqEnabled()) {
    throw std::runtime_error("Spending is unavailable for this wallet");
  }
  CryptoPQ::SeedMaster seed = primarySeedMaster();
  if (seed == CryptoPQ::SeedMaster{}) {
    throw std::runtime_error("tracking wallet cannot spend");
  }
  PqWalletKeys keys = derivePqWalletKeys(seed);

  PqSendRequest req;
  req.recipients = recipients;
  req.explicitFee = fee;
  req.unlockHeight = unlockHeight;
  req.extra = extra;
  std::memcpy(req.genesisId.data(), m_currency.genesisBlockHash().data,
              req.genesisId.size());
  req.signingHeight = pqSigningHeight();
  req.deliveryV2Height = m_currency.pqDeliveryV2Height();
  req.upgradeHeights = m_currency.pqUpgradeHeights();
  req.scheme = m_pqDepositScheme;
  for (const auto& address : sourceAddresses) {
    uint32_t bucket = 0;
    if (!pqResolveAddressBucket(address, bucket)) {
      throw std::system_error(make_error_code(error::BAD_ADDRESS),
                              "source address is not owned by this wallet: " + address);
    }
    req.sourceBuckets.push_back(bucket);
  }
  if (!changeAddress.empty()) {
    uint32_t changeBucket = 0;
    if (!pqResolveAddressBucket(changeAddress, changeBucket)) {
      throw std::system_error(make_error_code(error::CHANGE_ADDRESS_NOT_FOUND),
                              "change address is not owned by this wallet: " + changeAddress);
    }
    req.hasChangeDest = true;
    req.changeDest = pqChangeTemplate(changeBucket);
  }

  PqSendResult result;
  std::size_t availableInputCount = 0;
  try {
    System::EventLock lk(m_readyEvent);
    std::vector<PqSpendInput> spendable = m_pqConsumer->lockLedger()->spendableInputs();
    availableInputCount = spendable.size();
    m_logger(INFO) << "Preparing PQ transaction without relay: recipients " << recipients.size()
                   << ", available inputs " << availableInputCount
                   << ", source buckets " << req.sourceBuckets.size()
                   << ", requested fee atomic units " << fee
                   << ", extra bytes " << extra.size();
    result = buildPqSend(spendable, keys, req);
  } catch (const PqSendError& e) {
    m_logger(WARNING, BRIGHT_YELLOW) << "PQ transaction preparation rejected: " << e.what()
                                    << ", available inputs " << availableInputCount;
    throw;
  }

  const Crypto::Hash txid = getObjectHash(result.tx);
  m_logger(INFO) << "PQ transaction prepared without relay: hash " << Common::podToHex(txid)
                 << ", bytes " << toBinaryArray(result.tx).size()
                 << ", sent atomic units " << result.sent
                 << ", fee atomic units " << result.fee;
  return result;
}

const SentPaymentRecord* WalletGreen::getPaymentProofs(const Crypto::Hash& txid) const {
  System::EventLock lk(m_readyEvent);
  return m_sentPayments.find(txid);
}

bool WalletGreen::copyPaymentProofs(const Crypto::Hash& txid, SentPaymentRecord& record) const {
  System::EventLock lk(m_readyEvent);
  const SentPaymentRecord* found = m_sentPayments.find(txid);
  if (!found) return false;
  record = *found;
  return true;
}

Crypto::Hash WalletGreen::importPaymentProofs(const std::string& bytes) {
  Crypto::Hash genesis{}, txid{};
  SentPaymentRecord record;
  std::string why;
  if (!PaymentProofArchive::decodeRecord(bytes, genesis, txid, record, &why) ||
      std::memcmp(genesis.data, m_currency.genesisBlockHash().data, 32) != 0)
    throw std::runtime_error("invalid payment-proof import record");
  Transaction tx;
  std::promise<std::error_code> promise;
  auto future = promise.get_future();
  m_node.getTransaction(txid, tx, [&promise](std::error_code ec) { promise.set_value(ec); });
  const std::error_code ec = future.get();
  if (ec) throw std::system_error(ec, "cannot fetch payment-proof transaction");
  if (std::memcmp(getObjectHash(tx).data, txid.data, 32) != 0)
    throw std::runtime_error("fetched transaction does not match payment-proof txid");
  const PqPaymentProofTransaction proofTx = makePqPaymentProofTransaction(tx);
  CryptoPQ::Hash256 expectedGenesis{};
  std::memcpy(expectedGenesis.data(), genesis.data, expectedGenesis.size());
  for (const auto& entry : record.recipients) {
    CryptoPQ::KemPublicKey viewPub;
    CryptoPQ::DsaPublicKey spendPub;
    uint64_t subaddrT = 0;
    if (!resolvePqRecipient(m_node, m_currency.isTestnet(), entry.address,
                            viewPub, spendPub, subaddrT))
      throw std::runtime_error("payment-proof recipient cannot be resolved");
    PqPaymentProof proof;
    if (!decodePqPaymentProof(entry.proof, m_currency.isTestnet(), proof) ||
        verifyPqPaymentProof(proof, expectedGenesis, proofTx,
                             ResolvedRecipient{viewPub, spendPub, subaddrT}) != entry.amount)
      throw std::runtime_error("payment-proof import verification failed");
  }
  System::EventLock lk(m_readyEvent);
  if (!m_sentPayments.recordChecked(txid, record))
    throw std::runtime_error("conflicting in-wallet payment-proof record");
  return txid;
}

bool WalletGreen::deletePaymentProofs(const Crypto::Hash& txid, std::size_t recipientIndex) {
  System::EventLock lk(m_readyEvent);
  const SentPaymentRecord* found = m_sentPayments.find(txid);
  if (!found) return false;
  if (recipientIndex != static_cast<std::size_t>(-1) && recipientIndex >= found->recipients.size())
    throw std::runtime_error("payment-proof recipient index is out of range");
  if (recipientIndex == static_cast<std::size_t>(-1) || found->recipients.size() == 1) {
    return m_sentPayments.remove(txid);
  }
  SentPaymentRecord remaining = *found;
  remaining.recipients.erase(remaining.recipients.begin() + recipientIndex);
  m_sentPayments.record(txid, std::move(remaining));
  return true;
}

size_t WalletGreen::pqHistoryIndex(const Crypto::Hash& txid) const {
  if (!m_pqConsumer) {
    return WALLET_INVALID_TRANSACTION_ID;
  }
  System::EventLock lk(m_readyEvent);
  return m_pqConsumer->historyIndex(txid).value_or(WALLET_INVALID_TRANSACTION_ID);
}

PqSendResult WalletGreen::registerPqAccountPaid() {
  throwIfNotInitialized();
  throwIfStopped();
  if (!pqEnabled()) {
    throw std::runtime_error("Registration is unavailable for this wallet");
  }
  CryptoPQ::SeedMaster seed = primarySeedMaster();
  if (seed == CryptoPQ::SeedMaster{}) {
    throw std::runtime_error("tracking wallet cannot register account numbers");
  }
  PqWalletKeys keys = derivePqWalletKeys(seed);

  // A paid registration is a fee-paying TX_PQ whose extra holds the registration
  // tag (consensus records it first-reg-wins). Pay one atomic unit back to
  // ourselves so the transaction has a real output + fee.
  std::vector<uint8_t> extra;
  addPqAccountRegistrationToExtra(extra, keys.viewPub, keys.spendPub);
  PqSendOutput self{keys.viewPub, keys.spendPub, 1 /*atomic unit*/, 0 /*T*/, 0 /*unlock*/};
  return sendPqTransfer({self}, 0 /*auto fee*/, 0 /*unlock*/, extra);
}

void WalletGreen::setPqDepositScheme(PqDepositScheme scheme) {
  throwIfNotInitialized();
  throwIfStopped();
  if (m_pqDepositSchemeChosen) {
    throw std::runtime_error("deposit scheme is immutable after container creation");
  }
  m_pqDepositScheme = scheme;
  m_pqDepositSchemeChosen = true;
  normalizePqDepositCursor();
  syncPqDepositConfigToState();
}

void WalletGreen::normalizePqDepositCursor() {
  m_pqNextDepositIndex = std::max(m_pqNextDepositIndex, getPqFirstDepositIndex());
}

uint32_t WalletGreen::reservePqDepositIndex() {
  throwIfNotInitialized();
  throwIfStopped();
  if (getAddressCount() == 0) {
    throw std::runtime_error("wallet has no addresses");
  }
  // A tracking (view-only) wallet holds no master seed. AggregatedMultikey mints a
  // fresh ML-DSA spend key per deposit, which only the seed can derive, so that
  // scheme stays spend-wallet only. SingleKeyIndex deposits are just a subaddress
  // index T under the ONE key pair the tracking credential already carries: the
  // reservation is a counter bump plus a scanner re-point, no secret involved.
  if (getAddressSpendKey(0).secretKey == NULL_SECRET_KEY &&
      m_pqDepositScheme != PqDepositScheme::SingleKeyIndex) {
    throw std::runtime_error("tracking wallet cannot create deposit addresses");
  }
  // The first call chooses the default scheme implicitly if it was never set, so
  // the persisted metadata records the scheme even for default (aggregated) wallets.
  m_pqDepositSchemeChosen = true;
  normalizePqDepositCursor();
  if (m_pqNextDepositIndex == std::numeric_limits<uint32_t>::max()) {
    throw std::runtime_error("deposit index space exhausted");
  }
  uint32_t reserved = m_pqNextDepositIndex++;
  syncPqDepositConfigToState();  // the scanner must now watch the new deposit key
  return reserved;
}

std::string WalletGreen::pqDepositAddress(uint32_t index, uint32_t regBlockHeight,
                                          uint32_t regTxIndex) const {
  throwIfNotInitialized();
  throwIfStopped();
  if (getAddressCount() == 0) {
    return std::string();
  }
  if (m_pqDepositScheme == PqDepositScheme::SingleKeyIndex) {
    // Spec 2: one keypair; the deposit identity is the H-I-A-T-C account number.
    // Every ingredient is public — the fingerprint over (spendPub, viewPub) and the
    // registration coords — so this renders identically in a tracking wallet.
    PqTrackingKeys keys;
    if (!getPqTrackingKeys(keys)) {
      return std::string();
    }
    const uint32_t fingerprint = CryptoNote::pqAccountFingerprint(
        m_currency.isTestnet(),
        keys.spendPub.data(), keys.spendPub.size(),
        keys.viewPub.data(), keys.viewPub.size());
    return CryptoNote::AccountNumber{regBlockHeight, regTxIndex}
        .toStringWithIndex(index, fingerprint);
  }

  // Spec 1: shared view key + a per-deposit ML-DSA spend key. The address carries
  // the deposit spend key so each deposit has its own spend authority — that key
  // comes off the master seed, so this branch needs a spending wallet.
  CryptoPQ::SeedMaster seed = primarySeedMaster();
  if (seed == CryptoPQ::SeedMaster{}) {
    return std::string();  // tracking wallet: cannot derive deposit spend keys
  }
  PqWalletKeys base = derivePqWalletKeys(seed);
  auto depositSpend = CryptoPQ::deriveDepositSpendKeys(base.seedMaster, index);
  PqAddress addr = makePqAddress(CryptoNote::parameters::CRYPTONOTE_PUBLIC_ADDRESS_BASE58_PREFIX,
                                 base.viewPub, depositSpend.first);
  return encodePqAddress(addr, pqBech32Hrp(m_currency.isTestnet()));
}

uint32_t WalletGreen::pqAccountFingerprint() const {
  throwIfNotInitialized();
  throwIfStopped();
  // The fingerprint is a hash over the two PUBLIC keys, both of which a tracking
  // credential carries, so an audit-only wallet computes the same A as the
  // spending wallet it was exported from.
  PqTrackingKeys keys;
  if (!getPqTrackingKeys(keys)) {
    return 0;
  }
  return CryptoNote::pqAccountFingerprint(m_currency.isTestnet(),
                                          keys.spendPub.data(), keys.spendPub.size(),
                                          keys.viewPub.data(), keys.viewPub.size());
}

PqSendOutput WalletGreen::pqChangeTemplate(uint32_t depositIndex) const {
  // Built exactly like a payment to that bucket's address, so the wallet re-scans the
  // change output back into the same bucket. The view key is shared across buckets.
  PqWalletKeys keys = derivePqWalletKeys(primarySeedMaster());
  PqSendOutput o{};
  o.amount = 0;
  o.unlockHeight = 0;
  o.recipientViewPub = keys.viewPub;
  if (depositIndex == PQ_PRIMARY_DEPOSIT) {
    o.recipientSpendPub = keys.spendPub;
    o.subaddrIndexT = 0;
  } else if (m_pqDepositScheme == PqDepositScheme::SingleKeyIndex) {
    // One spend key; the deposit is the subaddress index T carried in the output.
    o.recipientSpendPub = keys.spendPub;
    o.subaddrIndexT = depositIndex;
  } else {
    // AggregatedMultikey: the deposit has its own spend key (T = 0).
    o.recipientSpendPub = CryptoPQ::deriveDepositSpendKeys(keys.seedMaster, depositIndex).first;
    o.subaddrIndexT = 0;
  }
  return o;
}

uint64_t WalletGreen::pqDepositBalance(uint32_t index) const {
  return m_pqConsumer ? m_pqConsumer->lockLedger()->depositBalance(index) : 0;
}

std::map<uint32_t, uint64_t> WalletGreen::pqDepositBalances() const {
  return m_pqConsumer ? m_pqConsumer->lockLedger()->depositBalances() : std::map<uint32_t, uint64_t>{};
}

Transaction WalletGreen::buildPqFreeRegTransaction(const Crypto::Hash& refBlockHash) const {
  throwIfNotInitialized();
  throwIfStopped();
  if (getAddressCount() == 0) {
    throw std::runtime_error("wallet has no addresses");
  }
  CryptoPQ::SeedMaster seed = primarySeedMaster();
  if (seed == CryptoPQ::SeedMaster{}) {
    throw std::runtime_error("tracking wallet cannot register account numbers");
  }
  PqWalletKeys keys = derivePqWalletKeys(seed);
  // Shared anti-spam PoW grind (same helper simplewallet uses → same target).
  uint64_t nonce = grindFreeRegPow(keys.viewPub, keys.spendPub, refBlockHash);
  return buildFreeRegTransaction(keys.viewPub, keys.spendPub, refBlockHash, nonce);
}

void WalletGreen::startBlockchainSynchronizer() {
  if (m_walletsContainer.empty() || m_blockchainSynchronizerStarted) {
    return;
  }
  if (m_offlineMode) {
    m_logger(DEBUGGING) << "Offline mode: not starting BlockchainSynchronizer";
    return;
  }
  // A key record alone is not enough to scan with. The PQ consumer is the only
  // consumer this wallet ever registers, so starting without it just reaches
  // BlockchainSynchronizer::start()'s "no consumers" guard — which describes the
  // symptom, not the cause. A zero-seed record with no tracking credential is a
  // view-only container whose credential is missing or unreadable; say so.
  if (!m_pqConsumer) {
    const char* message =
        "Cannot start synchronization: the container has no scanning identity. A view-only "
        "container needs its tracking credential; regenerate it from the spending wallet.";
    m_logger(ERROR, BRIGHT_RED) << message;
    throw std::system_error(make_error_code(error::INTERNAL_WALLET_ERROR), message);
  }
  m_logger(DEBUGGING) << "Starting BlockchainSynchronizer";
  m_blockchainSynchronizer.start();
  m_blockchainSynchronizerStarted = true;
}

void WalletGreen::stopBlockchainSynchronizer() {
  if (m_blockchainSynchronizerStarted) {
    m_logger(DEBUGGING) << "Stopping BlockchainSynchronizer";
    m_blockchainSynchronizer.stop();
    m_blockchainSynchronizerStarted = false;
  }
}

void WalletGreen::addUnconfirmedTransaction(const ITransactionReader& transaction) {
  try {
    auto addUnconfirmedTransactionCompleted = std::promise<std::error_code>();
    auto addUnconfirmedTransactionWaitFuture = addUnconfirmedTransactionCompleted.get_future();

    addUnconfirmedTransactionWaitFuture = m_blockchainSynchronizer.addUnconfirmedTransaction(transaction);

    std::error_code ec = addUnconfirmedTransactionWaitFuture.get();

    if (ec) {
      m_logger(ERROR, BRIGHT_RED) << "Failed to add unconfirmed transaction: " << ec << ", " << ec.message();
      throw std::system_error(ec, "Failed to add unconfirmed transaction");
    }
  } catch (const std::exception& e) {
    m_logger(ERROR, BRIGHT_RED) << "Failed to add unconfirmed transaction: " << e.what();
  }

  m_logger(DEBUGGING) << "Unconfirmed transaction added to BlockchainSynchronizer, hash " << transaction.getTransactionHash();
}

void WalletGreen::removeUnconfirmedTransaction(const Crypto::Hash& transactionHash) {
  System::RemoteContext<void> context(m_dispatcher, [this, &transactionHash] {
    m_blockchainSynchronizer.removeUnconfirmedTransaction(transactionHash).get();
  });

  context.get();
  m_logger(DEBUGGING) << "Unconfirmed transaction removed from BlockchainSynchronizer, hash " << transactionHash;
}

void WalletGreen::throwIfStopped() const {
  if (m_stopped) {
    m_logger(DEBUGGING, BRIGHT_RED) << "WalletGreen is already stopped";
    throw std::system_error(make_error_code(error::OPERATION_CANCELLED));
  }
}

void WalletGreen::throwIfTrackingMode() const {
  if (getTrackingMode() == WalletTrackingMode::TRACKING) {
    m_logger(ERROR, BRIGHT_RED) << "WalletGreen is in tracking mode";
    throw std::system_error(make_error_code(error::TRACKING_MODE));
  }
}

bool WalletGreen::isTracking() const {
  return getTrackingMode() == WalletTrackingMode::TRACKING;
}

WalletGreen::WalletTrackingMode WalletGreen::getTrackingMode() const {
  if (m_walletsContainer.get<RandomAccessIndex>().empty()) {
    return WalletTrackingMode::NO_ADDRESSES;
  }

  return m_walletsContainer.get<RandomAccessIndex>().begin()->tracking ?
        WalletTrackingMode::TRACKING : WalletTrackingMode::NOT_TRACKING;
}

std::vector<TransactionsInBlockInfo> WalletGreen::getTransactionsInBlocks(uint32_t blockIndex, size_t count) const {
  if (count == 0) {
    m_logger(ERROR, BRIGHT_RED) << "Bad argument: block count must be greater than zero";
    throw std::system_error(make_error_code(error::WRONG_PARAMETERS), "blocks count must be greater than zero");
  }

  std::vector<TransactionsInBlockInfo> result;

  if (blockIndex >= m_blockchain.size()) {
    return result;
  }

  uint32_t stopIndex = static_cast<uint32_t>(std::min(m_blockchain.size(), blockIndex + count));

  if (!m_pqConsumer) {
    return result;
  }

  // PQ-native: group the ledger's confirmed history rows by block height. The
  // wallet's block-hash list (m_blockchain) still tracks the chain, so heights
  // map to hashes the same way. Each tx carries one WalletTransfer per OUR address
  // it touched (counterparties aren't recoverable from owned-output scanning).
  const auto& hist = m_pqConsumer->historySnapshot();
  for (uint32_t height = blockIndex; height < stopIndex; ++height) {
    TransactionsInBlockInfo info;
    info.blockHash = m_blockchain[height];
    for (const auto& row : hist) {
      if (row.height != height) {
        continue;
      }
      WalletTransactionWithTransfers w;
      w.transaction = pqRowToWalletTx(row);
      w.transfers = pqTransfersForTx(row.txid, row.netAmount);
      info.transactions.push_back(std::move(w));
    }
    result.push_back(std::move(info));
  }
  return result;
}

Crypto::Hash WalletGreen::getBlockHashByIndex(uint32_t blockIndex) const {
  assert(blockIndex < m_blockchain.size());
  return m_blockchain.get<BlockHeightIndex>()[blockIndex];
}

void WalletGreen::initBlockchain() {
  if (m_pqConsumer) {
    // The PQ consumer owns the wallet's sync cursor; its known block hashes seed the
    // local block list. Duplicate hashes (e.g. a genesis already pushed by initWithKeys)
    // are skipped by the container's unique block-hash index.
    std::vector<Crypto::Hash> blockchain = m_blockchainSynchronizer.getConsumerKnownBlocks(*m_pqConsumer);
    m_blockchain.insert(m_blockchain.end(), blockchain.begin(), blockchain.end());
  }

  // The block list must NEVER be empty. A container that has never completed a sync
  // (no consumer yet, or a consumer that knows no blocks because the daemon was
  // unreachable) would otherwise leave it so, and getBlockCount() would report 0 —
  // its assert() is compiled out in Release, so nothing catches it. Every caller that
  // asks for "the last block" then computes count - 1, underflows to 0xFFFFFFFF, and
  // reads past the end of an empty result. Genesis is the same seed initContainer()
  // and the no-records branch of load() use, so this just restores the invariant.
  if (m_blockchain.empty()) {
    m_blockchain.push_back(m_currency.genesisBlockHash());
    m_logger(DEBUGGING) << "No blocks known yet; seeding the block list with the genesis hash";
  }
}

bool WalletGreen::isMyAddress(const std::string& addressString) const {
  // PQ-native: an address is ours if it matches our primary PQ address or one of
  // our issued deposit subaddresses.
  uint32_t bucket = 0;
  return !addressString.empty() && pqResolveAddressBucket(addressString, bucket);
}

/* The blockchain events are sent to us from the blockchain synchronizer,
   but they appear to not get executed on the dispatcher until the synchronizer
   stops. After some investigation, it appears that we need to run this
   archaic line of code to run other code on the dispatcher? */
void WalletGreen::updateInternalCache() {
    System::RemoteContext<void> updateInternalBC(m_dispatcher, [this] () {});
    updateInternalBC.get();
}

size_t WalletGreen::getMaxTxSize()
{
  return m_upperTransactionSizeLimit;
}

bool WalletGreen::txIsTooLarge(const TransactionParameters& sendingTransaction)
{
  return getTxSize(sendingTransaction) > getMaxTxSize();
}

size_t WalletGreen::getTxSize(const TransactionParameters& /*sendingTransaction*/)
{
  // PQ transactions are built and size/count-coarsened internally by buildPqSend,
  // so the front-end never needs to pre-split by size: report 0 (never "too large").
  return 0;
}

void WalletGreen::clearCacheAndShutdown()
{
  stopBlockchainSynchronizer();
  m_blockchainSynchronizer.removeObserver(this);

  clearCaches(true, true);

  m_walletsContainer.clear();

  shutdown();
}

void WalletGreen::createViewWallet(const std::string& /*password*/,
                                   const std::string /*address*/,
                                   const Crypto::SecretKey& /*viewSecretKey*/,
                                   const std::string& /*path*/)
{
    // Classical (view-key + address) view wallets do not exist on a PQ chain; an
    // audit-only wallet is created from a PQ tracking key (initializeWithPqTrackingKey).
    throw std::system_error(make_error_code(std::errc::function_not_supported),
      "Classical view wallets are not supported on the post-quantum wallet; import a PQ tracking key instead");
}

} //namespace CryptoNote
