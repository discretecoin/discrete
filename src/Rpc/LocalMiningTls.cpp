// Copyright (c) 2026, The Discrete developers

#include "LocalMiningTls.h"

#include "Common/PrivateFile.h"
#include "Common/Util.h"
#include <boost/filesystem.hpp>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <sstream>
#include <stdexcept>
#ifdef _WIN32
#include <chrono>
#include <cstddef>
#include <cstring>
#include <thread>
#include <vector>
#include <windows.h>
#endif

namespace CryptoNote {
namespace {

boost::filesystem::path targetPath(const boost::filesystem::path& directory, uint16_t rpcPort) {
  return directory / ("local-mining-rpc-" + std::to_string(rpcPort) + ".pem");
}

#if defined(_WIN32) && defined(_WIN32_WINNT) && _WIN32_WINNT >= 0x0600
bool replaceOpenTrustRecord(const boost::filesystem::path& staged, const boost::filesystem::path& path) {
  // Older SDK targets hide FileRenameInfoEx and the Flags member of FILE_RENAME_INFO.
  constexpr auto renameInfoEx = static_cast<FILE_INFO_BY_HANDLE_CLASS>(22);
  constexpr DWORD replaceIfExists = 0x1;
  constexpr DWORD posixSemantics = 0x2;
  constexpr DWORD flags = replaceIfExists | posixSemantics;
  constexpr size_t nameOffset = offsetof(FILE_RENAME_INFO, FileName);
  const auto destination = boost::filesystem::absolute(path).make_preferred().wstring();
  const auto nameSize = static_cast<DWORD>(destination.size() * sizeof(wchar_t));
  FILE_RENAME_INFO info{};
  info.FileNameLength = nameSize;
  std::vector<char> request(nameOffset + nameSize + sizeof(wchar_t));
  std::memcpy(request.data(), &info, nameOffset);
  std::memcpy(request.data(), &flags, sizeof(flags));
  std::memcpy(request.data() + nameOffset, destination.c_str(), nameSize);

  const HANDLE file = CreateFileW(staged.c_str(), DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                  nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (file == INVALID_HANDLE_VALUE) return false;
  const bool replaced = SetFileInformationByHandle(file, renameInfoEx, request.data(),
                                                   static_cast<DWORD>(request.size())) != 0;
  CloseHandle(file);
  return replaced;
}
#endif

}

LocalMiningTlsIdentity createLocalMiningTlsIdentity() {
  using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
  using Certificate = std::unique_ptr<X509, decltype(&X509_free)>;
  using Name = std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)>;
  using Extension = std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)>;
  using Buffer = std::unique_ptr<BIO, decltype(&BIO_free)>;

  Key key(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "prime256v1"), EVP_PKEY_free);
  Certificate cert(X509_new(), X509_free);
  if (!key || !cert || X509_set_version(cert.get(), 2) != 1 ||
      ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1) != 1 ||
      X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60) == nullptr ||
      X509_gmtime_adj(X509_getm_notAfter(cert.get()), 31536000L) == nullptr ||
      X509_set_pubkey(cert.get(), key.get()) != 1) {
    throw std::runtime_error("Cannot create the local mining TLS certificate");
  }

  Name subject(X509_NAME_new(), X509_NAME_free);
  static const unsigned char commonName[] = "Discrete local mining RPC";
  Extension san(X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name,
                                   "DNS:localhost"), X509_EXTENSION_free);
  if (!subject || !san ||
      X509_NAME_add_entry_by_txt(subject.get(), "CN", MBSTRING_ASC, commonName, -1, -1, 0) != 1 ||
      X509_set_subject_name(cert.get(), subject.get()) != 1 ||
      X509_set_issuer_name(cert.get(), subject.get()) != 1 ||
      X509_add_ext(cert.get(), san.get(), -1) != 1 ||
      X509_sign(cert.get(), key.get(), EVP_sha256()) <= 0) {
    throw std::runtime_error("Cannot sign the local mining TLS certificate");
  }

  auto context = std::make_unique<boost::asio::ssl::context>(boost::asio::ssl::context::tls_server);
  SSL_CTX* server = context->native_handle();
  if (SSL_CTX_set_min_proto_version(server, TLS1_2_VERSION) != 1 ||
      SSL_CTX_use_certificate(server, cert.get()) != 1 ||
      SSL_CTX_use_PrivateKey(server, key.get()) != 1 ||
      SSL_CTX_check_private_key(server) != 1) {
    throw std::runtime_error("Cannot configure the local mining TLS identity");
  }

  Buffer pem(BIO_new(BIO_s_mem()), BIO_free);
  char* bytes = nullptr;
  if (!pem || PEM_write_bio_X509(pem.get(), cert.get()) != 1) {
    throw std::runtime_error("Cannot encode the local mining TLS certificate");
  }
  const auto size = BIO_get_mem_data(pem.get(), &bytes);
  if (size <= 0) {
    throw std::runtime_error("The local mining TLS certificate is empty");
  }
  return {std::move(context), std::string(bytes, static_cast<size_t>(size))};
}

void publishLocalMiningTlsTarget(const boost::filesystem::path& directory, uint16_t rpcPort,
                                const LocalMiningTlsTarget& target) {
  const auto path = targetPath(directory, rpcPort);
  boost::filesystem::create_directories(directory);
  const auto staged = directory /
      boost::filesystem::unique_path(".local-mining-rpc-%%%%-%%%%-%%%%");
  Common::writeNewPrivateFile(staged.string(), [&](std::ostream& out) {
    out << rpcPort << ' ' << target.port << '\n' << target.certificate;
  });
  try {
    const auto replacement = staged.string();
    const auto destination = path.string();
    auto error = Tools::replace_file(replacement, destination);
#ifdef _WIN32
    const auto replacementBlocked = [&] {
      return error.value() == ERROR_SHARING_VIOLATION || error.value() == ERROR_ACCESS_DENIED;
    };
    if (replacementBlocked()) {
#if defined(_WIN32_WINNT) && _WIN32_WINNT >= 0x0600
      // Open readers keep their existing snapshot while new readers see the rotated record.
      if (replaceOpenTrustRecord(staged, path)) return;
#endif
      // A legacy reader or filesystem may not allow replacement until the read finishes.
      using namespace std::chrono_literals;
      const auto deadline = std::chrono::steady_clock::now() + 5s;
      while (replacementBlocked() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(20ms);
        error = Tools::replace_file(replacement, destination);
      }
    }
#endif
    if (error) throw std::system_error(error, "Cannot publish the local mining TLS certificate");
  } catch (...) {
    boost::system::error_code ignored;
    boost::filesystem::remove(staged, ignored);
    throw;
  }
}

LocalMiningTlsTarget readLocalMiningTlsTarget(uint16_t rpcPort) {
  bool privateAccess = false;
  const auto record = Common::readWalletFile(targetPath(Tools::getDefaultDataDirectory(), rpcPort).string(),
                                            privateAccess, Common::WalletFileSharing::AllowReplacement);
  const auto lineEnd = record.find('\n');
  if (!privateAccess || lineEnd == std::string::npos || record.size() > 8192) {
    throw std::runtime_error("Invalid local mining TLS registration");
  }
  uint16_t publishedRpcPort = 0;
  uint16_t tlsPort = 0;
  std::istringstream header(record.substr(0, lineEnd));
  if (!(header >> publishedRpcPort >> tlsPort) ||
      !(header >> std::ws).eof() || publishedRpcPort != rpcPort || tlsPort == 0) {
    throw std::runtime_error("Invalid local mining TLS port");
  }
  const std::string certificate = record.substr(lineEnd + 1);
  if (certificate.compare(0, 27, "-----BEGIN CERTIFICATE-----") != 0) {
    throw std::runtime_error("Missing local mining TLS certificate");
  }
  return {tlsPort, certificate};
}

} // namespace CryptoNote
