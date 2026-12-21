// Copyright (c) 2012-2016, The CryptoNote developers, The Bytecoin developers
// Copyright (c) 2016-2026, The Karbo developers
//
// This file is part of Karbo.

#include "HttpClient.h"
#include "HttpParser.h"
#include <System/ContextGroup.h>
#include <System/InterruptedException.h>
#include <System/Ipv4Resolver.h>
#include <System/Ipv4Address.h>
#include <System/TcpConnector.h>
#include <System/Timer.h>
#include <System/SslTcpStreambuf.h>

#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#if defined(WIN32)
#include <windows.h>
#include <wincrypt.h>
#endif

namespace CryptoNote {

#if defined(WIN32)
namespace {

void loadWindowsRootCertificates(boost::asio::ssl::context& context) {
  HCERTSTORE certStore = CertOpenSystemStoreA(0, "ROOT");
  if (certStore == nullptr) {
    throw std::runtime_error("Cannot open the Windows ROOT certificate store");
  }

  X509_STORE* target = SSL_CTX_get_cert_store(context.native_handle());
  if (target == nullptr) {
    CertCloseStore(certStore, 0);
    throw std::runtime_error("OpenSSL certificate store is unavailable");
  }

  PCCERT_CONTEXT certContext = nullptr;
  size_t usable = 0;
  while ((certContext = CertEnumCertificatesInStore(certStore, certContext)) != nullptr) {
    const unsigned char* encoded = certContext->pbCertEncoded;
    X509* cert = d2i_X509(nullptr, &encoded, certContext->cbCertEncoded);
    if (cert == nullptr) {
      ERR_clear_error();
      continue;
    }

    ++usable;
    if (X509_STORE_add_cert(target, cert) != 1) {
      // Duplicate roots are harmless. Clear OpenSSL's per-thread error queue.
      ERR_clear_error();
    }
    X509_free(cert);
  }

  CertCloseStore(certStore, 0);

  if (usable == 0) {
    throw std::runtime_error("No usable certificates found in the Windows ROOT store");
  }
}

} // namespace
#endif

  ConnectException::ConnectException(const std::string& whatArg) 
    : std::runtime_error(whatArg.c_str()) {
  }

  HttpClient::HttpClient(System::Dispatcher& dispatcher,
    const std::string& address,
    uint16_t port)
    : m_dispatcher(dispatcher),
    m_address(address),
    m_port(port),
    m_useSsl(false) {
  }

  HttpClient::HttpClient(System::Dispatcher& dispatcher,
    const std::string& address,
    uint16_t port,
    const std::string& certificate,
    const std::string& keyFile,
    bool sslVerify,
    CertificateSource source)
    : m_dispatcher(dispatcher),
    m_address(address),
    m_port(port),
    m_useSsl(true),
    m_sslVerify(sslVerify),
    m_certFile(source == CertificateSource::File ? certificate : std::string{}),
    m_keyFile(keyFile) {

    try {
      m_sslContext = std::make_unique<boost::asio::ssl::context>(
        boost::asio::ssl::context::tls_client);

      if (sslVerify) {
      // Enable certificate verification
        m_sslContext->set_verify_mode(boost::asio::ssl::verify_peer);

        if (source == CertificateSource::Pem) {
          m_sslContext->add_certificate_authority(boost::asio::buffer(certificate));
        }
        else if (!certificate.empty()) {
        // Use custom CA certificate file
          m_sslContext->load_verify_file(certificate);
        }
        else {
        // OpenSSL does not automatically consume the Windows certificate store.
#if defined(WIN32)
          loadWindowsRootCertificates(*m_sslContext);
#else
          m_sslContext->set_default_verify_paths();
#endif
        }
      }
      else {
      // Disable certificate verification (for self-signed certs, testing, etc.)
        m_sslContext->set_verify_mode(boost::asio::ssl::verify_none);
      }

    // Load private key if provided (for client certificate authentication)
    // This is separate from verification - it's for mutual TLS
      if (!keyFile.empty()) {
        m_sslContext->use_private_key_file(keyFile, boost::asio::ssl::context::pem);
      }

    }
    catch (const std::exception& e) {
      throw ConnectException("Failed to initialize SSL context: " + std::string(e.what()));
    }
  }

  HttpClient::~HttpClient() {
    if (m_connected) {
      disconnect();
    }
  }

  // Host header value for this connection. The port is included unless it is the
  // default for the scheme, which is what every other client does and what name-based
  // virtual hosts expect.
  std::string HttpClient::hostHeaderValue() const {
    const uint16_t defaultPort = m_useSsl ? 443 : 80;
    if (m_port == defaultPort) {
      return m_address;
    }
    return m_address + ":" + std::to_string(m_port);
  }

  void HttpClient::request(const HttpRequest& req, HttpResponse& res) {
    if (!m_connected) {
      if (m_useSsl) {
        connectSsl();
      }
      else {
        connect();
      }
    }

    // HTTP/1.1 requires Host, and the request is serialized as HTTP/1.1. A daemon
    // reached directly does not mind its absence, but anything name-based in front
    // of one — the reverse proxy terminating TLS on the project endpoints, for
    // instance — answers 400 without it. Set it here rather than at every call
    // site: this is the only place that knows which host the connection went to.
    HttpRequest withHost = req;
    if (withHost.getHeaders().count("Host") == 0) {
      withHost.addHeader("Host", hostHeaderValue());
    }
    const HttpRequest& outgoing = withHost;

    try {
      std::iostream stream(m_useSsl ?
        static_cast<std::streambuf*>(m_sslStreamBuf.get()) :
        static_cast<std::streambuf*>(m_streamBuf.get()));
      HttpParser parser;

      bool timedOut = runWithTimeout([&] {
        stream << outgoing;
        stream.flush();

        if (!stream) {
          throw std::runtime_error("Failed to send request");
        }

        parser.receiveResponse(stream, res);
      });

      if (timedOut) {
        throw std::runtime_error("HTTP request timed out waiting for a response");
      }
    }
    catch (const std::exception&) {
      disconnect();
      throw;
    }
  }

  bool HttpClient::runWithTimeout(const std::function<void()>& operation) {
    // Declared before the ContextGroup so the group -- and with it the sleeping
    // watchdog -- is torn down first, mirroring HttpServer::readWithWatchdog.
    System::Timer timer(m_dispatcher);
    System::ContextGroup watchdog(m_dispatcher);
    bool expired = false;

    watchdog.spawn([&] {
      try {
        timer.sleep(m_requestTimeout);
        expired = true;
        // Force the blocked read/write to fail, the same lever HttpServer uses
        // to unblock a pending read from its own watchdog.
        boost::system::error_code ec;
        m_connection.getSocket().shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
        m_connection.getSocket().close(ec);
      } catch (const System::InterruptedException&) {
        // operation() finished in time; the watchdog was cancelled below.
      }
    });

    std::exception_ptr failure;
    try {
      operation();
    } catch (...) {
      failure = std::current_exception();
    }

    // Cancel and let the watchdog finish before its verdict is read.
    watchdog.interrupt();
    watchdog.wait();

    if (expired) {
      // Whatever operation() threw here is just the aborted-connection noise;
      // the timeout itself is the real story, reported by the caller.
      return true;
    }

    if (failure) {
      std::rethrow_exception(failure);
    }

    return false;
  }

  void HttpClient::connect() {
    try {
      auto ipAddr = System::Ipv4Resolver(m_dispatcher).resolve(m_address);
      m_connection = System::TcpConnector(m_dispatcher).connect(ipAddr, m_port);
      m_streamBuf.reset(new System::TcpStreambuf(m_connection));
      m_connected = true;
    }
    catch (const std::exception& e) {
      throw ConnectException(e.what());
    }
  }

  void HttpClient::connectSsl() {
    try {
      // Establish TCP connection
      auto ipAddr = System::Ipv4Resolver(m_dispatcher).resolve(m_address);
      m_connection = System::TcpConnector(m_dispatcher).connect(ipAddr, m_port);

      // Create SSL stream buffer (wraps the socket)
      m_sslStreamBuf.reset(new System::SslTcpStreambuf(
        m_dispatcher,
        m_connection,
        *m_sslContext,
        false,
        m_address,
        m_sslVerify));

      // Perform SSL handshake
      m_sslStreamBuf->handshake();

      m_connected = true;

    }
    catch (const std::exception& e) {
      throw ConnectException(std::string("SSL connection failed: ") + e.what());
    }
  }

  bool HttpClient::isConnected() const {
    return m_connected;
  }

  void HttpClient::setRequestTimeout(std::chrono::milliseconds timeout) {
    m_requestTimeout = timeout;
  }

  void HttpClient::disconnect() {
    m_sslStreamBuf.reset();
    m_streamBuf.reset();

    try {
      m_connection.write(nullptr, 0); // Socket shutdown
    }
    catch (const std::exception&) {
      // Ignoring possible exception
    }

    try {
      m_connection = System::TcpConnection();
    }
    catch (const std::exception&) {
      // Ignoring possible exception
    }

    m_connected = false;
  }

} // namespace CryptoNote
