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

#include "LevinProtocol.h"
#include <algorithm>
#include <atomic>
#include <System/TcpConnection.h>
#include "P2pTransport.h"

using namespace CryptoNote;

namespace {

const uint64_t LEVIN_SIGNATURE = 0x0101010101012101LL;  //Bender's nightmare
const uint32_t LEVIN_PACKET_REQUEST = 0x00000001;
const uint32_t LEVIN_PACKET_RESPONSE = 0x00000002;
const uint32_t LEVIN_DEFAULT_MAX_PACKET_SIZE = 100000000;      //100MB by default
const uint32_t LEVIN_PROTOCOL_VER_1 = 1;
// Charge both buffers during reallocation, and retain the final charge until dispatch returns.
constexpr size_t MAX_RECEIVE_BUFFER_BYTES = 4 * LEVIN_DEFAULT_MAX_PACKET_SIZE;
std::atomic<size_t> receiveBufferBytes{0};

#pragma pack(push)
#pragma pack(1)
struct bucket_head2
{
  uint64_t m_signature;
  uint64_t m_cb;
  bool     m_have_to_return_data;
  uint32_t m_command;
  int32_t  m_return_code;
  uint32_t m_flags;
  uint32_t m_protocol_version;
};
#pragma pack(pop)

}

LevinProtocol::Command::~Command() {
  BinaryArray().swap(buf);
  receiveBufferBytes.fetch_sub(chargedBytes, std::memory_order_relaxed);
}

void LevinProtocol::Command::reservePayload(size_t capacity) {
  size_t used = receiveBufferBytes.load(std::memory_order_relaxed);
  do {
    if (capacity > MAX_RECEIVE_BUFFER_BYTES - used) {
      throw std::runtime_error("P2P receive buffer budget exhausted");
    }
  } while (!receiveBufferBytes.compare_exchange_weak(used, used + capacity, std::memory_order_relaxed));
  try {
    buf.reserve(capacity);
  } catch (...) {
    receiveBufferBytes.fetch_sub(capacity, std::memory_order_relaxed);
    throw;
  }
  receiveBufferBytes.fetch_sub(chargedBytes, std::memory_order_relaxed);
  chargedBytes = capacity;
}

bool LevinProtocol::Command::needReply() const {
  return !(isNotify || isResponse);
}

LevinProtocol::LevinProtocol(System::TcpConnection& connection) 
  : m_conn(&connection) {}

LevinProtocol::LevinProtocol(P2pTransport& connection)
  : m_transport(&connection) {}

void LevinProtocol::sendMessage(uint32_t command, const BinaryArray& out, bool needResponse) {
  bucket_head2 head = { 0 };
  head.m_signature = LEVIN_SIGNATURE;
  head.m_cb = out.size();
  head.m_have_to_return_data = needResponse;
  head.m_command = command;
  head.m_protocol_version = LEVIN_PROTOCOL_VER_1;
  head.m_flags = LEVIN_PACKET_REQUEST;

  // write header and body in one operation
  BinaryArray writeBuffer;
  writeBuffer.reserve(sizeof(head) + out.size());

  Common::VectorOutputStream stream(writeBuffer);
  stream.writeSome(&head, sizeof(head));
  stream.writeSome(out.data(), out.size());

  writeStrict(writeBuffer.data(), writeBuffer.size());
}

bool LevinProtocol::readCommand(Command& cmd, std::chrono::steady_clock::time_point* frameStart) {
  bucket_head2 head = { 0 };

  auto* header = reinterpret_cast<uint8_t*>(&head);
  if (!readStrict(header, 1)) return false;
  if (frameStart != nullptr) *frameStart = std::chrono::steady_clock::now();
  if (!readStrict(header + 1, sizeof(head) - 1)) {
    return false;
  }

  if (head.m_signature != LEVIN_SIGNATURE) {
    throw std::runtime_error("Levin signature mismatch");
  }

  if (head.m_cb > LEVIN_DEFAULT_MAX_PACKET_SIZE) {
    throw std::runtime_error("Levin packet size is too big");
  }

  const size_t bodySize = static_cast<size_t>(head.m_cb);
  Command incoming;
  while (incoming.buf.size() < bodySize) {
    // Grow only once the next byte arrives. A header alone owns no body buffer.
    uint8_t first;
    if (!readStrict(&first, 1)) return false;
    const size_t offset = incoming.buf.size();
    const size_t capacity = std::min(bodySize, std::max<size_t>(4096, 2 * offset));
    incoming.reservePayload(capacity);
    incoming.buf.resize(capacity);
    incoming.buf[offset] = first;
    if (!readStrict(incoming.buf.data() + offset + 1, capacity - offset - 1)) return false;
  }

  cmd.command = head.m_command;
  cmd.buf.swap(incoming.buf);
  std::swap(cmd.chargedBytes, incoming.chargedBytes);
  cmd.isNotify = !head.m_have_to_return_data;
  cmd.isResponse = (head.m_flags & LEVIN_PACKET_RESPONSE) == LEVIN_PACKET_RESPONSE;

  return true;
}

void LevinProtocol::sendReply(uint32_t command, const BinaryArray& out, int32_t returnCode) {
  bucket_head2 head = { 0 };
  head.m_signature = LEVIN_SIGNATURE;
  head.m_cb = out.size();
  head.m_have_to_return_data = false;
  head.m_command = command;
  head.m_protocol_version = LEVIN_PROTOCOL_VER_1;
  head.m_flags = LEVIN_PACKET_RESPONSE;
  head.m_return_code = returnCode;

  BinaryArray writeBuffer;
  writeBuffer.reserve(sizeof(head) + out.size());

  Common::VectorOutputStream stream(writeBuffer);
  stream.writeSome(&head, sizeof(head));
  stream.writeSome(out.data(), out.size());

  writeStrict(writeBuffer.data(), writeBuffer.size());
}

void LevinProtocol::writeStrict(const uint8_t* ptr, size_t size) {
  size_t offset = 0;
  while (offset < size) {
    const size_t written = m_transport ? m_transport->write(ptr + offset, size - offset) : m_conn->write(ptr + offset, size - offset);
    if (written == 0) throw std::runtime_error("Levin write made no progress");
    offset += written;
  }
}

bool LevinProtocol::readStrict(uint8_t* ptr, size_t size) {
  size_t offset = 0;
  while (offset < size) {
    size_t read = m_transport ? m_transport->read(ptr + offset, size - offset) : m_conn->read(ptr + offset, size - offset);
    if (read == 0) {
      return false;
    }

    offset += read;
  }

  return true;
}
