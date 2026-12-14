// Copyright (c) 2017-2026, Karbo developers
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
// along with Karbo. If not, see <http://www.gnu.org/licenses/>.

#include <condition_variable>
#include <future>
#include <memory>
#include <mutex>
#include <functional>
#include <iostream>
#include <cstring>
#include <string>
#include <map>
#include <iterator>
#include <utility>
#include <boost/program_options/variables_map.hpp>
#include <iostream>
#ifdef _WIN32
#include <Windows.h>
#include <io.h>
//#include <crtdbg.h>
//#include <winsock2.h>
#include <windns.h>
#include <Rpc.h>
#else
#include <arpa/nameser.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <resolv.h>
#include <netdb.h>
#include <unistd.h>
#endif
#include "DnsTools.h"

namespace Common {

#if !defined(_WIN32) && !defined(__ANDROID__)
  bool parseDnsTxtResponse(const unsigned char* message, int size, std::vector<std::string>& records) {
    ns_msg parsed;
    if (size <= 0 || ns_initparse(message, size, &parsed) < 0 || ns_msg_getflag(parsed, ns_f_tc)) {
      return false;
    }
    std::vector<std::string> answers;
    for (int i = 0; i < ns_msg_count(parsed, ns_s_an); ++i) {
      ns_rr rr;
      if (ns_parserr(&parsed, ns_s_an, i, &rr) < 0) {
        return false;
      }
      if (ns_rr_type(rr) != ns_t_txt || ns_rr_class(rr) != ns_c_in) {
        continue;
      }
      const unsigned char* data = ns_rr_rdata(rr);
      size_t remaining = ns_rr_rdlen(rr);
      if (remaining == 0) {
        return false;
      }
      std::string record;
      while (remaining != 0) {
        const size_t length = *data++;
        --remaining;
        if (length > remaining) {
          return false;
        }
        record.append(reinterpret_cast<const char*>(data), length);
        data += length;
        remaining -= length;
      }
      answers.push_back(std::move(record));
    }
    if (answers.empty()) {
      return false;
    }
    records.insert(records.end(), std::make_move_iterator(answers.begin()), std::make_move_iterator(answers.end()));
    return true;
  }
#endif

#if defined(__ANDROID__)
  // Android API 28 does not expose res_query in the public NDK headers.
  // DNS TXT checkpoint lookups are disabled; the daemon falls back to
  // hard-coded checkpoints embedded at compile time.
  //
  // FIX: signature must match the header declaration exactly (by value, not
  // by const-ref) to avoid creating a second overload that makes every call
  // site ambiguous.
  bool fetch_dns_txt(const std::string /*url*/,
                     std::vector<std::string>& /*records*/) {
    return false;
  }

#else  // !__ANDROID__

  bool fetch_dns_txt(const std::string domain, std::vector<std::string>&records) {
    using namespace std;

#ifdef _WIN32

#pragma comment(lib, "Ws2_32.lib")
#pragma comment(lib, "Dnsapi.lib")

    PDNS_RECORD pDnsRecord;          //Pointer to DNS_RECORD structure.

    {
      WORD type = DNS_TYPE_TEXT;

      if (0 != DnsQuery_A(domain.c_str(), type, DNS_QUERY_BYPASS_CACHE, NULL, &pDnsRecord, NULL))
      {
        cerr << "Error querying: '" << domain << "'" << endl;
        return false;
      }
    }

    PDNS_RECORD it;
    map<WORD, function<void(void)>> callbacks;

    callbacks[DNS_TYPE_TEXT] = [&it, &records](void) -> void {
      std::string record;
      for (DWORD i = 0; i < it->Data.TXT.dwStringCount; i++) {
        if (it->Data.TXT.pStringArray[i] != nullptr) {
          record += it->Data.TXT.pStringArray[i];
        }
      }
      records.push_back(record);
    };

    for (it = pDnsRecord; it != NULL; it = it->pNext) {
      if (callbacks.count(it->wType)) {
        callbacks[it->wType]();
      }
    }
    DnsRecordListFree(pDnsRecord, DnsFreeRecordListDeep);
#else

    unsigned char query_buffer[4096];
    if (res_init() < 0) {
      return false;
    }
    const int response = res_query(domain.c_str(), ns_c_in, ns_t_txt, query_buffer, sizeof(query_buffer));
    return response > 0 && static_cast<size_t>(response) <= sizeof(query_buffer)
        && parseDnsTxtResponse(query_buffer, response, records);
#endif
    if (records.empty())
      return false;

    return true;
  }

#endif  // !__ANDROID__

}
