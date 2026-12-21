#pragma once

#include <functional>
#include <iosfwd>
#include <string>

namespace Common {

enum class WalletFileSharing { Default, AllowReplacement };

// Reads a regular file and reports access permissions from the same open handle.
// A private file belongs to the current user and grants access only to that user
// (or Windows system administrators). Callers decide which settings are secret.
std::string readWalletFile(const std::string& path, bool& privateAccess,
                           WalletFileSharing sharing = WalletFileSharing::Default);

// True for a single portable, non-device filename supplied by a wallet RPC caller.
bool isWalletExportName(const std::string& fileName);

// Isolates the wallet storage writer and its recovery files from the final name.
void exportNewWalletFile(const std::string& path, const std::function<void(const std::string&)>& write);

// Publishes a complete new file with owner-only access. Existing names are preserved.
void writeNewPrivateFile(const std::string& path, const std::function<void(std::ostream&)>& write);

}
