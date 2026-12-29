#include "PrivateFile.h"

#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <ostream>
#include <stdexcept>
#include <streambuf>
#include <boost/filesystem.hpp>
#ifdef _WIN32
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <fcntl.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#endif

namespace Common {
namespace {
struct OutputBuffer : std::streambuf {
  explicit OutputBuffer(std::FILE* file) : file(file) {}
  std::streamsize xsputn(const char* data, std::streamsize count) override {
    return static_cast<std::streamsize>(std::fwrite(data, 1, static_cast<size_t>(count), file));
  }
  int_type overflow(int_type ch) override {
    if (traits_type::eq_int_type(ch, traits_type::eof())) return traits_type::not_eof(ch);
    return std::fputc(traits_type::to_char_type(ch), file) == EOF ? traits_type::eof() : ch;
  }
  std::FILE* file;
};

#ifdef _WIN32
struct LocalString {
  LPWSTR value = nullptr;
  ~LocalString() { LocalFree(value); }
};
bool hasPrivateAccess(HANDLE file) {
  PSID owner = nullptr;
  PACL acl = nullptr;
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                      &owner, nullptr, &acl, nullptr, &descriptor) != ERROR_SUCCESS) return false;
  std::unique_ptr<void, decltype(&LocalFree)> security(descriptor, &LocalFree);
  if (!owner || !acl) return false;
  HANDLE token;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
  alignas(TOKEN_USER) char user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
  DWORD size;
  const bool identified = GetTokenInformation(token, TokenUser, user, sizeof(user), &size);
  CloseHandle(token);
  if (!identified || !EqualSid(owner, reinterpret_cast<TOKEN_USER*>(user)->User.Sid)) return false;
  for (DWORD i = 0; i < acl->AceCount; ++i) {
    void* raw = nullptr;
    if (!GetAce(acl, i, &raw)) return false;
    const auto header = static_cast<const ACE_HEADER*>(raw);
    if ((header->AceFlags & INHERIT_ONLY_ACE) || header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
    if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) return false;
    PSID sid = &static_cast<ACCESS_ALLOWED_ACE*>(raw)->SidStart;
    if (!EqualSid(sid, owner) && !IsWellKnownSid(sid, WinLocalSystemSid) &&
        !IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) return false;
  }
  return true;
}

// The directory form passes the owner's protected ACL to its newly created files.
HANDLE createPrivate(const std::filesystem::path& path, bool directory) {
  HANDLE token;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return INVALID_HANDLE_VALUE;
  alignas(TOKEN_USER) char user[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
  DWORD size;
  const bool identified = GetTokenInformation(token, TokenUser, user, sizeof(user), &size);
  CloseHandle(token);
  LocalString sid;
  if (!identified || !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(user)->User.Sid, &sid.value))
    return INVALID_HANDLE_VALUE;
  const std::wstring sddl = std::wstring(L"O:") + sid.value + (directory ? L"D:P(A;OICI;FA;;;" : L"D:P(A;;FA;;;") + sid.value + L")";
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
    return INVALID_HANDLE_VALUE;
  SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
  HANDLE result;
  if (directory) {
    // The caller needs only the success indication for a newly created directory.
    result = CreateDirectoryW(path.c_str(), &attributes) ? nullptr : INVALID_HANDLE_VALUE;
  } else {
    result = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
  }
  LocalFree(descriptor);
  return result;
}
#else
struct Directory {
  int fd;
  ~Directory() { if (fd >= 0) ::close(fd); }
};
#endif
}

std::string readWalletFile(const std::string& path, bool& privateAccess, WalletFileSharing sharing) {
  privateAccess = false;
#ifdef _WIN32
  const DWORD shareMode = FILE_SHARE_READ |
      (sharing == WalletFileSharing::AllowReplacement ? FILE_SHARE_DELETE : 0);
  const HANDLE handle = CreateFileW(std::filesystem::path(path).c_str(), GENERIC_READ | READ_CONTROL,
                                    shareMode, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (handle == INVALID_HANDLE_VALUE) throw std::runtime_error("Cannot open wallet input file");
  if (GetFileType(handle) != FILE_TYPE_DISK) {
    CloseHandle(handle);
    throw std::runtime_error("Wallet input must be a regular file");
  }
  privateAccess = hasPrivateAccess(handle);
  const int fd = _open_osfhandle(reinterpret_cast<intptr_t>(handle), _O_RDONLY | _O_BINARY);
  if (fd < 0) {
    CloseHandle(handle);
    throw std::runtime_error("Cannot open wallet input stream");
  }
  std::FILE* file = _fdopen(fd, "rb");
  if (!file) _close(fd);
#else
  (void)sharing;
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) throw std::runtime_error("Cannot open wallet input file");
  struct stat st{};
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    throw std::runtime_error("Wallet input must be a regular file");
  }
  privateAccess = st.st_uid == ::geteuid() && (st.st_mode & 0077) == 0;
  std::FILE* file = ::fdopen(fd, "rb");
  if (!file) ::close(fd);
#endif
  if (!file) throw std::runtime_error("Cannot open wallet input stream");
  std::unique_ptr<std::FILE, decltype(&std::fclose)> input(file, &std::fclose);
  std::string result;
  char chunk[4096];
  while (const auto n = std::fread(chunk, 1, sizeof(chunk), file)) result.append(chunk, n);
  if (std::ferror(file)) throw std::runtime_error("Cannot read wallet input file");
  return result;
}

bool isWalletExportName(const std::string& fileName) {
  if (fileName.empty() || fileName.back() == '.' || fileName.back() == ' ' ||
      fileName.find_first_of("/\\:*?\"<>|") != std::string::npos ||
      std::any_of(fileName.begin(), fileName.end(), [](unsigned char ch) { return ch < 32 || ch == 127; })) {
    return false;
  }
  std::string stem = fileName.substr(0, fileName.find('.'));
  while (!stem.empty() && stem.back() == ' ') stem.pop_back();
  for (char& c : stem) if (c >= 'a' && c <= 'z') c -= 'a' - 'A';
  if (stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL" ||
      stem == "CONIN$" || stem == "CONOUT$") return false;
  if (stem.compare(0, 3, "COM") == 0 || stem.compare(0, 3, "LPT") == 0) {
    const std::string number = stem.substr(3);
    if ((number.size() == 1 && number[0] >= '0' && number[0] <= '9') ||
        number == "\xC2\xB9" || number == "\xC2\xB2" || number == "\xC2\xB3") {
      return false;
    }
  }
  return true;
}

void exportNewWalletFile(const std::string& path, const std::function<void(const std::string&)>& write) {
  namespace fs = std::filesystem;
  const fs::path target = fs::u8path(path);
  const fs::path backup = fs::u8path(path + ".bak");
  auto requireNew = [](const fs::path& name) {
    if (fs::symlink_status(name).type() != fs::file_type::not_found)
      throw std::runtime_error("Wallet export destination and its backup must be new");
  };
  requireNew(target);
  requireNew(backup);

  const fs::path stage = target.parent_path() / boost::filesystem::unique_path(".wallet-export-%%%%-%%%%-%%%%-%%%%").string();
#ifdef _WIN32
  if (createPrivate(stage, true) == INVALID_HANDLE_VALUE)
#else
  if (::mkdir(stage.c_str(), 0700) != 0)
#endif
    throw std::runtime_error("Cannot create private wallet staging directory");

  const fs::path file = stage / "container";
  try {
    write(file.string());
    requireNew(backup);
#ifdef _WIN32
    if (!MoveFileExW(file.c_str(), target.c_str(), MOVEFILE_WRITE_THROUGH))
      throw std::runtime_error("Cannot publish wallet export; destination must be new");
#else
    // link(2) publishes the complete file and atomically refuses an existing target.
    fs::create_hard_link(file, target);
#endif
  } catch (...) {
    std::error_code ec;
    fs::remove(file, ec);
    fs::remove(stage, ec);
    throw;
  }
  fs::remove(file);
  fs::remove(stage);
}

void writeNewPrivateFile(const std::string& path, const std::function<void(std::ostream&)>& write) {
  const auto destination = std::filesystem::path(path);
  const auto parent = destination.has_parent_path() ? destination.parent_path() : std::filesystem::path(".");
  const auto temp = boost::filesystem::unique_path(".wallet-secret-%%%%-%%%%-%%%%-%%%%").string();
#ifdef _WIN32
  const auto temporaryPath = parent / temp;
  const HANDLE handle = createPrivate(temporaryPath, false);
  if (handle == INVALID_HANDLE_VALUE) throw std::runtime_error("Cannot create private export file");
  const int fd = _open_osfhandle(reinterpret_cast<intptr_t>(handle), _O_BINARY | _O_WRONLY);
  if (fd < 0) {
    CloseHandle(handle);
    DeleteFileW(temporaryPath.c_str());
  }
#else
  Directory directory{::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)};
  if (directory.fd < 0) throw std::runtime_error("Cannot open secret export directory");
  const int fd = ::openat(directory.fd, temp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
#endif
  if (fd < 0) throw std::runtime_error("Cannot create private export file");
#ifdef _WIN32
  std::FILE* file = _fdopen(fd, "wb");
  if (!file) _close(fd);
#else
  std::FILE* file = ::fdopen(fd, "wb");
  if (!file) ::close(fd);
#endif
  try {
    if (!file) throw std::runtime_error("Cannot open private export stream");
    OutputBuffer buffer(file);
    std::ostream out(&buffer);
    out.exceptions(std::ios::badbit | std::ios::failbit);
    write(out);
    if (std::fflush(file) != 0) throw std::runtime_error("Cannot flush private export");
#ifdef _WIN32
    if (_commit(fd) != 0) throw std::runtime_error("Cannot persist private export");
#else
    if (::fsync(fd) != 0) throw std::runtime_error("Cannot persist private export");
#endif
    const int result = std::fclose(file);
    file = nullptr;
    if (result != 0) throw std::runtime_error("Cannot close private export");
#ifdef _WIN32
    if (!MoveFileExW(temporaryPath.c_str(), destination.c_str(), MOVEFILE_WRITE_THROUGH))
      throw std::runtime_error("Cannot publish private export; destination must be new");
#else
    if (::linkat(directory.fd, temp.c_str(), directory.fd, destination.filename().c_str(), 0) != 0)
      throw std::runtime_error("Cannot publish private export; destination must be new");
#endif
  } catch (...) {
    if (file) std::fclose(file);
#ifdef _WIN32
    DeleteFileW(temporaryPath.c_str());
#else
    ::unlinkat(directory.fd, temp.c_str(), 0);
#endif
    throw;
  }
#ifndef _WIN32
  if (::unlinkat(directory.fd, temp.c_str(), 0) != 0 || ::fsync(directory.fd) != 0)
    throw std::runtime_error("Private export published, but its directory update could not be finalized");
#endif
}

}
