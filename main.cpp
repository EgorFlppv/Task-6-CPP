#include <iostream>
#include <string>
#include <vector>
#include <memory>
#include <filesystem>
#include <chrono>
#include <iomanip>
#include <algorithm>
#include <optional>
#include <fstream>
#include <sstream>
#include <cctype>
#include <map>
#include <regex>
#include <cstdint>
#include <functional>

#include <SQLiteCpp/SQLiteCpp.h>
#include <nlohmann/json.hpp>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#endif

#ifdef HAS_NSS
#include <nss.h>
#include <pk11pub.h>
#include <secmod.h>
#include <nssutil.h>
#include <secitem.h>
#endif

namespace fs = std::filesystem;
using json = nlohmann::json;

// ============================ Base64 decode ============================
static const std::string base64_chars =
"ABCDEFGHIJKLMNOPQRSTUVWXYZ"
"abcdefghijklmnopqrstuvwxyz"
"0123456789+/";

static inline bool is_base64(unsigned char c) {
    return (std::isalnum(c) || (c == '+') || (c == '/'));
}

std::vector<uint8_t> base64_decode(const std::string& encoded_string) {
    std::vector<uint8_t> ret;
    size_t in_len = encoded_string.size();
    size_t i = 0, in_ = 0;
    unsigned char char_array_4[4], char_array_3[3];

    while (in_len-- && (encoded_string[in_] != '=') && is_base64(encoded_string[in_])) {
        char_array_4[i++] = encoded_string[in_]; in_++;
        if (i == 4) {
            for (i = 0; i < 4; i++)
                char_array_4[i] = static_cast<unsigned char>(base64_chars.find(char_array_4[i]));
            char_array_3[0] = static_cast<unsigned char>((char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4));
            char_array_3[1] = static_cast<unsigned char>(((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2));
            char_array_3[2] = static_cast<unsigned char>(((char_array_4[2] & 0x3) << 6) + char_array_4[3]);
            for (i = 0; i < 3; i++) ret.push_back(char_array_3[i]);
            i = 0;
        }
    }
    if (i) {
        for (size_t j = i; j < 4; j++) char_array_4[j] = 0;
        for (size_t j = 0; j < 4; j++)
            char_array_4[j] = static_cast<unsigned char>(base64_chars.find(char_array_4[j]));
        char_array_3[0] = static_cast<unsigned char>((char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4));
        char_array_3[1] = static_cast<unsigned char>(((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2));
        char_array_3[2] = static_cast<unsigned char>(((char_array_4[2] & 0x3) << 6) + char_array_4[3]);
        for (size_t j = 0; j < i - 1; j++) ret.push_back(char_array_3[j]);
    }
    return ret;
}
// =======================================================================

// ============================ Утилиты ============================
std::string extract_domain(const std::string& url) {
    try {
        std::regex re(R"(https?://([^/]+))");
        std::smatch match;
        if (std::regex_search(url, match, re)) return match[1].str();
    }
    catch (...) {}
    return url;
}
// =================================================================

// ============================ Windows Crypto ============================
#ifdef _WIN32

// --- Chrome: AES key через DPAPI (Local State) ---
std::vector<uint8_t> get_chrome_aes_key(const fs::path& profile_path) {
    fs::path localState = profile_path.parent_path() / "Local State";
    if (!fs::exists(localState)) { std::cerr << "[Debug] Local State not found: " << localState << "\n"; return {}; }
    try {
        std::ifstream f(localState);
        json ls = json::parse(f);
        std::string enc_b64 = ls["os_crypt"]["encrypted_key"].get<std::string>();
        auto enc = base64_decode(enc_b64);
        if (enc.size() < 6) return {};
        enc.erase(enc.begin(), enc.begin() + 5); // убираем "DPAPI"
        DATA_BLOB in{}, out{};
        in.pbData = enc.data(); in.cbData = static_cast<DWORD>(enc.size());
        if (!CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, 0, &out)) {
            std::cerr << "[Debug] CryptUnprotectData failed\n";
            return {};
        }
        std::vector<uint8_t> key(out.pbData, out.pbData + out.cbData);
        LocalFree(out.pbData);
        return key;
    }
    catch (const std::exception& e) {
        std::cerr << "[Debug] Local State error: " << e.what() << "\n";
        return {};
    }
}

// --- Chrome: AES-256-GCM decrypt (Login Data password_value) ---
std::string decrypt_chrome_password(const std::vector<uint8_t>& blob, const std::vector<uint8_t>& aes_key) {
    if (blob.size() < 31 || aes_key.empty()) return "";
    if (!(blob[0] == 'v' && blob[1] == '1' && blob[2] == '0')) return "";
    std::vector<uint8_t> iv(blob.begin() + 3, blob.begin() + 15);
    std::vector<uint8_t> tag(blob.end() - 16, blob.end());
    std::vector<uint8_t> cipher(blob.begin() + 15, blob.end() - 16);

    BCRYPT_ALG_HANDLE hAlg = nullptr; BCRYPT_KEY_HANDLE hKey = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_AES_ALGORITHM, nullptr, 0) != 0) return "";
    if (BCryptSetProperty(hAlg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
        sizeof(BCRYPT_CHAIN_MODE_GCM), 0) != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0); return "";
    }
    if (BCryptGenerateSymmetricKey(hAlg, &hKey, nullptr, 0,
        const_cast<PUCHAR>(aes_key.data()), static_cast<ULONG>(aes_key.size()), 0) != 0) {
        BCryptCloseAlgorithmProvider(hAlg, 0); return "";
    }

    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = iv.data(); info.cbNonce = (ULONG)iv.size();
    info.pbTag = tag.data();  info.cbTag = (ULONG)tag.size();

    std::vector<uint8_t> plain(cipher.size()); ULONG cb = 0;
    NTSTATUS st = BCryptDecrypt(hKey, const_cast<PUCHAR>(cipher.data()), (ULONG)cipher.size(),
        &info, nullptr, 0, plain.data(), (ULONG)plain.size(), &cb, 0);
    BCryptDestroyKey(hKey); BCryptCloseAlgorithmProvider(hAlg, 0);
    if (st != 0) return "";
    return std::string(plain.begin(), plain.begin() + cb);
}

// --- Firefox: NSS через LoadLibrary (без линковки в CMake) ---
struct NSS_SECItem {
    unsigned int type;
    unsigned char* data;
    unsigned int len;
};

typedef int  (*fn_NSS_Init)(const char*);
typedef int  (*fn_NSS_Shutdown)(void);
typedef void* (*fn_PK11_GetInternalKeySlot)(void);
typedef void (*fn_PK11_FreeSlot)(void*);
typedef int  (*fn_PK11_Authenticate)(void*, int, void*);
typedef int  (*fn_PK11SDR_Decrypt)(NSS_SECItem*, NSS_SECItem*, void*);
typedef void (*fn_SECITEM_FreeItem)(NSS_SECItem*, int);

class NSSProxy {
    HMODULE hNSS = nullptr;
    HMODULE hSoftokn = nullptr;
    bool ready = false;

    fn_NSS_Init              NSS_Init_f = nullptr;
    fn_NSS_Shutdown          NSS_Shutdown_f = nullptr;
    fn_PK11_GetInternalKeySlot PK11_GetInternalKeySlot_f = nullptr;
    fn_PK11_FreeSlot         PK11_FreeSlot_f = nullptr;
    fn_PK11_Authenticate     PK11_Authenticate_f = nullptr;
    fn_PK11SDR_Decrypt       PK11SDR_Decrypt_f = nullptr;
    fn_SECITEM_FreeItem      SECITEM_FreeItem_f = nullptr;

    static bool pathExists(const std::string& p) {
        DWORD attr = GetFileAttributesA(p.c_str());
        return attr != INVALID_FILE_ATTRIBUTES;
    }

    static std::string findFirefoxDir() {
        if (const char* env = std::getenv("FIREFOX_DIR")) {
            std::string p(env);
            if (pathExists(p + "\\nss3.dll")) return p;
        }
        const char* candidates[] = {
            "C:\\Program Files\\Mozilla Firefox",
            "C:\\Program Files (x86)\\Mozilla Firefox",
            "C:\\Program Files\\Firefox Developer Edition",
            "C:\\Program Files\\Nightly",
            "C:\\Program Files\\Waterfox",
        };
        for (const char* c : candidates)
            if (pathExists(std::string(c) + "\\nss3.dll")) return c;

        HKEY hKey;
        const char* regKeys[] = {
            "SOFTWARE\\Mozilla\\Firefox",
            "SOFTWARE\\WOW6432Node\\Mozilla\\Firefox",
        };
        for (const char* rk : regKeys) {
            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, rk, 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
                char buf[512]; DWORD sz = sizeof(buf);
                if (RegQueryValueExA(hKey, "Install Directory", nullptr, nullptr, (LPBYTE)buf, &sz) == ERROR_SUCCESS) {
                    RegCloseKey(hKey);
                    std::string p(buf);
                    while (!p.empty() && (p.back() == '\\' || p.back() == '/')) p.pop_back();
                    if (pathExists(p + "\\nss3.dll")) return p;
                }
                else RegCloseKey(hKey);
            }
        }
        return "";
    }

public:
    ~NSSProxy() {
        if (ready && NSS_Shutdown_f) NSS_Shutdown_f();
        if (hSoftokn) FreeLibrary(hSoftokn);
        if (hNSS) FreeLibrary(hNSS);
    }

    bool init(const fs::path& profile) {
        if (ready) return true;
        std::string firefoxDir = findFirefoxDir();
        if (firefoxDir.empty()) {
            std::cerr << "[Warning] Firefox install dir not found (nss3.dll)\n";
            return false;
        }
        SetDllDirectoryA(firefoxDir.c_str());
        std::string oldPath;
        if (const char* p = std::getenv("PATH")) oldPath = p;
        _putenv_s("PATH", (firefoxDir + ";" + oldPath).c_str());

        hSoftokn = LoadLibraryA((firefoxDir + "\\softokn3.dll").c_str());
        hNSS = LoadLibraryA((firefoxDir + "\\nss3.dll").c_str());
        if (!hNSS) {
            std::cerr << "[Warning] LoadLibrary nss3.dll failed: " << GetLastError() << "\n";
            return false;
        }

        NSS_Init_f = (fn_NSS_Init)GetProcAddress(hNSS, "NSS_Init");
        NSS_Shutdown_f = (fn_NSS_Shutdown)GetProcAddress(hNSS, "NSS_Shutdown");
        PK11_GetInternalKeySlot_f = (fn_PK11_GetInternalKeySlot)GetProcAddress(hNSS, "PK11_GetInternalKeySlot");
        PK11_FreeSlot_f = (fn_PK11_FreeSlot)GetProcAddress(hNSS, "PK11_FreeSlot");
        PK11_Authenticate_f = (fn_PK11_Authenticate)GetProcAddress(hNSS, "PK11_Authenticate");
        PK11SDR_Decrypt_f = (fn_PK11SDR_Decrypt)GetProcAddress(hNSS, "PK11SDR_Decrypt");
        SECITEM_FreeItem_f = (fn_SECITEM_FreeItem)GetProcAddress(hNSS, "SECITEM_FreeItem");

        if (!NSS_Init_f || !PK11_GetInternalKeySlot_f || !PK11SDR_Decrypt_f || !SECITEM_FreeItem_f) {
            std::cerr << "[Warning] NSS symbols not found\n";
            return false;
        }

        // ===== КЛЮЧЕВОЕ ИЗМЕНЕНИЕ: короткий путь для NSS_Init =====
        // NSS_Init на Windows не понимает UTF-8 пути с кириллицей.
        // Получаем короткий (8.3) путь и конвертируем в UTF-8.
        std::wstring widePath = profile.wstring();
        DWORD shortLen = GetShortPathNameW(widePath.c_str(), nullptr, 0);
        if (shortLen == 0) {
            std::cerr << "[Warning] GetShortPathName failed: " << GetLastError() << "\n";
            return false;
        }
        std::wstring shortPath(shortLen, L'\0');
        GetShortPathNameW(widePath.c_str(), shortPath.data(), shortLen);
        shortPath.resize(shortLen - 1); // убрать null-терминатор

        int utf8Len = WideCharToMultiByte(CP_UTF8, 0, shortPath.c_str(), -1, nullptr, 0, nullptr, nullptr);
        std::string utf8Path(utf8Len, '\0');
        WideCharToMultiByte(CP_UTF8, 0, shortPath.c_str(), -1, utf8Path.data(), utf8Len, nullptr, nullptr);
        utf8Path.pop_back(); // убрать null-терминатор

        std::string cfg = "sql:" + utf8Path;
        std::cerr << "[Debug] NSS_Init with: " << cfg << "\n";
        // ============================================================

        if (NSS_Init_f(cfg.c_str()) != 0) {
            std::cerr << "[Warning] NSS_Init failed for " << cfg << "\n";
            return false;
        }
        ready = true;
        std::cerr << "[Info] NSS loaded from " << firefoxDir << "\n";
        return true;
    }

    std::string decrypt(const std::string& b64) {
        if (!ready || b64.empty()) return "";
        auto raw = base64_decode(b64);
        if (raw.empty()) return "";

        NSS_SECItem in{};
        in.type = 0; in.data = raw.data(); in.len = static_cast<unsigned int>(raw.size());
        NSS_SECItem out{};
        out.data = nullptr; out.len = 0;

        void* slot = PK11_GetInternalKeySlot_f();
        if (!slot) return "";

        PK11_Authenticate_f(slot, 1, nullptr);
        int st = PK11SDR_Decrypt_f(&in, &out, nullptr);
        std::string result;
        if (st == 0 && out.data && out.len > 0)
            result.assign(reinterpret_cast<char*>(out.data), out.len);

        if (out.data) SECITEM_FreeItem_f(&out, 0);
        PK11_FreeSlot_f(slot);
        return result;
    }
};

static NSSProxy& nss() { static NSSProxy p; return p; }

std::string decrypt_firefox_win(const std::string& b64, const fs::path& profile) {
    if (b64.empty()) return "";
    if (!nss().init(profile)) return "";
    return nss().decrypt(b64);
}

#endif // _WIN32
// =======================================================================

#ifdef HAS_NSS
std::string decrypt_nss(const std::string& encrypted_b64, const fs::path& profile_path) {
    static bool nss_initialized = false;
    if (!nss_initialized) {
        if (NSS_Init(profile_path.string().c_str()) != SECSuccess) return "";
        nss_initialized = true;
    }
    auto encrypted_data = base64_decode(encrypted_b64);
    if (encrypted_data.empty()) return "";
    SECItem input; input.data = encrypted_data.data(); input.len = static_cast<unsigned int>(encrypted_data.size());
    SECItem output; output.data = nullptr; output.len = 0;
    PK11SlotInfo* slot = PK11_GetInternalKeySlot();
    if (!slot) return "";
    if (PK11_Authenticate(slot, PR_TRUE, nullptr) != SECSuccess) { PK11_FreeSlot(slot); return ""; }
    if (PK11SDR_Decrypt(&input, &output, nullptr) != SECSuccess) { PK11_FreeSlot(slot); return ""; }
    std::string result(reinterpret_cast<char*>(output.data), output.len);
    SECITEM_FreeItem(&output, PR_FALSE);
    PK11_FreeSlot(slot);
    return result;
}
#endif

// ============================ Структуры ============================
struct HistoryEntry {
    std::string url;
    std::string title;
    int visit_count = 0;
    std::chrono::system_clock::time_point last_visit;
    std::string formatTime() const {
        auto t = std::chrono::system_clock::to_time_t(last_visit);
        std::tm tm_buf{};
#ifdef _WIN32
        localtime_s(&tm_buf, &t);
#else
        localtime_r(&t, &tm_buf);
#endif
        std::ostringstream oss;
        oss << std::put_time(&tm_buf, "%Y-%m-%d %H:%M");
        return oss.str();
    }
};
struct CookieEntry { std::string host; std::string name; std::string value; };
struct PasswordEntry { std::string hostname; std::string username; std::string password; };
struct DomainStat { std::string domain; int total_visits = 0; int page_count = 0; };
// ==================================================================

// ============================ Интерфейс ============================
class BrowserProfile {
public:
    virtual ~BrowserProfile() = default;
    virtual std::string browserName() const = 0;
    virtual std::vector<HistoryEntry> readHistory() = 0;
    virtual std::vector<CookieEntry> readCookies() { return {}; }
    virtual std::vector<PasswordEntry> readPasswords() { return {}; }
protected:
    fs::path profilePath_;
    explicit BrowserProfile(fs::path path) : profilePath_(std::move(path)) {}
    static fs::path copyToTemp(const fs::path& src) {
        fs::path tempPath = fs::temp_directory_path() / (src.filename().string() + "_temp_read");
        fs::copy_file(src, tempPath, fs::copy_options::overwrite_existing);
        return tempPath;
    }
    static void safeRemove(const fs::path& p) { std::error_code ec; fs::remove(p, ec); }
};
// ===================================================================

// ============================ Chrome ============================
class ChromeProfile : public BrowserProfile {
public:
    explicit ChromeProfile(fs::path path) : BrowserProfile(std::move(path)) {}
    std::string browserName() const override { return "Chrome"; }

    std::vector<HistoryEntry> readHistory() override {
        std::vector<HistoryEntry> entries;
        fs::path dbPath = profilePath_ / "History";
        if (!fs::exists(dbPath)) return entries;
        fs::path tempDb;
        try {
            tempDb = copyToTemp(dbPath);
            {
                SQLite::Database db(tempDb.string(), SQLite::OPEN_READONLY);
                SQLite::Statement query(db,
                    "SELECT url, title, visit_count, last_visit_time FROM urls "
                    "WHERE visit_count > 0 ORDER BY visit_count DESC");
                const int64_t webkit_epoch_offset = 11644473600000000LL;
                while (query.executeStep()) {
                    HistoryEntry e;
                    e.url = query.getColumn("url").getString();
                    e.title = query.getColumn("title").getString();
                    e.visit_count = query.getColumn("visit_count").getInt();
                    int64_t wt = query.getColumn("last_visit_time").getInt64();
                    e.last_visit = std::chrono::system_clock::time_point(std::chrono::microseconds(wt - webkit_epoch_offset));
                    entries.push_back(std::move(e));
                }
            }
        }
        catch (const std::exception& ex) {
            std::cerr << "[Warning] Chrome history error: " << ex.what() << "\n";
        }
        if (!tempDb.empty()) safeRemove(tempDb);
        return entries;
    }

    std::vector<PasswordEntry> readPasswords() override {
        std::vector<PasswordEntry> passwords;
#ifdef _WIN32
        std::vector<uint8_t> aes_key = get_chrome_aes_key(profilePath_);
        if (aes_key.empty()) { std::cerr << "[Warning] Chrome: no DPAPI key\n"; }
        fs::path dbPath = profilePath_ / "Login Data";
        if (!fs::exists(dbPath)) return passwords;
        fs::path tempDb;
        try {
            tempDb = copyToTemp(dbPath);
            {
                SQLite::Database db(tempDb.string(), SQLite::OPEN_READONLY);
                SQLite::Statement query(db, "SELECT origin_url, username_value, password_value FROM logins");
                while (query.executeStep()) {
                    PasswordEntry p;
                    p.hostname = query.getColumn("origin_url").getString();
                    p.username = query.getColumn("username_value").getString();
                    const void* pv = query.getColumn("password_value").getBlob();
                    size_t ps = query.getColumn("password_value").getBytes();
                    std::vector<uint8_t> blob(static_cast<const uint8_t*>(pv), static_cast<const uint8_t*>(pv) + ps);
                    if (blob.size() >= 3 && blob[0] == 'v' && blob[1] == '1' && blob[2] == '0') {
                        p.password = decrypt_chrome_password(blob, aes_key);
                        if (p.password.empty()) p.password = "[decryption failed]";
                    }
                    else {
                        p.password = "[not v10]";
                    }
                    passwords.push_back(std::move(p));
                }
            }
        }
        catch (const std::exception& ex) {
            std::cerr << "[Warning] Chrome passwords error: " << ex.what() << "\n";
        }
        if (!tempDb.empty()) safeRemove(tempDb);
#endif
        return passwords;
    }
};
// =================================================================

// ============================ Firefox ============================
class FirefoxProfile : public BrowserProfile {
public:
    explicit FirefoxProfile(fs::path path) : BrowserProfile(std::move(path)) {}
    std::string browserName() const override { return "Firefox"; }

    std::vector<HistoryEntry> readHistory() override {
        std::vector<HistoryEntry> entries;
        fs::path dbPath = profilePath_ / "places.sqlite";
        if (!fs::exists(dbPath)) return entries;
        fs::path tempDb;
        try {
            tempDb = copyToTemp(dbPath);
            {
                SQLite::Database db(tempDb.string(), SQLite::OPEN_READONLY);
                SQLite::Statement query(db,
                    "SELECT url, title, visit_count, last_visit_date FROM moz_places "
                    "WHERE visit_count > 0 ORDER BY visit_count DESC");
                while (query.executeStep()) {
                    HistoryEntry e;
                    e.url = query.getColumn("url").getString();
                    e.title = query.getColumn("title").getString();
                    e.visit_count = query.getColumn("visit_count").getInt();
                    int64_t pr = query.getColumn("last_visit_date").getInt64();
                    e.last_visit = std::chrono::system_clock::time_point(std::chrono::microseconds(pr));
                    entries.push_back(std::move(e));
                }
            }
        }
        catch (const std::exception& ex) {
            std::cerr << "[Warning] Firefox history error: " << ex.what() << "\n";
        }
        if (!tempDb.empty()) safeRemove(tempDb);
        return entries;
    }

    std::vector<CookieEntry> readCookies() override {
        std::vector<CookieEntry> cookies;
        fs::path dbPath = profilePath_ / "cookies.sqlite";
        if (!fs::exists(dbPath)) return cookies;
        fs::path tempDb;
        try {
            tempDb = copyToTemp(dbPath);
            {
                SQLite::Database db(tempDb.string(), SQLite::OPEN_READONLY);
                SQLite::Statement query(db, "SELECT host, name, value FROM moz_cookies LIMIT 100");
                while (query.executeStep()) {
                    CookieEntry c;
                    c.host = query.getColumn("host").getString();
                    c.name = query.getColumn("name").getString();
                    c.value = query.getColumn("value").getString();
                    cookies.push_back(std::move(c));
                }
            }
        }
        catch (const std::exception& ex) {
            std::cerr << "[Warning] Firefox cookies error: " << ex.what() << "\n";
        }
        if (!tempDb.empty()) safeRemove(tempDb);
        return cookies;
    }

    std::vector<PasswordEntry> readPasswords() override {
        std::vector<PasswordEntry> passwords;
        fs::path loginsPath = profilePath_ / "logins.json";
        if (!fs::exists(loginsPath)) return passwords;
        try {
            std::ifstream f(loginsPath);
            json lj = json::parse(f);
            if (!lj.contains("logins")) return passwords;
            for (const auto& login : lj["logins"]) {
                PasswordEntry p;
                p.hostname = login.value("hostname", "");
                std::string eu = login.value("encryptedUsername", "");
                std::string ep = login.value("encryptedPassword", "");

#ifdef _WIN32
                p.username = decrypt_firefox_win(eu, profilePath_);
                p.password = decrypt_firefox_win(ep, profilePath_);
                if (p.username.empty()) p.username = "[decryption failed]";
                if (p.password.empty()) p.password = "[decryption failed]";
#elif defined(HAS_NSS)
                p.username = decrypt_nss(eu, profilePath_);
                p.password = decrypt_nss(ep, profilePath_);
                if (p.username.empty()) p.username = "[decryption failed]";
                if (p.password.empty()) p.password = "[decryption failed]";
#else
                p.username = "[Encrypted: requires NSS]";
                p.password = "[Encrypted: requires NSS]";
#endif
                passwords.push_back(std::move(p));
            }
        }
        catch (const std::exception& ex) {
            std::cerr << "[Warning] Firefox passwords error: " << ex.what() << "\n";
        }
        return passwords;
    }
};
// ==================================================================

// ============================ Фабрика detectProfile ============================
std::unique_ptr<BrowserProfile> detectProfile(const fs::path& dir) {
    if (!fs::is_directory(dir)) return nullptr;
    if (fs::exists(dir / "History"))
        return std::make_unique<ChromeProfile>(dir);
    if (fs::exists(dir / "places.sqlite"))
        return std::make_unique<FirefoxProfile>(dir);
    return nullptr;
}
// =================================================================

// ============================ Стандартные пути ============================
std::vector<fs::path> getDefaultChromePaths() {
    std::vector<fs::path> paths;
#ifdef _WIN32
    const char* localAppData = std::getenv("LOCALAPPDATA");
    if (!localAppData) return paths;
    fs::path userData = fs::path(localAppData) / "Google" / "Chrome" / "User Data";
    if (!fs::exists(userData)) return paths;
    for (const auto& entry : fs::directory_iterator(userData)) {
        if (!entry.is_directory()) continue;
        std::string name = entry.path().filename().string();
        if (name == "Default" || (name.size() > 7 && name.substr(0, 7) == "Profile"))
            if (fs::exists(entry.path() / "History"))
                paths.push_back(entry.path());
    }
#else
    const char* home = std::getenv("HOME");
    if (home) {
        fs::path p = fs::path(home) / ".config" / "google-chrome" / "Default";
        if (fs::exists(p / "History")) paths.push_back(p);
    }
#endif
    return paths;
}

std::optional<fs::path> getDefaultFirefoxPath() {
#ifdef _WIN32
    const char* appData = std::getenv("APPDATA");
    if (appData) {
        fs::path profilesDir = fs::path(appData) / "Mozilla" / "Firefox" / "Profiles";
        if (fs::exists(profilesDir))
            for (const auto& entry : fs::directory_iterator(profilesDir))
                if (entry.is_directory() && entry.path().filename().string().find(".default") != std::string::npos)
                    if (fs::exists(entry.path() / "places.sqlite"))
                        return entry.path();
    }
#else
    const char* home = std::getenv("HOME");
    if (home) {
        fs::path profilesDir = fs::path(home) / ".mozilla" / "firefox";
        if (fs::exists(profilesDir))
            for (const auto& entry : fs::directory_iterator(profilesDir))
                if (entry.is_directory() && entry.path().filename().string().find(".default") != std::string::npos)
                    if (fs::exists(entry.path() / "places.sqlite"))
                        return entry.path();
    }
#endif
    return std::nullopt;
}
// =======================================================================

void printUsage() {
    std::cout << "Usage: histview [--chrome <path>] [--firefox <path>] "
        "[--top N] [--search <substring>] [--json <file>] "
        "[--compact] [--fields <f1,f2>] [--domains] [--min-visits N] "
        "[--days N] [--count-only]\n";
}

int main(int argc, char* argv[]) {
    std::optional<fs::path> chromePath, firefoxPath;
    int topN = 20; std::string searchSubstr; std::optional<fs::path> jsonOutput;
    bool compact = false; std::string fields; bool domains = false;
    int minVisits = 0, days = 0; bool countOnly = false;
    bool chromeRequested = false, firefoxRequested = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--chrome") { chromeRequested = true; if (i + 1 < argc && argv[i + 1][0] != '-') chromePath = argv[++i]; }
        else if (arg == "--firefox") { firefoxRequested = true; if (i + 1 < argc && argv[i + 1][0] != '-') firefoxPath = argv[++i]; }
        else if (arg == "--top" && i + 1 < argc) topN = std::stoi(argv[++i]);
        else if (arg == "--search" && i + 1 < argc) searchSubstr = argv[++i];
        else if (arg == "--json" && i + 1 < argc) jsonOutput = argv[++i];
        else if (arg == "--fields" && i + 1 < argc) fields = argv[++i];
        else if (arg == "--min-visits" && i + 1 < argc) minVisits = std::stoi(argv[++i]);
        else if (arg == "--days" && i + 1 < argc) days = std::stoi(argv[++i]);
        else if (arg == "--compact") compact = true;
        else if (arg == "--domains") domains = true;
        else if (arg == "--count-only") countOnly = true;
        else if (arg == "--help") { printUsage(); return 0; }
    }

    std::vector<fs::path> chromeProfiles, firefoxProfiles;

    if (chromeRequested) {
        if (chromePath) {
            auto prof = detectProfile(*chromePath);
            if (prof) chromeProfiles.push_back(*chromePath);
            else {
                if (fs::is_directory(*chromePath))
                    for (const auto& entry : fs::directory_iterator(*chromePath))
                        if (entry.is_directory() && fs::exists(entry.path() / "History"))
                            chromeProfiles.push_back(entry.path());
                if (chromeProfiles.empty())
                    std::cerr << "[Warning] No Chrome profile found at: " << *chromePath << "\n";
            }
        }
        else {
            chromeProfiles = getDefaultChromePaths();
        }
    }

    if (firefoxRequested) {
        if (firefoxPath) {
            auto prof = detectProfile(*firefoxPath);
            if (prof) firefoxProfiles.push_back(*firefoxPath);
            else {
                if (fs::is_directory(*firefoxPath))
                    for (const auto& entry : fs::directory_iterator(*firefoxPath))
                        if (entry.is_directory() && fs::exists(entry.path() / "places.sqlite"))
                            firefoxProfiles.push_back(entry.path());
                if (firefoxProfiles.empty())
                    std::cerr << "[Warning] No Firefox profile found at: " << *firefoxPath << "\n";
            }
        }
        else {
            auto def = getDefaultFirefoxPath();
            if (def) firefoxProfiles.push_back(*def);
        }
    }

    if (!chromeRequested && !firefoxRequested) {
        chromeProfiles = getDefaultChromePaths();
        auto def = getDefaultFirefoxPath();
        if (def) firefoxProfiles.push_back(*def);
    }

    json jProfiles = json::array();

    auto processProfile = [&](const fs::path& path, bool isChrome) {
        auto profile = detectProfile(path);
        if (!profile) {
            std::cerr << "[Warning] Unrecognized profile at: " << path << "\n";
            return;
        }

        auto history = profile->readHistory();

        if (!searchSubstr.empty()) {
            std::vector<HistoryEntry> filtered;
            std::copy_if(history.begin(), history.end(), std::back_inserter(filtered),
                [&](const HistoryEntry& e) { return e.url.find(searchSubstr) != std::string::npos || e.title.find(searchSubstr) != std::string::npos; });
            history = std::move(filtered);
        }
        if (minVisits > 0) {
            std::vector<HistoryEntry> filtered;
            std::copy_if(history.begin(), history.end(), std::back_inserter(filtered),
                [&](const HistoryEntry& e) { return e.visit_count >= minVisits; });
            history = std::move(filtered);
        }
        if (days > 0) {
            auto cutoff = std::chrono::system_clock::now() - std::chrono::hours(24 * days);
            std::vector<HistoryEntry> filtered;
            std::copy_if(history.begin(), history.end(), std::back_inserter(filtered),
                [&](const HistoryEntry& e) { return e.last_visit >= cutoff; });
            history = std::move(filtered);
        }

        if (countOnly) { std::cout << history.size() << "\n"; return; }

        if (domains) {
            std::map<std::string, DomainStat> domainMap;
            for (const auto& e : history) {
                std::string d = extract_domain(e.url);
                domainMap[d].domain = d;
                domainMap[d].total_visits += e.visit_count;
                domainMap[d].page_count++;
            }
            std::vector<DomainStat> stats;
            stats.reserve(domainMap.size());
            for (auto& [k, v] : domainMap) stats.push_back(std::move(v));
            std::sort(stats.begin(), stats.end(), [](const DomainStat& a, const DomainStat& b) { return a.total_visits > b.total_visits; });
            int limit = std::min(static_cast<int>(stats.size()), topN);
            if (compact) {
                for (int i = 0; i < limit; ++i)
                    std::cout << stats[i].domain << "\t" << stats[i].total_visits << "\t" << stats[i].page_count << "\n";
            }
            else {
                std::cout << "\n[" << profile->browserName() << "] Top domains:\n";
                for (int i = 0; i < limit; ++i)
                    std::cout << "  " << std::left << std::setw(40) << stats[i].domain
                    << std::right << std::setw(8) << stats[i].total_visits << " visits"
                    << std::setw(6) << stats[i].page_count << " pages\n";
            }
            if (jsonOutput) {
                json jProfile; jProfile["browser"] = profile->browserName();
                json jD = json::array();
                for (int i = 0; i < limit; ++i)
                    jD.push_back({ { "domain",stats[i].domain },{ "total_visits",stats[i].total_visits },{ "page_count",stats[i].page_count } });
                jProfile["domains"] = jD; jProfiles.push_back(jProfile);
            }
            return;
        }

        int limit = std::min(static_cast<int>(history.size()), topN);
        if (compact) {
            for (int i = 0; i < limit; ++i)
                std::cout << history[i].url << "\t" << history[i].visit_count << "\t" << history[i].formatTime() << "\n";
        }
        else {
            std::cout << "\n[" << profile->browserName() << "] " << history.size() << " entries\n";
            for (int i = 0; i < limit; ++i) {
                std::string s = history[i].url.size() > 37 ? history[i].url.substr(0, 37) + "..." : history[i].url;
                std::cout << "  " << std::left << std::setw(42) << s
                    << std::right << std::setw(6) << history[i].visit_count
                    << "  " << history[i].formatTime() << "\n";
            }
        }

        if (jsonOutput) {
            json jProfile; jProfile["browser"] = profile->browserName();
            json jEntries = json::array();
            for (int i = 0; i < limit; ++i) {
                const auto& e = history[i]; json je;
                if (fields.empty() || fields.find("url") != std::string::npos) je["url"] = e.url;
                if (fields.empty() || fields.find("title") != std::string::npos) je["title"] = e.title;
                if (fields.empty() || fields.find("visit_count") != std::string::npos) je["visit_count"] = e.visit_count;
                if (fields.empty() || fields.find("last_visit") != std::string::npos) je["last_visit"] = e.formatTime();
                jEntries.push_back(je);
            }
            jProfile["entries"] = jEntries;

            auto cookies = profile->readCookies();
            json jC = json::array();
            for (const auto& c : cookies) jC.push_back({ { "host",c.host },{ "name",c.name },{ "value",c.value } });
            if (!jC.empty()) jProfile["cookies"] = jC;

            auto passwords = profile->readPasswords();
            json jP = json::array();
            for (const auto& p : passwords) jP.push_back({ { "hostname",p.hostname },{ "username",p.username },{ "password",p.password } });
            if (!jP.empty()) jProfile["passwords"] = jP;

            jProfiles.push_back(jProfile);
        }
        };

    for (const auto& p : chromeProfiles)  processProfile(p, true);
    for (const auto& p : firefoxProfiles) processProfile(p, false);

    if (jsonOutput && !jProfiles.empty()) {
        json finalJson; finalJson["profiles"] = jProfiles;
        std::ofstream out(*jsonOutput); out << finalJson.dump(2);
        std::cout << "\n[Info] Saved to " << *jsonOutput << "\n";
    }
    return 0;
}