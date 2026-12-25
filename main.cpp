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

#include <SQLiteCpp/SQLiteCpp.h>
#include <nlohmann/json.hpp>

#ifdef HAS_NSS
#include <nss.h>
#include <pk11pub.h>
#include <secmod.h>
#include <nssutil.h>
#include <secitem.h>
#endif

namespace fs = std::filesystem;
using json = nlohmann::json;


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
    size_t i = 0;
    size_t in_ = 0;
    unsigned char char_array_4[4], char_array_3[3];

    while (in_len-- && (encoded_string[in_] != '=') && is_base64(encoded_string[in_])) {
        char_array_4[i++] = encoded_string[in_]; in_++;
        if (i == 4) {
            for (i = 0; i < 4; i++)
                char_array_4[i] = static_cast<unsigned char>(base64_chars.find(char_array_4[i]));
            char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
            char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
            char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];
            for (i = 0; i < 3; i++)
                ret.push_back(char_array_3[i]);
            i = 0;
        }
    }

    if (i) {
        for (size_t j = i; j < 4; j++)
            char_array_4[j] = 0;
        for (size_t j = 0; j < 4; j++)
            char_array_4[j] = static_cast<unsigned char>(base64_chars.find(char_array_4[j]));
        char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
        char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
        char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];
        for (size_t j = 0; j < i - 1; j++)
            ret.push_back(char_array_3[j]);
    }
    return ret;
}


#ifdef HAS_NSS
std::string decrypt_nss(const std::string& encrypted_b64, const fs::path& profile_path) {
    static bool nss_initialized = false;
    if (!nss_initialized) {
        if (NSS_Init(profile_path.string().c_str()) != SECSuccess)
            return "";
        nss_initialized = true;
    }

    auto encrypted_data = base64_decode(encrypted_b64);
    if (encrypted_data.empty()) return "";

    SECItem input;
    input.data = encrypted_data.data();
    input.len = static_cast<unsigned int>(encrypted_data.size());

    SECItem output;
    output.data = nullptr;
    output.len = 0;

    PK11SlotInfo* slot = PK11_GetInternalKeySlot();
    if (!slot) return "";

    if (PK11_Authenticate(slot, PR_TRUE, nullptr) != SECSuccess) {
        PK11_FreeSlot(slot);
        return "";
    }

    if (PK11SDR_Decrypt(&input, &output, nullptr) != SECSuccess) {
        PK11_FreeSlot(slot);
        return "";
    }

    std::string result(reinterpret_cast<char*>(output.data), output.len);
    SECITEM_FreeItem(&output, PR_FALSE);
    PK11_FreeSlot(slot);
    return result;
}
#endif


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

struct CookieEntry {
    std::string host;
    std::string name;
    std::string value;
};

struct PasswordEntry {
    std::string hostname;
    std::string username;
    std::string password;
};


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

    static void safeRemove(const fs::path& p) {
        std::error_code ec;
        fs::remove(p, ec);
    }
};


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
                    e.last_visit = std::chrono::system_clock::time_point(
                        std::chrono::microseconds(wt - webkit_epoch_offset));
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
};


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
                SQLite::Statement query(db,
                    "SELECT host, name, value FROM moz_cookies LIMIT 100");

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
            json loginsJson = json::parse(f);
            if (!loginsJson.contains("logins")) return passwords;

            for (const auto& login : loginsJson["logins"]) {
                PasswordEntry p;
                p.hostname = login.value("hostname", "");
                std::string encUser = login.value("encryptedUsername", "");
                std::string encPass = login.value("encryptedPassword", "");

#ifdef HAS_NSS
                p.username = decrypt_nss(encUser, profilePath_);
                p.password = decrypt_nss(encPass, profilePath_);
                if (p.username.empty()) p.username = "[decryption failed]";
                if (p.password.empty()) p.password = "[decryption failed]";
#else
                p.username = "[Encrypted: " + encUser.substr(0, 30) + "...]";
                p.password = "[Encrypted: " + encPass.substr(0, 30) + "...]";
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


std::unique_ptr<BrowserProfile> detectProfile(const fs::path& dir) {
    if (!fs::is_directory(dir)) return nullptr;
    if (fs::exists(dir / "History"))
        return std::make_unique<ChromeProfile>(dir);
    if (fs::exists(dir / "places.sqlite"))
        return std::make_unique<FirefoxProfile>(dir);
    return nullptr;
}


std::optional<fs::path> getDefaultChromePath() {
#ifdef _WIN32
    const char* localAppData = std::getenv("LOCALAPPDATA");
    if (localAppData) return fs::path(localAppData) / "Google" / "Chrome" / "User Data" / "Default";
#else
    const char* home = std::getenv("HOME");
    if (home) return fs::path(home) / ".config" / "google-chrome" / "Default";
#endif
    return std::nullopt;
}

std::optional<fs::path> getDefaultFirefoxPath() {
#ifdef _WIN32
    const char* appData = std::getenv("APPDATA");
    if (appData) {
        fs::path profilesDir = fs::path(appData) / "Mozilla" / "Firefox" / "Profiles";
        if (fs::exists(profilesDir)) {
            for (const auto& entry : fs::directory_iterator(profilesDir)) {
                if (entry.is_directory() &&
                    entry.path().filename().string().find(".default") != std::string::npos)
                    return entry.path();
            }
        }
    }
#else
    const char* home = std::getenv("HOME");
    if (home) {
        fs::path profilesDir = fs::path(home) / ".mozilla" / "firefox";
        if (fs::exists(profilesDir)) {
            for (const auto& entry : fs::directory_iterator(profilesDir)) {
                if (entry.is_directory() &&
                    entry.path().filename().string().find(".default") != std::string::npos)
                    return entry.path();
            }
        }
    }
#endif
    return std::nullopt;
}


void printUsage() {
    std::cout << "Usage: histview [--chrome <path>] [--firefox <path>] "
        "[--top N] [--search <substring>] [--json <file>]\n";
}

int main(int argc, char* argv[]) {
    std::optional<fs::path> chromePath;
    std::optional<fs::path> firefoxPath;
    int topN = 20;
    std::string searchSubstr;
    std::optional<fs::path> jsonOutput;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--chrome" && i + 1 < argc) chromePath = argv[++i];
        else if (arg == "--firefox" && i + 1 < argc) firefoxPath = argv[++i];
        else if (arg == "--top" && i + 1 < argc) topN = std::stoi(argv[++i]);
        else if (arg == "--search" && i + 1 < argc) searchSubstr = argv[++i];
        else if (arg == "--json" && i + 1 < argc) jsonOutput = argv[++i];
        else if (arg == "--help") { printUsage(); return 0; }
    }

    if (!chromePath) chromePath = getDefaultChromePath();
    if (!firefoxPath) firefoxPath = getDefaultFirefoxPath();

    json jProfiles = json::array();

    auto processProfile = [&](const std::optional<fs::path>& pathOpt) {
        if (!pathOpt) return;
        auto profile = detectProfile(*pathOpt);
        if (!profile) {
            std::cerr << "[Warning] Unrecognized profile at: " << *pathOpt << "\n";
            return;
        }

        std::cout << "\n[" << profile->browserName() << "] Reading...\n";

        auto history = profile->readHistory();
        if (!searchSubstr.empty()) {
            std::vector<HistoryEntry> filtered;
            std::copy_if(history.begin(), history.end(), std::back_inserter(filtered),
                [&](const HistoryEntry& e) {
                    return e.url.find(searchSubstr) != std::string::npos ||
                        e.title.find(searchSubstr) != std::string::npos;
                });
            history = std::move(filtered);
        }

        std::cout << "  " << history.size() << " entries\n";
        int limit = std::min(static_cast<int>(history.size()), topN);

        json jProfile;
        jProfile["browser"] = profile->browserName();

        json jEntries = json::array();
        for (int i = 0; i < limit; ++i) {
            const auto& e = history[i];
            std::string shortUrl = e.url.size() > 37 ? e.url.substr(0, 37) + "..." : e.url;
            std::cout << "  " << std::left << std::setw(42) << shortUrl
                << std::right << std::setw(6) << e.visit_count
                << "  " << e.formatTime() << "\n";

            jEntries.push_back({
                { "url", e.url },
                { "title", e.title },
                { "visit_count", e.visit_count },
                { "last_visit", e.formatTime() }
                });
        }
        jProfile["entries"] = jEntries;

        auto cookies = profile->readCookies();
        json jCookies = json::array();
        for (const auto& c : cookies)
            jCookies.push_back({ { "host", c.host },{ "name", c.name },{ "value", c.value } });
        jProfile["cookies"] = jCookies;

        auto passwords = profile->readPasswords();
        json jPasswords = json::array();
        for (const auto& p : passwords)
            jPasswords.push_back({ { "hostname", p.hostname },{ "username", p.username },{ "password", p.password } });
        jProfile["passwords"] = jPasswords;

        jProfiles.push_back(jProfile);
        };

    processProfile(chromePath);
    processProfile(firefoxPath);

    if (jsonOutput) {
        json finalJson;
        finalJson["profiles"] = jProfiles;
        std::ofstream out(*jsonOutput);
        out << finalJson.dump(2);
        std::cout << "\n[Info] Saved to " << *jsonOutput << "\n";
    }

    return 0;
}