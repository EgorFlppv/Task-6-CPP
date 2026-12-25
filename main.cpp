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
    return (isalnum(c) || (c == '+') || (c == '/'));
}

std::vector<uint8_t> base64_decode(const std::string& encoded_string) {
    int in_len = encoded_string.size();
    int i = 0;
    int in_ = 0;
    unsigned char char_array_4[4], char_array_3[3];
    std::vector<uint8_t> ret;

    while (in_len-- && (encoded_string[in_] != '=') && is_base64(encoded_string[in_])) {
        char_array_4[i++] = encoded_string[in_]; in_++;
        if (i == 4) {
            for (i = 0; i < 4; i++)
                char_array_4[i] = base64_chars.find(char_array_4[i]);

            char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
            char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
            char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];

            for (i = 0; (i < 3); i++)
                ret.push_back(char_array_3[i]);
            i = 0;
        }
    }

    if (i) {
        for (int j = i; j < 4; j++)
            char_array_4[j] = 0;

        for (int j = 0; j < 4; j++)
            char_array_4[j] = base64_chars.find(char_array_4[j]);

        char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
        char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
        char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];

        for (int j = 0; (j < i - 1); j++) ret.push_back(char_array_3[j]);
    }

    return ret;
}


#ifdef HAS_NSS
std::string decrypt_nss(const std::string& encrypted_b64, const fs::path& profile_path) {
    static bool nss_initialized = false;
    if (!nss_initialized) {
        SECStatus rv = NSS_Init(profile_path.string().c_str());
        if (rv != SECSuccess) return "";
        nss_initialized = true;
    }

    auto encrypted_data = base64_decode(encrypted_b64);

    SECItem input;
    input.data = encrypted_data.data();
    input.len = encrypted_data.size();

    SECItem output;
    output.data = nullptr;
    output.len = 0;

    PK11SlotInfo* slot = PK11_GetInternalKeySlot();
    if (!slot) return "";

    SECStatus rv = PK11_Authenticate(slot, PR_TRUE, nullptr);
    if (rv != SECSuccess) {
        PK11_FreeSlot(slot);
        return "";
    }

    rv = PK11SDR_Decrypt(&input, &output, nullptr);
    if (rv != SECSuccess) {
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
    int visit_count;
    std::chrono::system_clock::time_point last_visit;

    std::string formatTime() const {
        auto time_t_val = std::chrono::system_clock::to_time_t(last_visit);
        std::tm tm_buf;
#ifdef _WIN32
        localtime_s(&tm_buf, &time_t_val);
#else
        localtime_r(&time_t_val, &tm_buf);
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
};


class ChromeProfile : public BrowserProfile {
public:
    explicit ChromeProfile(fs::path path) : BrowserProfile(std::move(path)) {}
    std::string browserName() const override { return "Chrome"; }

    std::vector<HistoryEntry> readHistory() override {
        std::vector<HistoryEntry> entries;
        fs::path dbPath = profilePath_ / "History";
        if (!fs::exists(dbPath)) return entries;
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

        try {
            fs::path tempDb = copyToTemp(dbPath);
            SQLite::Database db(tempDb.string(), SQLite::OPEN_READONLY);
            SQLite::Statement query(db, "SELECT url, title, visit_count, last_visit_date FROM moz_places WHERE visit_count > 0 ORDER BY visit_count DESC");

            while (query.executeStep()) {
                HistoryEntry entry;
                entry.url = query.getColumn("url").getString();
                entry.title = query.getColumn("title").getString();
                entry.visit_count = query.getColumn("visit_count").getInt();
                int64_t prtime = query.getColumn("last_visit_date").getInt64();
                entry.last_visit = std::chrono::system_clock::time_point(std::chrono::microseconds(prtime));
                entries.push_back(std::move(entry));
            }
            fs::remove(tempDb);
        }
        catch (const std::exception& e) {
            std::cerr << "[Warning] Firefox history error: " << e.what() << "\n";
        }
        return entries;
    }

    std::vector<CookieEntry> readCookies() override {
        std::vector<CookieEntry> cookies;
        fs::path dbPath = profilePath_ / "cookies.sqlite";
        if (!fs::exists(dbPath)) return cookies;

        try {
            fs::path tempDb = copyToTemp(dbPath);
            SQLite::Database db(tempDb.string(), SQLite::OPEN_READONLY);
            SQLite::Statement query(db, "SELECT host, name, value FROM moz_cookies LIMIT 50");

            while (query.executeStep()) {
                CookieEntry cookie;
                cookie.host = query.getColumn("host").getString();
                cookie.name = query.getColumn("name").getString();
                cookie.value = query.getColumn("value").getString();
                cookies.push_back(std::move(cookie));
            }
            fs::remove(tempDb);
        }
        catch (const std::exception& e) {
            std::cerr << "[Warning] Firefox cookies error: " << e.what() << "\n";
        }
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
                PasswordEntry entry;
                entry.hostname = login.value("hostname", "");

                std::string encUser = login.value("encryptedUsername", "");
                std::string encPass = login.value("encryptedPassword", "");

#ifdef HAS_NSS
                entry.username = decrypt_nss(encUser, profilePath_);
                entry.password = decrypt_nss(encPass, profilePath_);
#else
                entry.username = "[Encrypted: " + encUser.substr(0, 30) + "...]";
                entry.password = "[Encrypted: " + encPass.substr(0, 30) + "...]";
#endif
                passwords.push_back(std::move(entry));
            }
        }
        catch (const std::exception& e) {
            std::cerr << "[Warning] Firefox passwords error: " << e.what() << "\n";
        }
        return passwords;
    }
};


std::unique_ptr<BrowserProfile> detectProfile(const fs::path& dir) {
    if (!fs::is_directory(dir)) return nullptr;
    if (fs::exists(dir / "History")) return std::make_unique<ChromeProfile>(dir);
    if (fs::exists(dir / "places.sqlite")) return std::make_unique<FirefoxProfile>(dir);
    return nullptr;
}


std::optional<fs::path> getDefaultFirefoxPath() {
#ifdef _WIN32
    const char* appData = std::getenv("APPDATA");
    if (appData) {
        fs::path profilesDir = fs::path(appData) / "Mozilla" / "Firefox" / "Profiles";
        if (fs::exists(profilesDir)) {
            for (const auto& entry : fs::directory_iterator(profilesDir)) {
                if (entry.is_directory() && entry.path().filename().string().find(".default") != std::string::npos) {
                    return entry.path();
                }
            }
        }
    }
#else
    const char* home = std::getenv("HOME");
    if (home) {
        fs::path profilesDir = fs::path(home) / ".mozilla" / "firefox";
        if (fs::exists(profilesDir)) {
            for (const auto& entry : fs::directory_iterator(profilesDir)) {
                if (entry.is_directory() && entry.path().filename().string().find(".default") != std::string::npos) {
                    return entry.path();
                }
            }
        }
    }
#endif
    return std::nullopt;
}

int main(int argc, char* argv[]) {
    std::optional<fs::path> firefoxPath;
    int topN = 20;
    std::optional<fs::path> jsonOutput;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--firefox" && i + 1 < argc) firefoxPath = argv[++i];
        else if (arg == "--top" && i + 1 < argc) topN = std::stoi(argv[++i]);
        else if (arg == "--json" && i + 1 < argc) jsonOutput = argv[++i];
    }

    if (!firefoxPath) firefoxPath = getDefaultFirefoxPath();
    if (!firefoxPath) {
        std::cerr << "Firefox profile not found.\n";
        return 1;
    }

    auto profile = detectProfile(*firefoxPath);
    if (!profile) {
        std::cerr << "Failed to detect profile.\n";
        return 1;
    }

    std::cout << "Reading Firefox profile...\n";
    auto history = profile->readHistory();
    auto cookies = profile->readCookies();
    auto passwords = profile->readPasswords();

    json jProfile;
    jProfile["browser"] = profile->browserName();


    json jHistory = json::array();
    int limit = std::min((int)history.size(), topN);
    for (int i = 0; i < limit; ++i) {
        jHistory.push_back({
            { "url", history[i].url },
            { "title", history[i].title },
            { "visit_count", history[i].visit_count },
            { "last_visit", history[i].formatTime() }
            });
    }
    jProfile["history"] = jHistory;


    json jCookies = json::array();
    for (const auto& c : cookies) {
        jCookies.push_back({ { "host", c.host },{ "name", c.name },{ "value", c.value } });
    }
    jProfile["cookies"] = jCookies;


    json jPasswords = json::array();
    for (const auto& p : passwords) {
        jPasswords.push_back({ { "hostname", p.hostname },{ "username", p.username },{ "password", p.password } });
    }
    jProfile["passwords"] = jPasswords;

    json finalJson;
    finalJson["profiles"] = { jProfile };

    if (jsonOutput) {
        std::ofstream out(*jsonOutput);
        out << finalJson.dump(2);
        std::cout << "Saved to " << *jsonOutput << "\n";
    }
    else {
        std::cout << finalJson.dump(2) << "\n";
    }

    return 0;
}