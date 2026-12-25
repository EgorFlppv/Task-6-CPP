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

#include <SQLiteCpp/SQLiteCpp.h>
#include <nlohmann/json.hpp>

namespace fs = std::filesystem;
using json = nlohmann::json;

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

class BrowserProfile {
public:
    virtual ~BrowserProfile() = default;
    virtual std::string browserName() const = 0;
    virtual std::vector<HistoryEntry> readHistory() = 0;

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

        try {
            fs::path tempDb = copyToTemp(dbPath);
            SQLite::Database db(tempDb.string(), SQLite::OPEN_READONLY);
            SQLite::Statement query(db, "SELECT url, title, visit_count, last_visit_time FROM urls WHERE visit_count > 0 ORDER BY visit_count DESC");

            const auto webkit_epoch_offset = std::chrono::microseconds(11644473600000000LL);

            while (query.executeStep()) {
                HistoryEntry entry;
                entry.url = query.getColumn("url").getString();
                entry.title = query.getColumn("title").getString();
                entry.visit_count = query.getColumn("visit_count").getInt();

                int64_t webkit_time = query.getColumn("last_visit_time").getInt64();
                auto unix_time = std::chrono::microseconds(webkit_time) - webkit_epoch_offset;
                entry.last_visit = std::chrono::system_clock::time_point(unix_time);

                entries.push_back(std::move(entry));
            }
            fs::remove(tempDb);
        }
        catch (const std::exception& e) {
            std::cerr << "[Warning] Chrome read error: " << e.what() << "\n";
        }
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
                auto unix_time = std::chrono::microseconds(prtime);
                entry.last_visit = std::chrono::system_clock::time_point(unix_time);

                entries.push_back(std::move(entry));
            }
            fs::remove(tempDb);
        }
        catch (const std::exception& e) {
            std::cerr << "[Warning] Firefox read error: " << e.what() << "\n";
        }
        return entries;
    }
};

std::unique_ptr<BrowserProfile> detectProfile(const fs::path& dir) {
    if (!fs::is_directory(dir)) return nullptr;

    if (fs::exists(dir / "History")) {
        return std::make_unique<ChromeProfile>(dir);
    }
    if (fs::exists(dir / "places.sqlite")) {
        return std::make_unique<FirefoxProfile>(dir);
    }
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

void printUsage() {
    std::cout << "Usage: histview [--chrome <path>] [--firefox <path>] [--top N] [--search <substring>] [--json <file>]\n";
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
            std::cerr << "[Warning] Failed to recognize profile at path: " << *pathOpt << "\n";
            return;
        }

        std::cout << "\n[" << profile->browserName() << "] Reading...\n";
        auto history = profile->readHistory();

        if (!searchSubstr.empty()) {
            std::vector<HistoryEntry> filtered;
            std::copy_if(history.begin(), history.end(), std::back_inserter(filtered),
                [&](const HistoryEntry& e) {
                    return e.url.find(searchSubstr) != std::string::npos || e.title.find(searchSubstr) != std::string::npos;
                });
            history = std::move(filtered);
        }

        std::cout << "  Found " << history.size() << " entries.\n";

        int limit = std::min((int)history.size(), topN);

        json jProfile;
        jProfile["browser"] = profile->browserName();
        json jEntries = json::array();

        for (int i = 0; i < limit; ++i) {
            const auto& entry = history[i];
            std::cout << "  " << std::left << std::setw(40) << entry.url.substr(0, 37) + "..."
                << " | " << std::setw(5) << entry.visit_count
                << " | " << entry.formatTime() << "\n";

            json jEntry;
            jEntry["url"] = entry.url;
            jEntry["title"] = entry.title;
            jEntry["visit_count"] = entry.visit_count;
            jEntry["last_visit"] = entry.formatTime();
            jEntries.push_back(jEntry);
        }
        jProfile["entries"] = jEntries;
        jProfiles.push_back(jProfile);
        };

    processProfile(chromePath);
    processProfile(firefoxPath);

    if (jsonOutput) {
        json finalJson;
        finalJson["profiles"] = jProfiles;
        std::ofstream out(*jsonOutput);
        out << finalJson.dump(2);
        std::cout << "\n[Info] Result saved to " << *jsonOutput << "\n";
    }

    return 0;
}