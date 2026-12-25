cmake_minimum_required(VERSION 3.14)
project(BrowserHistoryReader VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)
FetchContent_Declare(
    json
    URL https://github.com/nlohmann/json/releases/download/v3.11.3/json.tar.xz
)
FetchContent_MakeAvailable(json)

FetchContent_Declare(
    sqlitecpp
    GIT_REPOSITORY https://github.com/SRombauts/SQLiteCpp.git
    GIT_TAG        3.3.2
)
set(SQLITECPP_RUN_CPPCHECK OFF CACHE BOOL "" FORCE)
set(SQLITECPP_RUN_CPPLINT OFF CACHE BOOL "" FORCE)
set(SQLITECPP_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SQLITECPP_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(sqlitecpp)

add_executable(histview main.cpp)
target_link_libraries(histview PRIVATE nlohmann_json::nlohmann_json SQLiteCpp)

find_package(PkgConfig)
if(PkgConfig_FOUND)
    pkg_check_modules(NSS nss)
    if(NSS_FOUND)
        target_include_directories(histview PRIVATE ${NSS_INCLUDE_DIRS})
        target_link_libraries(histview PRIVATE ${NSS_LIBRARIES})
        target_compile_definitions(histview PRIVATE HAS_NSS)
        message(STATUS "NSS found, password decryption enabled.")
    else()
        message(WARNING "NSS not found. Password decryption will be disabled.")
    endif()
endif()

if(WIN32)
    target_compile_definitions(histview PRIVATE NOMINMAX)
endif()