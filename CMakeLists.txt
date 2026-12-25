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

if(MSVC)
    target_compile_definitions(histview PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()

find_path(NSS_INCLUDE_DIR nss.h PATH_SUFFIXES nss)
find_library(NSS3_LIB NAMES nss nss3)
find_library(NSSUTIL_LIB NAMES nssutil nssutil3)
find_library(SMIMELIB_LIB NAMES smime smime3)
find_library(SSL_LIB NAMES ssl ssl3)
find_library(SOFTKEN_LIB NAMES softokn softokn3)

if(NSS_INCLUDE_DIR AND NSS3_LIB AND SOFTKEN_LIB)
    target_include_directories(histview PRIVATE ${NSS_INCLUDE_DIR})
    target_link_libraries(histview PRIVATE
        ${NSS3_LIB} ${NSSUTIL_LIB} ${SMIMELIB_LIB} ${SSL_LIB} ${SOFTKEN_LIB})
    target_compile_definitions(histview PRIVATE HAS_NSS)
    message(STATUS "NSS found, password decryption enabled")
else()
    message(WARNING "NSS not found, passwords will stay encrypted")
endif()

if(WIN32)
    target_compile_definitions(histview PRIVATE NOMINMAX)
endif()