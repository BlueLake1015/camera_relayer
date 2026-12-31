cmake_minimum_required(VERSION 3.21)
# The version of everything: programs and packages take it from here. See CHANGELOG.md.
project(camera_relayer VERSION 1.1.0 LANGUAGES C CXX DESCRIPTION "Relays camera streams encrypted and signed")

option(RELAY_BUILD_UI "Build the Qt interface" ON)
option(RELAY_BUILD_TESTS "Build the tests" ON)
option(RELAY_SANITIZE "AddressSanitizer and UndefinedBehaviorSanitizer (GCC, Clang)" OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 11)
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/bin")

if(WIN32)
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS _WINSOCK_DEPRECATED_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00)
endif()
if(MSVC)
  # 4244, 4267: conversions between the integer types of FFmpeg, sockets and C++
  add_compile_options(/W3 /wd4244 /wd4267 /utf-8 /permissive- /Zc:__cplusplus /bigobj /MP /Zi)
  add_link_options(/DEBUG /OPT:REF /OPT:ICF)  # symbols in .pdb files, for crash reports
else()
  add_compile_options(-Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers)
endif()
if(MINGW)
  add_compile_options(-Wa,-mbig-obj)
  add_link_options(-static)  # the compiler's runtime; FFmpeg, SRT and OpenSSL stay DLLs
endif()
if(RELAY_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(Threads REQUIRED)
include(cmake/Dependencies.cmake)

# ---- ONVIF Media Signing (MIT), the reference implementation
file(GLOB OMS_SOURCES third_party/onvif-media-signing/lib/src/*.c third_party/onvif-media-signing/lib/plugins/unthreaded-signing/plugin.c)
add_library(onvif_media_signing STATIC ${OMS_SOURCES})
target_include_directories(onvif_media_signing SYSTEM PUBLIC third_party/onvif-media-signing/lib/src)
target_include_directories(onvif_media_signing PRIVATE third_party/onvif-media-signing/lib/src/includes)
target_link_libraries(onvif_media_signing PUBLIC OpenSSL::Crypto)
if(MSVC)
  target_compile_options(onvif_media_signing PRIVATE /wd4090 /wd4996 /wd4018 /wd4146)
else()
  # It accessed an integer through a pointer of another type, which broke signatures with GCC's
  # -O2. That is corrected; this is for similar places that nobody has noticed.
  target_compile_options(onvif_media_signing PRIVATE -w -fno-strict-aliasing)
endif()

# ---- media engine, shared with the MSP server
file(GLOB_RECURSE ENGINE_SOURCES CONFIGURE_DEPENDS engine/*.cpp engine/*.h)
add_library(relay_engine STATIC ${ENGINE_SOURCES})
target_include_directories(relay_engine PUBLIC engine)
target_include_directories(relay_engine SYSTEM PUBLIC third_party third_party/cpp-httplib)
target_compile_definitions(relay_engine PUBLIC CPPHTTPLIB_OPENSSL_SUPPORT)
target_link_libraries(relay_engine PUBLIC relay_ffmpeg relay_srt OpenSSL::SSL Threads::Threads)
if(WIN32)
  target_link_libraries(relay_engine PUBLIC ws2_32 crypt32 advapi32)
endif()

# ---- the relay
file(GLOB_RECURSE RELAY_SOURCES CONFIGURE_DEPENDS src/*.cpp src/*.h)
list(FILTER RELAY_SOURCES EXCLUDE REGEX "src/main.cpp$")
add_library(relay_core STATIC ${RELAY_SOURCES})
target_include_directories(relay_core PUBLIC src)
set_source_files_properties(src/Version.cpp PROPERTIES COMPILE_DEFINITIONS "RELAY_VERSION=\"${PROJECT_VERSION}\"")
target_link_libraries(relay_core PUBLIC relay_engine onvif_media_signing)
if(WIN32)
  target_link_libraries(relay_core PUBLIC strmiids ole32 oleaut32)  # DirectShow
else()
  target_link_libraries(relay_core PUBLIC ${CMAKE_DL_LIBS} m)  # miniaudio and NDI are loaded when they are needed
endif()

add_executable(camera-relayer src/main.cpp)
target_link_libraries(camera-relayer PRIVATE relay_core)
if(WIN32)
  target_link_libraries(camera-relayer PRIVATE dbghelp)
endif()
relay_copy_runtime(camera-relayer)
set_property(DIRECTORY PROPERTY VS_STARTUP_PROJECT camera-relayer)
if(NOT WIN32)
  set_target_properties(camera-relayer PROPERTIES BUILD_RPATH "${RELAY_SDK}/lib" INSTALL_RPATH "$ORIGIN/../lib")
endif()

if(RELAY_BUILD_UI)
  add_subdirectory(app)
endif()

if(RELAY_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

# ---- package: everything in one folder
install(TARGETS camera-relayer RUNTIME DESTINATION bin)
install(DIRECTORY web DESTINATION .)
install(DIRECTORY "${RELAY_SDK}/licenses" DESTINATION .)
install(FILES README.md CHANGELOG.md THIRD_PARTY_LICENSES.md DESTINATION .)
if(WIN32)
  install(FILES ${RELAY_RUNTIME} "${RELAY_SDK}/bin/ffmpeg.exe" "${RELAY_SDK}/bin/ffprobe.exe" DESTINATION bin)
else()
  install(DIRECTORY "${RELAY_SDK}/lib/" DESTINATION lib FILES_MATCHING PATTERN "*.so.*" PATTERN pkgconfig EXCLUDE)
  install(PROGRAMS "${RELAY_SDK}/bin/ffmpeg" "${RELAY_SDK}/bin/ffprobe" DESTINATION bin)
  install(FILES deploy/camera-relayer.service deploy/camera-relayer.desktop app/resources/camera-relayer.png DESTINATION .)
endif()
