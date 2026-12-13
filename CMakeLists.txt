cmake_minimum_required(VERSION 3.16)
project(checkfile VERSION 1.3.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

set(B3_DIR third_party/blake3)
set(XXH_DIR third_party/xxhash)

set(CHECKFILE_SOURCES
  src/checkfile.c
  src/blake3_par.c
  ${B3_DIR}/blake3.c
  ${B3_DIR}/blake3_dispatch.c
  ${B3_DIR}/blake3_portable.c
  ${XXH_DIR}/xxhash.c
  ${XXH_DIR}/xxhash_dispatch_wrap.c
)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|AArch64|arm64|ARM64" OR
   (MSVC AND CMAKE_C_COMPILER_ARCHITECTURE_ID MATCHES "[Aa][Rr][Mm]64"))
  list(APPEND CHECKFILE_SOURCES ${B3_DIR}/blake3_neon.c)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64|x86|i686" OR
       (MSVC AND CMAKE_C_COMPILER_ARCHITECTURE_ID MATCHES "[Xx]64|[Xx]86"))
  list(APPEND CHECKFILE_SOURCES
    ${B3_DIR}/blake3_sse2.c
    ${B3_DIR}/blake3_sse41.c
    ${B3_DIR}/blake3_avx2.c
    ${B3_DIR}/blake3_avx512.c
  )
  if(MSVC AND NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
    set_source_files_properties(${B3_DIR}/blake3_avx2.c PROPERTIES COMPILE_OPTIONS "/arch:AVX2")
    set_source_files_properties(${B3_DIR}/blake3_avx512.c PROPERTIES COMPILE_OPTIONS "/arch:AVX512")
  else()
    set_source_files_properties(${B3_DIR}/blake3_sse2.c PROPERTIES COMPILE_OPTIONS "-msse2")
    set_source_files_properties(${B3_DIR}/blake3_sse41.c PROPERTIES COMPILE_OPTIONS "-msse4.1")
    set_source_files_properties(${B3_DIR}/blake3_avx2.c PROPERTIES COMPILE_OPTIONS "-mavx2")
    set_source_files_properties(${B3_DIR}/blake3_avx512.c PROPERTIES COMPILE_OPTIONS "-mavx512f;-mavx512vl")
  endif()
endif()

add_executable(checkfile ${CHECKFILE_SOURCES})

if(WIN32)
  if(MSVC)
    set_source_files_properties(src/checkfile.c PROPERTIES COMPILE_OPTIONS "/O2;/W4;/utf-8")
    target_compile_options(checkfile PRIVATE /O2 /utf-8)
  else()
    set_source_files_properties(src/checkfile.c PROPERTIES COMPILE_OPTIONS "-O3;-Wall;-Wextra")
    target_compile_options(checkfile PRIVATE -O3)
  endif()
  target_link_libraries(checkfile PRIVATE bcrypt shell32 winhttp)
elseif(APPLE)
  set_source_files_properties(src/checkfile.c PROPERTIES COMPILE_OPTIONS "-O3;-Wall;-Wextra;-Wno-deprecated-declarations")
  target_compile_options(checkfile PRIVATE -O3)
  find_package(Threads REQUIRED)
  target_link_libraries(checkfile PRIVATE Threads::Threads)
else()
  set_source_files_properties(src/checkfile.c PROPERTIES COMPILE_OPTIONS "-O3;-Wall;-Wextra")
  target_compile_options(checkfile PRIVATE -O3)
  find_package(Threads REQUIRED)
  find_package(OpenSSL REQUIRED)
  target_link_libraries(checkfile PRIVATE Threads::Threads OpenSSL::Crypto)
endif()

include(GNUInstallDirs)
install(TARGETS checkfile RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
