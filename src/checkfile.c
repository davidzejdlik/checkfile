#if defined(_WIN32)
#  ifndef _CRT_SECURE_NO_WARNINGS
#    define _CRT_SECURE_NO_WARNINGS
#  endif
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <bcrypt.h>
#  include <shellapi.h>
#  include <winhttp.h>
#  include <winioctl.h>
#  include <process.h>
#  include <io.h>
#  ifdef _MSC_VER
#    pragma comment(lib, "bcrypt.lib")
#    pragma comment(lib, "shell32.lib")
#    pragma comment(lib, "winhttp.lib")
#  endif
#  ifndef WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY
#    define WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY 4
#  endif
#else
#  if defined(__APPLE__)
#    define _DARWIN_C_SOURCE
#    include <CommonCrypto/CommonDigest.h>
#    include <mach-o/dyld.h>
#    include <sys/attr.h>
#    include <sys/vnode.h>
#    if defined(__aarch64__) && defined(__ARM_FEATURE_SHA2)
#      include <arm_neon.h>
#    endif
#  else
#    define _POSIX_C_SOURCE 200809L
#    include <openssl/evp.h>
#  endif
#  include <dirent.h>
#  include <fcntl.h>
#  include <pthread.h>
#  include <signal.h>
#  include <stdatomic.h>
#  include <sys/ioctl.h>
#  include <sys/stat.h>
#  include <sys/wait.h>
#  include <unistd.h>
#endif

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__x86_64__) || defined(_M_X64)
#  define CHECKFILE_HAVE_X86_SHANI 1
#  if defined(_MSC_VER)
#    include <intrin.h>
#    include <immintrin.h>
#    define SHANI_TARGET_ATTR
#  else
#    include <cpuid.h>
#    include <immintrin.h>
#    define SHANI_TARGET_ATTR __attribute__((target("sha,sse4.1")))
#  endif
#endif

#ifndef CHECKFILE_VERSION
#  define CHECKFILE_VERSION "1.3.0"
#endif
#define CHECKFILE_REPO "davidzejdlik/checkfile"
#define HASH_BIN_LEN 32
#define HASH_HEX_LEN 64
#define READ_BUF_SIZE (256 * 1024) /* 256 KiB per worker stream (L2 cache-friendly) */
#define MAX_THREADS 32
#define MAX_CACHED_DIR_FDS 48
#define BAR_WIDTH 24

#include "../third_party/blake3/blake3.h"
#include "blake3_par.h"
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#  include "../third_party/xxhash/xxh_x86dispatch.h"
#else
#  include "../third_party/xxhash/xxhash.h"
#endif

/* ---------------------------------------------------------------------------
 * Cross-platform types & primitives (Windows / macOS / Linux)
 * --------------------------------------------------------------------------- */
#if defined(_WIN32)

typedef DWORD os_err_t;
#define OS_ERR_OK 0
#define OS_ERR_NOT_FOUND ERROR_FILE_NOT_FOUND

typedef volatile LONG64 atomic_u64_t;
typedef volatile LONG64 atomic_sz_t;
typedef volatile LONG   atomic_i32_t;

static inline void a_u64_init(atomic_u64_t *v, uint64_t x) { *v = (LONG64)x; }
static inline uint64_t a_u64_load(atomic_u64_t *v) { return (uint64_t)InterlockedCompareExchange64(v, 0, 0); }
static inline void a_u64_add(atomic_u64_t *v, uint64_t d) { InterlockedAdd64(v, (LONG64)d); }
static inline uint64_t a_u64_fetch_add(atomic_u64_t *v, uint64_t d) {
    return (uint64_t)InterlockedExchangeAdd64(v, (LONG64)d);
}
static inline bool a_u64_cas(atomic_u64_t *v, uint64_t *expected, uint64_t desired) {
    LONG64 prev = InterlockedCompareExchange64(v, (LONG64)desired, (LONG64)*expected);
    if (prev == (LONG64)*expected) return true;
    *expected = (uint64_t)prev;
    return false;
}

static inline void a_sz_init(atomic_sz_t *v, size_t x) { *v = (LONG64)x; }
static inline size_t a_sz_load(atomic_sz_t *v) { return (size_t)InterlockedCompareExchange64(v, 0, 0); }
static inline size_t a_sz_fetch_add(atomic_sz_t *v, size_t d) {
    return (size_t)(InterlockedExchangeAdd64(v, (LONG64)d));
}

static inline void a_i32_init(atomic_i32_t *v, int x) { *v = (LONG)x; }
static inline int a_i32_load(atomic_i32_t *v) { return (int)InterlockedCompareExchange(v, 0, 0); }
static inline bool a_i32_cas(atomic_i32_t *v, int *expected, int desired) {
    LONG prev = InterlockedCompareExchange(v, (LONG)desired, (LONG)*expected);
    if (prev == (LONG)*expected) return true;
    *expected = (int)prev;
    return false;
}

typedef HANDLE os_thread_t;
typedef SRWLOCK os_mutex_t;
typedef CONDITION_VARIABLE os_cond_t;

#define os_mutex_init(m) InitializeSRWLock(m)
#define os_mutex_destroy(m) ((void)(m))
#define os_mutex_lock(m) AcquireSRWLockExclusive(m)
#define os_mutex_unlock(m) ReleaseSRWLockExclusive(m)
#define os_cond_init(c) InitializeConditionVariable(c)
#define os_cond_destroy(c) ((void)(c))
#define os_cond_signal(c) WakeConditionVariable(c)
#define os_cond_timedwait_ms(c, m, ms) (void)SleepConditionVariableSRW((c), (m), (DWORD)(ms), 0)

static bool os_is_tty(int fd) {
    return _isatty(fd) != 0;
}

#ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING
#define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
#endif

static void win_init_console(void) {
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut && hOut != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        if (GetConsoleMode(hOut, &mode)) {
            SetConsoleMode(hOut, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
    HANDLE hErr = GetStdHandle(STD_ERROR_HANDLE);
    if (hErr && hErr != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        if (GetConsoleMode(hErr, &mode)) {
            SetConsoleMode(hErr, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        }
    }
}

#else /* POSIX (macOS / Linux) */

typedef int os_err_t;
#define OS_ERR_OK 0
#define OS_ERR_NOT_FOUND ENOENT

typedef atomic_uint_fast64_t atomic_u64_t;
typedef atomic_size_t        atomic_sz_t;
typedef atomic_int           atomic_i32_t;

static inline void a_u64_init(atomic_u64_t *v, uint64_t x) { atomic_init(v, x); }
static inline uint64_t a_u64_load(atomic_u64_t *v) { return atomic_load_explicit(v, memory_order_relaxed); }
static inline void a_u64_add(atomic_u64_t *v, uint64_t d) { atomic_fetch_add_explicit(v, d, memory_order_relaxed); }
static inline uint64_t a_u64_fetch_add(atomic_u64_t *v, uint64_t d) {
    return (uint64_t)atomic_fetch_add_explicit(v, (uint_fast64_t)d, memory_order_relaxed);
}
static inline bool a_u64_cas(atomic_u64_t *v, uint64_t *expected, uint64_t desired) {
    uint_fast64_t exp = (uint_fast64_t)*expected;
    if (atomic_compare_exchange_weak_explicit(v, &exp, (uint_fast64_t)desired,
                                              memory_order_acq_rel, memory_order_acquire)) {
        return true;
    }
    *expected = (uint64_t)exp;
    return false;
}

static inline void a_sz_init(atomic_sz_t *v, size_t x) { atomic_init(v, x); }
static inline size_t a_sz_load(atomic_sz_t *v) { return atomic_load_explicit(v, memory_order_relaxed); }
static inline size_t a_sz_fetch_add(atomic_sz_t *v, size_t d) { return atomic_fetch_add_explicit(v, d, memory_order_relaxed); }

static inline void a_i32_init(atomic_i32_t *v, int x) { atomic_init(v, x); }
static inline int a_i32_load(atomic_i32_t *v) { return atomic_load_explicit(v, memory_order_relaxed); }
static inline bool a_i32_cas(atomic_i32_t *v, int *expected, int desired) {
    return atomic_compare_exchange_strong(v, expected, desired);
}

typedef pthread_t os_thread_t;
typedef pthread_mutex_t os_mutex_t;
typedef pthread_cond_t os_cond_t;

#define os_mutex_init(m) pthread_mutex_init((m), NULL)
#define os_mutex_destroy(m) pthread_mutex_destroy(m)
#define os_mutex_lock(m) pthread_mutex_lock(m)
#define os_mutex_unlock(m) pthread_mutex_unlock(m)
#define os_cond_destroy(c) pthread_cond_destroy(c)
#define os_cond_signal(c) pthread_cond_signal(c)

static void os_cond_init(os_cond_t *c) {
#if defined(__APPLE__)
    pthread_cond_init(c, NULL);
#else
    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(c, &attr);
    pthread_condattr_destroy(&attr);
#endif
}

static void os_cond_timedwait_ms(os_cond_t *c, os_mutex_t *m, unsigned long ms) {
#if defined(__APPLE__)
    struct timespec rel = {
        .tv_sec  = (time_t)(ms / 1000),
        .tv_nsec = (long)((ms % 1000) * 1000000L)
    };
    pthread_cond_timedwait_relative_np(c, m, &rel);
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_sec  += (time_t)(ms / 1000);
    ts.tv_nsec += (long)((ms % 1000) * 1000000L);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    pthread_cond_timedwait(c, m, &ts);
#endif
}

static bool os_is_tty(int fd) {
    return isatty(fd) != 0;
}

#endif /* _WIN32 */

/* ANSI colors (stdout and stderr detected independently) */
static const char *C_GREEN  = "";
static const char *C_RED    = "";
static const char *C_YELLOW = "";
static const char *C_BOLD   = "";
static const char *C_DIM    = "";
static const char *C_RESET  = "";

static const char *E_CYAN   = "";
static const char *E_BOLD   = "";
static const char *E_DIM    = "";
static const char *E_RESET  = "";

static void init_colors(void) {
#if defined(_WIN32)
    win_init_console();
    int out_fd = _fileno(stdout);
    int err_fd = _fileno(stderr);
#else
    int out_fd = STDOUT_FILENO;
    int err_fd = STDERR_FILENO;
#endif
    const char *no_color = getenv("NO_COLOR");
    bool allow = (!no_color || no_color[0] == '\0');
    if (allow && os_is_tty(out_fd)) {
        C_GREEN  = "\033[0;32m";
        C_RED    = "\033[0;31m";
        C_YELLOW = "\033[0;33m";
        C_BOLD   = "\033[1m";
        C_DIM    = "\033[2m";
        C_RESET  = "\033[0m";
    }
    if (allow && os_is_tty(err_fd)) {
        E_CYAN  = "\033[0;36m";
        E_BOLD  = "\033[1m";
        E_DIM   = "\033[2m";
        E_RESET = "\033[0m";
    }
}

static void usage(FILE *out) {
    fprintf(out,
        "Usage:\n"
        "  checkfile [options] <source> <copy>        Compare checksums of two files or two folders\n"
        "  checkfile [options] <source> <directory>   If <source> is a file, compare with <directory>/<filename>\n"
        "  checkfile [options] <source> <hash>        Compare a file or folder against a hex checksum string\n"
        "  checkfile -g [options] <path> [path ...]   Generate checksum file(s) in the target directory\n"
        "  checkfile -c [options] <checksum-file>     Verify file(s) listed in a .sha256/.blake3/.xxh3 file\n"
        "  checkfile --update                         Update checkfile to the latest GitHub release\n"
        "\n"
        "Options:\n"
        "  -H, --algo <name>       Hash algorithm: sha256 (default), blake3, or xxh3\n"
        "  -g, --generate          Generate <file>.<ext> (or <folder>/checksums.<ext>)\n"
        "  -c, --check             Verify checksums from a checksum file (auto-detects extension)\n"
        "  -a, --all               Include OS metadata junk files (.DS_Store, ._*, Thumbs.db, etc.)\n"
        "  -f, --full              Always hash every file even when sizes/entries differ\n"
        "  -j, --jobs <N>          Number of parallel hashing threads (default: CPU count)\n"
        "  -q, --quiet             Disable live progress bar\n"
        "  -U, --update            Update checkfile to the latest release from GitHub\n"
        "  -V, --version           Show version\n"
        "  -h, --help              Show this help message\n"
        "\n"
        "Algorithms:\n"
        "  sha256   Cryptographic SHA-256 (64 hex chars, default; hardware SHA-NI / ARMv8)\n"
        "  blake3   Cryptographic BLAKE3  (64 hex chars, multi-core SIMD even on 1 large file)\n"
        "  xxh3     Non-crypto XXH3-128   (32 hex chars, extreme 20-50 GB/s SIMD integrity check)\n"
        "\n"
        "Exit codes:\n"
        "  0  Checksums match (or generated / updated successfully)\n"
        "  1  Checksums do not match\n"
        "  2  Invalid usage or unreadable file/folder\n"
    );
}

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "%sError:%s Out of memory\n", C_RED, C_RESET);
        exit(2);
    }
    return p;
}

static void *xrealloc(void *ptr, size_t n) {
    void *p = realloc(ptr, n ? n : 1);
    if (!p) {
        fprintf(stderr, "%sError:%s Out of memory\n", C_RED, C_RESET);
        exit(2);
    }
    return p;
}

static char *xstrdup(const char *s) {
    size_t len = strlen(s) + 1;
    char *copy = xmalloc(len);
    memcpy(copy, s, len);
    return copy;
}

static const char *os_strerror_buf(os_err_t err, char *buf, size_t sz) {
#if defined(_WIN32)
    DWORD len = FormatMessageA(
        FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        NULL, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        buf, (DWORD)sz, NULL);
    if (len == 0) {
        snprintf(buf, sz, "Windows error %lu", (unsigned long)err);
        return buf;
    }
    while (len > 0 && (buf[len - 1] == '\r' || buf[len - 1] == '\n' || buf[len - 1] == ' ')) {
        buf[--len] = '\0';
    }
    return buf;
#else
    (void)buf;
    (void)sz;
    return strerror(err);
#endif
}

static double now_sec(void) {
#if defined(_WIN32)
    static LARGE_INTEGER freq = {0};
    if (freq.QuadPart == 0) {
        QueryPerformanceFrequency(&freq);
    }
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    return (double)now.QuadPart / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
#endif
}

/* ---------------------------------------------------------------------------
 * Hardware-accelerated SHA-256 constants & intrinsics helpers
 * --------------------------------------------------------------------------- */
#if (defined(__APPLE__) && defined(__aarch64__) && defined(__ARM_FEATURE_SHA2)) || defined(CHECKFILE_HAVE_X86_SHANI)
static const uint32_t SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static void sha256_iv_init(uint32_t st[8]) {
    st[0] = 0x6a09e667u; st[1] = 0xbb67ae85u; st[2] = 0x3c6ef372u; st[3] = 0xa54ff53au;
    st[4] = 0x510e527fu; st[5] = 0x9b05688cu; st[6] = 0x1f83d9abu; st[7] = 0x5be0cd19u;
}
#endif

#ifdef CHECKFILE_HAVE_X86_SHANI
static bool g_has_shani = false;

static void detect_x86_shani(void) {
#if defined(_MSC_VER)
    int regs[4] = {0, 0, 0, 0};
    __cpuid(regs, 0);
    if (regs[0] < 7) {
        g_has_shani = false;
        return;
    }
    __cpuid(regs, 1);
    bool has_ssse3 = (regs[2] & (1 << 9)) != 0;
    bool has_sse41 = (regs[2] & (1 << 19)) != 0;
    __cpuidex(regs, 7, 0);
    bool has_sha = (regs[1] & (1 << 29)) != 0;
    g_has_shani = has_ssse3 && has_sse41 && has_sha;
#else
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid_max(0, NULL) < 7) {
        g_has_shani = false;
        return;
    }
    __cpuid(1, eax, ebx, ecx, edx);
    bool has_ssse3 = (ecx & (1u << 9)) != 0;
    bool has_sse41 = (ecx & (1u << 19)) != 0;
    __cpuid_count(7, 0, eax, ebx, ecx, edx);
    bool has_sha = (ebx & (1u << 29)) != 0;
    g_has_shani = has_ssse3 && has_sse41 && has_sha;
#endif
}

SHANI_TARGET_ATTR static void sha256_shani_x1(const uint8_t *data, size_t nblocks, uint32_t state[8]) {
    if (nblocks == 0) return;
    const __m128i shuf = _mm_set_epi64x((long long)0x0c0d0e0f08090a0bULL,
                                        (long long)0x0405060700010203ULL);
    __m128i t0 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(state + 0)), 0xB1); /* [B, A, D, C] */
    __m128i t1 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(state + 4)), 0xB1); /* [F, E, H, G] */
    __m128i state0 = _mm_blend_epi16(t1, _mm_shuffle_epi32(t0, 0x4E), 0xF0); /* [F, E, B, A] */
    __m128i state1 = _mm_blend_epi16(_mm_alignr_epi8(t0, t1, 8), t0, 0xF0);     /* [H, G, D, C] */

    for (size_t b = 0; b < nblocks; b++, data += 64) {
        __m128i abef_save = state0;
        __m128i cdgh_save = state1;

        __m128i msg0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 0)), shuf);
        __m128i msg1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 16)), shuf);
        __m128i msg2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 32)), shuf);
        __m128i msg3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(data + 48)), shuf);

#define SHANI_RND4(m, kptr) do { \
    __m128i wk_ = _mm_add_epi32((m), _mm_loadu_si128((const __m128i *)(kptr))); \
    state1 = _mm_sha256rnds2_epu32(state1, state0, wk_); \
    wk_ = _mm_shuffle_epi32(wk_, 0x0E); \
    state0 = _mm_sha256rnds2_epu32(state0, state1, wk_); \
} while (0)

        /* Rounds 0..3 */
        SHANI_RND4(msg0, SHA256_K + 0);
        msg0 = _mm_sha256msg1_epu32(msg0, msg1);
        /* Rounds 4..7 */
        SHANI_RND4(msg1, SHA256_K + 4);
        msg1 = _mm_sha256msg1_epu32(msg1, msg2);
        msg0 = _mm_sha256msg2_epu32(_mm_add_epi32(msg0, _mm_alignr_epi8(msg3, msg2, 4)), msg3);
        /* Rounds 8..11 */
        SHANI_RND4(msg2, SHA256_K + 8);
        msg2 = _mm_sha256msg1_epu32(msg2, msg3);
        msg1 = _mm_sha256msg2_epu32(_mm_add_epi32(msg1, _mm_alignr_epi8(msg0, msg3, 4)), msg0);
        /* Rounds 12..15 */
        SHANI_RND4(msg3, SHA256_K + 12);
        msg3 = _mm_sha256msg1_epu32(msg3, msg0);
        msg2 = _mm_sha256msg2_epu32(_mm_add_epi32(msg2, _mm_alignr_epi8(msg1, msg0, 4)), msg1);
        /* Rounds 16..19 */
        SHANI_RND4(msg0, SHA256_K + 16);
        msg0 = _mm_sha256msg1_epu32(msg0, msg1);
        msg3 = _mm_sha256msg2_epu32(_mm_add_epi32(msg3, _mm_alignr_epi8(msg2, msg1, 4)), msg2);
        /* Rounds 20..23 */
        SHANI_RND4(msg1, SHA256_K + 20);
        msg1 = _mm_sha256msg1_epu32(msg1, msg2);
        msg0 = _mm_sha256msg2_epu32(_mm_add_epi32(msg0, _mm_alignr_epi8(msg3, msg2, 4)), msg3);
        /* Rounds 24..27 */
        SHANI_RND4(msg2, SHA256_K + 24);
        msg2 = _mm_sha256msg1_epu32(msg2, msg3);
        msg1 = _mm_sha256msg2_epu32(_mm_add_epi32(msg1, _mm_alignr_epi8(msg0, msg3, 4)), msg0);
        /* Rounds 28..31 */
        SHANI_RND4(msg3, SHA256_K + 28);
        msg3 = _mm_sha256msg1_epu32(msg3, msg0);
        msg2 = _mm_sha256msg2_epu32(_mm_add_epi32(msg2, _mm_alignr_epi8(msg1, msg0, 4)), msg1);
        /* Rounds 32..35 */
        SHANI_RND4(msg0, SHA256_K + 32);
        msg0 = _mm_sha256msg1_epu32(msg0, msg1);
        msg3 = _mm_sha256msg2_epu32(_mm_add_epi32(msg3, _mm_alignr_epi8(msg2, msg1, 4)), msg2);
        /* Rounds 36..39 */
        SHANI_RND4(msg1, SHA256_K + 36);
        msg1 = _mm_sha256msg1_epu32(msg1, msg2);
        msg0 = _mm_sha256msg2_epu32(_mm_add_epi32(msg0, _mm_alignr_epi8(msg3, msg2, 4)), msg3);
        /* Rounds 40..43 */
        SHANI_RND4(msg2, SHA256_K + 40);
        msg2 = _mm_sha256msg1_epu32(msg2, msg3);
        msg1 = _mm_sha256msg2_epu32(_mm_add_epi32(msg1, _mm_alignr_epi8(msg0, msg3, 4)), msg0);
        /* Rounds 44..47 */
        SHANI_RND4(msg3, SHA256_K + 44);
        msg3 = _mm_sha256msg1_epu32(msg3, msg0);
        msg2 = _mm_sha256msg2_epu32(_mm_add_epi32(msg2, _mm_alignr_epi8(msg1, msg0, 4)), msg1);
        /* Rounds 48..51 */
        SHANI_RND4(msg0, SHA256_K + 48);
        msg3 = _mm_sha256msg2_epu32(_mm_add_epi32(msg3, _mm_alignr_epi8(msg2, msg1, 4)), msg2);
        /* Rounds 52..63 */
        SHANI_RND4(msg1, SHA256_K + 52);
        SHANI_RND4(msg2, SHA256_K + 56);
        SHANI_RND4(msg3, SHA256_K + 60);
#undef SHANI_RND4

        state0 = _mm_add_epi32(state0, abef_save);
        state1 = _mm_add_epi32(state1, cdgh_save);
    }

    __m128i abef = _mm_shuffle_epi32(state0, 0x1B); /* [A, B, E, F] */
    __m128i cdgh = _mm_shuffle_epi32(state1, 0x1B); /* [C, D, G, H] */
    _mm_storeu_si128((__m128i *)(state + 0), _mm_unpacklo_epi64(abef, cdgh));
    _mm_storeu_si128((__m128i *)(state + 4), _mm_unpackhi_epi64(abef, cdgh));
}

SHANI_TARGET_ATTR static void sha256_shani_x2(const uint8_t *da, const uint8_t *db,
                                              size_t nblocks, uint32_t sa[8], uint32_t sb[8]) {
    if (nblocks == 0) return;
    const __m128i shuf = _mm_set_epi64x((long long)0x0c0d0e0f08090a0bULL,
                                        (long long)0x0405060700010203ULL);

    __m128i ta0 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(sa + 0)), 0xB1);
    __m128i ta1 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(sa + 4)), 0xB1);
    __m128i a0 = _mm_blend_epi16(ta1, _mm_shuffle_epi32(ta0, 0x4E), 0xF0);
    __m128i a1 = _mm_blend_epi16(_mm_alignr_epi8(ta0, ta1, 8), ta0, 0xF0);

    __m128i tb0 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(sb + 0)), 0xB1);
    __m128i tb1 = _mm_shuffle_epi32(_mm_loadu_si128((const __m128i *)(sb + 4)), 0xB1);
    __m128i b0 = _mm_blend_epi16(tb1, _mm_shuffle_epi32(tb0, 0x4E), 0xF0);
    __m128i b1 = _mm_blend_epi16(_mm_alignr_epi8(tb0, tb1, 8), tb0, 0xF0);

    for (size_t i = 0; i < nblocks; i++, da += 64, db += 64) {
        __m128i a0s = a0, a1s = a1, b0s = b0, b1s = b1;

        __m128i ma0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(da + 0)), shuf);
        __m128i mb0 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(db + 0)), shuf);
        __m128i ma1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(da + 16)), shuf);
        __m128i mb1 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(db + 16)), shuf);
        __m128i ma2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(da + 32)), shuf);
        __m128i mb2 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(db + 32)), shuf);
        __m128i ma3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(da + 48)), shuf);
        __m128i mb3 = _mm_shuffle_epi8(_mm_loadu_si128((const __m128i *)(db + 48)), shuf);

#define SHANI_RND4_X2(ma, mb, kptr) do { \
    __m128i kv_ = _mm_loadu_si128((const __m128i *)(kptr)); \
    __m128i wka_ = _mm_add_epi32((ma), kv_); \
    __m128i wkb_ = _mm_add_epi32((mb), kv_); \
    a1 = _mm_sha256rnds2_epu32(a1, a0, wka_); \
    b1 = _mm_sha256rnds2_epu32(b1, b0, wkb_); \
    wka_ = _mm_shuffle_epi32(wka_, 0x0E); \
    wkb_ = _mm_shuffle_epi32(wkb_, 0x0E); \
    a0 = _mm_sha256rnds2_epu32(a0, a1, wka_); \
    b0 = _mm_sha256rnds2_epu32(b0, b1, wkb_); \
} while (0)

#define SHANI_MSG_STEP(m0, m1, m2, m3) do { \
    (m1) = _mm_sha256msg1_epu32((m1), (m2)); \
    (m0) = _mm_sha256msg2_epu32(_mm_add_epi32((m0), _mm_alignr_epi8((m3), (m2), 4)), (m3)); \
} while (0)

        SHANI_RND4_X2(ma0, mb0, SHA256_K + 0);
        ma0 = _mm_sha256msg1_epu32(ma0, ma1);
        mb0 = _mm_sha256msg1_epu32(mb0, mb1);

        SHANI_RND4_X2(ma1, mb1, SHA256_K + 4);
        SHANI_MSG_STEP(ma0, ma1, ma2, ma3);
        SHANI_MSG_STEP(mb0, mb1, mb2, mb3);

        SHANI_RND4_X2(ma2, mb2, SHA256_K + 8);
        SHANI_MSG_STEP(ma1, ma2, ma3, ma0);
        SHANI_MSG_STEP(mb1, mb2, mb3, mb0);

        SHANI_RND4_X2(ma3, mb3, SHA256_K + 12);
        SHANI_MSG_STEP(ma2, ma3, ma0, ma1);
        SHANI_MSG_STEP(mb2, mb3, mb0, mb1);

        SHANI_RND4_X2(ma0, mb0, SHA256_K + 16);
        SHANI_MSG_STEP(ma3, ma0, ma1, ma2);
        SHANI_MSG_STEP(mb3, mb0, mb1, mb2);

        SHANI_RND4_X2(ma1, mb1, SHA256_K + 20);
        SHANI_MSG_STEP(ma0, ma1, ma2, ma3);
        SHANI_MSG_STEP(mb0, mb1, mb2, mb3);

        SHANI_RND4_X2(ma2, mb2, SHA256_K + 24);
        SHANI_MSG_STEP(ma1, ma2, ma3, ma0);
        SHANI_MSG_STEP(mb1, mb2, mb3, mb0);

        SHANI_RND4_X2(ma3, mb3, SHA256_K + 28);
        SHANI_MSG_STEP(ma2, ma3, ma0, ma1);
        SHANI_MSG_STEP(mb2, mb3, mb0, mb1);

        SHANI_RND4_X2(ma0, mb0, SHA256_K + 32);
        SHANI_MSG_STEP(ma3, ma0, ma1, ma2);
        SHANI_MSG_STEP(mb3, mb0, mb1, mb2);

        SHANI_RND4_X2(ma1, mb1, SHA256_K + 36);
        SHANI_MSG_STEP(ma0, ma1, ma2, ma3);
        SHANI_MSG_STEP(mb0, mb1, mb2, mb3);

        SHANI_RND4_X2(ma2, mb2, SHA256_K + 40);
        SHANI_MSG_STEP(ma1, ma2, ma3, ma0);
        SHANI_MSG_STEP(mb1, mb2, mb3, mb0);

        SHANI_RND4_X2(ma3, mb3, SHA256_K + 44);
        SHANI_MSG_STEP(ma2, ma3, ma0, ma1);
        SHANI_MSG_STEP(mb2, mb3, mb0, mb1);

        SHANI_RND4_X2(ma0, mb0, SHA256_K + 48);
        ma3 = _mm_sha256msg2_epu32(_mm_add_epi32(ma3, _mm_alignr_epi8(ma2, ma1, 4)), ma2);
        mb3 = _mm_sha256msg2_epu32(_mm_add_epi32(mb3, _mm_alignr_epi8(mb2, mb1, 4)), mb2);

        SHANI_RND4_X2(ma1, mb1, SHA256_K + 52);
        SHANI_RND4_X2(ma2, mb2, SHA256_K + 56);
        SHANI_RND4_X2(ma3, mb3, SHA256_K + 60);
#undef SHANI_RND4_X2
#undef SHANI_MSG_STEP

        a0 = _mm_add_epi32(a0, a0s);
        a1 = _mm_add_epi32(a1, a1s);
        b0 = _mm_add_epi32(b0, b0s);
        b1 = _mm_add_epi32(b1, b1s);
    }

    __m128i abefA = _mm_shuffle_epi32(a0, 0x1B);
    __m128i cdghA = _mm_shuffle_epi32(a1, 0x1B);
    _mm_storeu_si128((__m128i *)(sa + 0), _mm_unpacklo_epi64(abefA, cdghA));
    _mm_storeu_si128((__m128i *)(sa + 4), _mm_unpackhi_epi64(abefA, cdghA));

    __m128i abefB = _mm_shuffle_epi32(b0, 0x1B);
    __m128i cdghB = _mm_shuffle_epi32(b1, 0x1B);
    _mm_storeu_si128((__m128i *)(sb + 0), _mm_unpacklo_epi64(abefB, cdghB));
    _mm_storeu_si128((__m128i *)(sb + 4), _mm_unpackhi_epi64(abefB, cdghB));
}

static void sha256_shani_final(uint32_t state[8], uint64_t total_bytes,
                               const uint8_t *rem, size_t rem_len, uint8_t out_hash[HASH_BIN_LEN]) {
    uint8_t pad[128];
    memset(pad, 0, sizeof(pad));
    if (rem_len > 0) {
        memcpy(pad, rem, rem_len);
    }
    pad[rem_len] = 0x80;
    size_t final_blocks = (rem_len + 1 + 8 <= 64) ? 1 : 2;
    uint64_t bit_len = total_bytes * 8ULL;
    size_t len_off = final_blocks * 64 - 8;
    for (int i = 0; i < 8; i++) {
        pad[len_off + (size_t)i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xffu);
    }
    sha256_shani_x1(pad, final_blocks, state);
    for (int i = 0; i < 8; i++) {
        uint32_t v = state[i];
        out_hash[i * 4 + 0] = (uint8_t)(v >> 24);
        out_hash[i * 4 + 1] = (uint8_t)(v >> 16);
        out_hash[i * 4 + 2] = (uint8_t)(v >> 8);
        out_hash[i * 4 + 3] = (uint8_t)v;
    }
}
#endif

#if defined(_WIN32)

static BCRYPT_ALG_HANDLE g_bcrypt_alg = NULL;
static DWORD g_bcrypt_obj_len = 0;

static void sha256_backend_global_init(void) {
    if (g_bcrypt_alg) return;
    NTSTATUS st = BCryptOpenAlgorithmProvider(
        &g_bcrypt_alg, BCRYPT_SHA256_ALGORITHM, NULL, BCRYPT_HASH_REUSABLE_FLAG);
    if (st < 0) {
        fprintf(stderr, "%sError:%s Failed to initialize Windows CNG SHA-256 (0x%08lx)\n",
                C_RED, C_RESET, (unsigned long)st);
        exit(2);
    }
    DWORD cb = 0;
    st = BCryptGetProperty(g_bcrypt_alg, BCRYPT_OBJECT_LENGTH,
                           (PUCHAR)&g_bcrypt_obj_len, sizeof(g_bcrypt_obj_len), &cb, 0);
    if (st < 0 || g_bcrypt_obj_len == 0) {
        fprintf(stderr, "%sError:%s Failed to query CNG hash object size\n", C_RED, C_RESET);
        exit(2);
    }
}

typedef struct {
    BCRYPT_HASH_HANDLE handle;
    PUCHAR obj;
} Sha256BackendCtx;

static void sha256_backend_ctx_create(Sha256BackendCtx *ctx) {
    sha256_backend_global_init();
    ctx->obj = (PUCHAR)xmalloc(g_bcrypt_obj_len);
    NTSTATUS st = BCryptCreateHash(
        g_bcrypt_alg, &ctx->handle, ctx->obj, g_bcrypt_obj_len, NULL, 0, BCRYPT_HASH_REUSABLE_FLAG);
    if (st < 0) {
        fprintf(stderr, "%sError:%s BCryptCreateHash failed (0x%08lx)\n",
                C_RED, C_RESET, (unsigned long)st);
        exit(2);
    }
}

static void sha256_backend_ctx_destroy(Sha256BackendCtx *ctx) {
    if (ctx->handle) {
        BCryptDestroyHash(ctx->handle);
        ctx->handle = NULL;
    }
    free(ctx->obj);
    ctx->obj = NULL;
}

static void sha256_backend_ctx_reset(Sha256BackendCtx *ctx) {
    /* Reusable CNG handles reset automatically upon BCryptFinishHash */
    (void)ctx;
}

static void sha256_backend_ctx_update(Sha256BackendCtx *ctx, const void *data, size_t len) {
    if (len == 0) return;
    const uint8_t *p = (const uint8_t *)data;
    while (len > 0) {
        ULONG chunk = (len > 0x7fffffffU) ? 0x7fffffffU : (ULONG)len;
        BCryptHashData(ctx->handle, (PUCHAR)p, chunk, 0);
        p += chunk;
        len -= chunk;
    }
}

static void sha256_backend_ctx_final(Sha256BackendCtx *ctx, uint8_t out[HASH_BIN_LEN]) {
    BCryptFinishHash(ctx->handle, out, HASH_BIN_LEN, 0);
}

#elif defined(__APPLE__)

static void sha256_backend_global_init(void) {}

typedef struct {
    CC_SHA256_CTX cc;
} Sha256BackendCtx;

static void sha256_backend_ctx_create(Sha256BackendCtx *ctx) {
    CC_SHA256_Init(&ctx->cc);
}

static void sha256_backend_ctx_destroy(Sha256BackendCtx *ctx) {
    (void)ctx;
}

static void sha256_backend_ctx_reset(Sha256BackendCtx *ctx) {
    CC_SHA256_Init(&ctx->cc);
}

static void sha256_backend_ctx_update(Sha256BackendCtx *ctx, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    while (len > 0) {
        CC_LONG chunk = (len > 0x40000000U) ? 0x40000000U : (CC_LONG)len;
        CC_SHA256_Update(&ctx->cc, p, chunk);
        p += chunk;
        len -= chunk;
    }
}

static void sha256_backend_ctx_final(Sha256BackendCtx *ctx, uint8_t out[HASH_BIN_LEN]) {
    CC_SHA256_Final(out, &ctx->cc);
}

#else /* Linux / OpenSSL */

static void sha256_backend_global_init(void) {}

typedef struct {
    EVP_MD_CTX *evp;
    const EVP_MD *md;
} Sha256BackendCtx;

static void sha256_backend_ctx_create(Sha256BackendCtx *ctx) {
    ctx->evp = EVP_MD_CTX_new();
    ctx->md = EVP_sha256();
    if (!ctx->evp || !ctx->md) {
        fprintf(stderr, "%sError:%s Failed to initialize OpenSSL SHA-256\n", C_RED, C_RESET);
        exit(2);
    }
    EVP_DigestInit_ex(ctx->evp, ctx->md, NULL);
}

static void sha256_backend_ctx_destroy(Sha256BackendCtx *ctx) {
    if (ctx->evp) {
        EVP_MD_CTX_free(ctx->evp);
        ctx->evp = NULL;
    }
}

static void sha256_backend_ctx_reset(Sha256BackendCtx *ctx) {
    EVP_DigestInit_ex(ctx->evp, ctx->md, NULL);
}

static void sha256_backend_ctx_update(Sha256BackendCtx *ctx, const void *data, size_t len) {
    if (len > 0) {
        EVP_DigestUpdate(ctx->evp, data, len);
    }
}

static void sha256_backend_ctx_final(Sha256BackendCtx *ctx, uint8_t out[HASH_BIN_LEN]) {
    unsigned int out_len = 0;
    EVP_DigestFinal_ex(ctx->evp, out, &out_len);
}

#endif

static void sha256_global_init(void) {
    static bool inited = false;
    if (inited) return;
    inited = true;
#ifdef CHECKFILE_HAVE_X86_SHANI
    detect_x86_shani();
    if (g_has_shani) return;
#endif
    sha256_backend_global_init();
}

typedef struct {
#ifdef CHECKFILE_HAVE_X86_SHANI
    uint32_t shani_state[8];
    uint8_t  shani_rem[64];
    size_t   shani_rem_len;
    uint64_t shani_total;
#endif
    Sha256BackendCtx be;
} Sha256Ctx;

static void sha256_ctx_create(Sha256Ctx *ctx) {
    memset(ctx, 0, sizeof(*ctx));
    sha256_global_init();
#ifdef CHECKFILE_HAVE_X86_SHANI
    if (g_has_shani) {
        sha256_iv_init(ctx->shani_state);
        ctx->shani_rem_len = 0;
        ctx->shani_total = 0;
        return;
    }
#endif
    sha256_backend_ctx_create(&ctx->be);
}

static void sha256_ctx_destroy(Sha256Ctx *ctx) {
#ifdef CHECKFILE_HAVE_X86_SHANI
    if (g_has_shani) {
        (void)ctx;
        return;
    }
#endif
    sha256_backend_ctx_destroy(&ctx->be);
}

static void sha256_ctx_reset(Sha256Ctx *ctx) {
#ifdef CHECKFILE_HAVE_X86_SHANI
    if (g_has_shani) {
        sha256_iv_init(ctx->shani_state);
        ctx->shani_rem_len = 0;
        ctx->shani_total = 0;
        return;
    }
#endif
    sha256_backend_ctx_reset(&ctx->be);
}

static void sha256_ctx_update(Sha256Ctx *ctx, const void *data, size_t len) {
    if (len == 0) return;
#ifdef CHECKFILE_HAVE_X86_SHANI
    if (g_has_shani) {
        const uint8_t *p = (const uint8_t *)data;
        ctx->shani_total += (uint64_t)len;
        if (ctx->shani_rem_len > 0) {
            size_t need = 64 - ctx->shani_rem_len;
            if (len < need) {
                memcpy(ctx->shani_rem + ctx->shani_rem_len, p, len);
                ctx->shani_rem_len += len;
                return;
            }
            memcpy(ctx->shani_rem + ctx->shani_rem_len, p, need);
            sha256_shani_x1(ctx->shani_rem, 1, ctx->shani_state);
            ctx->shani_rem_len = 0;
            p += need;
            len -= need;
        }
        size_t full_blocks = len / 64;
        if (full_blocks > 0) {
            sha256_shani_x1(p, full_blocks, ctx->shani_state);
            size_t adv = full_blocks * 64;
            p += adv;
            len -= adv;
        }
        if (len > 0) {
            memcpy(ctx->shani_rem, p, len);
            ctx->shani_rem_len = len;
        }
        return;
    }
#endif
    sha256_backend_ctx_update(&ctx->be, data, len);
}

static void sha256_ctx_final(Sha256Ctx *ctx, uint8_t out[HASH_BIN_LEN]) {
#ifdef CHECKFILE_HAVE_X86_SHANI
    if (g_has_shani) {
        sha256_shani_final(ctx->shani_state, ctx->shani_total,
                           ctx->shani_rem, ctx->shani_rem_len, out);
        ctx->shani_rem_len = 0;
        ctx->shani_total = 0;
        return;
    }
#endif
    sha256_backend_ctx_final(&ctx->be, out);
}

static void sha256_oneshot(const void *data, size_t len, uint8_t out[HASH_BIN_LEN]) {
    Sha256Ctx ctx;
    sha256_ctx_create(&ctx);
    sha256_ctx_update(&ctx, data, len);
    sha256_ctx_final(&ctx, out);
    sha256_ctx_destroy(&ctx);
}

/* ---------------------------------------------------------------------------
 * Multi-algorithm hashing abstraction (SHA-256 / BLAKE3 / XXH3-128)
 * --------------------------------------------------------------------------- */
typedef enum {
    ALGO_SHA256 = 0,
    ALGO_BLAKE3 = 1,
    ALGO_XXH3   = 2
} HashAlgo;

static HashAlgo g_algo = ALGO_SHA256;
static bool g_algo_explicit = false;

static size_t algo_bin_len(HashAlgo a) {
    return (a == ALGO_XXH3) ? 16 : 32;
}

static size_t algo_hex_len(HashAlgo a) {
    return (a == ALGO_XXH3) ? 32 : 64;
}

static const char *algo_name(HashAlgo a) {
    switch (a) {
    case ALGO_BLAKE3: return "BLAKE3";
    case ALGO_XXH3:   return "XXH3-128";
    default:          return "SHA-256";
    }
}

static const char *algo_ext(HashAlgo a) {
    switch (a) {
    case ALGO_BLAKE3: return ".blake3";
    case ALGO_XXH3:   return ".xxh3";
    default:          return ".sha256";
    }
}

static const char *algo_manifest_name(HashAlgo a) {
    switch (a) {
    case ALGO_BLAKE3: return "checksums.blake3";
    case ALGO_XXH3:   return "checksums.xxh3";
    default:          return "checksums.sha256";
    }
}

static char ascii_tolower(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c - 'A' + 'a');
    return c;
}

static int ascii_strcasecmp(const char *a, const char *b) {
    while (*a && *b) {
        char ca = ascii_tolower(*a);
        char cb = ascii_tolower(*b);
        if (ca != cb) return (unsigned char)ca - (unsigned char)cb;
        a++;
        b++;
    }
    return (unsigned char)ascii_tolower(*a) - (unsigned char)ascii_tolower(*b);
}

static bool has_suffix_ci(const char *s, const char *sfx) {
    size_t slen = strlen(s);
    size_t xlen = strlen(sfx);
    if (slen < xlen) return false;
    return ascii_strcasecmp(s + slen - xlen, sfx) == 0;
}

static bool parse_algo_name(const char *s, HashAlgo *out) {
    if (!s || !s[0]) return false;
    if (ascii_strcasecmp(s, "sha256") == 0 ||
        ascii_strcasecmp(s, "sha-256") == 0 ||
        ascii_strcasecmp(s, "sha2") == 0) {
        *out = ALGO_SHA256;
        return true;
    }
    if (ascii_strcasecmp(s, "blake3") == 0 ||
        ascii_strcasecmp(s, "b3") == 0) {
        *out = ALGO_BLAKE3;
        return true;
    }
    if (ascii_strcasecmp(s, "xxh3") == 0 ||
        ascii_strcasecmp(s, "xxh3-128") == 0 ||
        ascii_strcasecmp(s, "xxh3_128") == 0 ||
        ascii_strcasecmp(s, "xxh128") == 0) {
        *out = ALGO_XXH3;
        return true;
    }
    return false;
}

static bool detect_algo_from_manifest_ext(const char *path, HashAlgo *out) {
    if (!path) return false;
    if (has_suffix_ci(path, ".blake3") || has_suffix_ci(path, ".b3")) {
        *out = ALGO_BLAKE3;
        return true;
    }
    if (has_suffix_ci(path, ".xxh3") || has_suffix_ci(path, ".xxh128")) {
        *out = ALGO_XXH3;
        return true;
    }
    if (has_suffix_ci(path, ".sha256")) {
        *out = ALGO_SHA256;
        return true;
    }
    return false;
}

typedef struct {
    HashAlgo algo;
    Sha256Ctx sha256;
    blake3_hasher blake3;
    XXH3_state_t *xxh3; /* Heap-allocated via XXH3_createState() for 64-byte alignment */
} HashCtx;

static void hash_ctx_create(HashCtx *ctx, HashAlgo algo) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->algo = algo;
    if (algo == ALGO_BLAKE3) {
        blake3_hasher_init(&ctx->blake3);
    } else if (algo == ALGO_XXH3) {
        ctx->xxh3 = XXH3_createState();
        if (!ctx->xxh3) {
            fprintf(stderr, "%sError:%s Out of memory allocating XXH3 state\n", C_RED, C_RESET);
            exit(2);
        }
        XXH3_128bits_reset(ctx->xxh3);
    } else {
        sha256_ctx_create(&ctx->sha256);
    }
}

static void hash_ctx_destroy(HashCtx *ctx) {
    if (ctx->algo == ALGO_XXH3) {
        if (ctx->xxh3) {
            XXH3_freeState(ctx->xxh3);
            ctx->xxh3 = NULL;
        }
    } else if (ctx->algo == ALGO_SHA256) {
        sha256_ctx_destroy(&ctx->sha256);
    }
}

static void hash_ctx_reset(HashCtx *ctx) {
    if (ctx->algo == ALGO_BLAKE3) {
        blake3_hasher_reset(&ctx->blake3);
    } else if (ctx->algo == ALGO_XXH3) {
        XXH3_128bits_reset(ctx->xxh3);
    } else {
        sha256_ctx_reset(&ctx->sha256);
    }
}

static void hash_ctx_update(HashCtx *ctx, const void *data, size_t len) {
    if (len == 0) return;
    if (ctx->algo == ALGO_BLAKE3) {
        blake3_hasher_update(&ctx->blake3, data, len);
    } else if (ctx->algo == ALGO_XXH3) {
        XXH3_128bits_update(ctx->xxh3, data, len);
    } else {
        sha256_ctx_update(&ctx->sha256, data, len);
    }
}

static void hash_ctx_final(HashCtx *ctx, uint8_t out[HASH_BIN_LEN]) {
    if (ctx->algo == ALGO_BLAKE3) {
        blake3_hasher_finalize(&ctx->blake3, out, BLAKE3_OUT_LEN);
    } else if (ctx->algo == ALGO_XXH3) {
        XXH128_hash_t h = XXH3_128bits_digest(ctx->xxh3);
        XXH128_canonical_t canon;
        XXH128_canonicalFromHash(&canon, h);
        memcpy(out, canon.digest, 16);
        memset(out + 16, 0, 16);
    } else {
        sha256_ctx_final(&ctx->sha256, out);
    }
}

static void hash_oneshot(HashAlgo algo, const void *data, size_t len, uint8_t out[HASH_BIN_LEN]) {
    if (algo == ALGO_BLAKE3) {
        blake3_hasher h;
        blake3_hasher_init(&h);
        if (len > 0) blake3_hasher_update(&h, data, len);
        blake3_hasher_finalize(&h, out, BLAKE3_OUT_LEN);
    } else if (algo == ALGO_XXH3) {
        XXH128_hash_t h = XXH3_128bits(data, len);
        XXH128_canonical_t canon;
        XXH128_canonicalFromHash(&canon, h);
        memcpy(out, canon.digest, 16);
        memset(out + 16, 0, 16);
    } else {
        sha256_oneshot(data, len, out);
    }
}

/* ---------------------------------------------------------------------------
 * Formatting & path helpers
 * --------------------------------------------------------------------------- */
static void bytes_to_hex_algo(HashAlgo algo, const uint8_t bin[HASH_BIN_LEN], char hex[HASH_HEX_LEN + 1]) {
    static const char lut[] = "0123456789abcdef";
    size_t bin_len = algo_bin_len(algo);
    for (size_t i = 0; i < bin_len; i++) {
        hex[i * 2]     = lut[(bin[i] >> 4) & 0x0f];
        hex[i * 2 + 1] = lut[bin[i] & 0x0f];
    }
    hex[bin_len * 2] = '\0';
}

static bool is_valid_hex_prefix(const char *s, size_t expected_len) {
    for (size_t i = 0; i < expected_len; i++) {
        unsigned char c = (unsigned char)s[i];
        bool ok = (c >= '0' && c <= '9') ||
                  (c >= 'a' && c <= 'f') ||
                  (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

static bool is_valid_hex_len(const char *s, size_t expected_len) {
    if (strlen(s) != expected_len) return false;
    return is_valid_hex_prefix(s, expected_len);
}

static void lowercase_hex_len(const char *src, size_t hex_len, char dst[HASH_HEX_LEN + 1]) {
    for (size_t i = 0; i < hex_len; i++) {
        dst[i] = ascii_tolower(src[i]);
    }
    dst[hex_len] = '\0';
}

static bool hex_to_bytes_len(const char *hex, size_t bin_len, uint8_t out[HASH_BIN_LEN]) {
    memset(out, 0, HASH_BIN_LEN);
    for (size_t i = 0; i < bin_len; i++) {
        int hi = -1, lo = -1;
        char c1 = hex[i * 2], c2 = hex[i * 2 + 1];
        if (c1 >= '0' && c1 <= '9') hi = c1 - '0';
        else if (c1 >= 'a' && c1 <= 'f') hi = c1 - 'a' + 10;
        else if (c1 >= 'A' && c1 <= 'F') hi = c1 - 'A' + 10;
        if (c2 >= '0' && c2 <= '9') lo = c2 - '0';
        else if (c2 >= 'a' && c2 <= 'f') lo = c2 - 'a' + 10;
        else if (c2 >= 'A' && c2 <= 'F') lo = c2 - 'A' + 10;
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static void format_size(uint64_t bytes, char *buf, size_t buf_sz) {
    const char *units[] = {"B", "KB", "MB", "GB", "TB"};
    double val = (double)bytes;
    int u = 0;
    while (val >= 1024.0 && u < 4) {
        val /= 1024.0;
        u++;
    }
    if (u == 0) {
        snprintf(buf, buf_sz, "%llu B", (unsigned long long)bytes);
    } else {
        snprintf(buf, buf_sz, "%.2f %s", val, units[u]);
    }
}

static void format_speed(double bytes_per_sec, char *buf, size_t buf_sz) {
    const char *units[] = {"B/s", "KB/s", "MB/s", "GB/s", "TB/s"};
    double val = bytes_per_sec;
    int u = 0;
    while (val >= 1024.0 && u < 4) {
        val /= 1024.0;
        u++;
    }
    if (u == 0) {
        snprintf(buf, buf_sz, "%.0f B/s", val);
    } else {
        snprintf(buf, buf_sz, "%.2f %s", val, units[u]);
    }
}

static void format_duration(double sec, char *buf, size_t buf_sz) {
    if (sec < 0.001) {
        snprintf(buf, buf_sz, "<1 ms");
    } else if (sec < 0.1) {
        snprintf(buf, buf_sz, "%.0f ms", sec * 1000.0);
    } else if (sec < 60.0) {
        snprintf(buf, buf_sz, "%.2fs", sec);
    } else {
        unsigned long total = (unsigned long)(sec + 0.5);
        unsigned long mins = total / 60;
        unsigned long rem = total % 60;
        if (mins < 60) {
            snprintf(buf, buf_sz, "%lum %02lus", mins, rem);
        } else {
            unsigned long hrs = mins / 60;
            mins %= 60;
            snprintf(buf, buf_sz, "%luh %02lum %02lus", hrs, mins, rem);
        }
    }
}

static void format_stats(uint64_t bytes, double elapsed, char *buf, size_t buf_sz) {
    char sz[32], dur[32], spd[32];
    format_size(bytes, sz, sizeof(sz));
    format_duration(elapsed, dur, sizeof(dur));
    if (bytes > 0 && elapsed >= 0.0001) {
        format_speed((double)bytes / elapsed, spd, sizeof(spd));
        snprintf(buf, buf_sz, "%s in %s · %s", sz, dur, spd);
    } else {
        snprintf(buf, buf_sz, "%s in %s", sz, dur);
    }
}

static bool is_sep(char c) {
#if defined(_WIN32)
    return c == '/' || c == '\\';
#else
    return c == '/';
#endif
}

static const char *path_basename(const char *path) {
    size_t len = strlen(path);
    while (len > 1 && is_sep(path[len - 1])) len--;
    const char *p = path + len;
    while (p > path && !is_sep(*(p - 1))) p--;
    return p;
}

static char *path_dirname(const char *path) {
    size_t len = strlen(path);
    while (len > 1 && is_sep(path[len - 1])) len--;
    while (len > 0 && !is_sep(path[len - 1])) len--;
    if (len == 0) return xstrdup(".");
    while (len > 1 && is_sep(path[len - 1])) len--;
#if defined(_WIN32)
    if (len == 2 && path[1] == ':') {
        char *out = xmalloc(4);
        out[0] = path[0];
        out[1] = ':';
        out[2] = '\\';
        out[3] = '\0';
        return out;
    }
#endif
    char *out = xmalloc(len + 1);
    memcpy(out, path, len);
    out[len] = '\0';
    return out;
}

static char *join_path(const char *dir, const char *name) {
    size_t dlen = strlen(dir);
    while (dlen > 1 && is_sep(dir[dlen - 1])) {
#if defined(_WIN32)
        if (dlen == 3 && dir[1] == ':') break;
#endif
        dlen--;
    }
    size_t nlen = strlen(name);
    bool need_slash = (dlen > 0 && !is_sep(dir[dlen - 1]));
    char *out = xmalloc(dlen + (need_slash ? 1 : 0) + nlen + 1);
    memcpy(out, dir, dlen);
    size_t pos = dlen;
    if (need_slash) out[pos++] = '/';
    memcpy(out + pos, name, nlen);
    out[pos + nlen] = '\0';
    return out;
}

/* ---------------------------------------------------------------------------
 * Windows UTF-8 / UTF-16 & long-path helpers
 * --------------------------------------------------------------------------- */
#if defined(_WIN32)

static wchar_t *utf8_to_wide(const char *s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    if (n <= 0) return xmalloc(sizeof(wchar_t));
    wchar_t *w = xmalloc((size_t)n * sizeof(wchar_t));
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

static char *wide_to_utf8(const wchar_t *w) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 0) return xstrdup("");
    char *s = xmalloc((size_t)n);
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s, n, NULL, NULL);
    return s;
}

static wchar_t *win_open_path(const char *utf8_path) {
    wchar_t *w = utf8_to_wide(utf8_path);
    size_t wlen = wcslen(w);
    if (wlen < 240 || wcsncmp(w, L"\\\\?\\", 4) == 0 || wcsncmp(w, L"\\\\.\\", 4) == 0) {
        return w;
    }
    DWORD req = GetFullPathNameW(w, 0, NULL, NULL);
    if (req == 0) return w;
    wchar_t *full = xmalloc((size_t)req * sizeof(wchar_t));
    DWORD got = GetFullPathNameW(w, req, full, NULL);
    free(w);
    if (got == 0 || got >= req) {
        free(full);
        return utf8_to_wide(utf8_path);
    }
    if (wcsncmp(full, L"\\\\?\\", 4) == 0) {
        return full;
    }
    if (full[0] == L'\\' && full[1] == L'\\') {
        size_t flen = wcslen(full);
        wchar_t *unc = xmalloc((flen + 7) * sizeof(wchar_t));
        wcscpy(unc, L"\\\\?\\UNC\\");
        wcscat(unc, full + 2);
        free(full);
        return unc;
    }
    size_t flen = wcslen(full);
    wchar_t *lp = xmalloc((flen + 5) * sizeof(wchar_t));
    wcscpy(lp, L"\\\\?\\");
    wcscat(lp, full);
    free(full);
    return lp;
}

static wchar_t *win_open_path_buf(const char *utf8_path, wchar_t *stack_buf,
                                  size_t stack_cap, bool *out_heap) {
    *out_heap = false;
    int req = MultiByteToWideChar(CP_UTF8, 0, utf8_path, -1, NULL, 0);
    if (req > 0 && (size_t)req <= stack_cap && req < 240) {
        MultiByteToWideChar(CP_UTF8, 0, utf8_path, -1, stack_buf, (int)stack_cap);
        return stack_buf;
    }
    *out_heap = true;
    return win_open_path(utf8_path);
}

static FILE *utf8_fopen(const char *path, const char *mode) {
    wchar_t *wp = win_open_path(path);
    wchar_t *wm = utf8_to_wide(mode);
    FILE *fp = _wfopen(wp, wm);
    free(wp);
    free(wm);
    return fp;
}

#ifndef IO_REPARSE_TAG_SYMLINK
#define IO_REPARSE_TAG_SYMLINK 0xA000000CL
#endif
#ifndef MAXIMUM_REPARSE_DATA_LENGTH
#define MAXIMUM_REPARSE_DATA_LENGTH (16 * 1024)
#endif

typedef struct {
    ULONG  ReparseTag;
    USHORT ReparseDataLength;
    USHORT Reserved;
    union {
        struct {
            USHORT SubstituteNameOffset;
            USHORT SubstituteNameLength;
            USHORT PrintNameOffset;
            USHORT PrintNameLength;
            ULONG  Flags;
            WCHAR  PathBuffer[1];
        } SymbolicLinkReparseBuffer;
        struct {
            UCHAR DataBuffer[1];
        } GenericReparseBuffer;
    } u;
} CheckfileReparseBuffer;

static char *win_read_symlink_utf8(const char *fullpath, os_err_t *out_err) {
    wchar_t *wpath = win_open_path(fullpath);
    HANDLE h = CreateFileW(
        wpath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        *out_err = GetLastError();
        return NULL;
    }
    BYTE buf[MAXIMUM_REPARSE_DATA_LENGTH];
    DWORD bytes = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_GET_REPARSE_POINT, NULL, 0, buf, sizeof(buf), &bytes, NULL);
    DWORD gle = ok ? 0 : GetLastError();
    CloseHandle(h);
    if (!ok) {
        *out_err = gle;
        return NULL;
    }
    CheckfileReparseBuffer *rb = (CheckfileReparseBuffer *)buf;
    USHORT off = rb->u.SymbolicLinkReparseBuffer.PrintNameLength
        ? rb->u.SymbolicLinkReparseBuffer.PrintNameOffset
        : rb->u.SymbolicLinkReparseBuffer.SubstituteNameOffset;
    USHORT len = rb->u.SymbolicLinkReparseBuffer.PrintNameLength
        ? rb->u.SymbolicLinkReparseBuffer.PrintNameLength
        : rb->u.SymbolicLinkReparseBuffer.SubstituteNameLength;
    size_t wchar_cnt = len / sizeof(WCHAR);
    WCHAR *tmp = xmalloc((wchar_cnt + 1) * sizeof(WCHAR));
    memcpy(tmp, (BYTE *)rb->u.SymbolicLinkReparseBuffer.PathBuffer + off, wchar_cnt * sizeof(WCHAR));
    tmp[wchar_cnt] = L'\0';
    const WCHAR *src = tmp;
    if (wcsncmp(src, L"\\??\\", 4) == 0) src += 4;
    char *u8 = wide_to_utf8(src);
    free(tmp);
    for (char *p = u8; *p; p++) {
        if (*p == '\\') *p = '/';
    }
    *out_err = OS_ERR_OK;
    return u8;
}

#else

static FILE *utf8_fopen(const char *path, const char *mode) {
    return fopen(path, mode);
}

#endif

typedef struct {
    bool exists;
    bool is_dir;
    bool is_reg;
    uint64_t size;
    uint64_t dev;
    uint64_t ino;
    os_err_t err;
} PathStat;

static bool query_path_stat(const char *path, PathStat *out) {
    memset(out, 0, sizeof(*out));
#if defined(_WIN32)
    wchar_t *wpath = win_open_path(path);
    DWORD attrs = GetFileAttributesW(wpath);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        out->err = GetLastError();
        free(wpath);
        return false;
    }
    out->exists = true;
    out->is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    out->is_reg = !out->is_dir;

    HANDLE h = CreateFileW(
        wpath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(wpath);
    if (h != INVALID_HANDLE_VALUE) {
        BY_HANDLE_FILE_INFORMATION info;
        if (GetFileInformationByHandle(h, &info)) {
            out->size = ((uint64_t)info.nFileSizeHigh << 32) | (uint64_t)info.nFileSizeLow;
            out->dev  = (uint64_t)info.dwVolumeSerialNumber;
            out->ino  = ((uint64_t)info.nFileIndexHigh << 32) | (uint64_t)info.nFileIndexLow;
        }
        CloseHandle(h);
    }
    return true;
#else
    struct stat st;
    if (stat(path, &st) != 0) {
        out->err = errno;
        return false;
    }
    out->exists = true;
    out->is_dir = S_ISDIR(st.st_mode);
    out->is_reg = S_ISREG(st.st_mode);
    out->size = (uint64_t)st.st_size;
    out->dev  = (uint64_t)st.st_dev;
    out->ino  = (uint64_t)st.st_ino;
    return true;
#endif
}

static bool is_not_found_err(os_err_t err) {
#if defined(_WIN32)
    return err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND;
#else
    return err == ENOENT;
#endif
}

static bool same_identity(const PathStat *a, const PathStat *b) {
#if defined(_WIN32)
    return a->ino != 0 && a->dev == b->dev && a->ino == b->ino;
#else
    return a->dev == b->dev && a->ino == b->ino;
#endif
}

/* ---------------------------------------------------------------------------
 * Live progress bar & throughput monitor (renders to stderr when TTY)
 * --------------------------------------------------------------------------- */
typedef struct {
    atomic_u64_t bytes_done;
    atomic_sz_t files_done;
    uint64_t total_bytes;
    size_t total_files;
    bool show_files;
    bool show_bar;
    bool active;
    bool bar_drawn;
    bool cursor_hidden;
    double start_time;
    double elapsed;

    os_thread_t thread;
    os_mutex_t mu;
    os_cond_t cv;
    bool stop_flag;
} Progress;

#if defined(_WIN32)
static volatile LONG g_progress_cursor_hidden = 0;

static void write_stderr_all(const char *data, size_t len) {
    if (len > 0) {
        fwrite(data, 1, len, stderr);
        fflush(stderr);
    }
}

static BOOL WINAPI win_ctrl_handler(DWORD ctrl_type) {
    (void)ctrl_type;
    if (InterlockedCompareExchange(&g_progress_cursor_hidden, 0, 1) == 1) {
        HANDLE hErr = GetStdHandle(STD_ERROR_HANDLE);
        if (hErr && hErr != INVALID_HANDLE_VALUE) {
            static const char seq[] = "\r\033[J\033[?7h\033[?25h";
            DWORD written = 0;
            WriteFile(hErr, seq, (DWORD)(sizeof(seq) - 1), &written, NULL);
        }
    }
    return FALSE;
}
#else
static volatile sig_atomic_t g_progress_cursor_hidden = 0;
static struct sigaction g_prev_sigint;
static struct sigaction g_prev_sigterm;
static bool g_sig_handlers_installed = false;

static void write_stderr_all(const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(STDERR_FILENO, data + off, len - off);
        if (n > 0) {
            off += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
}

static void posix_progress_sig_handler(int sig) {
    if (g_progress_cursor_hidden) {
        g_progress_cursor_hidden = 0;
        static const char seq[] = "\r\033[J\033[?7h\033[?25h";
        write_stderr_all(seq, sizeof(seq) - 1);
    }
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    sigaction(sig, &dfl, NULL);
    raise(sig);
}
#endif

static void buf_append_str(char *buf, size_t cap, size_t *pos, const char *s, size_t slen) {
    if (*pos >= cap - 1) return;
    size_t avail = cap - 1 - *pos;
    size_t n = slen < avail ? slen : avail;
    memcpy(buf + *pos, s, n);
    *pos += n;
    buf[*pos] = '\0';
}

#define buf_append_lit(buf, cap, pos, lit) \
    buf_append_str((buf), (cap), (pos), (lit), sizeof(lit) - 1)

static void buf_append_fmt(char *buf, size_t cap, size_t *pos, const char *fmt, ...) {
    if (*pos >= cap - 1) return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf + *pos, cap - *pos, fmt, ap);
    va_end(ap);
    if (n > 0) {
        size_t add = (size_t)n;
        size_t avail = cap - 1 - *pos;
        *pos += (add < avail) ? add : avail;
    }
}

static int get_terminal_width(void) {
#if defined(_WIN32)
    HANDLE hErr = GetStdHandle(STD_ERROR_HANDLE);
    if (hErr && hErr != INVALID_HANDLE_VALUE) {
        CONSOLE_SCREEN_BUFFER_INFO csbi;
        if (GetConsoleScreenBufferInfo(hErr, &csbi)) {
            int w = (int)(csbi.srWindow.Right - csbi.srWindow.Left + 1);
            if (w > 0) return w;
        }
    }
    return 80;
#else
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(STDERR_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) {
        return (int)ws.ws_col;
    }
    const char *cols = getenv("COLUMNS");
    if (cols && cols[0] != '\0') {
        char *endp = NULL;
        long v = strtol(cols, &endp, 10);
        if (endp && *endp == '\0' && v > 0 && v < 10000) {
            return (int)v;
        }
    }
    return 80;
#endif
}

static size_t utf8_display_cols(const char *s) {
    size_t cols = 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (((unsigned char)s[i] & 0xC0) != 0x80) {
            cols++;
        }
    }
    return cols;
}

static size_t calc_progress_text_cols(size_t pct_len,
                                      bool show_bytes, size_t bytes_len,
                                      bool show_spd, size_t spd_len,
                                      bool show_files, size_t files_len,
                                      bool show_eta, size_t eta_len) {
    size_t cols = pct_len;
    if (show_bytes) cols += 3 + bytes_len;
    if (show_spd)   cols += 3 + spd_len;
    if (show_files) cols += 3 + files_len;
    if (show_eta)   cols += 3 + eta_len;
    return cols;
}

static void render_progress_frame(Progress *p, double speed_bps) {
    int term_cols = get_terminal_width();
    int max_cols = term_cols - 1;

    char frame[1024];
    size_t fpos = 0;
    frame[0] = '\0';

    if (!p->cursor_hidden) {
        buf_append_lit(frame, sizeof(frame), &fpos, "\033[?25l");
        p->cursor_hidden = true;
#if defined(_WIN32)
        InterlockedExchange(&g_progress_cursor_hidden, 1);
#else
        g_progress_cursor_hidden = 1;
#endif
    }

    /* Return to column 0 and clear to end of display (wipes any shrink-wrapped rows below) */
    buf_append_lit(frame, sizeof(frame), &fpos, "\r\033[J");

    if (max_cols < 5) {
        write_stderr_all(frame, fpos);
        p->bar_drawn = true;
        return;
    }

    uint64_t done = a_u64_load(&p->bytes_done);
    size_t fdone = a_sz_load(&p->files_done);
    if (done > p->total_bytes && p->total_bytes > 0) done = p->total_bytes;

    double frac = 0.0;
    if (p->total_bytes > 0) {
        frac = (double)done / (double)p->total_bytes;
    } else if (p->total_files > 0) {
        frac = (double)fdone / (double)p->total_files;
    }
    if (frac < 0.0) frac = 0.0;
    if (frac > 1.0) frac = 1.0;

    char done_s[32], tot_s[32], spd_s[32];
    format_size(done, done_s, sizeof(done_s));
    format_size(p->total_bytes, tot_s, sizeof(tot_s));
    format_speed(speed_bps, spd_s, sizeof(spd_s));

    char pct_s[16];
    snprintf(pct_s, sizeof(pct_s), "%3.0f%%", frac * 100.0);

    char bytes_s[72];
    snprintf(bytes_s, sizeof(bytes_s), "%s / %s", done_s, tot_s);

    char files_s[48] = "";
    if (p->show_files && p->total_files > 2) {
        snprintf(files_s, sizeof(files_s), "%zu/%zu files", fdone, p->total_files);
    }

    char eta_s[48] = "";
    if (speed_bps > 1.0 && p->total_bytes > done) {
        double rem_sec = (double)(p->total_bytes - done) / speed_bps;
        char d[32];
        format_duration(rem_sec, d, sizeof(d));
        snprintf(eta_s, sizeof(eta_s), "ETA %s", d);
    }

    size_t pct_len   = utf8_display_cols(pct_s);
    size_t bytes_len = utf8_display_cols(bytes_s);
    size_t spd_len   = utf8_display_cols(spd_s);
    size_t files_len = utf8_display_cols(files_s);
    size_t eta_len   = utf8_display_cols(eta_s);

    bool show_bytes = true;
    bool show_spd   = true;
    bool show_files = (files_s[0] != '\0');
    bool show_eta   = (eta_s[0] != '\0');

    size_t text_cols = calc_progress_text_cols(
        pct_len, show_bytes, bytes_len, show_spd, spd_len, show_files, files_len, show_eta, eta_len);
    int bar_w = max_cols - (int)text_cols - 1;

    if (bar_w < 8 && show_eta) {
        show_eta = false;
        text_cols = calc_progress_text_cols(
            pct_len, show_bytes, bytes_len, show_spd, spd_len, show_files, files_len, show_eta, eta_len);
        bar_w = max_cols - (int)text_cols - 1;
    }
    if (bar_w < 8 && show_files) {
        show_files = false;
        text_cols = calc_progress_text_cols(
            pct_len, show_bytes, bytes_len, show_spd, spd_len, show_files, files_len, show_eta, eta_len);
        bar_w = max_cols - (int)text_cols - 1;
    }
    if (bar_w < 8 && show_bytes) {
        show_bytes = false;
        text_cols = calc_progress_text_cols(
            pct_len, show_bytes, bytes_len, show_spd, spd_len, show_files, files_len, show_eta, eta_len);
        bar_w = max_cols - (int)text_cols - 1;
    }
    if (bar_w < 8) {
        bar_w = 0;
        if ((int)text_cols > max_cols && show_spd) {
            show_spd = false;
        }
    } else if (bar_w > BAR_WIDTH) {
        bar_w = BAR_WIDTH;
    }

    /* Disable DECAWM auto-wrap during line write, then park cursor at col 0 and re-enable it */
    buf_append_lit(frame, sizeof(frame), &fpos, "\033[?7l");

    if (bar_w > 0) {
        int filled = (int)(frac * bar_w + 0.5);
        if (filled > bar_w) filled = bar_w;

        char bar_filled[BAR_WIDTH * 4 + 1];
        char bar_empty[BAR_WIDTH * 4 + 1];
        size_t fp = 0, ep = 0;
        for (int i = 0; i < filled; i++) {
            memcpy(bar_filled + fp, "\xe2\x96\x88", 3); /* █ */
            fp += 3;
        }
        bar_filled[fp] = '\0';
        for (int i = filled; i < bar_w; i++) {
            memcpy(bar_empty + ep, "\xe2\x96\x91", 3); /* ░ */
            ep += 3;
        }
        bar_empty[ep] = '\0';

        buf_append_fmt(frame, sizeof(frame), &fpos, "%s%s%s%s%s%s ",
                       E_CYAN, bar_filled, E_RESET, E_DIM, bar_empty, E_RESET);
    }

    buf_append_fmt(frame, sizeof(frame), &fpos, "%s%s%s", E_BOLD, pct_s, E_RESET);
    if (show_bytes) buf_append_fmt(frame, sizeof(frame), &fpos, " · %s", bytes_s);
    if (show_spd)   buf_append_fmt(frame, sizeof(frame), &fpos, " · %s%s%s", E_BOLD, spd_s, E_RESET);
    if (show_files) buf_append_fmt(frame, sizeof(frame), &fpos, " · %s%s%s", E_DIM, files_s, E_RESET);
    if (show_eta)   buf_append_fmt(frame, sizeof(frame), &fpos, " · %s%s%s", E_DIM, eta_s, E_RESET);

    buf_append_lit(frame, sizeof(frame), &fpos, "\r\033[?7h");
    write_stderr_all(frame, fpos);
    p->bar_drawn = true;
}

static void progress_loop(Progress *p) {
    double prev_t = p->start_time;
    uint64_t prev_b = 0;
    double ema_speed = 0.0;
    bool have_ema = false;

    os_mutex_lock(&p->mu);
    if (!p->stop_flag) {
        os_cond_timedwait_ms(&p->cv, &p->mu, 60);
    }

    while (!p->stop_flag) {
        os_mutex_unlock(&p->mu);

        double now = now_sec();
        uint64_t cur_b = a_u64_load(&p->bytes_done);
        double dt = now - prev_t;
        double total_dt = now - p->start_time;
        double disp_speed = (total_dt > 0.0001) ? ((double)cur_b / total_dt) : 0.0;

        if (dt >= 0.15) {
            double inst = (double)(cur_b - prev_b) / dt;
            if (!have_ema) {
                ema_speed = disp_speed;
                have_ema = true;
            } else {
                ema_speed = 0.35 * inst + 0.65 * ema_speed;
            }
            prev_t = now;
            prev_b = cur_b;
        }
        if (have_ema) disp_speed = ema_speed;

        render_progress_frame(p, disp_speed);

        os_mutex_lock(&p->mu);
        if (!p->stop_flag) {
            os_cond_timedwait_ms(&p->cv, &p->mu, 50);
        }
    }
    os_mutex_unlock(&p->mu);
}

#if defined(_WIN32)
static unsigned __stdcall progress_thread_fn(void *arg) {
    progress_loop((Progress *)arg);
    return 0;
}
#else
static void *progress_thread_fn(void *arg) {
    progress_loop((Progress *)arg);
    return NULL;
}
#endif

static void progress_start(Progress *p, uint64_t total_bytes, size_t total_files,
                           bool show_files, bool quiet) {
    memset(p, 0, sizeof(*p));
    a_u64_init(&p->bytes_done, 0);
    a_sz_init(&p->files_done, 0);
    p->total_bytes = total_bytes;
    p->total_files = total_files;
    p->show_files = show_files;
#if defined(_WIN32)
    p->show_bar = (!quiet && os_is_tty(_fileno(stderr)) && total_files > 0);
#else
    p->show_bar = (!quiet && os_is_tty(STDERR_FILENO) && total_files > 0);
#endif
    p->start_time = now_sec();

    if (p->show_bar) {
#if defined(_WIN32)
        SetConsoleCtrlHandler(win_ctrl_handler, TRUE);
#else
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = posix_progress_sig_handler;
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGINT, &sa, &g_prev_sigint) == 0 &&
            sigaction(SIGTERM, &sa, &g_prev_sigterm) == 0) {
            g_sig_handlers_installed = true;
        }
#endif
        os_mutex_init(&p->mu);
        os_cond_init(&p->cv);
        p->stop_flag = false;
#if defined(_WIN32)
        uintptr_t h = _beginthreadex(NULL, 0, progress_thread_fn, p, 0, NULL);
        if (h != 0) {
            p->thread = (HANDLE)h;
            p->active = true;
        }
#else
        if (pthread_create(&p->thread, NULL, progress_thread_fn, p) == 0) {
            p->active = true;
        }
#endif
    }
}

static void progress_stop(Progress *p) {
    p->elapsed = now_sec() - p->start_time;
    if (p->active) {
        os_mutex_lock(&p->mu);
        p->stop_flag = true;
        os_cond_signal(&p->cv);
        os_mutex_unlock(&p->mu);
#if defined(_WIN32)
        WaitForSingleObject(p->thread, INFINITE);
        CloseHandle(p->thread);
#else
        pthread_join(p->thread, NULL);
#endif
        os_cond_destroy(&p->cv);
        os_mutex_destroy(&p->mu);
        p->active = false;
        if (p->bar_drawn || p->cursor_hidden) {
            static const char restore_seq[] = "\r\033[J\033[?7h\033[?25h";
            write_stderr_all(restore_seq, sizeof(restore_seq) - 1);
#if defined(_WIN32)
            InterlockedExchange(&g_progress_cursor_hidden, 0);
#else
            g_progress_cursor_hidden = 0;
#endif
            p->cursor_hidden = false;
            p->bar_drawn = false;
        }
    }
    if (p->show_bar) {
#if defined(_WIN32)
        SetConsoleCtrlHandler(win_ctrl_handler, FALSE);
#else
        if (g_sig_handlers_installed) {
            sigaction(SIGINT, &g_prev_sigint, NULL);
            sigaction(SIGTERM, &g_prev_sigterm, NULL);
            g_sig_handlers_installed = false;
        }
#endif
    }
}

/* ---------------------------------------------------------------------------
 * Fast hardware-accelerated file hashing & QoS/buffer helpers
 * --------------------------------------------------------------------------- */
static void boost_qos_self(void) {
#if defined(__APPLE__)
    (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
}

static size_t adaptive_buf_size(uint64_t max_file_size) {
    if (max_file_size <= 4096) return 4096;
    if (max_file_size >= (uint64_t)READ_BUF_SIZE) return READ_BUF_SIZE;
    return (size_t)((max_file_size + 4095) & ~(uint64_t)4095);
}

static os_err_t hash_file_at_with_ctx(int dir_fd, const char *open_name, uint64_t size_hint,
                                      uint8_t *buf, size_t buf_sz, HashCtx *ctx,
                                      Progress *prog, uint8_t out_hash[HASH_BIN_LEN]) {
#if defined(_WIN32)
    (void)dir_fd;
    (void)size_hint;
    wchar_t wstack[320];
    bool w_heap = false;
    wchar_t *wpath = win_open_path_buf(open_name, wstack, sizeof(wstack) / sizeof(wstack[0]), &w_heap);
    HANDLE h = CreateFileW(
        wpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (w_heap) free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        return GetLastError();
    }
    DWORD req_sz = (DWORD)(buf_sz > 0 ? buf_sz : READ_BUF_SIZE);
    hash_ctx_reset(ctx);
    for (;;) {
        DWORD n = 0;
        if (!ReadFile(h, buf, req_sz, &n, NULL)) {
            DWORD err = GetLastError();
            CloseHandle(h);
            return err;
        }
        if (n == 0) break;
        hash_ctx_update(ctx, buf, (size_t)n);
        if (prog) {
            a_u64_add(&prog->bytes_done, (uint64_t)n);
        }
    }
    CloseHandle(h);
    hash_ctx_final(ctx, out_hash);
    if (prog) {
        a_sz_fetch_add(&prog->files_done, 1);
    }
    return OS_ERR_OK;
#else
    int fd = (dir_fd >= 0) ? openat(dir_fd, open_name, O_RDONLY) : open(open_name, O_RDONLY);
    if (fd < 0) {
        return errno;
    }
#ifdef F_RDAHEAD
    if (size_hint >= buf_sz && size_hint >= 65536) {
        (void)fcntl(fd, F_RDAHEAD, 1);
    }
#else
    (void)size_hint;
#endif
    hash_ctx_reset(ctx);
    for (;;) {
        ssize_t n = read(fd, buf, buf_sz);
        if (n > 0) {
            hash_ctx_update(ctx, buf, (size_t)n);
            if (prog) {
                a_u64_add(&prog->bytes_done, (uint64_t)n);
            }
        } else if (n == 0) {
            break;
        } else {
            if (errno == EINTR) continue;
            int err = errno;
            close(fd);
            return err;
        }
    }
    close(fd);
    hash_ctx_final(ctx, out_hash);
    if (prog) {
        a_sz_fetch_add(&prog->files_done, 1);
    }
    return OS_ERR_OK;
#endif
}

static os_err_t hash_file_with_ctx(const char *path, uint64_t size_hint, uint8_t *buf,
                                   HashCtx *ctx, Progress *prog, uint8_t out_hash[HASH_BIN_LEN]) {
    return hash_file_at_with_ctx(-1, path, size_hint, buf, READ_BUF_SIZE, ctx, prog, out_hash);
}

/* ---------------------------------------------------------------------------
 * Pure-C multi-core BLAKE3 single-file parallel hasher
 * Splits a large file into aligned 256 KiB subtrees across threads, computes
 * each subtree chaining value with SIMD, and merges up the BLAKE3 Merkle tree.
 * --------------------------------------------------------------------------- */
#define B3_PAR_SUBTREE_LEN     (256U * 1024U)
#define B3_PAR_SUBTREE_CHUNKS  256ULL
#define B3_PAR_WINDOW_SUBTREES 131072ULL

typedef struct {
#if defined(_WIN32)
    const wchar_t *wpath;
#else
    int fd;
#endif
    uint64_t base_subtree;
    size_t win_cnt;
    uint8_t *cvs;
    Progress *prog;
    atomic_u64_t next_idx;
    atomic_i32_t err_code;
} B3ParPool;

static os_err_t read_exact_at(
#if defined(_WIN32)
    HANDLE h,
#else
    int fd,
#endif
    uint8_t *buf, size_t len, uint64_t offset) {
    size_t done = 0;
#if defined(_WIN32)
    LARGE_INTEGER li;
    li.QuadPart = (LONGLONG)offset;
    if (!SetFilePointerEx(h, li, NULL, FILE_BEGIN)) {
        return GetLastError();
    }
    while (done < len) {
        DWORD want = (DWORD)(len - done);
        DWORD got = 0;
        if (!ReadFile(h, buf + done, want, &got, NULL)) {
            return GetLastError();
        }
        if (got == 0) return ERROR_HANDLE_EOF;
        done += (size_t)got;
    }
    return OS_ERR_OK;
#else
    while (done < len) {
        ssize_t n = pread(fd, buf + done, len - done, (off_t)(offset + done));
        if (n > 0) {
            done += (size_t)n;
        } else if (n == 0) {
            return EIO;
        } else if (errno != EINTR) {
            return errno;
        }
    }
    return OS_ERR_OK;
#endif
}

static void run_b3_par_worker(B3ParPool *p) {
    uint8_t *buf = xmalloc(B3_PAR_SUBTREE_LEN);
#if defined(_WIN32)
    HANDLE h = CreateFileW(
        p->wpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        int exp = 0;
        (void)a_i32_cas(&p->err_code, &exp, (int)GetLastError());
        free(buf);
        return;
    }
#endif
    for (;;) {
        if (a_i32_load(&p->err_code) != 0) break;
        uint64_t wi = a_u64_fetch_add(&p->next_idx, 1);
        if (wi >= (uint64_t)p->win_cnt) break;

        uint64_t gidx = p->base_subtree + wi;
        uint64_t off = gidx * (uint64_t)B3_PAR_SUBTREE_LEN;
        os_err_t rc = read_exact_at(
#if defined(_WIN32)
            h,
#else
            p->fd,
#endif
            buf, B3_PAR_SUBTREE_LEN, off);
        if (rc != OS_ERR_OK) {
            int exp = 0;
            (void)a_i32_cas(&p->err_code, &exp, (int)rc);
            break;
        }
        checkfile_blake3_subtree_cv(
            buf, B3_PAR_SUBTREE_LEN, gidx * B3_PAR_SUBTREE_CHUNKS,
            p->cvs + wi * BLAKE3_OUT_LEN);
        if (p->prog) {
            a_u64_add(&p->prog->bytes_done, (uint64_t)B3_PAR_SUBTREE_LEN);
        }
    }
#if defined(_WIN32)
    CloseHandle(h);
#endif
    free(buf);
}

#if defined(_WIN32)
static unsigned __stdcall b3_par_thread_fn(void *arg) {
    run_b3_par_worker((B3ParPool *)arg);
    return 0;
}
#else
static void *b3_par_thread_fn(void *arg) {
    boost_qos_self();
    run_b3_par_worker((B3ParPool *)arg);
    return NULL;
}
#endif

static os_err_t hash_file_blake3_parallel(int dir_fd, const char *open_name, const char *full_path,
                                          int num_jobs, Progress *prog,
                                          uint8_t out_hash[HASH_BIN_LEN]) {
    uint64_t actual_size = 0;
#if defined(_WIN32)
    (void)dir_fd;
    const char *path_for_win = full_path ? full_path : open_name;
    wchar_t *wpath = win_open_path(path_for_win);
    HANDLE h0 = CreateFileW(
        wpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h0 == INVALID_HANDLE_VALUE) {
        DWORD err = GetLastError();
        free(wpath);
        return err;
    }
    LARGE_INTEGER li;
    if (!GetFileSizeEx(h0, &li)) {
        DWORD err = GetLastError();
        CloseHandle(h0);
        free(wpath);
        return err;
    }
    actual_size = (uint64_t)li.QuadPart;
#else
    (void)full_path;
    int fd = (dir_fd >= 0) ? openat(dir_fd, open_name, O_RDONLY) : open(open_name, O_RDONLY);
    if (fd < 0) return errno;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = errno;
        close(fd);
        return err;
    }
    actual_size = (uint64_t)st.st_size;
#endif

    if (actual_size < (1024ULL * 1024ULL) || num_jobs <= 1) {
#if defined(_WIN32)
        CloseHandle(h0);
        free(wpath);
#else
        close(fd);
#endif
        size_t bsz = adaptive_buf_size(actual_size);
        uint8_t *buf = xmalloc(bsz);
        HashCtx ctx;
        hash_ctx_create(&ctx, ALGO_BLAKE3);
        os_err_t rc = hash_file_at_with_ctx(dir_fd, open_name, actual_size, buf, bsz, &ctx, prog, out_hash);
        hash_ctx_destroy(&ctx);
        free(buf);
        return rc;
    }

    uint64_t total_full = (actual_size - 1ULL) / (uint64_t)B3_PAR_SUBTREE_LEN;
    uint64_t tail_len = actual_size - total_full * (uint64_t)B3_PAR_SUBTREE_LEN;

    blake3_hasher hasher;
    blake3_hasher_init(&hasher);

    for (uint64_t base = 0; base < total_full; ) {
        uint64_t rem = total_full - base;
        size_t win_cnt = (size_t)(rem > B3_PAR_WINDOW_SUBTREES ? B3_PAR_WINDOW_SUBTREES : rem);
        uint8_t *cvs = xmalloc(win_cnt * BLAKE3_OUT_LEN);

        int nthreads = num_jobs;
        if (nthreads > MAX_THREADS) nthreads = MAX_THREADS;
        if ((uint64_t)nthreads > win_cnt) nthreads = (int)win_cnt;
        if (nthreads < 1) nthreads = 1;

        B3ParPool pool;
        memset(&pool, 0, sizeof(pool));
#if defined(_WIN32)
        pool.wpath = wpath;
#else
        pool.fd = fd;
#endif
        pool.base_subtree = base;
        pool.win_cnt = win_cnt;
        pool.cvs = cvs;
        pool.prog = prog;
        a_u64_init(&pool.next_idx, 0);
        a_i32_init(&pool.err_code, 0);

        if (nthreads == 1) {
            run_b3_par_worker(&pool);
        } else {
            os_thread_t threads[MAX_THREADS];
            int started = 0;
            for (int t = 0; t < nthreads; t++) {
#if defined(_WIN32)
                uintptr_t th = _beginthreadex(NULL, 0, b3_par_thread_fn, &pool, 0, NULL);
                if (th != 0) threads[started++] = (HANDLE)th;
#else
                if (pthread_create(&threads[started], NULL, b3_par_thread_fn, &pool) == 0) started++;
#endif
            }
            if (started == 0) {
                run_b3_par_worker(&pool);
            } else {
                for (int t = 0; t < started; t++) {
#if defined(_WIN32)
                    WaitForSingleObject(threads[t], INFINITE);
                    CloseHandle(threads[t]);
#else
                    pthread_join(threads[t], NULL);
#endif
                }
            }
        }

        int rc = a_i32_load(&pool.err_code);
        if (rc != 0) {
            free(cvs);
#if defined(_WIN32)
            CloseHandle(h0);
            free(wpath);
#else
            close(fd);
#endif
            return (os_err_t)rc;
        }

        for (size_t k = 0; k < win_cnt; k++) {
            checkfile_blake3_push_subtree_cv(
                &hasher, cvs + k * BLAKE3_OUT_LEN,
                (base + (uint64_t)k) * B3_PAR_SUBTREE_CHUNKS, B3_PAR_SUBTREE_CHUNKS);
        }
        free(cvs);
        base += (uint64_t)win_cnt;
    }

    uint8_t *tail_buf = xmalloc((size_t)tail_len);
    os_err_t tail_rc = read_exact_at(
#if defined(_WIN32)
        h0,
#else
        fd,
#endif
        tail_buf, (size_t)tail_len, total_full * (uint64_t)B3_PAR_SUBTREE_LEN);
#if defined(_WIN32)
    CloseHandle(h0);
    free(wpath);
#else
    close(fd);
#endif
    if (tail_rc != OS_ERR_OK) {
        free(tail_buf);
        return tail_rc;
    }

    blake3_hasher_update(&hasher, tail_buf, (size_t)tail_len);
    free(tail_buf);
    blake3_hasher_finalize(&hasher, out_hash, BLAKE3_OUT_LEN);

    if (prog) {
        a_u64_add(&prog->bytes_done, tail_len);
        a_sz_fetch_add(&prog->files_done, 1);
    }
    return OS_ERR_OK;
}

/* ---------------------------------------------------------------------------
 * Single-file parallel hashing helper
 * --------------------------------------------------------------------------- */
typedef struct {
    const char *path;
    uint64_t size;
    HashAlgo algo;
    int jobs;
    Progress *prog;
    uint8_t hash[HASH_BIN_LEN];
    os_err_t err;
} SingleHashJob;

static void run_single_hash_job(SingleHashJob *job) {
    if (job->algo == ALGO_BLAKE3 && job->jobs > 1 && job->size >= (1024ULL * 1024ULL)) {
        job->err = hash_file_blake3_parallel(-1, job->path, job->path, job->jobs, job->prog, job->hash);
        return;
    }
    size_t bsz = adaptive_buf_size(job->size);
    uint8_t *buf = xmalloc(bsz);
    HashCtx ctx;
    hash_ctx_create(&ctx, job->algo);
    job->err = hash_file_at_with_ctx(-1, job->path, job->size, buf, bsz, &ctx, job->prog, job->hash);
    hash_ctx_destroy(&ctx);
    free(buf);
}

#if defined(_WIN32)
static unsigned __stdcall single_hash_thread(void *arg) {
    run_single_hash_job((SingleHashJob *)arg);
    return 0;
}
#else
static void *single_hash_thread(void *arg) {
    boost_qos_self();
    run_single_hash_job((SingleHashJob *)arg);
    return NULL;
}
#endif

/* ---------------------------------------------------------------------------
 * Bump-allocator string arena & fast recursive folder scanner
 * --------------------------------------------------------------------------- */
#define ARENA_SLAB_SIZE (64 * 1024)

typedef struct StrArenaBlock {
    struct StrArenaBlock *next;
    size_t used;
    size_t cap;
    char data[1];
} StrArenaBlock;

static void arena_free(StrArenaBlock *head) {
    while (head) {
        StrArenaBlock *nxt = head->next;
        free(head);
        head = nxt;
    }
}

static char *arena_alloc(StrArenaBlock **head, size_t n) {
    StrArenaBlock *b = *head;
    if (!b || b->used + n > b->cap) {
        size_t cap = n > ARENA_SLAB_SIZE ? n : ARENA_SLAB_SIZE;
        b = xmalloc(sizeof(StrArenaBlock) + cap);
        b->used = 0;
        b->cap = cap;
        b->next = *head;
        *head = b;
    }
    char *p = b->data + b->used;
    b->used += n;
    return p;
}

static char *arena_strdup(StrArenaBlock **head, const char *s) {
    size_t len = strlen(s) + 1;
    char *copy = arena_alloc(head, len);
    memcpy(copy, s, len);
    return copy;
}

static char *arena_join_path(StrArenaBlock **head, const char *dir, const char *name) {
    size_t dlen = strlen(dir);
    while (dlen > 1 && is_sep(dir[dlen - 1])) {
#if defined(_WIN32)
        if (dlen == 3 && dir[1] == ':') break;
#endif
        dlen--;
    }
    size_t nlen = strlen(name);
    bool need_slash = (dlen > 0 && !is_sep(dir[dlen - 1]));
    char *out = arena_alloc(head, dlen + (need_slash ? 1 : 0) + nlen + 1);
    memcpy(out, dir, dlen);
    size_t pos = dlen;
    if (need_slash) out[pos++] = '/';
    memcpy(out + pos, name, nlen);
    out[pos + nlen] = '\0';
    return out;
}

typedef struct {
    char type;        /* 'F' = regular file, 'L' = symlink */
    char *relpath;
    char *fullpath;
    uint64_t size;
    uint64_t dev;
    uint64_t ino;
    uint8_t hash[HASH_BIN_LEN];
    bool hashed;
#if !defined(_WIN32)
    int dir_fd;
    const char *basename;
#endif
} Entry;

typedef struct {
    Entry *items;
    size_t count;
    size_t cap;
    StrArenaBlock *arena;
    bool ignore_junk;
    bool skip_root_checksums;
    size_t ignored_count;
    os_err_t err;
    char *err_path;
#if !defined(_WIN32)
    int dir_fds[MAX_CACHED_DIR_FDS];
    size_t dir_fd_count;
#endif
} EntryList;

static bool is_os_junk_name(const char *name) {
    /* macOS AppleDouble sidecars (._filename, ._.DS_Store, etc.) */
    if (name[0] == '.' && name[1] == '_') {
        return true;
    }
    return strcmp(name, ".DS_Store") == 0 ||
           strcmp(name, ".VolumeIcon.icns") == 0 ||
           strcmp(name, ".apdisk") == 0 ||
           strcmp(name, ".Spotlight-V100") == 0 ||
           strcmp(name, ".Trashes") == 0 ||
           strcmp(name, ".fseventsd") == 0 ||
           strcmp(name, ".TemporaryItems") == 0 ||
           strcmp(name, ".DocumentRevisions-V100") == 0 ||
           strcmp(name, "Thumbs.db") == 0 ||
           strcmp(name, "desktop.ini") == 0 ||
           strcmp(name, "$RECYCLE.BIN") == 0 ||
           strcmp(name, "System Volume Information") == 0;
}

static void entry_list_init(EntryList *list, bool ignore_junk) {
    memset(list, 0, sizeof(*list));
    list->ignore_junk = ignore_junk;
}

static void entry_list_free(EntryList *list) {
#if !defined(_WIN32)
    for (size_t i = 0; i < list->dir_fd_count; i++) {
        if (list->dir_fds[i] >= 0) close(list->dir_fds[i]);
    }
#endif
    arena_free(list->arena);
    free(list->items);
    free(list->err_path);
}

static void entry_list_push(EntryList *list, Entry e) {
    if (list->count == list->cap) {
        list->cap = list->cap ? list->cap * 2 : 256;
        list->items = xrealloc(list->items, list->cap * sizeof(Entry));
    }
    list->items[list->count++] = e;
}

#if !defined(_WIN32)
static char *readlinkat_alloc(int dfd, const char *name, size_t *out_len) {
    size_t cap = 256;
    for (;;) {
        char *buf = xmalloc(cap);
        ssize_t n = readlinkat(dfd, name, buf, cap);
        if (n < 0) {
            free(buf);
            return NULL;
        }
        if ((size_t)n < cap) {
            buf[n] = '\0';
            *out_len = (size_t)n;
            return buf;
        }
        free(buf);
        cap *= 2;
    }
}

typedef struct {
    char *full;
    char *rel;
} SubdirPair;

static void push_reg_entry(EntryList *list, char *rel, char *full, uint64_t size,
                           uint64_t dev, uint64_t ino, int cached_fd, const char *name_in_full) {
    Entry e;
    memset(&e, 0, sizeof(e));
    e.type = 'F';
    e.relpath = rel;
    e.fullpath = full;
    e.size = size;
    e.dev = dev;
    e.ino = ino;
    e.dir_fd = cached_fd;
    e.basename = name_in_full;
    entry_list_push(list, e);
}

static void push_link_entry(EntryList *list, char *rel, char *full, size_t tlen,
                            const char *target, uint64_t dev, uint64_t ino) {
    Entry e;
    memset(&e, 0, sizeof(e));
    e.type = 'L';
    e.relpath = rel;
    e.fullpath = full;
    e.size = tlen;
    e.dev = dev;
    e.ino = ino;
    e.dir_fd = -1;
    hash_oneshot(g_algo, target, tlen, e.hash);
    e.hashed = true;
    entry_list_push(list, e);
}

static void scan_dir_recursive(EntryList *list, const char *full_dir, const char *rel_prefix);

static void scan_dir_posix_readdir(EntryList *list, DIR *dir, int dfd,
                                   const char *full_dir, const char *rel_prefix) {
    int cached_fd = -1;
    SubdirPair *subs = NULL;
    size_t sub_cnt = 0, sub_cap = 0;

    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        const char *name = de->d_name;
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
            continue;
        }
        if (list->skip_root_checksums && rel_prefix[0] == '\0' &&
            strcmp(name, algo_manifest_name(g_algo)) == 0) {
            continue;
        }
        if (list->ignore_junk && is_os_junk_name(name)) {
            list->ignored_count++;
            continue;
        }

        struct stat st;
        if (fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0) {
            list->err = errno;
            list->err_path = join_path(full_dir, name);
            break;
        }

        char *rel = rel_prefix[0]
            ? arena_join_path(&list->arena, rel_prefix, name)
            : arena_strdup(&list->arena, name);
        char *full = arena_join_path(&list->arena, full_dir, name);

        if (S_ISDIR(st.st_mode)) {
            if (sub_cnt == sub_cap) {
                sub_cap = sub_cap ? sub_cap * 2 : 16;
                subs = xrealloc(subs, sub_cap * sizeof(SubdirPair));
            }
            subs[sub_cnt++] = (SubdirPair){ .full = full, .rel = rel };
        } else if (S_ISREG(st.st_mode)) {
            if (cached_fd < 0 && list->dir_fd_count < MAX_CACHED_DIR_FDS) {
                int dup_fd = dup(dfd);
                if (dup_fd >= 0) {
                    cached_fd = dup_fd;
                    list->dir_fds[list->dir_fd_count++] = dup_fd;
                }
            }
            push_reg_entry(list, rel, full, (uint64_t)st.st_size, (uint64_t)st.st_dev,
                           (uint64_t)st.st_ino, cached_fd, path_basename(full));
        } else if (S_ISLNK(st.st_mode)) {
            size_t tlen = 0;
            char *target = readlinkat_alloc(dfd, name, &tlen);
            if (!target) {
                list->err = errno;
                list->err_path = xstrdup(full);
                break;
            }
            push_link_entry(list, rel, full, tlen, target, (uint64_t)st.st_dev, (uint64_t)st.st_ino);
            free(target);
        }
    }

    closedir(dir);

    for (size_t s = 0; s < sub_cnt && list->err == OS_ERR_OK; s++) {
        scan_dir_recursive(list, subs[s].full, subs[s].rel);
    }
    free(subs);
}
#endif

static void scan_dir_recursive(EntryList *list, const char *full_dir, const char *rel_prefix) {
    if (list->err != OS_ERR_OK) return;

#if defined(_WIN32)
    char *pattern = join_path(full_dir, "*");
    wchar_t *wpat = win_open_path(pattern);
    free(pattern);

    WIN32_FIND_DATAW ffd;
    HANDLE hFind = FindFirstFileExW(
        wpat, FindExInfoBasic, &ffd, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    free(wpat);
    if (hFind == INVALID_HANDLE_VALUE) {
        DWORD gle = GetLastError();
        if (gle != ERROR_FILE_NOT_FOUND && gle != ERROR_NO_MORE_FILES) {
            list->err = gle;
            list->err_path = xstrdup(full_dir);
        }
        return;
    }

    do {
        char *name = wide_to_utf8(ffd.cFileName);
        if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) {
            free(name);
            continue;
        }
        if (list->skip_root_checksums && rel_prefix[0] == '\0' &&
            strcmp(name, algo_manifest_name(g_algo)) == 0) {
            free(name);
            continue;
        }
        if (list->ignore_junk && is_os_junk_name(name)) {
            list->ignored_count++;
            free(name);
            continue;
        }

        if (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            if (ffd.dwReserved0 == IO_REPARSE_TAG_SYMLINK) {
                char *rel = rel_prefix[0]
                    ? arena_join_path(&list->arena, rel_prefix, name)
                    : arena_strdup(&list->arena, name);
                char *full = arena_join_path(&list->arena, full_dir, name);
                free(name);
                os_err_t lerr = OS_ERR_OK;
                char *target = win_read_symlink_utf8(full, &lerr);
                if (!target) {
                    list->err = lerr;
                    list->err_path = xstrdup(full);
                    break;
                }
                size_t tlen = strlen(target);
                Entry e;
                memset(&e, 0, sizeof(e));
                e.type = 'L';
                e.relpath = rel;
                e.fullpath = full;
                e.size = tlen;
                hash_oneshot(g_algo, target, tlen, e.hash);
                e.hashed = true;
                free(target);
                entry_list_push(list, e);
            } else {
                /* Skip directory junctions/mount points to avoid symlink cycles */
                free(name);
            }
        } else if (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            char *rel = rel_prefix[0]
                ? arena_join_path(&list->arena, rel_prefix, name)
                : arena_strdup(&list->arena, name);
            char *full = arena_join_path(&list->arena, full_dir, name);
            free(name);
            scan_dir_recursive(list, full, rel);
            if (list->err != OS_ERR_OK) break;
        } else {
            char *rel = rel_prefix[0]
                ? arena_join_path(&list->arena, rel_prefix, name)
                : arena_strdup(&list->arena, name);
            char *full = arena_join_path(&list->arena, full_dir, name);
            free(name);
            Entry e;
            memset(&e, 0, sizeof(e));
            e.type = 'F';
            e.relpath = rel;
            e.fullpath = full;
            e.size = ((uint64_t)ffd.nFileSizeHigh << 32) | (uint64_t)ffd.nFileSizeLow;
            e.hashed = false;
            entry_list_push(list, e);
        }
    } while (FindNextFileW(hFind, &ffd));

    DWORD end_err = GetLastError();
    FindClose(hFind);
    if (list->err == OS_ERR_OK && end_err != ERROR_NO_MORE_FILES && end_err != 0) {
        list->err = end_err;
        list->err_path = xstrdup(full_dir);
    }
#elif defined(__APPLE__)
    int dfd = open(full_dir, O_RDONLY | O_DIRECTORY);
    if (dfd < 0) {
        list->err = errno;
        list->err_path = xstrdup(full_dir);
        return;
    }

    struct attrlist al;
    memset(&al, 0, sizeof(al));
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_DEVID |
                    ATTR_CMN_OBJTYPE | ATTR_CMN_FILEID;
    al.fileattr = ATTR_FILE_DATALENGTH;

    const size_t bulk_cap = 65536;
    uint8_t *bulk_buf = xmalloc(bulk_cap);
    SubdirPair *subs = NULL;
    size_t sub_cnt = 0, sub_cap = 0;
    int cached_fd = -1;
    bool used_fallback = false;
    bool first_call = true;

    for (;;) {
        int nret = getattrlistbulk(dfd, &al, bulk_buf, bulk_cap, 0);
        if (nret < 0) {
            if (first_call && (errno == ENOTSUP || errno == EINVAL)) {
                DIR *dir = fdopendir(dfd);
                if (dir) {
                    free(bulk_buf);
                    free(subs);
                    used_fallback = true;
                    scan_dir_posix_readdir(list, dir, dfd, full_dir, rel_prefix);
                    return;
                }
            }
            list->err = errno;
            list->err_path = xstrdup(full_dir);
            break;
        }
        first_call = false;
        if (nret == 0) break;

        const uint8_t *ptr = bulk_buf;
        for (int k = 0; k < nret; k++) {
            uint32_t entry_len = 0;
            memcpy(&entry_len, ptr, sizeof(entry_len));
            const uint8_t *next = ptr + entry_len;
            const uint8_t *p = ptr + sizeof(entry_len);

            attribute_set_t ret;
            memcpy(&ret, p, sizeof(ret));
            p += sizeof(ret);

            const char *name = "";
            if (ret.commonattr & ATTR_CMN_NAME) {
                attrreference_t nr;
                memcpy(&nr, p, sizeof(nr));
                name = (const char *)p + nr.attr_dataoffset;
                p += sizeof(nr);
            }
            dev_t dev = 0;
            if (ret.commonattr & ATTR_CMN_DEVID) {
                memcpy(&dev, p, sizeof(dev));
                p += sizeof(dev);
            }
            fsobj_type_t objtype = VNON;
            if (ret.commonattr & ATTR_CMN_OBJTYPE) {
                memcpy(&objtype, p, sizeof(objtype));
                p += sizeof(objtype);
            }
            uint64_t ino = 0;
            if (ret.commonattr & ATTR_CMN_FILEID) {
                memcpy(&ino, p, sizeof(ino));
                p += sizeof(ino);
            }
            if (ret.commonattr & ATTR_CMN_ERROR) {
                uint32_t aerr = 0;
                memcpy(&aerr, p, sizeof(aerr));
                p += sizeof(aerr);
                (void)aerr;
            }
            off_t dlen = 0;
            if (ret.fileattr & ATTR_FILE_DATALENGTH) {
                memcpy(&dlen, p, sizeof(dlen));
                p += sizeof(dlen);
            }
            ptr = next;

            if (name[0] == '\0' || (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0')))) {
                continue;
            }
            if (list->skip_root_checksums && rel_prefix[0] == '\0' &&
                strcmp(name, algo_manifest_name(g_algo)) == 0) {
                continue;
            }
            if (list->ignore_junk && is_os_junk_name(name)) {
                list->ignored_count++;
                continue;
            }

            if (objtype != VDIR && objtype != VREG && objtype != VLNK) {
                continue;
            }

            char *rel = rel_prefix[0]
                ? arena_join_path(&list->arena, rel_prefix, name)
                : arena_strdup(&list->arena, name);
            char *full = arena_join_path(&list->arena, full_dir, name);

            if (objtype == VDIR) {
                if (sub_cnt == sub_cap) {
                    sub_cap = sub_cap ? sub_cap * 2 : 16;
                    subs = xrealloc(subs, sub_cap * sizeof(SubdirPair));
                }
                subs[sub_cnt++] = (SubdirPair){ .full = full, .rel = rel };
            } else if (objtype == VREG) {
                if (cached_fd < 0 && list->dir_fd_count < MAX_CACHED_DIR_FDS) {
                    cached_fd = dfd;
                    list->dir_fds[list->dir_fd_count++] = dfd;
                }
                push_reg_entry(list, rel, full, (uint64_t)dlen, (uint64_t)dev, ino,
                               cached_fd, path_basename(full));
            } else {
                size_t tlen = 0;
                char *target = readlinkat_alloc(dfd, name, &tlen);
                if (!target) {
                    list->err = errno;
                    list->err_path = xstrdup(full);
                    break;
                }
                push_link_entry(list, rel, full, tlen, target, (uint64_t)dev, ino);
                free(target);
            }
        }
        if (list->err != OS_ERR_OK) break;
    }

    free(bulk_buf);
    if (!used_fallback && cached_fd < 0) {
        close(dfd);
    }

    for (size_t s = 0; s < sub_cnt && list->err == OS_ERR_OK; s++) {
        scan_dir_recursive(list, subs[s].full, subs[s].rel);
    }
    free(subs);
#else
    DIR *dir = opendir(full_dir);
    if (!dir) {
        list->err = errno;
        list->err_path = xstrdup(full_dir);
        return;
    }
    scan_dir_posix_readdir(list, dir, dirfd(dir), full_dir, rel_prefix);
#endif
}

static int cmp_entry_relpath(const void *a, const void *b) {
    const Entry *ea = (const Entry *)a;
    const Entry *eb = (const Entry *)b;
    return strcmp(ea->relpath, eb->relpath);
}

typedef struct {
    EntryList *list;
    const char *root;
} ScanThreadArg;

static void run_scan_job(ScanThreadArg *sa) {
    scan_dir_recursive(sa->list, sa->root, "");
    if (sa->list->err == OS_ERR_OK && sa->list->count > 1) {
        qsort(sa->list->items, sa->list->count, sizeof(Entry), cmp_entry_relpath);
    }
}

#if defined(_WIN32)
static unsigned __stdcall scan_thread_fn(void *arg) {
    run_scan_job((ScanThreadArg *)arg);
    return 0;
}
#else
static void *scan_thread_fn(void *arg) {
    boost_qos_self();
    run_scan_job((ScanThreadArg *)arg);
    return NULL;
}
#endif

/* ---------------------------------------------------------------------------
 * ARMv8.0-A dual-stream interleaved hardware SHA-256 (Apple Silicon M1+)
 * --------------------------------------------------------------------------- */
#if defined(__APPLE__) && defined(__aarch64__) && defined(__ARM_FEATURE_SHA2)
static inline uint32x4_t sha256_load_be32x4(const uint8_t *p) {
    return vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(p)));
}

#define SHA256_RND1(s0, s1, w, ki) do { \
    uint32x4_t t_ = vaddq_u32((w), vld1q_u32(SHA256_K + (ki))); \
    uint32x4_t s0o_ = (s0); \
    (s0) = vsha256hq_u32((s0), (s1), t_); \
    (s1) = vsha256h2q_u32((s1), s0o_, t_); \
} while (0)

#define SHA256_SCHED(w0, w1, w2, w3) \
    (w0) = vsha256su1q_u32(vsha256su0q_u32((w0), (w1)), (w2), (w3))

static void sha256_armv8_x1(const uint8_t *data, size_t nblocks, uint32_t state[8]) {
    uint32x4_t s0 = vld1q_u32(state);
    uint32x4_t s1 = vld1q_u32(state + 4);
    for (size_t b = 0; b < nblocks; b++, data += 64) {
        uint32x4_t s0s = s0, s1s = s1;
        uint32x4_t w0 = sha256_load_be32x4(data);
        uint32x4_t w1 = sha256_load_be32x4(data + 16);
        uint32x4_t w2 = sha256_load_be32x4(data + 32);
        uint32x4_t w3 = sha256_load_be32x4(data + 48);
        SHA256_RND1(s0, s1, w0, 0);  SHA256_SCHED(w0, w1, w2, w3);
        SHA256_RND1(s0, s1, w1, 4);  SHA256_SCHED(w1, w2, w3, w0);
        SHA256_RND1(s0, s1, w2, 8);  SHA256_SCHED(w2, w3, w0, w1);
        SHA256_RND1(s0, s1, w3, 12); SHA256_SCHED(w3, w0, w1, w2);
        SHA256_RND1(s0, s1, w0, 16); SHA256_SCHED(w0, w1, w2, w3);
        SHA256_RND1(s0, s1, w1, 20); SHA256_SCHED(w1, w2, w3, w0);
        SHA256_RND1(s0, s1, w2, 24); SHA256_SCHED(w2, w3, w0, w1);
        SHA256_RND1(s0, s1, w3, 28); SHA256_SCHED(w3, w0, w1, w2);
        SHA256_RND1(s0, s1, w0, 32); SHA256_SCHED(w0, w1, w2, w3);
        SHA256_RND1(s0, s1, w1, 36); SHA256_SCHED(w1, w2, w3, w0);
        SHA256_RND1(s0, s1, w2, 40); SHA256_SCHED(w2, w3, w0, w1);
        SHA256_RND1(s0, s1, w3, 44); SHA256_SCHED(w3, w0, w1, w2);
        SHA256_RND1(s0, s1, w0, 48);
        SHA256_RND1(s0, s1, w1, 52);
        SHA256_RND1(s0, s1, w2, 56);
        SHA256_RND1(s0, s1, w3, 60);
        s0 = vaddq_u32(s0, s0s);
        s1 = vaddq_u32(s1, s1s);
    }
    vst1q_u32(state, s0);
    vst1q_u32(state + 4, s1);
}

static void sha256_armv8_x2(const uint8_t *da, const uint8_t *db, size_t nblocks,
                            uint32_t sa[8], uint32_t sb[8]) {
    uint32x4_t a0 = vld1q_u32(sa), a1 = vld1q_u32(sa + 4);
    uint32x4_t b0 = vld1q_u32(sb), b1 = vld1q_u32(sb + 4);
    for (size_t i = 0; i < nblocks; i++, da += 64, db += 64) {
        uint32x4_t a0s = a0, a1s = a1, b0s = b0, b1s = b1;
        uint32x4_t wa0 = sha256_load_be32x4(da),      wb0 = sha256_load_be32x4(db);
        uint32x4_t wa1 = sha256_load_be32x4(da + 16), wb1 = sha256_load_be32x4(db + 16);
        uint32x4_t wa2 = sha256_load_be32x4(da + 32), wb2 = sha256_load_be32x4(db + 32);
        uint32x4_t wa3 = sha256_load_be32x4(da + 48), wb3 = sha256_load_be32x4(db + 48);
#define SHA256_STEP2(wa, wb, wa_1, wa_2, wa_3, wb_1, wb_2, wb_3, ki, do_msg) do { \
    uint32x4_t kv_ = vld1q_u32(SHA256_K + (ki)); \
    uint32x4_t ta_ = vaddq_u32((wa), kv_); \
    uint32x4_t tb_ = vaddq_u32((wb), kv_); \
    uint32x4_t a0o_ = a0, b0o_ = b0; \
    a0 = vsha256hq_u32(a0, a1, ta_);   b0 = vsha256hq_u32(b0, b1, tb_); \
    a1 = vsha256h2q_u32(a1, a0o_, ta_); b1 = vsha256h2q_u32(b1, b0o_, tb_); \
    if (do_msg) { \
        (wa) = vsha256su1q_u32(vsha256su0q_u32((wa), (wa_1)), (wa_2), (wa_3)); \
        (wb) = vsha256su1q_u32(vsha256su0q_u32((wb), (wb_1)), (wb_2), (wb_3)); \
    } \
} while (0)
        SHA256_STEP2(wa0, wb0, wa1, wa2, wa3, wb1, wb2, wb3, 0,  1);
        SHA256_STEP2(wa1, wb1, wa2, wa3, wa0, wb2, wb3, wb0, 4,  1);
        SHA256_STEP2(wa2, wb2, wa3, wa0, wa1, wb3, wb0, wb1, 8,  1);
        SHA256_STEP2(wa3, wb3, wa0, wa1, wa2, wb0, wb1, wb2, 12, 1);
        SHA256_STEP2(wa0, wb0, wa1, wa2, wa3, wb1, wb2, wb3, 16, 1);
        SHA256_STEP2(wa1, wb1, wa2, wa3, wa0, wb2, wb3, wb0, 20, 1);
        SHA256_STEP2(wa2, wb2, wa3, wa0, wa1, wb3, wb0, wb1, 24, 1);
        SHA256_STEP2(wa3, wb3, wa0, wa1, wa2, wb0, wb1, wb2, 28, 1);
        SHA256_STEP2(wa0, wb0, wa1, wa2, wa3, wb1, wb2, wb3, 32, 1);
        SHA256_STEP2(wa1, wb1, wa2, wa3, wa0, wb2, wb3, wb0, 36, 1);
        SHA256_STEP2(wa2, wb2, wa3, wa0, wa1, wb3, wb0, wb1, 40, 1);
        SHA256_STEP2(wa3, wb3, wa0, wa1, wa2, wb0, wb1, wb2, 44, 1);
        SHA256_STEP2(wa0, wb0, wa1, wa2, wa3, wb1, wb2, wb3, 48, 0);
        SHA256_STEP2(wa1, wb1, wa2, wa3, wa0, wb2, wb3, wb0, 52, 0);
        SHA256_STEP2(wa2, wb2, wa3, wa0, wa1, wb3, wb0, wb1, 56, 0);
        SHA256_STEP2(wa3, wb3, wa0, wa1, wa2, wb0, wb1, wb2, 60, 0);
        a0 = vaddq_u32(a0, a0s); a1 = vaddq_u32(a1, a1s);
        b0 = vaddq_u32(b0, b0s); b1 = vaddq_u32(b1, b1s);
    }
    vst1q_u32(sa, a0); vst1q_u32(sa + 4, a1);
    vst1q_u32(sb, b0); vst1q_u32(sb + 4, b1);
}

static void sha256_armv8_final(uint32_t state[8], uint64_t total_bytes,
                               const uint8_t *rem, size_t rem_len, uint8_t out_hash[HASH_BIN_LEN]) {
    uint8_t pad[128];
    memset(pad, 0, sizeof(pad));
    if (rem_len > 0) {
        memcpy(pad, rem, rem_len);
    }
    pad[rem_len] = 0x80;
    size_t final_blocks = (rem_len + 1 + 8 <= 64) ? 1 : 2;
    uint64_t bit_len = total_bytes * 8ULL;
    size_t len_off = final_blocks * 64 - 8;
    for (int i = 0; i < 8; i++) {
        pad[len_off + (size_t)i] = (uint8_t)((bit_len >> (56 - i * 8)) & 0xffu);
    }
    sha256_armv8_x1(pad, final_blocks, state);
    for (int i = 0; i < 8; i++) {
        uint32_t v = state[i];
        out_hash[i * 4 + 0] = (uint8_t)(v >> 24);
        out_hash[i * 4 + 1] = (uint8_t)(v >> 16);
        out_hash[i * 4 + 2] = (uint8_t)(v >> 8);
        out_hash[i * 4 + 3] = (uint8_t)v;
    }
}
#endif

#if defined(__APPLE__) && defined(__aarch64__) && defined(__ARM_FEATURE_SHA2)
#  define CHECKFILE_HAVE_HW_PAIR 1
#elif defined(CHECKFILE_HAVE_X86_SHANI)
#  define CHECKFILE_HAVE_HW_PAIR 1
#endif

#if defined(CHECKFILE_HAVE_HW_PAIR)

static bool has_hw_pair_support(void) {
#if defined(CHECKFILE_HAVE_X86_SHANI)
    return g_has_shani;
#else
    return true;
#endif
}

typedef struct {
#if defined(_WIN32)
    HANDLE h;
#else
    int fd;
#endif
} PairStream;

static os_err_t pair_stream_open(PairStream *ps, const Entry *e) {
#if defined(_WIN32)
    (void)e->size;
    wchar_t wstack[320];
    bool w_heap = false;
    wchar_t *wpath = win_open_path_buf(e->fullpath, wstack, sizeof(wstack) / sizeof(wstack[0]), &w_heap);
    HANDLE h = CreateFileW(
        wpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (w_heap) free(wpath);
    if (h == INVALID_HANDLE_VALUE) {
        ps->h = INVALID_HANDLE_VALUE;
        return GetLastError();
    }
    ps->h = h;
    return OS_ERR_OK;
#else
    int fd = (e->dir_fd >= 0)
        ? openat(e->dir_fd, e->basename, O_RDONLY)
        : open(e->fullpath, O_RDONLY);
    if (fd < 0) {
        ps->fd = -1;
        return errno;
    }
#ifdef F_RDAHEAD
    if (e->size >= 65536) (void)fcntl(fd, F_RDAHEAD, 1);
#endif
    ps->fd = fd;
    return OS_ERR_OK;
#endif
}

static void pair_stream_close(PairStream *ps) {
#if defined(_WIN32)
    if (ps->h != INVALID_HANDLE_VALUE) {
        CloseHandle(ps->h);
        ps->h = INVALID_HANDLE_VALUE;
    }
#else
    if (ps->fd >= 0) {
        close(ps->fd);
        ps->fd = -1;
    }
#endif
}

/* Returns 1 if bytes read (*out_n > 0), 0 on EOF, -1 on error (*out_err set) */
static int pair_stream_read(PairStream *ps, uint8_t *dst, size_t cap, size_t *out_n, os_err_t *out_err) {
#if defined(_WIN32)
    DWORD n = 0;
    if (!ReadFile(ps->h, dst, (DWORD)cap, &n, NULL)) {
        *out_err = GetLastError();
        return -1;
    }
    if (n == 0) return 0;
    *out_n = (size_t)n;
    return 1;
#else
    for (;;) {
        ssize_t n = read(ps->fd, dst, cap);
        if (n > 0) {
            *out_n = (size_t)n;
            return 1;
        }
        if (n == 0) return 0;
        if (errno != EINTR) {
            *out_err = errno;
            return -1;
        }
    }
#endif
}

static void sha256_hw_x1(const uint8_t *data, size_t nblocks, uint32_t state[8]) {
#if defined(CHECKFILE_HAVE_X86_SHANI)
    sha256_shani_x1(data, nblocks, state);
#else
    sha256_armv8_x1(data, nblocks, state);
#endif
}

static void sha256_hw_x2(const uint8_t *da, const uint8_t *db, size_t nblocks,
                         uint32_t sa[8], uint32_t sb[8]) {
#if defined(CHECKFILE_HAVE_X86_SHANI)
    sha256_shani_x2(da, db, nblocks, sa, sb);
#else
    sha256_armv8_x2(da, db, nblocks, sa, sb);
#endif
}

static void sha256_hw_final(uint32_t state[8], uint64_t total_bytes,
                            const uint8_t *rem, size_t rem_len, uint8_t out_hash[HASH_BIN_LEN]) {
#if defined(CHECKFILE_HAVE_X86_SHANI)
    sha256_shani_final(state, total_bytes, rem, rem_len, out_hash);
#else
    sha256_armv8_final(state, total_bytes, rem, rem_len, out_hash);
#endif
}

static os_err_t hash_file_pair_hw(const Entry *ea, const Entry *eb,
                                   uint8_t *bufA, uint8_t *bufB, size_t buf_sz,
                                   Progress *prog, uint8_t outA[HASH_BIN_LEN],
                                   uint8_t outB[HASH_BIN_LEN], const char **err_path_out) {
    PairStream sA, sB;
    os_err_t rc = pair_stream_open(&sA, ea);
    if (rc != OS_ERR_OK) {
        *err_path_out = ea->fullpath;
        return rc;
    }
    rc = pair_stream_open(&sB, eb);
    if (rc != OS_ERR_OK) {
        pair_stream_close(&sA);
        *err_path_out = eb->fullpath;
        return rc;
    }

    uint32_t stA[8], stB[8];
    sha256_iv_init(stA);
    sha256_iv_init(stB);

    size_t lenA = 0, lenB = 0;
    uint64_t totA = 0, totB = 0;
    bool eofA = false, eofB = false;
    bool doneA = false, doneB = false;

    for (;;) {
        if (!eofA && lenA < 65536) {
            size_t got_n = 0;
            os_err_t rerr = OS_ERR_OK;
            int r = pair_stream_read(&sA, bufA + lenA, buf_sz - lenA, &got_n, &rerr);
            if (r > 0) {
                lenA += got_n;
                totA += (uint64_t)got_n;
                if (prog) a_u64_add(&prog->bytes_done, (uint64_t)got_n);
            } else if (r == 0) {
                eofA = true;
            } else {
                pair_stream_close(&sA);
                pair_stream_close(&sB);
                *err_path_out = ea->fullpath;
                return rerr;
            }
        }
        if (!eofB && lenB < 65536) {
            size_t got_n = 0;
            os_err_t rerr = OS_ERR_OK;
            int r = pair_stream_read(&sB, bufB + lenB, buf_sz - lenB, &got_n, &rerr);
            if (r > 0) {
                lenB += got_n;
                totB += (uint64_t)got_n;
                if (prog) a_u64_add(&prog->bytes_done, (uint64_t)got_n);
            } else if (r == 0) {
                eofB = true;
            } else {
                pair_stream_close(&sA);
                pair_stream_close(&sB);
                *err_path_out = eb->fullpath;
                return rerr;
            }
        }

        size_t blkA = lenA / 64;
        size_t blkB = lenB / 64;
        size_t paired = blkA < blkB ? blkA : blkB;
        if (paired > 0) {
            sha256_hw_x2(bufA, bufB, paired, stA, stB);
            size_t cons = paired * 64;
            lenA -= cons;
            if (lenA > 0) memmove(bufA, bufA + cons, lenA);
            lenB -= cons;
            if (lenB > 0) memmove(bufB, bufB + cons, lenB);
            blkA -= paired;
            blkB -= paired;
        }

        if (eofA && !doneA && lenA < 64) {
            sha256_hw_final(stA, totA, bufA, lenA, outA);
            doneA = true;
            lenA = 0;
            pair_stream_close(&sA);
            if (prog) a_sz_fetch_add(&prog->files_done, 1);
        }
        if (eofB && !doneB && lenB < 64) {
            sha256_hw_final(stB, totB, bufB, lenB, outB);
            doneB = true;
            lenB = 0;
            pair_stream_close(&sB);
            if (prog) a_sz_fetch_add(&prog->files_done, 1);
        }

        if (doneA && doneB) break;

        if (doneA && blkB > 0) {
            sha256_hw_x1(bufB, blkB, stB);
            size_t cons = blkB * 64;
            lenB -= cons;
            if (lenB > 0) memmove(bufB, bufB + cons, lenB);
        } else if (doneB && blkA > 0) {
            sha256_hw_x1(bufA, blkA, stA);
            size_t cons = blkA * 64;
            lenA -= cons;
            if (lenA > 0) memmove(bufA, bufA + cons, lenA);
        }
    }

    return OS_ERR_OK;
}
#endif /* CHECKFILE_HAVE_HW_PAIR */

/* ---------------------------------------------------------------------------
 * Lock-free double-ended multithreaded file hashing pool
 * Even workers pop largest-first (head) to avoid tail stragglers;
 * Odd workers pop smallest-first (tail) so file counts advance smoothly.
 * --------------------------------------------------------------------------- */
typedef struct {
    Entry *entry;
    Entry *copy_to; /* Optional: if same dev/ino hardlink, copy hash here */
} HashTask;

typedef struct {
    HashTask *tasks;
    size_t count;
    size_t buf_size;
    Progress *prog;
    atomic_u64_t bounds; /* ((uint64_t)head << 32) | (uint64_t)tail */
    bool use_lockfree;
    os_mutex_t queue_mu;
    size_t head;
    size_t tail;
    atomic_i32_t err_code;
    os_mutex_t err_mu;
    char *err_path;
} HashPool;

typedef struct {
    HashPool *pool;
    bool from_tail;
} WorkerArg;

static int cmp_task_size_desc(const void *a, const void *b) {
    const HashTask *ta = (const HashTask *)a;
    const HashTask *tb = (const HashTask *)b;
    if (ta->entry->size < tb->entry->size) return 1;
    if (ta->entry->size > tb->entry->size) return -1;
    return 0;
}

static int pool_pop_tasks(HashPool *pool, bool from_tail, bool allow_pair,
                          size_t *idx1, size_t *idx2) {
    if (pool->use_lockfree) {
        uint64_t cur = a_u64_load(&pool->bounds);
        for (;;) {
            uint32_t h = (uint32_t)(cur >> 32);
            uint32_t t = (uint32_t)(cur & 0xffffffffU);
            if (h >= t) return 0;
            uint32_t avail = t - h;
            if (allow_pair && avail >= 2) {
                uint32_t a = from_tail ? (t - 1) : h;
                uint32_t b = from_tail ? (t - 2) : (h + 1);
                if (pool->tasks[a].entry->size >= 65536 &&
                    pool->tasks[b].entry->size >= 65536) {
                    uint64_t next = from_tail
                        ? (((uint64_t)h << 32) | (uint64_t)(t - 2))
                        : (((uint64_t)(h + 2) << 32) | (uint64_t)t);
                    if (a_u64_cas(&pool->bounds, &cur, next)) {
                        *idx1 = (size_t)a;
                        *idx2 = (size_t)b;
                        return 2;
                    }
                    continue;
                }
            }
            uint32_t idx = from_tail ? (t - 1) : h;
            uint64_t next = from_tail
                ? (((uint64_t)h << 32) | (uint64_t)(t - 1))
                : (((uint64_t)(h + 1) << 32) | (uint64_t)t);
            if (a_u64_cas(&pool->bounds, &cur, next)) {
                *idx1 = (size_t)idx;
                return 1;
            }
        }
    }

    (void)allow_pair;
    os_mutex_lock(&pool->queue_mu);
    if (pool->head >= pool->tail) {
        os_mutex_unlock(&pool->queue_mu);
        return 0;
    }
    *idx1 = from_tail ? (--pool->tail) : (pool->head++);
    os_mutex_unlock(&pool->queue_mu);
    return 1;
}

static void record_pool_error(HashPool *pool, os_err_t rc, const char *err_p) {
    int expected = 0;
    if (a_i32_cas(&pool->err_code, &expected, (int)rc)) {
        os_mutex_lock(&pool->err_mu);
        pool->err_path = xstrdup(err_p);
        os_mutex_unlock(&pool->err_mu);
    }
}

static void finish_task_entry(HashTask *task) {
    task->entry->hashed = true;
    if (task->copy_to) {
        memcpy(task->copy_to->hash, task->entry->hash, algo_bin_len(g_algo));
        task->copy_to->hashed = true;
    }
}

static void run_worker_loop(WorkerArg *wa) {
    HashPool *pool = wa->pool;
    size_t bsz = pool->buf_size;
    uint8_t *buf = xmalloc(bsz);
#ifdef CHECKFILE_HAVE_HW_PAIR
    bool allow_pair = (g_algo == ALGO_SHA256) && (bsz >= 65536) && has_hw_pair_support();
    uint8_t *buf2 = allow_pair ? xmalloc(bsz) : NULL;
#else
    bool allow_pair = false;
#endif
    HashCtx ctx;
    hash_ctx_create(&ctx, g_algo);

    for (;;) {
        if (a_i32_load(&pool->err_code) != 0) {
            break;
        }
        size_t idx1 = 0, idx2 = 0;
        int got = pool_pop_tasks(pool, wa->from_tail, allow_pair, &idx1, &idx2);
        if (got == 0) break;

#ifdef CHECKFILE_HAVE_HW_PAIR
        if (got == 2) {
            Entry *ea = pool->tasks[idx1].entry;
            Entry *eb = pool->tasks[idx2].entry;
            const char *err_p = ea->fullpath;
            os_err_t rc = hash_file_pair_hw(
                ea, eb, buf, buf2, bsz, pool->prog, ea->hash, eb->hash, &err_p);
            if (rc != OS_ERR_OK) {
                record_pool_error(pool, rc, err_p);
                break;
            }
            finish_task_entry(&pool->tasks[idx1]);
            finish_task_entry(&pool->tasks[idx2]);
            continue;
        }
#endif

        Entry *e = pool->tasks[idx1].entry;
#if !defined(_WIN32)
        int dfd = e->dir_fd;
        const char *open_name = (dfd >= 0 && e->basename) ? e->basename : e->fullpath;
#else
        int dfd = -1;
        const char *open_name = e->fullpath;
#endif
        os_err_t rc = hash_file_at_with_ctx(dfd, open_name, e->size, buf, bsz, &ctx, pool->prog, e->hash);
        if (rc != OS_ERR_OK) {
            record_pool_error(pool, rc, e->fullpath);
            break;
        }
        finish_task_entry(&pool->tasks[idx1]);
    }

    hash_ctx_destroy(&ctx);
#ifdef CHECKFILE_HAVE_HW_PAIR
    free(buf2);
#endif
    free(buf);
}

#if defined(_WIN32)
static unsigned __stdcall worker_thread_fn(void *arg) {
    run_worker_loop((WorkerArg *)arg);
    return 0;
}
#else
static void *worker_thread_fn(void *arg) {
    boost_qos_self();
    run_worker_loop((WorkerArg *)arg);
    return NULL;
}
#endif

static os_err_t run_hash_pool(HashTask *tasks, size_t count, int num_jobs,
                              Progress *prog, char **out_err_path) {
    if (count == 0) return OS_ERR_OK;

    if (g_algo == ALGO_BLAKE3 && count == 1 && num_jobs > 1 &&
        tasks[0].entry->size >= (1024ULL * 1024ULL)) {
        Entry *e = tasks[0].entry;
#if !defined(_WIN32)
        int dfd = e->dir_fd;
        const char *open_name = (dfd >= 0 && e->basename) ? e->basename : e->fullpath;
#else
        int dfd = -1;
        const char *open_name = e->fullpath;
#endif
        os_err_t b3rc = hash_file_blake3_parallel(dfd, open_name, e->fullpath, num_jobs, prog, e->hash);
        if (b3rc != OS_ERR_OK) {
            *out_err_path = xstrdup(e->fullpath);
            return b3rc;
        }
        finish_task_entry(&tasks[0]);
        return OS_ERR_OK;
    }

    if (count > 1) {
        qsort(tasks, count, sizeof(HashTask), cmp_task_size_desc);
    }

    int nthreads = num_jobs;
    if ((size_t)nthreads > count) nthreads = (int)count;
    if (nthreads < 1) nthreads = 1;
    if (nthreads > MAX_THREADS) nthreads = MAX_THREADS;

    HashPool pool;
    pool.tasks = tasks;
    pool.count = count;
    pool.buf_size = adaptive_buf_size(tasks[0].entry->size);
    pool.prog = prog;
    pool.use_lockfree = (count <= (size_t)UINT32_MAX);
    a_u64_init(&pool.bounds, pool.use_lockfree ? (uint64_t)count : 0ULL);
    os_mutex_init(&pool.queue_mu);
    pool.head = 0;
    pool.tail = count;
    a_i32_init(&pool.err_code, 0);
    os_mutex_init(&pool.err_mu);
    pool.err_path = NULL;

    if (nthreads == 1) {
        WorkerArg single_arg = { .pool = &pool, .from_tail = true };
        run_worker_loop(&single_arg);
    } else {
        os_thread_t threads[MAX_THREADS];
        WorkerArg args[MAX_THREADS];
        int started = 0;
        for (int i = 0; i < nthreads; i++) {
            args[i].pool = &pool;
            args[i].from_tail = (i % 2 == 1);
#if defined(_WIN32)
            uintptr_t h = _beginthreadex(NULL, 0, worker_thread_fn, &args[i], 0, NULL);
            if (h != 0) threads[started++] = (HANDLE)h;
#else
            if (pthread_create(&threads[started], NULL, worker_thread_fn, &args[i]) == 0) started++;
#endif
        }
        if (started == 0) {
            WorkerArg single_arg = { .pool = &pool, .from_tail = true };
            run_worker_loop(&single_arg);
        } else {
            for (int i = 0; i < started; i++) {
#if defined(_WIN32)
                WaitForSingleObject(threads[i], INFINITE);
                CloseHandle(threads[i]);
#else
                pthread_join(threads[i], NULL);
#endif
            }
        }
    }

    os_mutex_destroy(&pool.queue_mu);
    os_mutex_destroy(&pool.err_mu);
    int rc = a_i32_load(&pool.err_code);
    if (rc != 0) {
        *out_err_path = pool.err_path;
    }
    return (os_err_t)rc;
}

/* Compute manifest digest format: "<type>\t<hex>\t<relpath>\n" */
static void compute_manifest_hash(const EntryList *list, uint8_t out_hash[HASH_BIN_LEN]) {
    HashCtx ctx;
    hash_ctx_create(&ctx, g_algo);
    size_t hlen = algo_hex_len(g_algo);
    char prefix[HASH_HEX_LEN + 4];
    for (size_t i = 0; i < list->count; i++) {
        const Entry *e = &list->items[i];
        prefix[0] = e->type;
        prefix[1] = '\t';
        bytes_to_hex_algo(g_algo, e->hash, prefix + 2);
        prefix[2 + hlen] = '\t';
        hash_ctx_update(&ctx, prefix, 3 + hlen);
        hash_ctx_update(&ctx, e->relpath, strlen(e->relpath));
        hash_ctx_update(&ctx, "\n", 1);
    }
    hash_ctx_final(&ctx, out_hash);
    hash_ctx_destroy(&ctx);
}

static const char *item_word(size_t n) {
    return n == 1 ? "item" : "items";
}

static const char *file_word(size_t n) {
    return n == 1 ? "file" : "files";
}

/* ---------------------------------------------------------------------------
 * Folder comparison mode
 * --------------------------------------------------------------------------- */
typedef enum {
    DIFF_HASH = 0,
    DIFF_SIZE,
    DIFF_TYPE,
    DIFF_SYMLINK
} DiffKind;

typedef struct {
    DiffKind kind;
    const Entry *src;
    const Entry *dst;
} MismatchItem;

static int cmp_mismatch_relpath(const void *a, const void *b) {
    const MismatchItem *ma = (const MismatchItem *)a;
    const MismatchItem *mb = (const MismatchItem *)b;
    return strcmp(ma->src->relpath, mb->src->relpath);
}

static int run_folder_mode(const char *source_path, const char *target_path,
                           bool ignore_junk, bool full_hash, bool quiet, int num_jobs) {
    PathStat src_st, dst_st;
    char errbuf[256];
    if (!query_path_stat(source_path, &src_st)) {
        fprintf(stderr, "%sError:%s Cannot access source folder: %s (%s)\n",
                C_RED, C_RESET, source_path, os_strerror_buf(src_st.err, errbuf, sizeof(errbuf)));
        return 2;
    }

    bool hash_mode = false;
    if (!query_path_stat(target_path, &dst_st)) {
        if (is_not_found_err(dst_st.err)) {
            if (!g_algo_explicit && is_valid_hex_len(target_path, 32)) {
                g_algo = ALGO_XXH3;
                hash_mode = true;
            } else if (is_valid_hex_len(target_path, algo_hex_len(g_algo))) {
                hash_mode = true;
            }
        }
        if (!hash_mode) {
            fprintf(stderr, "%sError:%s Copy folder not found: %s\n", C_RED, C_RESET, target_path);
            return 2;
        }
    } else if (!dst_st.is_dir) {
        fprintf(stderr, "%sError:%s Source is a folder, so copy must also be a folder (or a %s hash): %s\n",
                C_RED, C_RESET, algo_name(g_algo), target_path);
        return 2;
    }

    if (!hash_mode && same_identity(&src_st, &dst_st)) {
        printf("%sWarning:%s Both arguments point to the exact same folder.\n", C_YELLOW, C_RESET);
    }

    EntryList src_list, dst_list;
    entry_list_init(&src_list, ignore_junk);
    entry_list_init(&dst_list, ignore_junk);

    if (hash_mode) {
        ScanThreadArg sa = { .list = &src_list, .root = source_path };
        run_scan_job(&sa);
    } else {
        ScanThreadArg sa = { .list = &src_list, .root = source_path };
        ScanThreadArg sb = { .list = &dst_list, .root = target_path };
#if defined(_WIN32)
        uintptr_t h = _beginthreadex(NULL, 0, scan_thread_fn, &sb, 0, NULL);
        run_scan_job(&sa);
        if (h != 0) {
            WaitForSingleObject((HANDLE)h, INFINITE);
            CloseHandle((HANDLE)h);
        } else {
            run_scan_job(&sb);
        }
#else
        pthread_t t;
        if (pthread_create(&t, NULL, scan_thread_fn, &sb) == 0) {
            run_scan_job(&sa);
            pthread_join(t, NULL);
        } else {
            run_scan_job(&sa);
            run_scan_job(&sb);
        }
#endif
    }

    if (src_list.err != OS_ERR_OK) {
        fprintf(stderr, "%sError:%s Cannot read %s: %s\n",
                C_RED, C_RESET, src_list.err_path ? src_list.err_path : source_path,
                os_strerror_buf(src_list.err, errbuf, sizeof(errbuf)));
        entry_list_free(&src_list);
        entry_list_free(&dst_list);
        return 2;
    }
    if (!hash_mode && dst_list.err != OS_ERR_OK) {
        fprintf(stderr, "%sError:%s Cannot read %s: %s\n",
                C_RED, C_RESET, dst_list.err_path ? dst_list.err_path : target_path,
                os_strerror_buf(dst_list.err, errbuf, sizeof(errbuf)));
        entry_list_free(&src_list);
        entry_list_free(&dst_list);
        return 2;
    }

    /* Folder vs expected hash */
    if (hash_mode) {
        HashTask *tasks = xmalloc(src_list.count * sizeof(HashTask));
        size_t tcount = 0;
        uint64_t total_bytes = 0;
        for (size_t i = 0; i < src_list.count; i++) {
            if (src_list.items[i].type == 'F') {
                tasks[tcount++] = (HashTask){ .entry = &src_list.items[i], .copy_to = NULL };
                total_bytes += src_list.items[i].size;
            }
        }
        Progress prog;
        progress_start(&prog, total_bytes, tcount, true, quiet);
        char *err_path = NULL;
        os_err_t rc = run_hash_pool(tasks, tcount, num_jobs, &prog, &err_path);
        progress_stop(&prog);
        free(tasks);

        if (rc != OS_ERR_OK) {
            fprintf(stderr, "%sError:%s Failed to read %s: %s\n",
                    C_RED, C_RESET, err_path, os_strerror_buf(rc, errbuf, sizeof(errbuf)));
            free(err_path);
            entry_list_free(&src_list);
            return 2;
        }

        uint8_t src_bin[HASH_BIN_LEN];
        char src_hex[HASH_HEX_LEN + 1], exp_hex[HASH_HEX_LEN + 1], stats[96];
        compute_manifest_hash(&src_list, src_bin);
        bytes_to_hex_algo(g_algo, src_bin, src_hex);
        lowercase_hex_len(target_path, algo_hex_len(g_algo), exp_hex);
        format_stats(a_u64_load(&prog.bytes_done), prog.elapsed, stats, sizeof(stats));

        printf("%sSource:%s   %s  %s(%s, %zu %s)%s\n",
               C_BOLD, C_RESET, src_hex, C_DIM, source_path, src_list.count, item_word(src_list.count), C_RESET);
        printf("%sExpected:%s %s\n", C_BOLD, C_RESET, exp_hex);

        int exit_code;
        if (strcmp(src_hex, exp_hex) == 0) {
            printf("%s%s✓ MATCH%s — Folder %s checksum matches. %s(%s)%s\n",
                   C_GREEN, C_BOLD, C_RESET, algo_name(g_algo), C_DIM, stats, C_RESET);
            exit_code = 0;
        } else {
            printf("%s%s✗ MISMATCH%s — Folder %s checksum differs! %s(%s)%s\n",
                   C_RED, C_BOLD, C_RESET, algo_name(g_algo), C_DIM, stats, C_RESET);
            exit_code = 1;
        }
        if (src_list.ignored_count > 0) {
            printf("%sNote: ignored %zu OS metadata %s (use -a to include).%s\n",
                   C_DIM, src_list.ignored_count, item_word(src_list.ignored_count), C_RESET);
        }
        entry_list_free(&src_list);
        return exit_code;
    }

    /* Folder vs Folder: O(N) merge walk */
    size_t max_tasks = src_list.count + dst_list.count;
    HashTask *tasks = xmalloc(max_tasks * sizeof(HashTask));
    size_t task_count = 0;
    uint64_t total_bytes = 0;

    typedef struct { Entry *s; Entry *d; } SameSizePair;
    size_t min_cnt = src_list.count < dst_list.count ? src_list.count : dst_list.count;
    SameSizePair *pairs = xmalloc(min_cnt * sizeof(SameSizePair));
    size_t pair_count = 0;

    const Entry **missing = xmalloc(src_list.count * sizeof(Entry *));
    size_t miss_count = 0;

    const Entry **extra = xmalloc(dst_list.count * sizeof(Entry *));
    size_t extra_count = 0;

    MismatchItem *mismatches = xmalloc((src_list.count + dst_list.count) * sizeof(MismatchItem));
    size_t mism_count = 0;

    bool skipped_any_hash = false;

    size_t i = 0, j = 0;
    while (i < src_list.count || j < dst_list.count) {
        int cmp;
        if (i < src_list.count && j < dst_list.count) {
            cmp = strcmp(src_list.items[i].relpath, dst_list.items[j].relpath);
        } else if (i < src_list.count) {
            cmp = -1;
        } else {
            cmp = 1;
        }

        if (cmp < 0) {
            missing[miss_count++] = &src_list.items[i];
            if (src_list.items[i].type == 'F') {
                if (full_hash) {
                    tasks[task_count++] = (HashTask){ .entry = &src_list.items[i], .copy_to = NULL };
                    total_bytes += src_list.items[i].size;
                } else {
                    skipped_any_hash = true;
                }
            }
            i++;
        } else if (cmp > 0) {
            extra[extra_count++] = &dst_list.items[j];
            if (dst_list.items[j].type == 'F') {
                if (full_hash) {
                    tasks[task_count++] = (HashTask){ .entry = &dst_list.items[j], .copy_to = NULL };
                    total_bytes += dst_list.items[j].size;
                } else {
                    skipped_any_hash = true;
                }
            }
            j++;
        } else {
            Entry *se = &src_list.items[i];
            Entry *de = &dst_list.items[j];
            if (se->type != de->type) {
                mismatches[mism_count++] = (MismatchItem){ .kind = DIFF_TYPE, .src = se, .dst = de };
                if (full_hash) {
                    if (se->type == 'F') {
                        tasks[task_count++] = (HashTask){ .entry = se, .copy_to = NULL };
                        total_bytes += se->size;
                    }
                    if (de->type == 'F') {
                        tasks[task_count++] = (HashTask){ .entry = de, .copy_to = NULL };
                        total_bytes += de->size;
                    }
                } else if (se->type == 'F' || de->type == 'F') {
                    skipped_any_hash = true;
                }
            } else if (se->type == 'L') {
                if (memcmp(se->hash, de->hash, algo_bin_len(g_algo)) != 0) {
                    mismatches[mism_count++] = (MismatchItem){ .kind = DIFF_SYMLINK, .src = se, .dst = de };
                }
            } else {
                if (se->size != de->size) {
                    mismatches[mism_count++] = (MismatchItem){ .kind = DIFF_SIZE, .src = se, .dst = de };
                    if (full_hash) {
                        tasks[task_count++] = (HashTask){ .entry = se, .copy_to = NULL };
                        tasks[task_count++] = (HashTask){ .entry = de, .copy_to = NULL };
                        total_bytes += se->size + de->size;
                    } else {
                        skipped_any_hash = true;
                    }
                } else {
                    pairs[pair_count++] = (SameSizePair){ .s = se, .d = de };
                    if (se->ino != 0 && se->dev == de->dev && se->ino == de->ino) {
                        tasks[task_count++] = (HashTask){ .entry = se, .copy_to = de };
                        total_bytes += se->size;
                    } else {
                        tasks[task_count++] = (HashTask){ .entry = se, .copy_to = NULL };
                        tasks[task_count++] = (HashTask){ .entry = de, .copy_to = NULL };
                        total_bytes += se->size + de->size;
                    }
                }
            }
            i++;
            j++;
        }
    }

    Progress prog;
    progress_start(&prog, total_bytes, task_count, true, quiet);
    char *err_path = NULL;
    os_err_t rc = run_hash_pool(tasks, task_count, num_jobs, &prog, &err_path);
    progress_stop(&prog);
    free(tasks);

    if (rc != OS_ERR_OK) {
        fprintf(stderr, "%sError:%s Failed to read %s: %s\n",
                C_RED, C_RESET, err_path, os_strerror_buf(rc, errbuf, sizeof(errbuf)));
        free(err_path);
        free(pairs);
        free(missing);
        free(extra);
        free(mismatches);
        entry_list_free(&src_list);
        entry_list_free(&dst_list);
        return 2;
    }

    for (size_t p = 0; p < pair_count; p++) {
        if (memcmp(pairs[p].s->hash, pairs[p].d->hash, algo_bin_len(g_algo)) != 0) {
            mismatches[mism_count++] = (MismatchItem){ .kind = DIFF_HASH, .src = pairs[p].s, .dst = pairs[p].d };
        }
    }
    if (mism_count > 1) {
        qsort(mismatches, mism_count, sizeof(MismatchItem), cmp_mismatch_relpath);
    }

    if (!skipped_any_hash) {
        uint8_t src_bin[HASH_BIN_LEN], dst_bin[HASH_BIN_LEN];
        char src_hex[HASH_HEX_LEN + 1], dst_hex[HASH_HEX_LEN + 1];
        compute_manifest_hash(&src_list, src_bin);
        compute_manifest_hash(&dst_list, dst_bin);
        bytes_to_hex_algo(g_algo, src_bin, src_hex);
        bytes_to_hex_algo(g_algo, dst_bin, dst_hex);
        printf("%sSource:%s %s  %s(%s, %zu %s)%s\n",
               C_BOLD, C_RESET, src_hex, C_DIM, source_path, src_list.count, item_word(src_list.count), C_RESET);
        printf("%sCopy:%s   %s  %s(%s, %zu %s)%s\n",
               C_BOLD, C_RESET, dst_hex, C_DIM, target_path, dst_list.count, item_word(dst_list.count), C_RESET);
    } else {
        printf("%sSource:%s %s  %s(%zu %s)%s\n",
               C_BOLD, C_RESET, source_path, C_DIM, src_list.count, item_word(src_list.count), C_RESET);
        printf("%sCopy:%s   %s  %s(%zu %s)%s\n",
               C_BOLD, C_RESET, target_path, C_DIM, dst_list.count, item_word(dst_list.count), C_RESET);
    }

    char stats[96];
    uint64_t hashed_bytes = a_u64_load(&prog.bytes_done);
    format_stats(hashed_bytes, prog.elapsed, stats, sizeof(stats));

    int exit_code = 0;
    if (mism_count == 0 && miss_count == 0 && extra_count == 0) {
        if (src_list.count == 0) {
            printf("%s%s✓ MATCH%s — Both folders are empty (0 items).\n", C_GREEN, C_BOLD, C_RESET);
        } else {
            printf("%s%s✓ MATCH%s — All %zu %s match. %s(%s)%s\n",
                   C_GREEN, C_BOLD, C_RESET, src_list.count, item_word(src_list.count),
                   C_DIM, stats, C_RESET);
        }
        exit_code = 0;
    } else {
        if (mism_count > 0) {
            printf("\n%s%sMismatched (%zu):%s\n", C_BOLD, C_RED, mism_count, C_RESET);
            for (size_t k = 0; k < mism_count; k++) {
                const MismatchItem *m = &mismatches[k];
                if (m->kind == DIFF_TYPE) {
                    printf("  %s✗%s %s  %s(%s vs %s)%s\n",
                           C_RED, C_RESET, m->src->relpath, C_DIM,
                           m->src->type == 'L' ? "symlink" : "file",
                           m->dst->type == 'L' ? "symlink" : "file", C_RESET);
                } else if (m->kind == DIFF_SYMLINK) {
                    printf("  %s✗%s %s  %s(symlink target differs)%s\n",
                           C_RED, C_RESET, m->src->relpath, C_DIM, C_RESET);
                } else if (m->kind == DIFF_SIZE && !m->src->hashed) {
                    char s1[32], s2[32];
                    format_size(m->src->size, s1, sizeof(s1));
                    format_size(m->dst->size, s2, sizeof(s2));
                    printf("  %s✗%s %s  %s(size differs: %s vs %s)%s\n",
                           C_RED, C_RESET, m->src->relpath, C_DIM, s1, s2, C_RESET);
                } else {
                    char h1[HASH_HEX_LEN + 1], h2[HASH_HEX_LEN + 1];
                    bytes_to_hex_algo(g_algo, m->src->hash, h1);
                    bytes_to_hex_algo(g_algo, m->dst->hash, h2);
                    printf("  %s✗%s %s\n", C_RED, C_RESET, m->src->relpath);
                    printf("    %ssource:%s %s\n", C_DIM, C_RESET, h1);
                    printf("    %scopy:%s   %s\n", C_DIM, C_RESET, h2);
                }
            }
        }
        if (miss_count > 0) {
            printf("\n%s%sMissing in copy (%zu):%s\n", C_BOLD, C_YELLOW, miss_count, C_RESET);
            for (size_t k = 0; k < miss_count; k++) {
                printf("  %s-%s %s\n", C_YELLOW, C_RESET, missing[k]->relpath);
            }
        }
        if (extra_count > 0) {
            printf("\n%s%sExtra in copy (%zu):%s\n", C_BOLD, C_YELLOW, extra_count, C_RESET);
            for (size_t k = 0; k < extra_count; k++) {
                printf("  %s+%s %s\n", C_YELLOW, C_RESET, extra[k]->relpath);
            }
        }

        char summary[128] = "";
        size_t pos = 0;
        if (mism_count > 0) pos += (size_t)snprintf(summary + pos, sizeof(summary) - pos, "%zu mismatched", mism_count);
        if (miss_count > 0) pos += (size_t)snprintf(summary + pos, sizeof(summary) - pos, "%s%zu missing", pos ? ", " : "", miss_count);
        if (extra_count > 0) (void)snprintf(summary + pos, sizeof(summary) - pos, "%s%zu extra", pos ? ", " : "", extra_count);

        if (task_count > 0) {
            printf("\n%s%s✗ MISMATCH%s — Folders differ (%s). %s(%s)%s\n",
                   C_RED, C_BOLD, C_RESET, summary, C_DIM, stats, C_RESET);
        } else {
            printf("\n%s%s✗ MISMATCH%s — Folders differ (%s).\n", C_RED, C_BOLD, C_RESET, summary);
        }
        exit_code = 1;
    }

    size_t total_ignored = src_list.ignored_count + dst_list.ignored_count;
    if (total_ignored > 0) {
        printf("%sNote: ignored %zu OS metadata %s (use -a to include).%s\n",
               C_DIM, total_ignored, item_word(total_ignored), C_RESET);
    }

    free(pairs);
    free(missing);
    free(extra);
    free(mismatches);
    entry_list_free(&src_list);
    entry_list_free(&dst_list);
    return exit_code;
}

/* ---------------------------------------------------------------------------
 * Single-file comparison mode
 * --------------------------------------------------------------------------- */
static int run_file_mode(const char *source_path, const char *target_path,
                         bool full_hash, bool quiet, int num_jobs) {
    PathStat src_st;
    char errbuf[256];
    if (!query_path_stat(source_path, &src_st)) {
        fprintf(stderr, "%sError:%s Source not found: %s\n", C_RED, C_RESET, source_path);
        return 2;
    }
    if (!src_st.is_reg) {
        fprintf(stderr, "%sError:%s Source is not a regular file or folder: %s\n", C_RED, C_RESET, source_path);
        return 2;
    }

    bool hash_mode = false;
    char *copy_path_alloc = NULL;
    const char *copy_path = target_path;
    PathStat dst_st;

    if (query_path_stat(target_path, &dst_st)) {
        if (dst_st.is_dir) {
            copy_path_alloc = join_path(target_path, path_basename(source_path));
            copy_path = copy_path_alloc;
            if (!query_path_stat(copy_path, &dst_st)) {
                fprintf(stderr, "%sError:%s Copy not found: %s\n", C_RED, C_RESET, copy_path);
                free(copy_path_alloc);
                return 2;
            }
        }
        if (!dst_st.is_reg) {
            fprintf(stderr, "%sError:%s Copy is not a regular file: %s\n", C_RED, C_RESET, copy_path);
            free(copy_path_alloc);
            return 2;
        }
    } else if (is_not_found_err(dst_st.err)) {
        if (!g_algo_explicit && is_valid_hex_len(target_path, 32)) {
            g_algo = ALGO_XXH3;
            hash_mode = true;
        } else if (is_valid_hex_len(target_path, algo_hex_len(g_algo))) {
            hash_mode = true;
        } else {
            fprintf(stderr, "%sError:%s Copy not found: %s\n", C_RED, C_RESET, target_path);
            return 2;
        }
    } else {
        fprintf(stderr, "%sError:%s Copy not found: %s\n", C_RED, C_RESET, target_path);
        return 2;
    }

    if (hash_mode) {
        Progress prog;
        progress_start(&prog, src_st.size, 1, false, quiet);
        uint8_t src_bin[HASH_BIN_LEN];
        os_err_t err;
        if (g_algo == ALGO_BLAKE3 && num_jobs > 1 && src_st.size >= (1024ULL * 1024ULL)) {
            err = hash_file_blake3_parallel(-1, source_path, source_path, num_jobs, &prog, src_bin);
        } else {
            size_t bsz = adaptive_buf_size(src_st.size);
            uint8_t *buf = xmalloc(bsz);
            HashCtx ctx;
            hash_ctx_create(&ctx, g_algo);
            err = hash_file_at_with_ctx(-1, source_path, src_st.size, buf, bsz, &ctx, &prog, src_bin);
            hash_ctx_destroy(&ctx);
            free(buf);
        }
        progress_stop(&prog);

        if (err != OS_ERR_OK) {
            fprintf(stderr, "%sError:%s Cannot read source file: %s (%s)\n",
                    C_RED, C_RESET, source_path, os_strerror_buf(err, errbuf, sizeof(errbuf)));
            return 2;
        }
        char src_hex[HASH_HEX_LEN + 1], exp_hex[HASH_HEX_LEN + 1], stats[96];
        bytes_to_hex_algo(g_algo, src_bin, src_hex);
        lowercase_hex_len(target_path, algo_hex_len(g_algo), exp_hex);
        format_stats(a_u64_load(&prog.bytes_done), prog.elapsed, stats, sizeof(stats));

        printf("%sSource:%s   %s  %s(%s)%s\n", C_BOLD, C_RESET, src_hex, C_DIM, source_path, C_RESET);
        printf("%sExpected:%s %s\n", C_BOLD, C_RESET, exp_hex);
        if (strcmp(src_hex, exp_hex) == 0) {
            printf("%s%s✓ MATCH%s — %s checksums are identical. %s(%s)%s\n",
                   C_GREEN, C_BOLD, C_RESET, algo_name(g_algo), C_DIM, stats, C_RESET);
            return 0;
        }
        printf("%s%s✗ MISMATCH%s — %s checksums differ! %s(%s)%s\n",
               C_RED, C_BOLD, C_RESET, algo_name(g_algo), C_DIM, stats, C_RESET);
        return 1;
    }

    bool same_file = same_identity(&src_st, &dst_st);
    if (same_file) {
        printf("%sWarning:%s Both arguments point to the exact same file.\n", C_YELLOW, C_RESET);
    }

    if (!full_hash && src_st.size != dst_st.size) {
        char s1[32], s2[32];
        format_size(src_st.size, s1, sizeof(s1));
        format_size(dst_st.size, s2, sizeof(s2));
        printf("%sSource:%s %s  %s(%s)%s\n", C_BOLD, C_RESET, s1, C_DIM, source_path, C_RESET);
        printf("%sCopy:%s   %s  %s(%s)%s\n", C_BOLD, C_RESET, s2, C_DIM, copy_path, C_RESET);
        printf("%s%s✗ MISMATCH%s — File sizes differ (%llu vs %llu bytes); skipped hashing (use -f to force).\n",
               C_RED, C_BOLD, C_RESET, (unsigned long long)src_st.size, (unsigned long long)dst_st.size);
        free(copy_path_alloc);
        return 1;
    }

    uint64_t total_bytes = same_file ? src_st.size : (src_st.size + dst_st.size);

    Progress prog;
    progress_start(&prog, total_bytes, same_file ? 1 : 2, false, quiet);

    int j2_jobs = (num_jobs > 1) ? (num_jobs / 2) : 1;
    if (j2_jobs < 1) j2_jobs = 1;
    int j1_jobs = same_file ? num_jobs : ((num_jobs - j2_jobs >= 1) ? (num_jobs - j2_jobs) : 1);

    SingleHashJob j1 = { .path = source_path, .size = src_st.size, .algo = g_algo, .jobs = j1_jobs, .prog = &prog, .err = OS_ERR_OK };
    SingleHashJob j2 = { .path = copy_path,   .size = dst_st.size, .algo = g_algo, .jobs = j2_jobs, .prog = &prog, .err = OS_ERR_OK };

    if (same_file) {
        run_single_hash_job(&j1);
        j2.err = j1.err;
        memcpy(j2.hash, j1.hash, algo_bin_len(g_algo));
    } else {
#if defined(_WIN32)
        uintptr_t h = _beginthreadex(NULL, 0, single_hash_thread, &j2, 0, NULL);
        run_single_hash_job(&j1);
        if (h != 0) {
            WaitForSingleObject((HANDLE)h, INFINITE);
            CloseHandle((HANDLE)h);
        } else {
            run_single_hash_job(&j2);
        }
#else
        pthread_t t;
        if (pthread_create(&t, NULL, single_hash_thread, &j2) == 0) {
            run_single_hash_job(&j1);
            pthread_join(t, NULL);
        } else {
            run_single_hash_job(&j1);
            run_single_hash_job(&j2);
        }
#endif
    }

    progress_stop(&prog);

    if (j1.err != OS_ERR_OK) {
        fprintf(stderr, "%sError:%s Cannot read source file: %s (%s)\n",
                C_RED, C_RESET, source_path, os_strerror_buf(j1.err, errbuf, sizeof(errbuf)));
        free(copy_path_alloc);
        return 2;
    }
    if (j2.err != OS_ERR_OK) {
        fprintf(stderr, "%sError:%s Cannot read copy file: %s (%s)\n",
                C_RED, C_RESET, copy_path, os_strerror_buf(j2.err, errbuf, sizeof(errbuf)));
        free(copy_path_alloc);
        return 2;
    }

    char h1[HASH_HEX_LEN + 1], h2[HASH_HEX_LEN + 1], stats[96];
    bytes_to_hex_algo(g_algo, j1.hash, h1);
    bytes_to_hex_algo(g_algo, j2.hash, h2);
    format_stats(a_u64_load(&prog.bytes_done), prog.elapsed, stats, sizeof(stats));

    printf("%sSource:%s %s  %s(%s)%s\n", C_BOLD, C_RESET, h1, C_DIM, source_path, C_RESET);
    printf("%sCopy:%s   %s  %s(%s)%s\n", C_BOLD, C_RESET, h2, C_DIM, copy_path, C_RESET);

    int exit_code;
    if (memcmp(j1.hash, j2.hash, algo_bin_len(g_algo)) == 0) {
        printf("%s%s✓ MATCH%s — %s checksums are identical. %s(%s)%s\n",
               C_GREEN, C_BOLD, C_RESET, algo_name(g_algo), C_DIM, stats, C_RESET);
        exit_code = 0;
    } else {
        printf("%s%s✗ MISMATCH%s — %s checksums differ! %s(%s)%s\n",
               C_RED, C_BOLD, C_RESET, algo_name(g_algo), C_DIM, stats, C_RESET);
        exit_code = 1;
    }

    free(copy_path_alloc);
    return exit_code;
}

/* ---------------------------------------------------------------------------
 * Generate .sha256 checksum file mode (-g / --generate)
 * --------------------------------------------------------------------------- */
static int run_generate_one(const char *target_path, bool ignore_junk, bool quiet, int num_jobs) {
    PathStat st;
    char errbuf[256];
    if (!query_path_stat(target_path, &st)) {
        fprintf(stderr, "%sError:%s Path not found: %s\n", C_RED, C_RESET, target_path);
        return 2;
    }

    if (st.is_reg) {
        Progress prog;
        progress_start(&prog, st.size, 1, false, quiet);
        uint8_t hash_bin[HASH_BIN_LEN];
        os_err_t err;
        if (g_algo == ALGO_BLAKE3 && num_jobs > 1 && st.size >= (1024ULL * 1024ULL)) {
            err = hash_file_blake3_parallel(-1, target_path, target_path, num_jobs, &prog, hash_bin);
        } else {
            size_t bsz = adaptive_buf_size(st.size);
            uint8_t *buf = xmalloc(bsz);
            HashCtx ctx;
            hash_ctx_create(&ctx, g_algo);
            err = hash_file_at_with_ctx(-1, target_path, st.size, buf, bsz, &ctx, &prog, hash_bin);
            hash_ctx_destroy(&ctx);
            free(buf);
        }
        progress_stop(&prog);

        if (err != OS_ERR_OK) {
            fprintf(stderr, "%sError:%s Cannot read file: %s (%s)\n",
                    C_RED, C_RESET, target_path, os_strerror_buf(err, errbuf, sizeof(errbuf)));
            return 2;
        }

        char hash_hex[HASH_HEX_LEN + 1], stats[96];
        bytes_to_hex_algo(g_algo, hash_bin, hash_hex);
        format_stats(a_u64_load(&prog.bytes_done), prog.elapsed, stats, sizeof(stats));

        const char *ext = algo_ext(g_algo);
        size_t plen = strlen(target_path);
        size_t elen = strlen(ext);
        char *out_path = xmalloc(plen + elen + 1);
        memcpy(out_path, target_path, plen);
        memcpy(out_path + plen, ext, elen + 1);

        FILE *fp = utf8_fopen(out_path, "wb");
        if (!fp) {
            fprintf(stderr, "%sError:%s Cannot write %s: %s\n",
                    C_RED, C_RESET, out_path, strerror(errno));
            free(out_path);
            return 2;
        }
        fprintf(fp, "%s  %s\n", hash_hex, path_basename(target_path));
        if (ferror(fp) || fclose(fp) != 0) {
            fprintf(stderr, "%sError:%s Failed while writing %s\n", C_RED, C_RESET, out_path);
            free(out_path);
            return 2;
        }

        printf("%s%s:%s %s  %s(%s)%s\n", C_BOLD, algo_name(g_algo), C_RESET, hash_hex, C_DIM, target_path, C_RESET);
        printf("%s%s✓ Saved:%s %s  %s(%s)%s\n", C_GREEN, C_BOLD, C_RESET, out_path, C_DIM, stats, C_RESET);
        free(out_path);
        return 0;
    }

    if (st.is_dir) {
        EntryList list;
        entry_list_init(&list, ignore_junk);
        list.skip_root_checksums = true;
        ScanThreadArg sa = { .list = &list, .root = target_path };
        run_scan_job(&sa);

        if (list.err != OS_ERR_OK) {
            fprintf(stderr, "%sError:%s Cannot read %s: %s\n",
                    C_RED, C_RESET, list.err_path ? list.err_path : target_path,
                    os_strerror_buf(list.err, errbuf, sizeof(errbuf)));
            entry_list_free(&list);
            return 2;
        }

        HashTask *tasks = xmalloc(list.count * sizeof(HashTask));
        size_t tcount = 0;
        uint64_t total_bytes = 0;
        for (size_t i = 0; i < list.count; i++) {
            if (list.items[i].type == 'F') {
                tasks[tcount++] = (HashTask){ .entry = &list.items[i], .copy_to = NULL };
                total_bytes += list.items[i].size;
            }
        }

        Progress prog;
        progress_start(&prog, total_bytes, tcount, true, quiet);
        char *err_path = NULL;
        os_err_t rc = run_hash_pool(tasks, tcount, num_jobs, &prog, &err_path);
        progress_stop(&prog);
        free(tasks);

        if (rc != OS_ERR_OK) {
            fprintf(stderr, "%sError:%s Failed to read %s: %s\n",
                    C_RED, C_RESET, err_path, os_strerror_buf(rc, errbuf, sizeof(errbuf)));
            free(err_path);
            entry_list_free(&list);
            return 2;
        }

        char *out_path = join_path(target_path, algo_manifest_name(g_algo));
        FILE *fp = utf8_fopen(out_path, "wb");
        if (!fp) {
            fprintf(stderr, "%sError:%s Cannot write %s: %s\n",
                    C_RED, C_RESET, out_path, strerror(errno));
            free(out_path);
            entry_list_free(&list);
            return 2;
        }

        for (size_t i = 0; i < list.count; i++) {
            if (list.items[i].type == 'F') {
                char hex[HASH_HEX_LEN + 1];
                bytes_to_hex_algo(g_algo, list.items[i].hash, hex);
                fprintf(fp, "%s  %s\n", hex, list.items[i].relpath);
            }
        }
        if (ferror(fp) || fclose(fp) != 0) {
            fprintf(stderr, "%sError:%s Failed while writing %s\n", C_RED, C_RESET, out_path);
            free(out_path);
            entry_list_free(&list);
            return 2;
        }

        uint8_t folder_bin[HASH_BIN_LEN];
        char folder_hex[HASH_HEX_LEN + 1], stats[96];
        compute_manifest_hash(&list, folder_bin);
        bytes_to_hex_algo(g_algo, folder_bin, folder_hex);
        format_stats(a_u64_load(&prog.bytes_done), prog.elapsed, stats, sizeof(stats));

        printf("%sFolder:%s  %s  %s(%s, %zu %s)%s\n",
               C_BOLD, C_RESET, folder_hex, C_DIM, target_path, tcount, file_word(tcount), C_RESET);
        printf("%s%s✓ Saved:%s %s  %s(%s)%s\n", C_GREEN, C_BOLD, C_RESET, out_path, C_DIM, stats, C_RESET);
        if (list.ignored_count > 0) {
            printf("%sNote: ignored %zu OS metadata %s (use -a to include).%s\n",
                   C_DIM, list.ignored_count, item_word(list.ignored_count), C_RESET);
        }

        free(out_path);
        entry_list_free(&list);
        return 0;
    }

    fprintf(stderr, "%sError:%s Not a regular file or folder: %s\n", C_RED, C_RESET, target_path);
    return 2;
}

/* ---------------------------------------------------------------------------
 * Verify from a .sha256 checksum file mode (-c / --check)
 * --------------------------------------------------------------------------- */
typedef struct {
    Entry entry;
    uint8_t expected[HASH_BIN_LEN];
    bool missing;
} CheckItem;

static ptrdiff_t read_line_alloc(char **buf, size_t *cap, FILE *fp) {
    if (!*buf || *cap == 0) {
        *cap = 256;
        *buf = xmalloc(*cap);
    }
    size_t len = 0;
    for (;;) {
        int c = fgetc(fp);
        if (c == EOF) {
            if (len == 0) return -1;
            break;
        }
        if (len + 2 > *cap) {
            *cap *= 2;
            *buf = xrealloc(*buf, *cap);
        }
        (*buf)[len++] = (char)c;
        if (c == '\n') break;
    }
    (*buf)[len] = '\0';
    return (ptrdiff_t)len;
}

static bool is_abs_path(const char *p) {
#if defined(_WIN32)
    return is_sep(p[0]) || (p[0] != '\0' && p[1] == ':' && is_sep(p[2]));
#else
    return p[0] == '/';
#endif
}

static int run_check_manifest_mode(const char *manifest_path, bool quiet, int num_jobs) {
    FILE *fp = utf8_fopen(manifest_path, "rb");
    if (!fp) {
        fprintf(stderr, "%sError:%s Cannot open checksum file: %s (%s)\n",
                C_RED, C_RESET, manifest_path, strerror(errno));
        return 2;
    }

    bool ext_detected = false;
    if (!g_algo_explicit) {
        ext_detected = detect_algo_from_manifest_ext(manifest_path, &g_algo);
    }

    char *base_dir = path_dirname(manifest_path);
    CheckItem *items = NULL;
    size_t count = 0, cap = 0;

    char *line = NULL;
    size_t line_cap = 0;
    ptrdiff_t line_len;
    size_t line_no = 0;

    while ((line_len = read_line_alloc(&line, &line_cap, fp)) != -1) {
        line_no++;
        while (line_len > 0 && (line[line_len - 1] == '\n' || line[line_len - 1] == '\r')) {
            line[--line_len] = '\0';
        }
        if (line_len == 0 || line[0] == '#') continue;

        const char *p = line;
        bool escaped = false;
        if (p[0] == '\\') {
            escaped = true;
            p++;
            line_len--;
        }

        if (!g_algo_explicit && !ext_detected && count == 0) {
            if (line_len >= 35 && p[32] == ' ' && (p[33] == ' ' || p[33] == '*') &&
                is_valid_hex_prefix(p, 32)) {
                g_algo = ALGO_XXH3;
            }
        }

        size_t hex_len = algo_hex_len(g_algo);
        size_t bin_len = algo_bin_len(g_algo);

        if ((size_t)line_len < hex_len + 3 ||
            p[hex_len] != ' ' ||
            (p[hex_len + 1] != ' ' && p[hex_len + 1] != '*')) {
            fprintf(stderr, "%sError:%s Invalid %s format in %s at line %zu\n",
                    C_RED, C_RESET, algo_name(g_algo), manifest_path, line_no);
            free(line);
            fclose(fp);
            free(base_dir);
            for (size_t k = 0; k < count; k++) {
                free(items[k].entry.relpath);
                free(items[k].entry.fullpath);
            }
            free(items);
            return 2;
        }

        uint8_t exp[HASH_BIN_LEN];
        if (!hex_to_bytes_len(p, bin_len, exp)) {
            fprintf(stderr, "%sError:%s Invalid %s hex in %s at line %zu\n",
                    C_RED, C_RESET, algo_name(g_algo), manifest_path, line_no);
            free(line);
            fclose(fp);
            free(base_dir);
            for (size_t k = 0; k < count; k++) {
                free(items[k].entry.relpath);
                free(items[k].entry.fullpath);
            }
            free(items);
            return 2;
        }

        const char *raw_path = p + hex_len + 2;
        char *disp_path;
        if (escaped) {
            size_t rlen = strlen(raw_path);
            disp_path = xmalloc(rlen + 1);
            size_t w = 0;
            for (size_t r = 0; r < rlen; r++) {
                if (raw_path[r] == '\\' && raw_path[r + 1] == '\\') {
                    disp_path[w++] = '\\';
                    r++;
                } else {
                    disp_path[w++] = raw_path[r];
                }
            }
            disp_path[w] = '\0';
        } else {
            disp_path = xstrdup(raw_path);
        }

        char *full_path = is_abs_path(disp_path)
            ? xstrdup(disp_path)
            : join_path(base_dir, disp_path);

        if (count == cap) {
            cap = cap ? cap * 2 : 64;
            items = xrealloc(items, cap * sizeof(CheckItem));
        }
        CheckItem *ci = &items[count++];
        memset(ci, 0, sizeof(*ci));
        ci->entry.type = 'F';
        ci->entry.relpath = disp_path;
        ci->entry.fullpath = full_path;
#if !defined(_WIN32)
        ci->entry.dir_fd = -1;
#endif
        memcpy(ci->expected, exp, HASH_BIN_LEN);

        PathStat st;
        if (!query_path_stat(full_path, &st) || !st.is_reg) {
            ci->missing = true;
        } else {
            ci->entry.size = st.size;
        }
    }

    free(line);
    fclose(fp);
    free(base_dir);

    if (count == 0) {
        fprintf(stderr, "%sError:%s No checksum entries found in %s\n", C_RED, C_RESET, manifest_path);
        free(items);
        return 2;
    }

    HashTask *tasks = xmalloc(count * sizeof(HashTask));
    size_t tcount = 0;
    uint64_t total_bytes = 0;
    for (size_t i = 0; i < count; i++) {
        if (!items[i].missing) {
            tasks[tcount++] = (HashTask){ .entry = &items[i].entry, .copy_to = NULL };
            total_bytes += items[i].entry.size;
        }
    }

    Progress prog;
    progress_start(&prog, total_bytes, tcount, tcount > 1, quiet);
    char *err_path = NULL;
    os_err_t rc = run_hash_pool(tasks, tcount, num_jobs, &prog, &err_path);
    progress_stop(&prog);
    free(tasks);

    if (rc != OS_ERR_OK) {
        char errbuf[256];
        fprintf(stderr, "%sError:%s Failed to read %s: %s\n",
                C_RED, C_RESET, err_path, os_strerror_buf(rc, errbuf, sizeof(errbuf)));
        free(err_path);
        for (size_t k = 0; k < count; k++) {
            free(items[k].entry.relpath);
            free(items[k].entry.fullpath);
        }
        free(items);
        return 2;
    }

    size_t bin_len = algo_bin_len(g_algo);
    size_t mism_count = 0, miss_count = 0;
    for (size_t i = 0; i < count; i++) {
        if (items[i].missing) {
            miss_count++;
        } else if (memcmp(items[i].entry.hash, items[i].expected, bin_len) != 0) {
            mism_count++;
        }
    }

    char stats[96];
    format_stats(a_u64_load(&prog.bytes_done), prog.elapsed, stats, sizeof(stats));

    int exit_code = 0;
    if (mism_count == 0 && miss_count == 0) {
        if (count == 1) {
            char hex[HASH_HEX_LEN + 1];
            bytes_to_hex_algo(g_algo, items[0].entry.hash, hex);
            printf("%s%s:%s %s  %s(%s)%s\n", C_BOLD, algo_name(g_algo), C_RESET, hex, C_DIM, items[0].entry.relpath, C_RESET);
            printf("%s%s✓ MATCH%s — %s checksum matches %s. %s(%s)%s\n",
                   C_GREEN, C_BOLD, C_RESET, algo_name(g_algo), manifest_path, C_DIM, stats, C_RESET);
        } else {
            printf("%s%s✓ MATCH%s — All %zu %s match %s. %s(%s)%s\n",
                   C_GREEN, C_BOLD, C_RESET, count, file_word(count), manifest_path, C_DIM, stats, C_RESET);
        }
        exit_code = 0;
    } else {
        if (mism_count > 0) {
            printf("%s%sMismatched (%zu):%s\n", C_BOLD, C_RED, mism_count, C_RESET);
            for (size_t i = 0; i < count; i++) {
                if (!items[i].missing && memcmp(items[i].entry.hash, items[i].expected, bin_len) != 0) {
                    char exp_hex[HASH_HEX_LEN + 1], act_hex[HASH_HEX_LEN + 1];
                    bytes_to_hex_algo(g_algo, items[i].expected, exp_hex);
                    bytes_to_hex_algo(g_algo, items[i].entry.hash, act_hex);
                    printf("  %s✗%s %s\n", C_RED, C_RESET, items[i].entry.relpath);
                    printf("    %sexpected:%s %s\n", C_DIM, C_RESET, exp_hex);
                    printf("    %sactual:%s   %s\n", C_DIM, C_RESET, act_hex);
                }
            }
        }
        if (miss_count > 0) {
            printf("%s%s%sMissing (%zu):%s\n", mism_count ? "\n" : "", C_BOLD, C_YELLOW, miss_count, C_RESET);
            for (size_t i = 0; i < count; i++) {
                if (items[i].missing) {
                    printf("  %s-%s %s\n", C_YELLOW, C_RESET, items[i].entry.relpath);
                }
            }
        }

        char summary[128] = "";
        size_t pos = 0;
        if (mism_count > 0) pos += (size_t)snprintf(summary + pos, sizeof(summary) - pos, "%zu mismatched", mism_count);
        if (miss_count > 0) (void)snprintf(summary + pos, sizeof(summary) - pos, "%s%zu missing", pos ? ", " : "", miss_count);

        if (tcount > 0) {
            printf("\n%s%s✗ MISMATCH%s — Verification failed (%s). %s(%s)%s\n",
                   C_RED, C_BOLD, C_RESET, summary, C_DIM, stats, C_RESET);
        } else {
            printf("\n%s%s✗ MISMATCH%s — Verification failed (%s).\n",
                   C_RED, C_BOLD, C_RESET, summary);
        }
        exit_code = 1;
    }

    for (size_t k = 0; k < count; k++) {
        free(items[k].entry.relpath);
        free(items[k].entry.fullpath);
    }
    free(items);
    return exit_code;
}

static int get_cpu_count(void) {
#if defined(_WIN32)
    DWORD cpus = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    if (cpus == 0) {
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        cpus = si.dwNumberOfProcessors;
    }
    return (cpus > 0 && cpus <= MAX_THREADS) ? (int)cpus : 8;
#else
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    return (cpus > 0 && cpus <= MAX_THREADS) ? (int)cpus : 8;
#endif
}

/* ---------------------------------------------------------------------------
 * Self-update (--update / -U / update)
 * --------------------------------------------------------------------------- */
static const char *get_release_asset_name(void) {
#if defined(_WIN32)
#  if defined(_M_ARM64) || defined(__aarch64__)
    return "checkfile-windows-arm64.exe";
#  else
    return "checkfile-windows-x64.exe";
#  endif
#elif defined(__APPLE__)
    return "checkfile-macos-universal";
#elif defined(__linux__) && (defined(__x86_64__) || defined(__amd64__))
    return "checkfile-linux-x64";
#else
    return NULL;
#endif
}

static char *get_self_exe_path(void) {
#if defined(_WIN32)
    DWORD cap = 512;
    for (;;) {
        wchar_t *wbuf = xmalloc((size_t)cap * sizeof(wchar_t));
        DWORD n = GetModuleFileNameW(NULL, wbuf, cap);
        if (n == 0) {
            free(wbuf);
            return NULL;
        }
        if (n < cap - 1 && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            char *u8 = wide_to_utf8(wbuf);
            free(wbuf);
            return u8;
        }
        free(wbuf);
        if (cap >= 32768) return NULL;
        cap *= 2;
    }
#elif defined(__APPLE__)
    uint32_t sz = 0;
    (void)_NSGetExecutablePath(NULL, &sz);
    char *raw = xmalloc(sz ? (size_t)sz : 1);
    if (_NSGetExecutablePath(raw, &sz) != 0) {
        free(raw);
        return NULL;
    }
    char *resolved = realpath(raw, NULL);
    free(raw);
    return resolved;
#else
    size_t cap = 4096;
    char *raw = xmalloc(cap);
    ssize_t n = readlink("/proc/self/exe", raw, cap - 1);
    if (n <= 0) {
        free(raw);
        return NULL;
    }
    raw[n] = '\0';
    char *resolved = realpath(raw, NULL);
    free(raw);
    return resolved;
#endif
}

#if defined(_WIN32)
static void win_cleanup_old_exe(void) {
    char *exe = get_self_exe_path();
    if (!exe) return;
    size_t len = strlen(exe);
    char *old_path = xmalloc(len + 5);
    memcpy(old_path, exe, len);
    memcpy(old_path + len, ".old", 5);
    wchar_t *wold = win_open_path(old_path);
    DeleteFileW(wold);
    free(wold);
    free(old_path);
    free(exe);
}
#endif

static void parse_semver(const char *s, int out[3]) {
    out[0] = 0;
    out[1] = 0;
    out[2] = 0;
    if (!s) return;
    if (*s == 'v' || *s == 'V') s++;
    for (int part = 0; part < 3 && *s != '\0'; part++) {
        if (*s < '0' || *s > '9') break;
        char *endp = NULL;
        long v = strtol(s, &endp, 10);
        if (endp == s) break;
        out[part] = (v > 0 && v <= INT_MAX) ? (int)v : 0;
        s = endp;
        if (*s == '.') {
            s++;
        } else {
            break;
        }
    }
}

static int compare_semver(const char *a, const char *b) {
    int av[3], bv[3];
    parse_semver(a, av);
    parse_semver(b, bv);
    for (int i = 0; i < 3; i++) {
        if (av[i] < bv[i]) return -1;
        if (av[i] > bv[i]) return 1;
    }
    return 0;
}

static bool is_valid_tag(const char *tag) {
    size_t len = strlen(tag);
    if (len == 0 || len > 64) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)tag[i];
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '.' || c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static const char *extract_tag_from_url(const char *url) {
    const char *last = NULL;
    const char *p = url;
    while ((p = strstr(p, "/tag/")) != NULL) {
        last = p + 5;
        p += 5;
    }
    return last;
}

#if defined(_WIN32)
static bool win_http_request(const char *url, bool allow_redirects, DWORD *out_status,
                             char *out_location, size_t loc_sz,
                             char **out_body, size_t *out_body_len,
                             const char *dest_file_path, os_err_t *out_err) {
    if (out_status) *out_status = 0;
    if (out_location && loc_sz > 0) out_location[0] = '\0';
    if (out_body) *out_body = NULL;
    if (out_body_len) *out_body_len = 0;
    if (out_err) *out_err = OS_ERR_OK;

    wchar_t *wurl = utf8_to_wide(url);
    wchar_t host[256];
    wchar_t url_path[2048];
    URL_COMPONENTSW uc;
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = host;
    uc.dwHostNameLength = (DWORD)(sizeof(host) / sizeof(host[0]));
    uc.lpszUrlPath = url_path;
    uc.dwUrlPathLength = (DWORD)(sizeof(url_path) / sizeof(url_path[0]));

    if (!WinHttpCrackUrl(wurl, 0, 0, &uc)) {
        if (out_err) *out_err = GetLastError();
        free(wurl);
        return false;
    }
    free(wurl);

    HINTERNET hSess = WinHttpOpen(
        L"checkfile-updater/" CHECKFILE_VERSION,
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        0);
    if (!hSess) {
        hSess = WinHttpOpen(
            L"checkfile-updater/" CHECKFILE_VERSION,
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_NO_PROXY_NAME,
            WINHTTP_NO_PROXY_BYPASS,
            0);
    }
    if (!hSess) {
        if (out_err) *out_err = GetLastError();
        return false;
    }

    WinHttpSetTimeouts(hSess, 15000, 15000, 30000, 30000);

    HINTERNET hConn = WinHttpConnect(hSess, host, uc.nPort, 0);
    if (!hConn) {
        if (out_err) *out_err = GetLastError();
        WinHttpCloseHandle(hSess);
        return false;
    }

    DWORD req_flags = (uc.nScheme == INTERNET_SCHEME_HTTPS) ? WINHTTP_FLAG_SECURE : 0;
    HINTERNET hReq = WinHttpOpenRequest(
        hConn, L"GET", url_path, NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, req_flags);
    if (!hReq) {
        if (out_err) *out_err = GetLastError();
        WinHttpCloseHandle(hConn);
        WinHttpCloseHandle(hSess);
        return false;
    }

    if (!allow_redirects) {
        DWORD disable = WINHTTP_DISABLE_REDIRECTS;
        WinHttpSetOption(hReq, WINHTTP_OPTION_DISABLE_FEATURE, &disable, sizeof(disable));
    }

    bool ok = false;
    if (!WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) ||
        !WinHttpReceiveResponse(hReq, NULL)) {
        if (out_err) *out_err = GetLastError();
        goto done;
    }

    DWORD status = 0;
    DWORD ssz = sizeof(status);
    if (!WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &ssz, WINHTTP_NO_HEADER_INDEX)) {
        if (out_err) *out_err = GetLastError();
        goto done;
    }
    if (out_status) *out_status = status;

    if (out_location && loc_sz > 0) {
        wchar_t wloc[2048];
        DWORD wloc_bytes = sizeof(wloc) - sizeof(wchar_t);
        if (WinHttpQueryHeaders(hReq, WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
                                wloc, &wloc_bytes, WINHTTP_NO_HEADER_INDEX)) {
            wloc[wloc_bytes / sizeof(wchar_t)] = L'\0';
            char *u8 = wide_to_utf8(wloc);
            snprintf(out_location, loc_sz, "%s", u8);
            free(u8);
        }
    }

    if (dest_file_path != NULL) {
        if (status != 200) {
            goto done;
        }
        wchar_t *wdest = win_open_path(dest_file_path);
        HANDLE hf = CreateFileW(wdest, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        free(wdest);
        if (hf == INVALID_HANDLE_VALUE) {
            if (out_err) *out_err = GetLastError();
            goto done;
        }
        uint8_t chunk[65536];
        bool write_ok = true;
        for (;;) {
            DWORD nread = 0;
            if (!WinHttpReadData(hReq, chunk, sizeof(chunk), &nread)) {
                if (out_err) *out_err = GetLastError();
                write_ok = false;
                break;
            }
            if (nread == 0) break;
            DWORD nwritten = 0;
            if (!WriteFile(hf, chunk, nread, &nwritten, NULL) || nwritten != nread) {
                if (out_err) *out_err = GetLastError();
                write_ok = false;
                break;
            }
        }
        CloseHandle(hf);
        ok = write_ok;
    } else if (out_body != NULL) {
        if (status != 200) {
            goto done;
        }
        size_t cap = 1024;
        size_t len = 0;
        char *buf = xmalloc(cap);
        for (;;) {
            DWORD nread = 0;
            char chunk[4096];
            if (!WinHttpReadData(hReq, chunk, sizeof(chunk), &nread)) {
                if (out_err) *out_err = GetLastError();
                free(buf);
                buf = NULL;
                goto done;
            }
            if (nread == 0) break;
            if (len + (size_t)nread + 1 > cap) {
                while (len + (size_t)nread + 1 > cap) {
                    if (cap > (size_t)(1024 * 1024)) {
                        free(buf);
                        buf = NULL;
                        goto done;
                    }
                    cap *= 2;
                }
                buf = xrealloc(buf, cap);
            }
            memcpy(buf + len, chunk, (size_t)nread);
            len += (size_t)nread;
        }
        buf[len] = '\0';
        *out_body = buf;
        if (out_body_len) *out_body_len = len;
        ok = true;
    } else {
        ok = true;
    }

done:
    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSess);
    return ok;
}

static bool fetch_latest_tag(char *out_tag, size_t tag_sz, char *err_msg, size_t err_sz) {
    char url[256];
    snprintf(url, sizeof(url), "https://github.com/%s/releases/latest", CHECKFILE_REPO);
    DWORD status = 0;
    char loc[2048];
    os_err_t werr = 0;
    if (!win_http_request(url, false, &status, loc, sizeof(loc), NULL, NULL, NULL, &werr)) {
        char ebuf[256];
        snprintf(err_msg, err_sz, "HTTP request failed (%s)", os_strerror_buf(werr, ebuf, sizeof(ebuf)));
        return false;
    }
    if (status < 300 || status >= 400 || loc[0] == '\0') {
        snprintf(err_msg, err_sz, "Unexpected HTTP status %lu from GitHub releases", (unsigned long)status);
        return false;
    }
    const char *tag = extract_tag_from_url(loc);
    if (!tag) {
        snprintf(err_msg, err_sz, "Could not parse release tag from redirect location");
        return false;
    }
    snprintf(out_tag, tag_sz, "%s", tag);
    size_t n = strlen(out_tag);
    while (n > 0 && (out_tag[n - 1] == '\r' || out_tag[n - 1] == '\n' ||
                     out_tag[n - 1] == ' ' || out_tag[n - 1] == '/')) {
        out_tag[--n] = '\0';
    }
    return is_valid_tag(out_tag);
}

static bool fetch_url_text(const char *url, char **out_text, char *err_msg, size_t err_sz) {
    DWORD status = 0;
    os_err_t werr = 0;
    if (!win_http_request(url, true, &status, NULL, 0, out_text, NULL, NULL, &werr)) {
        if (status != 0 && status != 200) {
            snprintf(err_msg, err_sz, "HTTP %lu downloading %s", (unsigned long)status, url);
        } else {
            char ebuf[256];
            snprintf(err_msg, err_sz, "HTTP request failed (%s)", os_strerror_buf(werr, ebuf, sizeof(ebuf)));
        }
        return false;
    }
    return true;
}

static bool download_url_to_file(const char *url, const char *dest_path, char *err_msg, size_t err_sz) {
    DWORD status = 0;
    os_err_t werr = 0;
    if (!win_http_request(url, true, &status, NULL, 0, NULL, NULL, dest_path, &werr)) {
        if (status != 0 && status != 200) {
            snprintf(err_msg, err_sz, "HTTP %lu downloading %s", (unsigned long)status, url);
        } else {
            char ebuf[256];
            snprintf(err_msg, err_sz, "Download failed (%s)", os_strerror_buf(werr, ebuf, sizeof(ebuf)));
        }
        return false;
    }
    return true;
}

#else /* POSIX (macOS / Linux) using curl via fork + execvp */

static bool posix_run_curl(const char *const argv[], char **out_buf, size_t *out_len) {
    if (out_buf) *out_buf = NULL;
    if (out_len) *out_len = 0;

    int pfd[2] = {-1, -1};
    if (out_buf) {
        if (pipe(pfd) != 0) return false;
    }

    pid_t pid = fork();
    if (pid < 0) {
        if (out_buf) {
            close(pfd[0]);
            close(pfd[1]);
        }
        return false;
    }

    if (pid == 0) {
        if (out_buf) {
            dup2(pfd[1], STDOUT_FILENO);
            close(pfd[0]);
            close(pfd[1]);
        }
        execvp("curl", (char *const *)argv);
        _exit(127);
    }

    char *buf = NULL;
    size_t len = 0;
    bool read_err = false;
    if (out_buf) {
        close(pfd[1]);
        size_t cap = 1024;
        buf = xmalloc(cap);
        for (;;) {
            if (len + 512 > cap) {
                if (cap > (size_t)(1024 * 1024)) {
                    read_err = true;
                    break;
                }
                cap *= 2;
                buf = xrealloc(buf, cap);
            }
            ssize_t n = read(pfd[0], buf + len, cap - len - 1);
            if (n > 0) {
                len += (size_t)n;
            } else if (n == 0) {
                break;
            } else if (errno != EINTR) {
                read_err = true;
                break;
            }
        }
        close(pfd[0]);
        buf[len] = '\0';
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            free(buf);
            return false;
        }
    }

    if (read_err || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        free(buf);
        return false;
    }

    if (out_buf) *out_buf = buf;
    if (out_len) *out_len = len;
    return true;
}

static bool fetch_latest_tag(char *out_tag, size_t tag_sz, char *err_msg, size_t err_sz) {
    char url[256];
    snprintf(url, sizeof(url), "https://github.com/%s/releases/latest", CHECKFILE_REPO);
    const char *argv[] = {
        "curl", "-fsSLI", "-o", "/dev/null", "-w", "%{url_effective}", url, NULL
    };
    char *resp = NULL;
    if (!posix_run_curl(argv, &resp, NULL)) {
        snprintf(err_msg, err_sz, "Failed to query latest release from GitHub (is curl installed and online?)");
        return false;
    }
    const char *tag = extract_tag_from_url(resp);
    if (!tag) {
        free(resp);
        snprintf(err_msg, err_sz, "Could not parse release tag from GitHub redirect");
        return false;
    }
    snprintf(out_tag, tag_sz, "%s", tag);
    free(resp);
    size_t n = strlen(out_tag);
    while (n > 0 && (out_tag[n - 1] == '\r' || out_tag[n - 1] == '\n' ||
                     out_tag[n - 1] == ' ' || out_tag[n - 1] == '/')) {
        out_tag[--n] = '\0';
    }
    if (!is_valid_tag(out_tag)) {
        snprintf(err_msg, err_sz, "Received invalid release tag from GitHub");
        return false;
    }
    return true;
}

static bool fetch_url_text(const char *url, char **out_text, char *err_msg, size_t err_sz) {
    const char *argv[] = { "curl", "-fsSL", url, NULL };
    if (!posix_run_curl(argv, out_text, NULL)) {
        snprintf(err_msg, err_sz, "Failed to download %s", url);
        return false;
    }
    return true;
}

static bool download_url_to_file(const char *url, const char *dest_path, char *err_msg, size_t err_sz) {
    const char *argv[] = { "curl", "-fsSL", "-o", dest_path, url, NULL };
    if (!posix_run_curl(argv, NULL, NULL)) {
        snprintf(err_msg, err_sz, "Failed to download %s", url);
        return false;
    }
    return true;
}

#endif

static void remove_file_utf8(const char *path) {
#if defined(_WIN32)
    wchar_t *wp = win_open_path(path);
    DeleteFileW(wp);
    free(wp);
#else
    unlink(path);
#endif
}

static int run_update_mode(void) {
    const char *asset = get_release_asset_name();
    if (!asset) {
        fprintf(stderr, "%sError:%s Self-update is not supported on this platform/architecture.\n", C_RED, C_RESET);
        return 2;
    }

    printf("%sChecking for updates...%s\n", C_DIM, C_RESET);

    char tag[65];
    char err_msg[512];
    err_msg[0] = '\0';
    if (!fetch_latest_tag(tag, sizeof(tag), err_msg, sizeof(err_msg))) {
        fprintf(stderr, "%sError:%s %s\n", C_RED, C_RESET, err_msg[0] ? err_msg : "Failed to check latest release");
        return 2;
    }

    if (compare_semver(tag, CHECKFILE_VERSION) <= 0) {
        printf("%s%s✓%s checkfile %s is already up to date.\n", C_GREEN, C_BOLD, C_RESET, CHECKFILE_VERSION);
        return 0;
    }

    char *exe_path = get_self_exe_path();
    if (!exe_path) {
        fprintf(stderr, "%sError:%s Could not determine executable path for self-update.\n", C_RED, C_RESET);
        return 2;
    }

    char bin_url[512], sha_url[512];
    snprintf(bin_url, sizeof(bin_url),
             "https://github.com/%s/releases/download/%s/%s", CHECKFILE_REPO, tag, asset);
    snprintf(sha_url, sizeof(sha_url),
             "https://github.com/%s/releases/download/%s/%s.sha256", CHECKFILE_REPO, tag, asset);

    printf("Updating checkfile: v%s → %s...\n", CHECKFILE_VERSION, tag);

    char *sha_text = NULL;
    if (!fetch_url_text(sha_url, &sha_text, err_msg, sizeof(err_msg))) {
        fprintf(stderr, "%sError:%s %s\n", C_RED, C_RESET, err_msg);
        free(exe_path);
        return 2;
    }

    char sha_prefix[HASH_HEX_LEN + 1];
    if (strlen(sha_text) < HASH_HEX_LEN) {
        fprintf(stderr, "%sError:%s Invalid checksum file returned from %s\n", C_RED, C_RESET, sha_url);
        free(sha_text);
        free(exe_path);
        return 2;
    }
    memcpy(sha_prefix, sha_text, HASH_HEX_LEN);
    sha_prefix[HASH_HEX_LEN] = '\0';
    char delim = sha_text[HASH_HEX_LEN];
    free(sha_text);

    if (!is_valid_hex_len(sha_prefix, 64) ||
        (delim != '\0' && delim != ' ' && delim != '\t' && delim != '\r' && delim != '\n')) {
        fprintf(stderr, "%sError:%s Malformed SHA-256 checksum in %s\n", C_RED, C_RESET, sha_url);
        free(exe_path);
        return 2;
    }
    char expected_hex[HASH_HEX_LEN + 1];
    lowercase_hex_len(sha_prefix, 64, expected_hex);

    size_t exe_len = strlen(exe_path);
    char *tmp_path = xmalloc(exe_len + 5);
    memcpy(tmp_path, exe_path, exe_len);
    memcpy(tmp_path + exe_len, ".new", 5);

    if (!download_url_to_file(bin_url, tmp_path, err_msg, sizeof(err_msg))) {
        fprintf(stderr, "%sError:%s %s\n", C_RED, C_RESET, err_msg);
        remove_file_utf8(tmp_path);
        free(tmp_path);
        free(exe_path);
        return 2;
    }

    uint8_t *buf = xmalloc(READ_BUF_SIZE);
    HashCtx ctx;
    hash_ctx_create(&ctx, ALGO_SHA256);
    uint8_t actual_bin[HASH_BIN_LEN];
    os_err_t herr = hash_file_with_ctx(tmp_path, 0, buf, &ctx, NULL, actual_bin);
    hash_ctx_destroy(&ctx);
    free(buf);
    if (herr != OS_ERR_OK) {
        char ebuf[256];
        fprintf(stderr, "%sError:%s Failed to hash downloaded binary: %s\n",
                C_RED, C_RESET, os_strerror_buf(herr, ebuf, sizeof(ebuf)));
        remove_file_utf8(tmp_path);
        free(tmp_path);
        free(exe_path);
        return 2;
    }

    char actual_hex[HASH_HEX_LEN + 1];
    bytes_to_hex_algo(ALGO_SHA256, actual_bin, actual_hex);
    if (strcmp(actual_hex, expected_hex) != 0) {
        fprintf(stderr, "%sError:%s SHA-256 verification failed for downloaded binary!\n"
                        "  expected: %s\n  actual:   %s\n",
                C_RED, C_RESET, expected_hex, actual_hex);
        remove_file_utf8(tmp_path);
        free(tmp_path);
        free(exe_path);
        return 2;
    }

#if defined(_WIN32)
    char *old_path = xmalloc(exe_len + 5);
    memcpy(old_path, exe_path, exe_len);
    memcpy(old_path + exe_len, ".old", 5);

    wchar_t *wexe = win_open_path(exe_path);
    wchar_t *wtmp = win_open_path(tmp_path);
    wchar_t *wold = win_open_path(old_path);
    DeleteFileW(wold);

    if (!MoveFileExW(wexe, wold, MOVEFILE_REPLACE_EXISTING)) {
        char ebuf[256];
        fprintf(stderr, "%sError:%s Cannot replace %s (%s)\n",
                C_RED, C_RESET, exe_path, os_strerror_buf(GetLastError(), ebuf, sizeof(ebuf)));
        DeleteFileW(wtmp);
        free(wexe);
        free(wtmp);
        free(wold);
        free(old_path);
        free(tmp_path);
        free(exe_path);
        return 2;
    }
    if (!MoveFileExW(wtmp, wexe, MOVEFILE_REPLACE_EXISTING)) {
        char ebuf[256];
        fprintf(stderr, "%sError:%s Failed to move new binary into place (%s)\n",
                C_RED, C_RESET, os_strerror_buf(GetLastError(), ebuf, sizeof(ebuf)));
        MoveFileExW(wold, wexe, MOVEFILE_REPLACE_EXISTING);
        DeleteFileW(wtmp);
        free(wexe);
        free(wtmp);
        free(wold);
        free(old_path);
        free(tmp_path);
        free(exe_path);
        return 2;
    }
    (void)MoveFileExW(wold, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
    free(wexe);
    free(wtmp);
    free(wold);
    free(old_path);
#else
    if (chmod(tmp_path, 0755) != 0) {
        fprintf(stderr, "%sError:%s Failed to mark %s executable: %s\n",
                C_RED, C_RESET, tmp_path, strerror(errno));
        unlink(tmp_path);
        free(tmp_path);
        free(exe_path);
        return 2;
    }
    if (rename(tmp_path, exe_path) != 0) {
        fprintf(stderr, "%sError:%s Cannot replace %s: %s\n",
                C_RED, C_RESET, exe_path, strerror(errno));
        unlink(tmp_path);
        free(tmp_path);
        free(exe_path);
        return 2;
    }
#endif

    printf("%s%s✓ Updated checkfile:%s v%s → %s %s(%s)%s\n",
           C_GREEN, C_BOLD, C_RESET, CHECKFILE_VERSION, tag, C_DIM, exe_path, C_RESET);
    free(tmp_path);
    free(exe_path);
    return 0;
}

int main(int argc, char **argv) {
    boost_qos_self();
    init_colors();
    sha256_global_init();

#if defined(_WIN32)
    win_cleanup_old_exe();
    (void)argc;
    (void)argv;
    int wargc = 0;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (!wargv || wargc <= 0) {
        fprintf(stderr, "%sError:%s Failed to parse command line\n", C_RED, C_RESET);
        return 2;
    }
    char **u8_argv = xmalloc((size_t)wargc * sizeof(char *));
    for (int i = 0; i < wargc; i++) {
        u8_argv[i] = wide_to_utf8(wargv[i]);
    }
    LocalFree(wargv);
    argc = wargc;
    argv = u8_argv;
#endif

    bool generate_mode = false;
    bool check_mode = false;
    bool update_mode = false;
    bool ignore_junk = true;
    bool full_hash = false;
    bool quiet = false;
    int num_jobs = get_cpu_count();

    const char **pos = xmalloc((size_t)(argc > 0 ? argc : 1) * sizeof(const char *));
    int pos_count = 0;
    bool end_opts = false;
    int exit_code = 0;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (!end_opts && strcmp(arg, "--") == 0) {
            end_opts = true;
            continue;
        }
        if (!end_opts && arg[0] == '-' && arg[1] != '\0') {
            if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
                usage(stdout);
                exit_code = 0;
                goto cleanup;
            } else if (strcmp(arg, "-V") == 0 || strcmp(arg, "--version") == 0) {
                printf("checkfile %s\n", CHECKFILE_VERSION);
                exit_code = 0;
                goto cleanup;
            } else if (strcmp(arg, "-U") == 0 || strcmp(arg, "--update") == 0) {
                update_mode = true;
            } else if (strcmp(arg, "-g") == 0 || strcmp(arg, "--generate") == 0) {
                generate_mode = true;
            } else if (strcmp(arg, "-c") == 0 || strcmp(arg, "--check") == 0) {
                check_mode = true;
            } else if (strcmp(arg, "-a") == 0 || strcmp(arg, "--all") == 0) {
                ignore_junk = false;
            } else if (strcmp(arg, "-i") == 0 || strcmp(arg, "--ignore-ds-store") == 0) {
                ignore_junk = true;
            } else if (strcmp(arg, "-f") == 0 || strcmp(arg, "--full") == 0) {
                full_hash = true;
            } else if (strcmp(arg, "-q") == 0 || strcmp(arg, "--quiet") == 0) {
                quiet = true;
            } else if (strcmp(arg, "-H") == 0 || strcmp(arg, "--algo") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "%sError:%s %s requires an algorithm (sha256, blake3, or xxh3)\n",
                            C_RED, C_RESET, arg);
                    exit_code = 2;
                    goto cleanup;
                }
                if (!parse_algo_name(argv[++i], &g_algo)) {
                    fprintf(stderr, "%sError:%s Unknown algorithm: %s (choose sha256, blake3, or xxh3)\n",
                            C_RED, C_RESET, argv[i]);
                    exit_code = 2;
                    goto cleanup;
                }
                g_algo_explicit = true;
            } else if (strncmp(arg, "--algo=", 7) == 0) {
                if (!parse_algo_name(arg + 7, &g_algo)) {
                    fprintf(stderr, "%sError:%s Unknown algorithm: %s (choose sha256, blake3, or xxh3)\n",
                            C_RED, C_RESET, arg + 7);
                    exit_code = 2;
                    goto cleanup;
                }
                g_algo_explicit = true;
            } else if (strcmp(arg, "-j") == 0 || strcmp(arg, "--jobs") == 0) {
                if (i + 1 >= argc) {
                    fprintf(stderr, "%sError:%s %s requires a number\n", C_RED, C_RESET, arg);
                    exit_code = 2;
                    goto cleanup;
                }
                char *endp = NULL;
                long v = strtol(argv[++i], &endp, 10);
                if (!endp || *endp != '\0' || v < 1 || v > MAX_THREADS) {
                    fprintf(stderr, "%sError:%s Invalid thread count: %s (use 1-%d)\n",
                            C_RED, C_RESET, argv[i], MAX_THREADS);
                    exit_code = 2;
                    goto cleanup;
                }
                num_jobs = (int)v;
            } else {
                fprintf(stderr, "%sError:%s Unknown option: %s\n", C_RED, C_RESET, arg);
                usage(stderr);
                exit_code = 2;
                goto cleanup;
            }
        } else {
            pos[pos_count++] = arg;
        }
    }

    if (!generate_mode && !check_mode && !update_mode &&
        pos_count == 1 && strcmp(pos[0], "update") == 0) {
        update_mode = true;
        pos_count = 0;
    }

    if (update_mode) {
        if (generate_mode || check_mode) {
            fprintf(stderr, "%sError:%s Cannot combine --update with -g or -c.\n", C_RED, C_RESET);
            exit_code = 2;
            goto cleanup;
        }
        if (pos_count > 0) {
            fprintf(stderr, "%sError:%s --update does not take file or folder arguments.\n", C_RED, C_RESET);
            exit_code = 2;
            goto cleanup;
        }
        exit_code = run_update_mode();
        goto cleanup;
    }

    if (generate_mode && check_mode) {
        fprintf(stderr, "%sError:%s Cannot use -g and -c together.\n", C_RED, C_RESET);
        exit_code = 2;
        goto cleanup;
    }

    if (generate_mode) {
        if (pos_count < 1) {
            usage(stderr);
            exit_code = 2;
            goto cleanup;
        }
        for (int i = 0; i < pos_count; i++) {
            int rc = run_generate_one(pos[i], ignore_junk, quiet, num_jobs);
            if (rc != 0) exit_code = rc;
        }
        goto cleanup;
    }

    if (check_mode) {
        if (pos_count != 1) {
            usage(stderr);
            exit_code = 2;
            goto cleanup;
        }
        exit_code = run_check_manifest_mode(pos[0], quiet, num_jobs);
        goto cleanup;
    }

    if (pos_count != 2) {
        usage(stderr);
        exit_code = 2;
        goto cleanup;
    }

    PathStat src_st;
    if (!query_path_stat(pos[0], &src_st)) {
        fprintf(stderr, "%sError:%s Source not found: %s\n", C_RED, C_RESET, pos[0]);
        exit_code = 2;
        goto cleanup;
    }

    if (src_st.is_dir) {
        exit_code = run_folder_mode(pos[0], pos[1], ignore_junk, full_hash, quiet, num_jobs);
    } else {
        exit_code = run_file_mode(pos[0], pos[1], full_hash, quiet, num_jobs);
    }

cleanup:
    free(pos);
#if defined(_WIN32)
    for (int i = 0; i < argc; i++) free(u8_argv[i]);
    free(u8_argv);
    if (g_bcrypt_alg) {
        BCryptCloseAlgorithmProvider(g_bcrypt_alg, 0);
        g_bcrypt_alg = NULL;
    }
#endif
    return exit_code;
}
