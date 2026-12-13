#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#  include "xxh_x86dispatch.c"
#else
typedef int checkfile_xxh_dispatch_empty_tu;
#endif
