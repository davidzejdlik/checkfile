#ifndef CHECKFILE_BLAKE3_PAR_H
#define CHECKFILE_BLAKE3_PAR_H

#include <stddef.h>
#include <stdint.h>
#include "../third_party/blake3/blake3.h"

void checkfile_blake3_subtree_cv(const uint8_t *buf, size_t len,
                                 uint64_t chunk_counter,
                                 uint8_t out_cv[BLAKE3_OUT_LEN]);

void checkfile_blake3_push_subtree_cv(blake3_hasher *self,
                                      const uint8_t cv[BLAKE3_OUT_LEN],
                                      uint64_t chunk_counter,
                                      uint64_t subtree_chunks);

#endif /* CHECKFILE_BLAKE3_PAR_H */
