#include "../third_party/blake3/blake3_impl.h"
#include "blake3_par.h"

void checkfile_blake3_subtree_cv(const uint8_t *buf, size_t len,
                                 uint64_t chunk_counter,
                                 uint8_t out_cv[BLAKE3_OUT_LEN]) {
    uint8_t cv_array[MAX_SIMD_DEGREE_OR_2 * BLAKE3_OUT_LEN];
    size_t num_cvs = blake3_compress_subtree_wide(
        buf, len, IV, chunk_counter, 0, cv_array, false);

    while (num_cvs > 1) {
        size_t pairs = num_cvs / 2;
        const uint8_t *ptrs[MAX_SIMD_DEGREE_OR_2 / 2];
        for (size_t i = 0; i < pairs; i++) {
            ptrs[i] = &cv_array[i * 2 * BLAKE3_OUT_LEN];
        }
        uint8_t next_cvs[((MAX_SIMD_DEGREE_OR_2 / 2) + 1) * BLAKE3_OUT_LEN];
        blake3_hash_many(ptrs, pairs, 1, IV, 0, false, PARENT, 0, 0, next_cvs);
        if (num_cvs & 1) {
            memcpy(&next_cvs[pairs * BLAKE3_OUT_LEN],
                   &cv_array[(num_cvs - 1) * BLAKE3_OUT_LEN],
                   BLAKE3_OUT_LEN);
            num_cvs = pairs + 1;
        } else {
            num_cvs = pairs;
        }
        memcpy(cv_array, next_cvs, num_cvs * BLAKE3_OUT_LEN);
    }
    memcpy(out_cv, cv_array, BLAKE3_OUT_LEN);
}

void checkfile_blake3_push_subtree_cv(blake3_hasher *self,
                                      const uint8_t cv[BLAKE3_OUT_LEN],
                                      uint64_t chunk_counter,
                                      uint64_t subtree_chunks) {
    /* Maintain BLAKE3 lazy-merge stack invariant using chunk_counter total */
    size_t post_merge_stack_len = (size_t)popcnt(chunk_counter);
    while (self->cv_stack_len > post_merge_stack_len) {
        uint8_t *parent_node =
            &self->cv_stack[(self->cv_stack_len - 2) * BLAKE3_OUT_LEN];
        uint32_t cv_words[8];
        memcpy(cv_words, self->key, 32);
        blake3_compress_in_place(cv_words, parent_node, BLAKE3_BLOCK_LEN, 0,
                                 self->chunk.flags | PARENT);
        store_cv_words(parent_node, cv_words);
        self->cv_stack_len -= 1;
    }
    memcpy(&self->cv_stack[self->cv_stack_len * BLAKE3_OUT_LEN], cv,
           BLAKE3_OUT_LEN);
    self->cv_stack_len += 1;
    self->chunk.chunk_counter = chunk_counter + subtree_chunks;
}
