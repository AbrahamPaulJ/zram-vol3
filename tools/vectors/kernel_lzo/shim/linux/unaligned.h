/* Userspace shim: unaligned little-endian access (x86_64 semantics). */
#pragma once
#include <string.h>
#include <stdint.h>
static inline uint32_t get_unaligned_le32(const void *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline void put_unaligned_le32(uint32_t v, void *p) { memcpy(p, &v, 4); }
static inline void put_unaligned_le16(uint16_t v, void *p) { memcpy(p, &v, 2); }
#define get_unaligned(ptr) ({ __typeof__((__typeof__(*(ptr)))0) _v; memcpy(&_v, (ptr), sizeof(_v)); _v; })
#define put_unaligned(val, ptr) ({ __typeof__(*(ptr)) _v = (val); memcpy((ptr), &_v, sizeof(_v)); (void)0; })
