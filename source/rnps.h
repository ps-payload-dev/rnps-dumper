#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef RNPS_PS4
#include <ps4/klog.h>
#define RNPS_TARGET "ps4"
#else
#include <ps5/klog.h>
#define RNPS_TARGET "ps5"
#endif

#define RNPS_MAX_BUNDLE (96u * 1024u * 1024u)

void *rnps_alloc(size_t size);
void rnps_free(void *p, size_t size);

int rnps_is_container(const uint8_t *data, size_t size);
int rnps_decrypt(const uint8_t *src, uint32_t size, uint8_t *out);
void rnps_restore_authid(void);
const char *rnps_error(int code);

int rnps_read_file(const char *path, uint8_t **data, uint32_t *size);
int rnps_write_file(const char *path, const uint8_t *data, size_t size);
int rnps_mkdirs(const char *path);

void rnps_notify(const char *fmt, ...);
