#include "rnps.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>

#ifdef RNPS_PS4

#include <ps4/authid.h>
#include <ps4/kernel.h>

#define RNPS_IOCTL   0xC0205203UL
#define RNPS_PENDING 0x800F1125
#define RNPS_AUTHID  SCE_AUTHID_SHELLCORE

#else

#include <ps5/authid.h>
#include <ps5/kernel.h>

#define RNPS_IOCTL   0xC0105203UL
#define RNPS_PENDING 0x800F1225
#define RNPS_AUTHID  SCE_AUTHID_SHELLUI

#endif

#ifdef RNPS_PS4
typedef struct {
  void *buffer;
  uint32_t size;
  uint32_t pad;
  const uint8_t *montgomery;
  int32_t result;
  uint32_t pad2;
} rnps_args_t;
#else
typedef struct {
  void *buffer;
  uint32_t size;
  int32_t result;
} rnps_args_t;
#endif

typedef struct {
  char reserved[45];
  char message[3075];
} notify_request_t;

int sceKernelSendNotificationRequest(int device, notify_request_t *req,
                                     size_t size, int blocking);

static int escalated;
static unsigned long saved_authid;

void *rnps_alloc(size_t size) {
  void *p = mmap(NULL, size ? size : 1, PROT_READ | PROT_WRITE,
                 MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  return p == MAP_FAILED ? NULL : p;
}

void rnps_free(void *p, size_t size) {
  if (p)
    munmap(p, size ? size : 1);
}

int rnps_is_container(const uint8_t *data, size_t size) {
  return size >= 0x40 && !memcmp(data, "RNPSHEDR", 8);
}

#ifdef RNPS_PS4
static const uint8_t RSA_KEY_PREFIX[] = {0x30, 0x82, 0x01, 0x0a, 0x02,
                                         0x82, 0x01, 0x01, 0x00};

static int release_modulus(const uint8_t *bundle, uint32_t size,
                           uint8_t modulus[256]) {
  if (!rnps_is_container(bundle, size))
    return -1;
  uint32_t off, len;
  memcpy(&off, bundle + 20, 4);
  memcpy(&len, bundle + 24, 4);
  if (off >= size || len > size - off || len < sizeof(RSA_KEY_PREFIX) + 256)
    return -1;
  const uint8_t *cert = bundle + off;
  for (uint32_t i = 0; i + sizeof(RSA_KEY_PREFIX) + 256 <= len; i++) {
    if (!memcmp(cert + i, RSA_KEY_PREFIX, sizeof(RSA_KEY_PREFIX))) {
      memcpy(modulus, cert + i + sizeof(RSA_KEY_PREFIX), 256);
      return 0;
    }
  }
  return -1;
}

static void montgomery_rr(const uint8_t modulus[256], uint8_t out[256]) {
  uint32_t n[65] = {0}, v[65] = {0};
  for (int i = 0; i < 64; i++)
    n[i] = (uint32_t)modulus[255 - 4 * i] |
           (uint32_t)modulus[254 - 4 * i] << 8 |
           (uint32_t)modulus[253 - 4 * i] << 16 |
           (uint32_t)modulus[252 - 4 * i] << 24;
  v[0] = 1;
  for (int step = 0; step < 4096; step++) {
    uint32_t carry = 0;
    for (int i = 0; i < 65; i++) {
      uint32_t next = v[i] >> 31;
      v[i] = v[i] << 1 | carry;
      carry = next;
    }
    int ge = 1;
    for (int i = 64; i >= 0; i--) {
      if (v[i] != n[i]) {
        ge = v[i] > n[i];
        break;
      }
    }
    if (ge) {
      uint64_t borrow = 0;
      for (int i = 0; i < 65; i++) {
        uint64_t d = (uint64_t)v[i] - n[i] - borrow;
        v[i] = (uint32_t)d;
        borrow = (d >> 32) & 1;
      }
    }
  }
  for (int i = 0; i < 64; i++) {
    out[255 - 4 * i] = (uint8_t)v[i];
    out[254 - 4 * i] = (uint8_t)(v[i] >> 8);
    out[253 - 4 * i] = (uint8_t)(v[i] >> 16);
    out[252 - 4 * i] = (uint8_t)(v[i] >> 24);
  }
}
#endif

static int rnps_ioctl(void *buffer, uint32_t size) {
#ifdef RNPS_PS4
  uint8_t modulus[256], rr[256];
  if (release_modulus(buffer, size, modulus))
    return -EINVAL;
  montgomery_rr(modulus, rr);
  rnps_args_t args = {buffer, size, 0, rr, RNPS_PENDING, 0};
#else
  rnps_args_t args = {buffer, size, RNPS_PENDING};
#endif

  int fd = open("/dev/rnps", O_RDWR);
  if (fd < 0)
    return -errno;
  int ret = ioctl(fd, RNPS_IOCTL, &args);
  int err = errno;
  close(fd);
  return ret < 0 ? -err : args.result;
}

int rnps_decrypt(const uint8_t *src, uint32_t size, uint8_t *out) {
  if (!rnps_is_container(src, size))
    return -EINVAL;
  memcpy(out, src, size);
  int res = rnps_ioctl(out, size);
  if (res == 0 || escalated)
    return res;

  klog_printf("[rnps] decrypt returned 0x%x, retrying with a system authid\n",
              res);
  escalated = 1;
  saved_authid = kernel_get_ucred_authid(getpid());
  kernel_set_ucred_authid(getpid(), RNPS_AUTHID);
  memcpy(out, src, size);
  return rnps_ioctl(out, size);
}

void rnps_restore_authid(void) {
  if (escalated) {
    kernel_set_ucred_authid(getpid(), saved_authid);
    escalated = 0;
  }
}

const char *rnps_error(int code) {
  static char buf[64];
  if (code < 0)
    snprintf(buf, sizeof(buf), "errno %d (%s)", -code, strerror(-code));
  else
    snprintf(buf, sizeof(buf), "secure processor 0x%08x", (unsigned)code);
  return buf;
}

int rnps_read_file(const char *path, uint8_t **data, uint32_t *size) {
  *data = NULL;
  *size = 0;
  int fd = open(path, O_RDONLY);
  if (fd < 0)
    return -errno;
  struct stat st;
  if (fstat(fd, &st) || st.st_size <= 0 || st.st_size > RNPS_MAX_BUNDLE) {
    close(fd);
    return -EFBIG;
  }
  uint32_t len = (uint32_t)st.st_size;
  uint8_t *buf = rnps_alloc(len);
  if (!buf) {
    close(fd);
    return -ENOMEM;
  }
  size_t got = 0;
  while (got < len) {
    ssize_t n = read(fd, buf + got, len - got);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      break;
    got += (size_t)n;
  }
  close(fd);
  if (got != len) {
    rnps_free(buf, len);
    return -EIO;
  }
  *data = buf;
  *size = len;
  return 0;
}

int rnps_mkdirs(const char *path) {
  char tmp[1024];
  size_t len = strlen(path);
  if (len >= sizeof(tmp))
    return -ENAMETOOLONG;
  memcpy(tmp, path, len + 1);
  for (char *p = tmp + 1; *p; p++) {
    if (*p != '/')
      continue;
    *p = 0;
    if (mkdir(tmp, 0777) && errno != EEXIST)
      return -errno;
    *p = '/';
  }
  if (mkdir(tmp, 0777) && errno != EEXIST)
    return -errno;
  return 0;
}

int rnps_write_file(const char *path, const uint8_t *data, size_t size) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
  if (fd < 0)
    return -errno;
  size_t done = 0;
  while (done < size) {
    ssize_t n = write(fd, data + done, size - done);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0) {
      int err = errno ? errno : EIO;
      close(fd);
      return -err;
    }
    done += (size_t)n;
  }
  close(fd);
  return 0;
}

void rnps_notify(const char *fmt, ...) {
  notify_request_t req;
  memset(&req, 0, sizeof(req));
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(req.message, sizeof(req.message), fmt, ap);
  va_end(ap);
  klog_printf("[rnps] %s\n", req.message);
  sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}
