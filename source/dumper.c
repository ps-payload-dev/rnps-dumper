#include "rnps.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>

#include "io.h"
#include "self.h"

#define OUT_ROOT "/data/rnps_dumps"
#define MAX_FILES 4096

static const char *const SCAN_ROOTS[] = {"/system_ex/rnps", "/system/rnps"};

typedef enum { F_DECRYPTED, F_PLAIN, F_COPIED, F_FAILED } status_t;

typedef struct {
  char path[512];
  uint32_t size;
  status_t status;
  char error[64];
} entry_t;

static entry_t *entries;
static int entry_count;
static FILE *log_file;

static void logmsg(const char *fmt, ...) {
  char line[768];
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(line, sizeof(line), fmt, ap);
  va_end(ap);
  klog_printf("[rnps-dumper] %s\n", line);
  if (log_file) {
    fprintf(log_file, "%s\n", line);
    fflush(log_file);
  }
}

static int ends_with(const char *s, const char *suffix) {
  size_t a = strlen(s), b = strlen(suffix);
  return a >= b && !strcasecmp(s + a - b, suffix);
}

static int wanted(const char *name) {
  return ends_with(name, ".jsbundle") || ends_with(name, ".rnps") ||
         ends_with(name, ".hbc") || ends_with(name, ".ps.bundle") ||
         !strcasecmp(name, "manifest.json");
}

static void json_string(FILE *f, const char *s) {
  fputc('"', f);
  for (; *s; s++) {
    if (*s == '"' || *s == '\\')
      fputc('\\', f);
    if ((unsigned char)*s < 0x20)
      fprintf(f, "\\u%04x", (unsigned char)*s);
    else
      fputc(*s, f);
  }
  fputc('"', f);
}

static const char *status_name(status_t s) {
  switch (s) {
  case F_DECRYPTED:
    return "decrypted";
  case F_PLAIN:
    return "plain";
  case F_COPIED:
    return "copied";
  default:
    return "failed";
  }
}

static void write_index(const char *state, int decrypted, int failed,
                        time_t started) {
  FILE *f = fopen(OUT_ROOT "/dump.json.tmp", "w");
  if (!f)
    return;
  fprintf(f, "{\n  \"tool\": \"rnps-dumper\",\n");
  fprintf(f, "  \"target\": \"%s\",\n  \"state\": \"%s\",\n", RNPS_TARGET,
          state);
  fprintf(f, "  \"started\": %ld,\n  \"finished\": %ld,\n", (long)started,
          (long)time(NULL));
  fprintf(f, "  \"decrypted\": %d,\n  \"failed\": %d,\n  \"files\": [",
          decrypted, failed);
  for (int i = 0; i < entry_count; i++) {
    fprintf(f, "%s\n    {\"path\": ", i ? "," : "");
    json_string(f, entries[i].path);
    fprintf(f, ", \"size\": %u, \"status\": \"%s\"", entries[i].size,
            status_name(entries[i].status));
    if (entries[i].error[0]) {
      fprintf(f, ", \"error\": ");
      json_string(f, entries[i].error);
    }
    fputc('}', f);
  }
  fprintf(f, "\n  ]\n}\n");
  fclose(f);
  rename(OUT_ROOT "/dump.json.tmp", OUT_ROOT "/dump.json");
}

static int system_wanted(const char *name) {
  return ends_with(name, ".dll.sprx") || ends_with(name, ".exe.sprx") ||
         ends_with(name, ".sdll") || ends_with(name, ".sexe") ||
         ends_with(name, "_aot.sprx") || ends_with(name, ".dll") ||
         ends_with(name, ".exe") || ends_with(name, ".rco");
}

static entry_t *begin_entry(const char *src, char *dst, size_t dst_size) {
  if (entry_count >= MAX_FILES)
    return NULL;
  entry_t *e = &entries[entry_count++];
  memset(e, 0, sizeof(*e));
  snprintf(e->path, sizeof(e->path), "%s", src);

  snprintf(dst, dst_size, OUT_ROOT "%s", src);
  char dir[1024];
  snprintf(dir, sizeof(dir), "%s", dst);
  char *slash = strrchr(dir, '/');
  if (slash)
    *slash = 0;
  int rc = rnps_mkdirs(dir);
  if (rc) {
    e->status = F_FAILED;
    snprintf(e->error, sizeof(e->error), "mkdir: %s", rnps_error(rc));
    logmsg("%s: %s", src, e->error);
    return NULL;
  }
  return e;
}

static void dump_file(const char *src) {
  char dst[1024];
  entry_t *e = begin_entry(src, dst, sizeof(dst));
  if (!e)
    return;

  int rc;
  uint8_t *data;
  uint32_t size;
  rc = rnps_read_file(src, &data, &size);
  if (rc) {
    e->status = F_FAILED;
    snprintf(e->error, sizeof(e->error), "read: %s", rnps_error(rc));
    logmsg("%s: %s", src, e->error);
    return;
  }
  e->size = size;

  const uint8_t *out = data;
  uint8_t *work = NULL;
  if (rnps_is_container(data, size)) {
    work = rnps_alloc(size);
    if (!work) {
      rc = -ENOMEM;
    } else {
      rc = rnps_decrypt(data, size, work);
      out = work;
    }
    if (rc) {
      e->status = F_FAILED;
      snprintf(e->error, sizeof(e->error), "%s", rnps_error(rc));
      logmsg("%s: decrypt failed, %s", src, e->error);
      rnps_free(work, size);
      rnps_free(data, size);
      return;
    }
    e->status = F_DECRYPTED;
  } else {
    e->status = ends_with(src, "manifest.json") ? F_COPIED : F_PLAIN;
  }

  rc = rnps_write_file(dst, out, size);
  if (rc) {
    e->status = F_FAILED;
    snprintf(e->error, sizeof(e->error), "write: %s", rnps_error(rc));
  }
  logmsg("%s: %s (%u bytes)", src, rc ? e->error : status_name(e->status),
         size);
  rnps_free(work, size);
  rnps_free(data, size);
}

static void dump_system_file(const char *src) {
  char dst[1024];
  entry_t *e = begin_entry(src, dst, sizeof(dst));
  if (!e)
    return;

  int in = open(src, O_RDONLY);
  int out = in < 0 ? -1 : open(dst, O_RDWR | O_CREAT | O_TRUNC, 0666);
  struct stat st;
  if (in < 0 || out < 0 || fstat(in, &st)) {
    e->status = F_FAILED;
    snprintf(e->error, sizeof(e->error), "open: %s", strerror(errno));
  } else if (self_is_valid(src) == 1) {
    e->size = (uint32_t)st.st_size;
    e->status = F_DECRYPTED;
    if (self_extract_elf(in, out) && errno != EBADMSG) {
      e->status = F_FAILED;
      snprintf(e->error, sizeof(e->error), "self: %s", strerror(errno));
    }
  } else {
    e->size = (uint32_t)st.st_size;
    e->status = ends_with(src, ".rco") ? F_COPIED : F_PLAIN;
    if (io_ncopy(in, out, st.st_size)) {
      e->status = F_FAILED;
      snprintf(e->error, sizeof(e->error), "copy: %s", strerror(errno));
    }
  }
  if (in >= 0)
    close(in);
  if (out >= 0)
    close(out);
  logmsg("%s: %s%s%s (%u bytes)", src, status_name(e->status),
         e->error[0] ? ", " : "", e->error, e->size);
}

static void dump_system_dir(const char *path, int resource) {
  DIR *d = opendir(path);
  if (!d)
    return;
  struct dirent *de;
  while ((de = readdir(d))) {
    if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
      continue;
    char full[1024];
    snprintf(full, sizeof(full), "%s/%s", path, de->d_name);
    struct stat st;
    if (stat(full, &st))
      continue;
    if (S_ISREG(st.st_mode) && system_wanted(de->d_name))
      dump_system_file(full);
    else if (S_ISDIR(st.st_mode) && resource &&
             !strcasecmp(de->d_name, "resource"))
      dump_system_dir(full, 0);
  }
  closedir(d);
}

static void dump_system_apps(const char *parent) {
  DIR *d = opendir(parent);
  if (!d)
    return;
  struct dirent *de;
  while ((de = readdir(d))) {
    if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
      continue;
    char app[1024];
    snprintf(app, sizeof(app), "%s/%s", parent, de->d_name);
    struct stat st;
    if (stat(app, &st) || !S_ISDIR(st.st_mode))
      continue;
    dump_system_dir(app, 0);
    char psm[1100];
    snprintf(psm, sizeof(psm), "%s/psm/Application", app);
    dump_system_dir(psm, 1);
  }
  closedir(d);
}

static void walk(const char *path, int depth) {
  if (depth > 8)
    return;
  DIR *d = opendir(path);
  if (!d)
    return;
  struct dirent *de;
  while ((de = readdir(d))) {
    if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
      continue;
    char full[1024];
    snprintf(full, sizeof(full), "%s/%s", path, de->d_name);
    struct stat st;
    if (stat(full, &st))
      continue;
    if (S_ISDIR(st.st_mode))
      walk(full, depth + 1);
    else if (S_ISREG(st.st_mode) && wanted(de->d_name))
      dump_file(full);
  }
  closedir(d);
}

int main(void) {
  time_t started = time(NULL);
  if (rnps_mkdirs(OUT_ROOT)) {
    rnps_notify("RNPS dumper: cannot create " OUT_ROOT);
    return -1;
  }
  entries = calloc(MAX_FILES, sizeof(entry_t));
  if (!entries) {
    rnps_notify("RNPS dumper: out of memory");
    return -1;
  }
  log_file = fopen(OUT_ROOT "/dump.log", "w");
  write_index("running", 0, 0, started);
  rnps_notify("RNPS dumper: decrypting bundles...");
  logmsg("rnps-dumper on %s, output %s", RNPS_TARGET,
         OUT_ROOT);

  for (size_t i = 0; i < sizeof(SCAN_ROOTS) / sizeof(SCAN_ROOTS[0]); i++)
    walk(SCAN_ROOTS[i], 0);

  rnps_notify("RNPS dumper: decrypting system libraries...");
  dump_system_dir("/system/common/lib", 0);
  dump_system_dir("/system_ex/common_ex/lib", 0);
  dump_system_apps("/system_ex/app");
  dump_system_apps("/system/vsh/app");
  dump_system_apps("/system/vsh");

  int decrypted = 0, failed = 0;
  for (int i = 0; i < entry_count; i++) {
    if (entries[i].status == F_DECRYPTED)
      decrypted++;
    else if (entries[i].status == F_FAILED)
      failed++;
  }
  rnps_restore_authid();
  write_index("done", decrypted, failed, started);
  logmsg("done: %d files, %d decrypted, %d failed in %ld s", entry_count,
         decrypted, failed, (long)(time(NULL) - started));
  if (log_file)
    fclose(log_file);

  if (failed)
    rnps_notify("RNPS dumper: %d files decrypted, %d failed\nSaved to " OUT_ROOT,
                decrypted, failed);
  else
    rnps_notify("RNPS dumper: %d files decrypted\nSaved to " OUT_ROOT,
                decrypted);
  free(entries);
  return 0;
}
