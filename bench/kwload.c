// Workload generator for kernelwatch benchmarks.
//   kwload rate <exec|open|connect> <per_sec> <seconds> <threads> [path]
//   kwload lat  <exec|open|connect> <samples> <batch> [path]
// "rate" prints: ops,seconds,achieved_per_sec,cpu_percent,errors
// "lat" prints: samples,batch,mean_ns,p50_ns,p99_ns  (per operation)
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <pthread.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
enum { EXEC, OPEN, CONNECT };
static int kind;
static const char *path = "/etc/hostname";

static uint64_t now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000000ull + t.tv_nsec;
}

typedef struct {
  int lfd;
  struct sockaddr_in addr;
  double rate;
  uint64_t start, dur;
  long ops, errors;
} worker;

static void setup(worker *w) {
  if (kind != CONNECT) return;
  w->lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
  w->addr.sin_family = AF_INET;
  w->addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t l = sizeof w->addr;
  if (bind(w->lfd, (void *)&w->addr, l) || listen(w->lfd, 128) || getsockname(w->lfd, (void *)&w->addr, &l)) {
    perror("listen");
    exit(1);
  }
}

// Returns nanoseconds spent in the traced operation, or -1.
static int64_t op(worker *w) {
  uint64_t t0, t1;
  if (kind == OPEN) {
    t0 = now();
    long fd = syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC, 0);
    t1 = now();
    if (fd < 0) return -1;
    close(fd);
  } else if (kind == EXEC) {
    pid_t pid;
    char *argv[] = {"true", NULL};
    t0 = now();
    if (posix_spawn(&pid, "/bin/true", NULL, NULL, argv, environ)) return -1;
    // Timed through exit, which is steadier than the moment spawn returns.
    waitpid(pid, NULL, 0);
    t1 = now();
  } else {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    // Reset on close so high rates do not exhaust ports in TIME_WAIT.
    struct linger lg = {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    t0 = now();
    int r = connect(fd, (void *)&w->addr, sizeof w->addr);
    t1 = now();
    if (r) { close(fd); return -1; }
    int a = accept(w->lfd, NULL, NULL);
    close(fd);
    if (a >= 0) close(a);
  }
  return t1 - t0;
}

static void *run(void *arg) {
  worker *w = arg;
  for (long i = 0;; i++) {
    uint64_t due = w->start + (uint64_t)(i * 1e9 / w->rate);
    if (due >= w->start + w->dur || now() >= w->start + w->dur) break;
    uint64_t n = now();
    if (due > n + 50000) {
      struct timespec ts = {due / 1000000000ull, due % 1000000000ull};
      clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
    }
    if (op(w) < 0) w->errors++; else w->ops++;
  }
  return NULL;
}

static int cmp(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return (x > y) - (x < y);
}

static double cpu(void) {
  struct rusage a, b;
  getrusage(RUSAGE_SELF, &a);
  getrusage(RUSAGE_CHILDREN, &b);
  return a.ru_utime.tv_sec + a.ru_stime.tv_sec + b.ru_utime.tv_sec + b.ru_stime.tv_sec +
         (a.ru_utime.tv_usec + a.ru_stime.tv_usec + b.ru_utime.tv_usec + b.ru_stime.tv_usec) / 1e6;
}

int main(int argc, char **argv) {
  if (argc < 5) { fprintf(stderr, "usage: kwload rate|lat exec|open|connect ...\n"); return 2; }
  kind = !strcmp(argv[2], "exec") ? EXEC : !strcmp(argv[2], "open") ? OPEN : !strcmp(argv[2], "connect") ? CONNECT : -1;
  if (kind < 0) return 2;
  if (!strcmp(argv[1], "rate") && argc >= 6) {
    double rate = atof(argv[3]), secs = atof(argv[4]);
    int n = atoi(argv[5]);
    if (argc > 6) path = argv[6];
    if (rate <= 0 || secs <= 0 || n < 1 || n > 256) return 2;
    worker *w = calloc(n, sizeof *w);
    pthread_t th[256];
    for (int i = 0; i < n; i++) setup(&w[i]);
    uint64_t start = now();
    for (int i = 0; i < n; i++) {
      w[i].rate = rate / n; w[i].start = start; w[i].dur = secs * 1e9;
      pthread_create(&th[i], NULL, run, &w[i]);
    }
    long ops = 0, err = 0;
    for (int i = 0; i < n; i++) { pthread_join(th[i], NULL); ops += w[i].ops; err += w[i].errors; }
    double el = (now() - start) / 1e9;
    printf("%ld,%.3f,%.1f,%.1f,%ld\n", ops, el, ops / el, cpu() / el * 100, err);
    return 0;
  }
  if (!strcmp(argv[1], "lat")) {
    int n = atoi(argv[3]), batch = atoi(argv[4]);
    if (argc > 5) path = argv[5];
    if (n < 1 || batch < 1) return 2;
    worker w = {0};
    setup(&w);
    double *s = calloc(n, sizeof *s), sum = 0;
    for (int i = 0; i < n / 10 + 10; i++) op(&w);
    for (int i = 0; i < n; i++) {
      int64_t t = 0;
      for (int j = 0; j < batch; j++) {
        int64_t d = op(&w);
        if (d < 0) { perror("op"); return 1; }
        t += d;
      }
      s[i] = (double)t / batch;
      sum += s[i];
    }
    qsort(s, n, sizeof *s, cmp);
    printf("%d,%d,%.1f,%.1f,%.1f\n", n, batch, sum / n, s[n / 2], s[(int)(n * 0.99)]);
    return 0;
  }
  return 2;
}
