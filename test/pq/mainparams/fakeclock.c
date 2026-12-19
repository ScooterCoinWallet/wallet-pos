/*
 * Minimal user-space accelerated realtime clock for the isolated PQ test rig.
 * Build as a private LD_PRELOAD library; never install it system-wide.
 * Only realtime is changed. Monotonic clocks and sleeps keep real durations.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/time.h>
#include <time.h>

static uint64_t real_anchor_ns;
static uint64_t fake_anchor_ns;
static uint64_t scale;
static int configured;
static int failed;

static uint64_t real_now_ns(void)
{
    struct timespec ts;
    int (*real_clock_gettime)(clockid_t, struct timespec *);
    real_clock_gettime = dlsym(RTLD_NEXT, "clock_gettime");
    if (real_clock_gettime == NULL || real_clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        failed = 1;
        return 0;
    }
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static uint64_t parse_env(const char *name)
{
    const char *text = getenv(name);
    char *end = NULL;
    unsigned long long value;
    if (text == NULL || *text == '\0') {
        failed = 1;
        return 0;
    }
    value = strtoull(text, &end, 10);
    if (end == NULL || *end != '\0') {
        failed = 1;
        return 0;
    }
    return (uint64_t)value;
}

__attribute__((constructor)) static void configure_fakeclock(void)
{
    real_anchor_ns = parse_env("PQ_FAKE_REAL_NS");
    fake_anchor_ns = parse_env("PQ_FAKE_EPOCH_NS");
    scale = parse_env("PQ_FAKE_SCALE");
    if (scale == 0 || scale > 1024) {
        failed = 1;
    }
    configured = 1;
}

static uint64_t adjusted_ns(void)
{
    uint64_t now;
    __int128 adjusted;
    if (!configured || failed) {
        return real_now_ns();
    }
    now = real_now_ns();
    if (failed) {
        return now;
    }
    adjusted = (__int128)fake_anchor_ns + ((__int128)now - (__int128)real_anchor_ns) * scale;
    if (adjusted < 0 || adjusted > ((__int128)UINT64_MAX)) {
        failed = 1;
        return now;
    }
    return (uint64_t)adjusted;
}

static void split_ns(uint64_t value, struct timespec *ts)
{
    ts->tv_sec = (time_t)(value / UINT64_C(1000000000));
    ts->tv_nsec = (long)(value % UINT64_C(1000000000));
}

time_t time(time_t *result)
{
    time_t value = (time_t)(adjusted_ns() / UINT64_C(1000000000));
    if (result != NULL) {
        *result = value;
    }
    return value;
}

int gettimeofday(struct timeval *tv, void *tz)
{
    struct timespec ts;
    (void)tz;
    split_ns(adjusted_ns(), &ts);
    tv->tv_sec = ts.tv_sec;
    tv->tv_usec = ts.tv_nsec / 1000;
    return 0;
}

int clock_gettime(clockid_t id, struct timespec *ts)
{
    int (*real_clock_gettime)(clockid_t, struct timespec *);
    if (id == CLOCK_REALTIME
#ifdef CLOCK_REALTIME_COARSE
        || id == CLOCK_REALTIME_COARSE
#endif
    ) {
        split_ns(adjusted_ns(), ts);
        return 0;
    }
    real_clock_gettime = dlsym(RTLD_NEXT, "clock_gettime");
    if (real_clock_gettime == NULL) {
        return -1;
    }
    return real_clock_gettime(id, ts);
}

int timespec_get(struct timespec *ts, int base)
{
    if (base == TIME_UTC) {
        split_ns(adjusted_ns(), ts);
        return base;
    }
    return 0;
}
