// Deterministic Scrypt-1024/1/1 nonce search for the isolated main-parameter rig.
// The workers search fixed-size consecutive chunks in lockstep. The first round
// containing a proof therefore always returns the lowest nonce in that round,
// independently of thread scheduling.
#define _XOPEN_SOURCE 700
#include <errno.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define HEADER_SIZE 80
#define DIGEST_SIZE 32
#define MAX_WORKERS 32

typedef struct {
    unsigned char header[HEADER_SIZE];
    unsigned char target[DIGEST_SIZE];
    uint64_t round;
    uint32_t chunk;
    int workers;
    pthread_barrier_t barrier;
    atomic_int failed;
    uint64_t hashes[MAX_WORKERS];
    uint64_t round_hashes[MAX_WORKERS];
    uint32_t nonce[MAX_WORKERS];
    unsigned char digest[MAX_WORKERS][DIGEST_SIZE];
    int found[MAX_WORKERS];
} search_state;

static double monotonic_seconds(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(2);
    }
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1000000000.0;
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode_hex(const char *text, unsigned char *output, size_t size) {
    if (strlen(text) != size * 2) return 0;
    for (size_t i = 0; i < size; ++i) {
        int high = hex_nibble(text[i * 2]);
        int low = hex_nibble(text[i * 2 + 1]);
        if (high < 0 || low < 0) return 0;
        output[i] = (unsigned char)((high << 4) | low);
    }
    return 1;
}

static void store_le32(unsigned char *p, uint32_t value) {
    p[0] = (unsigned char)value;
    p[1] = (unsigned char)(value >> 8);
    p[2] = (unsigned char)(value >> 16);
    p[3] = (unsigned char)(value >> 24);
}

/* Compact target to 32 little-endian bytes, including negative/overflow checks. */
static int compact_target(uint32_t bits, unsigned char target[DIGEST_SIZE]) {
    uint32_t size = bits >> 24;
    uint32_t word = bits & 0x007fffffU;
    int negative = (bits & 0x00800000U) != 0 && word != 0;
    memset(target, 0, DIGEST_SIZE);
    if (negative || word == 0) return 0;
    if (size <= 3) {
        word >>= 8 * (3 - size);
        if (word == 0) return 0;
        for (uint32_t i = 0; i < 3; ++i) target[i] = (unsigned char)(word >> (8 * i));
    } else {
        if (size > DIGEST_SIZE + 2) return 0;
        for (uint32_t i = 0; i < 3; ++i) {
            uint32_t position = size - 3 + i;
            if (position < DIGEST_SIZE) target[position] = (unsigned char)(word >> (8 * i));
            else if ((word >> (8 * i)) != 0) return 0;
        }
    }
    return 1;
}

static int digest_meets_target(const unsigned char digest[DIGEST_SIZE],
                               const unsigned char target[DIGEST_SIZE]) {
    for (int i = DIGEST_SIZE - 1; i >= 0; --i) {
        if (digest[i] < target[i]) return 1;
        if (digest[i] > target[i]) return 0;
    }
    return 1;
}

typedef struct {
    search_state *state;
    int id;
} worker_arg;

static void *search_worker(void *opaque) {
    worker_arg *arg = (worker_arg *)opaque;
    search_state *state = arg->state;
    const int id = arg->id;
    for (uint64_t round = 0;; ++round) {
        if (id == 0) state->round = round;
        uint64_t first = (round * (uint64_t)state->workers + (uint64_t)id) * state->chunk;
        unsigned char header[HEADER_SIZE];
        memcpy(header, state->header, HEADER_SIZE);
        state->found[id] = 0;
        state->round_hashes[id] = 0;
        for (uint32_t offset = 0; offset < state->chunk; ++offset) {
            uint64_t candidate64 = first + offset;
            if (candidate64 > UINT32_MAX) {
                atomic_store(&state->failed, 1);
                break;
            }
            uint32_t candidate = (uint32_t)candidate64;
            store_le32(header + 76, candidate);
            unsigned char digest[DIGEST_SIZE];
            if (EVP_PBE_scrypt((const char *)header, HEADER_SIZE,
                               (const unsigned char *)header, HEADER_SIZE,
                               1024, 1, 1, 16 * 1024 * 1024,
                               digest, DIGEST_SIZE) != 1) {
                atomic_store(&state->failed, 1);
                break;
            }
            ++state->round_hashes[id];
            if (digest_meets_target(digest, state->target)) {
                state->nonce[id] = candidate;
                memcpy(state->digest[id], digest, DIGEST_SIZE);
                state->found[id] = 1;
                break;
            }
        }
        state->hashes[id] += state->round_hashes[id];
        int barrier_result = pthread_barrier_wait(&state->barrier);
        if (barrier_result != 0 && barrier_result != PTHREAD_BARRIER_SERIAL_THREAD) {
            atomic_store(&state->failed, 1);
            return NULL;
        }
        int any = atomic_load(&state->failed);
        for (int i = 0; i < state->workers; ++i) any |= state->found[i];
        if (any) break;
        /* Keep every found flag stable until all workers have observed it.
         * Without this second barrier a fast worker could clear its proof at
         * the next round before a slower worker read it, losing the solution
         * and leaving the workers searching different logical rounds. */
        barrier_result = pthread_barrier_wait(&state->barrier);
        if (barrier_result != 0 && barrier_result != PTHREAD_BARRIER_SERIAL_THREAD) {
            atomic_store(&state->failed, 1);
            return NULL;
        }
    }
    return NULL;
}

static void print_reversed_hex(const unsigned char *bytes, size_t size) {
    for (size_t i = size; i > 0; --i) printf("%02x", bytes[i - 1]);
}

int main(int argc, char **argv) {
    const char *header_hex = NULL;
    const char *bits_hex = NULL;
    int workers = 4;
    uint32_t chunk = 256;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--header") == 0 && i + 1 < argc) header_hex = argv[++i];
        else if (strcmp(argv[i], "--bits") == 0 && i + 1 < argc) bits_hex = argv[++i];
        else if (strcmp(argv[i], "--workers") == 0 && i + 1 < argc) workers = atoi(argv[++i]);
        else if (strcmp(argv[i], "--chunk") == 0 && i + 1 < argc) {
            unsigned long value = strtoul(argv[++i], NULL, 10);
            chunk = (uint32_t)value;
        } else {
            fprintf(stderr, "usage: scrypt_miner --header HEX80 --bits HEX4 [--workers 1..32] [--chunk N]\n");
            return 2;
        }
    }
    if (!header_hex || !bits_hex || strlen(bits_hex) != 8 || workers < 1 ||
        workers > MAX_WORKERS || chunk < 1 || chunk > 65536) {
        fprintf(stderr, "invalid scrypt_miner arguments\n");
        return 2;
    }
    search_state state;
    memset(&state, 0, sizeof(state));
    if (!decode_hex(header_hex, state.header, HEADER_SIZE)) {
        fprintf(stderr, "invalid header\n");
        return 2;
    }
    unsigned char bits_bytes[4];
    if (!decode_hex(bits_hex, bits_bytes, 4)) {
        fprintf(stderr, "invalid bits\n");
        return 2;
    }
    uint32_t bits = ((uint32_t)bits_bytes[0] << 24) | ((uint32_t)bits_bytes[1] << 16) |
                    ((uint32_t)bits_bytes[2] << 8) | bits_bytes[3];
    if (!compact_target(bits, state.target)) {
        fprintf(stderr, "invalid compact target\n");
        return 2;
    }
    state.workers = workers;
    state.chunk = chunk;
    atomic_init(&state.failed, 0);
    if (pthread_barrier_init(&state.barrier, NULL, (unsigned)workers) != 0) {
        fprintf(stderr, "pthread_barrier_init failed\n");
        return 2;
    }
    pthread_t threads[MAX_WORKERS];
    worker_arg args[MAX_WORKERS];
    double started = monotonic_seconds();
    for (int i = 0; i < workers; ++i) {
        args[i].state = &state;
        args[i].id = i;
        int error = pthread_create(&threads[i], NULL, search_worker, &args[i]);
        if (error != 0) {
            fprintf(stderr, "pthread_create: %s\n", strerror(error));
            return 2;
        }
    }
    for (int i = 0; i < workers; ++i) pthread_join(threads[i], NULL);
    double elapsed = monotonic_seconds() - started;
    if (atomic_load(&state.failed)) {
        fprintf(stderr, "nonce space exhausted or scrypt failed\n");
        return 1;
    }
    int selected = -1;
    for (int i = 0; i < workers; ++i) {
        if (state.found[i] && (selected < 0 || state.nonce[i] < state.nonce[selected])) selected = i;
    }
    if (selected < 0) {
        fprintf(stderr, "no proof found\n");
        return 1;
    }
    uint64_t hashes = 0;
    printf("{\"nonce\":%" PRIu32 ",\"pow_hash\":\"", state.nonce[selected]);
    print_reversed_hex(state.digest[selected], DIGEST_SIZE);
    printf("\",\"elapsed_seconds\":%.9f,\"workers\":%d,\"chunk\":%u,\"round\":%" PRIu64
           ",\"hashes\":", elapsed, workers, chunk, state.round);
    /* The per-worker list makes per-core throughput and determinism auditable. */
    printf("[");
    for (int i = 0; i < workers; ++i) {
        hashes += state.hashes[i];
        printf("%s%" PRIu64, i ? "," : "", state.hashes[i]);
    }
    printf("],\"total_hashes\":%" PRIu64 "}\n", hashes);
    pthread_barrier_destroy(&state.barrier);
    return 0;
}
