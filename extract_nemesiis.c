#define _POSIX_C_SOURCE 200809L
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <zlib.h>

#define INITIAL_LINE_CAP 8192
#define HASH_BUCKETS 4096

typedef struct IpEntry {
    char *ip;
    size_t count;
    struct IpEntry *next;
} IpEntry;

typedef struct {
    IpEntry *buckets[HASH_BUCKETS];
    size_t unique_count;
} IpTable;

static unsigned long fnv1a_hash(const char *s) {
    unsigned long h = 14695981039346656037UL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (unsigned long)(*p);
        h *= 1099511628211UL;
    }
    return h;
}

static void ip_table_add(IpTable *t, const char *ip) {
    unsigned long idx = fnv1a_hash(ip) % HASH_BUCKETS;
    for (IpEntry *cur = t->buckets[idx]; cur; cur = cur->next) {
        if (strcmp(cur->ip, ip) == 0) {
            cur->count++;
            return;
        }
    }

    IpEntry *node = calloc(1, sizeof(IpEntry));
    if (!node) {
        perror("calloc");
        exit(EXIT_FAILURE);
    }
    node->ip = strdup(ip);
    if (!node->ip) {
        perror("strdup");
        exit(EXIT_FAILURE);
    }
    node->count = 1;
    node->next = t->buckets[idx];
    t->buckets[idx] = node;
    t->unique_count++;
}

static void ip_table_free(IpTable *t) {
    for (size_t i = 0; i < HASH_BUCKETS; i++) {
        IpEntry *cur = t->buckets[i];
        while (cur) {
            IpEntry *next = cur->next;
            free(cur->ip);
            free(cur);
            cur = next;
        }
    }
}

static int contains_ci(const char *haystack, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen == 0) return 1;

    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int is_nemesiis_attempt(const char *line) {
    static const char *indicators[] = {
        "NEMESIIS-RCE",
        "NEMESIIS",
        "/(X(A))",
        "WinSxS",
        "System.Environment.MachineName",
        "autohunt",
        "iispost"
    };
    size_t n = sizeof(indicators) / sizeof(indicators[0]);
    for (size_t i = 0; i < n; i++) {
        if (contains_ci(line, indicators[i])) {
            return 1;
        }
    }
    return 0;
}

static int extract_client_ip(const char *line, char *out, size_t out_sz) {
    while (*line && isspace((unsigned char)*line)) line++;
    size_t i = 0;
    while (*line && !isspace((unsigned char)*line) && i + 1 < out_sz) {
        out[i++] = *line++;
    }
    out[i] = '\0';
    return i > 0;
}

/* Reads a full line from a gzFile even if it exceeds buffer size. */
static int gz_read_line(gzFile fp, char **buf, size_t *cap) {
    size_t len = 0;
    (*buf)[0] = '\0';

    while (1) {
        if (len + 2 >= *cap) {
            size_t new_cap = (*cap) * 2;
            char *tmp = realloc(*buf, new_cap);
            if (!tmp) {
                perror("realloc");
                exit(EXIT_FAILURE);
            }
            *buf = tmp;
            *cap = new_cap;
        }

        if (!gzgets(fp, *buf + len, (int)(*cap - len))) {
            int err = 0;
            gzerror(fp, &err);
            if (err != Z_OK && err != Z_STREAM_END) {
                fprintf(stderr, "zlib read error (%d)\n", err);
                return -1;
            }
            return (len > 0) ? 1 : 0;
        }

        len += strlen(*buf + len);
        if (len > 0 && (*buf)[len - 1] == '\n') {
            return 1;
        }
    }
}

static int cmp_entries_desc(const void *a, const void *b) {
    const IpEntry *ea = *(const IpEntry *const *)a;
    const IpEntry *eb = *(const IpEntry *const *)b;
    if (eb->count != ea->count) {
        return (eb->count > ea->count) ? 1 : -1;
    }
    return strcmp(ea->ip, eb->ip);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <log_file> [log_file2 ...]\n", argv[0]);
        return EXIT_FAILURE;
    }

    IpTable table = {0};
    size_t cap = INITIAL_LINE_CAP;
    char *line = malloc(cap);
    if (!line) {
        perror("malloc");
        return EXIT_FAILURE;
    }

    size_t total_matches = 0;

    for (int i = 1; i < argc; i++) {
        gzFile fp = gzopen(argv[i], "rb");
        if (!fp) {
            fprintf(stderr, "Failed to open %s: %s\n", argv[i], strerror(errno));
            continue;
        }

        int rc;
        while ((rc = gz_read_line(fp, &line, &cap)) > 0) {
            if (is_nemesiis_attempt(line)) {
                char ip[128];
                if (extract_client_ip(line, ip, sizeof(ip))) {
                    ip_table_add(&table, ip);
                    total_matches++;
                }
            }
        }
        gzclose(fp);
    }

    if (table.unique_count > 0) {
        IpEntry **arr = malloc(table.unique_count * sizeof(IpEntry *));
        if (!arr) {
            perror("malloc");
            free(line);
            ip_table_free(&table);
            return EXIT_FAILURE;
        }

        size_t k = 0;
        for (size_t i = 0; i < HASH_BUCKETS; i++) {
            for (IpEntry *cur = table.buckets[i]; cur; cur = cur->next) {
                arr[k++] = cur;
            }
        }

        qsort(arr, table.unique_count, sizeof(IpEntry *), cmp_entries_desc);

        printf("COUNT\tIP\n");
        for (size_t i = 0; i < table.unique_count; i++) {
            printf("%zu\t%s\n", arr[i]->count, arr[i]->ip);
        }
        free(arr);
    }

    fprintf(stderr, "Total matching lines: %zu | Unique IPs: %zu\n",
            total_matches, table.unique_count);

    free(line);
    ip_table_free(&table);
    return EXIT_SUCCESS;
}
