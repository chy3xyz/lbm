/* Shared deterministic workload for cross-language comparison (native C, clang -O2). */
/* Usage: step_c single | <iterations> */
#include <stdio.h>
#include <stdlib.h>

static unsigned long long step(unsigned long long x) {
    unsigned long long y = (x * 48271ULL + 1ULL) % 1000003ULL;
    return (y % 7ULL == 0ULL) ? y + 1ULL : y;
}

int main(int argc, char **argv) {
    unsigned long long x = 12345ULL;
    if (argc > 1 && argv[1][0] != 's') {
        unsigned long long iterations = strtoull(argv[1], NULL, 10);
        for (unsigned long long i = 0; i < iterations; ++i) {
            x = step(x);
        }
    } else {
        x = step(x);
    }
    printf("%llu\n", x);
    return 0;
}
