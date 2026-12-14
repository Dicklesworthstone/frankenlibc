#pragma once

#include <cstdio>

// WS8 compares stdout with the ordinary host run. Keep mapping evidence separate.
inline bool save_ws8_maps(const char *path) {
    std::FILE *input = std::fopen("/proc/self/maps", "r");
    if (!input) return false;
    std::FILE *output = std::fopen(path, "wx");
    if (!output) {
        std::fclose(input);
        return false;
    }
    char buffer[4096];
    bool ok = true;
    while (std::size_t n = std::fread(buffer, 1, sizeof(buffer), input)) {
        if (std::fwrite(buffer, 1, n, output) != n) {
            ok = false;
            break;
        }
    }
    if (std::ferror(input)) ok = false;
    if (std::fclose(input)) ok = false;
    if (std::fclose(output)) ok = false;
    return ok;
}
