#pragma once

#include <array>
#include <cstddef>
#include <string_view>

template <std::size_t N>
class ObfuscatedString {
public:
    constexpr explicit ObfuscatedString(const char (&plain)[N], unsigned char seed = 0x5b)
        : seed_(seed) {
        for (std::size_t i = 0; i < N; ++i) {
            data_[i] = static_cast<char>(static_cast<unsigned char>(plain[i]) ^ mask_at(i));
        }
    }

    constexpr std::size_t size() const { return N; }

    // Decodes into `out` (must be at least N bytes). The returned view excludes the
    // trailing NUL, which `out` still carries at index N - 1.
    std::string_view decode(char (&out)[N]) const {
        for (std::size_t i = 0; i < N; ++i) {
            out[i] = static_cast<char>(static_cast<unsigned char>(data_[i]) ^ mask_at(i));
        }
        return std::string_view(out, N - 1);
    }

private:
    constexpr unsigned char mask_at(std::size_t i) const {
        return static_cast<unsigned char>(seed_ + static_cast<unsigned char>(i * 0x9dU));
    }

    std::array<char, N> data_{};
    unsigned char seed_;
};

template <std::size_t N>
inline void wipe_buffer(char (&buf)[N]) {
    volatile char* p = buf;
    for (std::size_t i = 0; i < N; ++i) p[i] = 0;
}

inline void wipe_buffer(void* buf, std::size_t len) {
    volatile unsigned char* p = static_cast<volatile unsigned char*>(buf);
    for (std::size_t i = 0; i < len; ++i) p[i] = 0;
}

// Shared obfuscated identifiers.
inline constexpr ObfuscatedString kSelfLibraryName("libzygisk.so", 0x6b);
