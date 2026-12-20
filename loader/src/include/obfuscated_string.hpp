#pragma once

#include <array>
#include <cstddef>
#include <span>
#include <string>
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
    std::string_view decode(char (&out)[N]) const noexcept {
        // Volatile reads prevent the optimizer from constant-folding XOR decoding back
        // into plaintext literals in .rodata or immediate operands in .text under -Oz -flto.
        const volatile unsigned char seed = seed_;
        const volatile char* src = data_.data();
        for (std::size_t i = 0; i < N; ++i) {
            const unsigned char mask =
                static_cast<unsigned char>(seed + static_cast<unsigned char>(i * 0x9dU));
            out[i] = static_cast<char>(static_cast<unsigned char>(src[i]) ^ mask);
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

inline void wipe_buffer(void* buf, std::size_t len) noexcept {
    if (buf == nullptr || len == 0) return;
    volatile unsigned char* p = static_cast<volatile unsigned char*>(buf);
    for (std::size_t i = 0; i < len; ++i) p[i] = 0;
}

template <std::size_t N>
inline void wipe_buffer(char (&buf)[N]) noexcept {
    wipe_buffer(static_cast<void*>(buf), N);
}

inline void wipe_buffer(std::span<std::byte> buf) noexcept {
    wipe_buffer(buf.data(), buf.size());
}

inline void wipe_buffer(std::span<char> buf) noexcept {
    wipe_buffer(buf.data(), buf.size());
}

inline void wipe_buffer(std::string& s) noexcept {
    wipe_buffer(s.data(), s.size());
}

// Lightweight RAII guard that zeroes a sensitive buffer on every scope exit.
template <typename T>
class ScopedWipe {
public:
    explicit ScopedWipe(T& target) noexcept : target_(target) {}
    ~ScopedWipe() noexcept { wipe_buffer(target_); }

    ScopedWipe(const ScopedWipe&) = delete;
    ScopedWipe& operator=(const ScopedWipe&) = delete;
    ScopedWipe(ScopedWipe&&) = delete;
    ScopedWipe& operator=(ScopedWipe&&) = delete;

private:
    T& target_;
};

// Shared obfuscated identifiers.
inline constexpr ObfuscatedString kSelfLibraryName("libzygisk.so", 0x6b);
