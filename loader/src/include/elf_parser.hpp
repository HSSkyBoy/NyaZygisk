#pragma once

#include <link.h>
#include <sys/types.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

// Define SHT_GNU_HASH if it's not available in the included headers.
#ifndef SHT_GNU_HASH
#define SHT_GNU_HASH 0x6ffffff6
#endif

namespace ElfParser {

/**
 * @class ElfImage
 * @brief Parses the file backing a loaded ELF binary (typically a shared library) to find symbol
 * addresses and inspect validated executable regions.
 *
 * This class finds a shared library loaded in the current process's memory or accepts its
 * path and mapping base, memory-maps the corresponding file, and parses the ELF structures to allow
 * for efficient symbol lookups. It supports GNU hash, System V hash, PT_DYNAMIC fallback, and
 * linear scanning of the symbol table.
 */
class ElfImage {
public:
    struct Symbol {
        uintptr_t address;
        ElfW(Addr) value;
        size_t size;
    };

    /**
     * @brief Constructs an ElfImage object for a given library in the current process.
     * @param library_name A view of the library's name (e.g., "libc.so").
     */
    explicit ElfImage(std::string_view library_name);

    // Parse a target process's on-disk ELF using its zero-offset mapping.
    ElfImage(std::string_view path, uintptr_t mapping_base);
    // Check the device and inode when an expected inode is supplied.
    ElfImage(std::string_view path, uintptr_t mapping_base, dev_t dev, ino_t inode);

    /**
     * @brief Destructor that unmaps the memory-mapped ELF file.
     */
    ~ElfImage();

    // Disable copy and move operations to prevent issues with resource management.
    ElfImage(const ElfImage&) = delete;
    ElfImage& operator=(const ElfImage&) = delete;
    ElfImage(ElfImage&&) = delete;
    ElfImage& operator=(ElfImage&&) = delete;

    /**
     * @brief Retrieves the virtual memory address of a symbol.
     * @param symbol_name The name of the symbol to find.
     * @return The absolute virtual address of the symbol if found; otherwise, 0.
     */
    ElfW(Addr) findSymbolAddress(std::string_view symbol_name) const;

    // Returns the recorded ELF symbol size, or zero when no sized symbol exists.
    ElfW(Xword) findSymbolSize(std::string_view symbol_name) const;
    // Only an exact function entry is accepted; used to bound direct-branch following.
    size_t findFunctionSize(uintptr_t address) const;
    // The existing hash/cache lookup also accepts zero-sized function symbols.
    std::optional<Symbol> findFunctionSymbol(std::string_view symbol_name) const;
    enum class SymbolTable { Dynamic, Static };
    // An explicit table lookup requires a sized function; .dynsym results must be exported.
    std::optional<Symbol> findFunctionSymbol(std::string_view symbol_name, SymbolTable table) const;
    // Read from the validated ELF file, never from the tracee's address space.
    bool readExecutable(uintptr_t address, void* out, size_t size) const;
    std::vector<uintptr_t> scanExecutable(const unsigned char* pattern, size_t size) const;
    bool containsExecutable(uintptr_t address, size_t size) const;
    ElfW(Half) machine() const { return header_ ? header_->e_machine : 0; }

    /**
     * @brief A template helper to get the symbol address cast to a specific type.
     */
    template <typename T>
    T findSymbolAddress(std::string_view symbol_name) const {
        return reinterpret_cast<T>(findSymbolAddress(symbol_name));
    }

    /**
     * @brief Finds the full name of a symbol that starts with a given prefix.
     */
    std::string_view findSymbolNameByPrefix(std::string_view prefix);

    /**
     * @brief Checks if the ELF image was successfully loaded, validated, and parsed.
     */
    bool isValid() const { return validated_ && base_address_ != nullptr; }

    /**
     * @brief Gets the full path of the loaded library file.
     */
    const std::string& getLibraryPath() const { return library_path_; }

private:
    void mapFile();
    bool inFile(uint64_t offset, uint64_t size) const;
    std::optional<uint64_t> fileOffset(ElfW(Addr) vaddr, size_t size,
                                       bool executable = false) const;
    bool initDynamic();
    bool initHash(const uint32_t* hash, size_t available, bool gnu);

    const ElfW(Sym) * findSymbol(std::string_view name) const;
    bool matchesName(const ElfW(Sym) * symbol, std::string_view name, bool dynamic) const;
    const ElfW(Sym) * findSymbolByGnuHash(std::string_view name, uint32_t hash) const;
    const ElfW(Sym) * findSymbolBySysvHash(std::string_view name, uint32_t hash) const;
    const ElfW(Sym) * findSymbolByLinearScan(std::string_view symbol_name) const;
    void buildSymbolCache() const;

    constexpr static uint32_t calculateSysvHash(std::string_view name);
    constexpr static uint32_t calculateGnuHash(std::string_view name);
    bool findLoadedLibraryInfo(std::string_view library_name);

    // Library and memory mapping info
    std::string library_path_;
    void* base_address_ = nullptr;
    void* map_base_ = nullptr;
    off_t map_size_ = 0;
    ElfW(Ehdr) * header_ = nullptr;
    const ElfW(Phdr) * phdr_ = nullptr;
    uintptr_t runtime_bias_ = 0;
    bool base_is_load_bias_ = false;
    bool validated_ = false;
    dev_t expected_dev_ = 0;
    ino_t expected_inode_ = 0;

    // Pointers to key ELF symbol and string tables (from section headers or PT_DYNAMIC)
    ElfW(Sym) * dynsym_ = nullptr;
    ElfW(Off) dynsym_count_ = 0;
    const char* dynstr_ = nullptr;
    size_t dynstr_size_ = 0;
    ElfW(Sym) * symtab_ = nullptr;
    const char* strtab_ = nullptr;
    size_t strtab_size_ = 0;
    ElfW(Off) symtab_count_ = 0;

    // System V hash table data
    uint32_t nbucket_ = 0;
    uint32_t* bucket_ = nullptr;
    uint32_t* chain_ = nullptr;
    size_t chain_count_ = 0;

    // GNU hash table data
    uint32_t gnu_nbucket_ = 0;
    uint32_t gnu_symindx_ = 0;
    uint32_t gnu_bloom_size_ = 0;
    uint32_t gnu_shift2_ = 0;
    ElfW(Addr) * gnu_bloom_filter_ = nullptr;
    uint32_t* gnu_bucket_ = nullptr;
    uint32_t* gnu_chain_ = nullptr;
    size_t gnu_chain_count_ = 0;

    // Cache for linear symbol lookups
    mutable std::unordered_map<std::string_view, const ElfW(Sym)*> symbol_cache_;
};

constexpr uint32_t ElfImage::calculateSysvHash(std::string_view name) {
    uint32_t h = 0;
    uint32_t g = 0;
    for (const unsigned char c : name) {
        h = (h << 4) + c;
        g = h & 0xf0000000;
        if (g != 0) {
            h ^= g >> 24;
        }
        h &= ~g;
    }
    return h;
}

constexpr uint32_t ElfImage::calculateGnuHash(std::string_view name) {
    uint32_t h = 5381;
    for (const unsigned char c : name) {
        h = (h << 5) + h + c;  // h * 33 + c
    }
    return h;
}

template <typename T>
auto findDirectSymbol(const ElfImage& image, std::string_view symbol_name) {
    auto address = image.findSymbolAddress(symbol_name);

    constexpr bool is_function_pointer =
        std::is_pointer_v<T> && std::is_function_v<std::remove_pointer_t<T>>;

    if constexpr (is_function_pointer) {
        return reinterpret_cast<T>(address);
    } else {
        return reinterpret_cast<T*>(address);
    }
}

template <typename T>
T* resolveSymbolPointer(const ElfImage& image, std::string_view symbol_name) {
    auto* address = reinterpret_cast<T**>(image.findSymbolAddress(symbol_name));
    return (address == nullptr) ? nullptr : *address;
}

}  // namespace ElfParser
