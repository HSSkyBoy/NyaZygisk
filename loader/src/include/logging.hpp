#pragma once

#include <errno.h>

#if defined(ZYGISK_INJECTOR_NO_LOG) || defined(LOG_DISABLED)
[[gnu::format(printf, 1, 2)]] static inline void nyazygisk_discard_log(const char*, ...) noexcept {}

#define NYAZYGISK_NOOP_LOG(fmt, ...)                                                               \
    do {                                                                                           \
        if (false) {                                                                               \
            nyazygisk_discard_log(fmt __VA_OPT__(, ) __VA_ARGS__);                                 \
        }                                                                                          \
    } while (0)

#define LOGD(fmt, ...) NYAZYGISK_NOOP_LOG(fmt __VA_OPT__(, ) __VA_ARGS__)
#define LOGV(fmt, ...) NYAZYGISK_NOOP_LOG(fmt __VA_OPT__(, ) __VA_ARGS__)
#define LOGI(fmt, ...) NYAZYGISK_NOOP_LOG(fmt __VA_OPT__(, ) __VA_ARGS__)
#define LOGW(fmt, ...) NYAZYGISK_NOOP_LOG(fmt __VA_OPT__(, ) __VA_ARGS__)
#define LOGE(fmt, ...) NYAZYGISK_NOOP_LOG(fmt __VA_OPT__(, ) __VA_ARGS__)
#define LOGF(fmt, ...) NYAZYGISK_NOOP_LOG(fmt __VA_OPT__(, ) __VA_ARGS__)
#define PLOGE(fmt, ...) NYAZYGISK_NOOP_LOG(fmt __VA_OPT__(, ) __VA_ARGS__)
#else
#include <android/log.h>
#include <string.h>
#ifndef LOG_TAG
#if defined(__LP64__)
#define LOG_TAG "zygisk-core64"
#else
#define LOG_TAG "zygisk-core32"
#endif
#endif

#ifndef NDEBUG
#define LOGD(fmt, ...)                                                                             \
    __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG,                                                \
                        "%s:%d#%s"                                                                 \
                        ": " fmt,                                                                  \
                        __FILE_NAME__, __LINE__, __PRETTY_FUNCTION__ __VA_OPT__(, ) __VA_ARGS__)
#define LOGV(...) __android_log_print(ANDROID_LOG_VERBOSE, LOG_TAG, __VA_ARGS__)
#else
#define LOGD(...) ((void) 0)
#define LOGV(...) ((void) 0)
#endif
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define LOGF(...) __android_log_print(ANDROID_LOG_FATAL, LOG_TAG, __VA_ARGS__)
#define PLOGE(fmt, args...) LOGE(fmt " failed with %d: %s", ##args, errno, strerror(errno))
#endif
