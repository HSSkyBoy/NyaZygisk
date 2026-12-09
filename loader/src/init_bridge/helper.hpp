#pragma once

extern "C" int sb_helper_configure(const char *workdir);
extern "C" bool sb_helper_is_interesting_exec(const char *file, char *const argv[]);
extern "C" void sb_helper_before_exec(const char *file);
