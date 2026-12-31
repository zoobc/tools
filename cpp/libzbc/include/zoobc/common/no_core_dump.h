// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
#include <cstdlib>
#include <cstring>
#if defined(__linux__)
#include <sys/prctl.h>
#endif
#if !defined(_WIN32)
#include <sys/resource.h>
#endif

namespace zoobc {

// A process that holds a private key must never leave it in a core file or a crash report (Apport takes a core whatever the core limit).
// ZOOBC_ALLOW_CORE=1 skips this for a developer who wants a core; the installer never sets it.
inline void ForbidCoreDumps() {
    if (const char* allow = std::getenv("ZOOBC_ALLOW_CORE"); allow && std::strcmp(allow, "1") == 0) return;
#if defined(__linux__)
    ::prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
#endif
#if !defined(_WIN32)
    struct rlimit none;
    none.rlim_cur = 0;
    none.rlim_max = 0;
    ::setrlimit(RLIMIT_CORE, &none);
#endif
}

}  // namespace zoobc
