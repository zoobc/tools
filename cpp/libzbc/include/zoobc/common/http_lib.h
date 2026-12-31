// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// cpp-httplib (third_party/httplib.h), the ONE way the build compiles it: with OpenSSL (ARCR70 N2 and P2). Its classes
// have another layout without CPPHTTPLIB_OPENSSL_SUPPORT, and two layouts in one program are two definitions of one class
// (ODR: the node died at UPnP discovery that way). Every file of the project includes the library through this header
// (tools/check-httplib-include.py, test HttplibIncludedOneWay, fails on a direct include); the define is set once, in the
// top CMakeLists.txt (the faucet's own tree sets it too), and a file compiled without it stops here.
#ifndef CPPHTTPLIB_OPENSSL_SUPPORT
#error "cpp-httplib is compiled with OpenSSL in this project: CPPHTTPLIB_OPENSSL_SUPPORT must be defined (set once in CMake)"
#endif
#include "httplib.h"
