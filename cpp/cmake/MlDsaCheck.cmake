# A node key can be ML-DSA-44 (FIPS 204), which OpenSSL has from 3.5 on. A program linked against an older one would
# start, and then judge every ML-DSA node wrongly, so EVERY build stops here without it, not only a release build.
#
# The probe is linked against OpenSSL::Crypto exactly as the node is (the static archive in a self-contained build). It
# makes the key of NIST's first key generation vector (ACVP ML-DSA-keyGen-FIPS204, tcId 1), signs with a context string,
# deterministically, and verifies: the library that is linked can do what include/zoobc/crypto/node_key.h asks of it.

# A test hook (tests/ml_dsa_check_test.sh): the algorithm the probe asks for. Any name but ML-DSA-44 makes another key or
# none, so the hook can make the check refuse and never pass. Empty (the default) in every real build.
set(ZOOBC_ML_DSA_PROBE_AS "" CACHE STRING "Test hook: probe OpenSSL for this algorithm instead of ML-DSA-44 (the check then refuses)")

function(zoobc_check_ml_dsa)
    set(algorithm "ML-DSA-44")
    if(NOT ZOOBC_ML_DSA_PROBE_AS STREQUAL "")
        set(algorithm "${ZOOBC_ML_DSA_PROBE_AS}")
    endif()
    set(need "ZooBC needs OpenSSL 3.5 or newer with ML-DSA-44 (node keys, FIPS 204). On Ubuntu 26.04: sudo apt-get install -y libssl-dev")
    if(OPENSSL_VERSION VERSION_LESS 3.5)
        message(FATAL_ERROR "OpenSSL ${OPENSSL_VERSION} found (${OPENSSL_INCLUDE_DIR}). ${need}")
    endif()
    if(CMAKE_CROSSCOMPILING)
        message(FATAL_ERROR "OpenSSL's ML-DSA-44 cannot be tried in a cross-compiled build: build on the target's own architecture. ${need}")
    endif()
    try_run(probe_run probe_compiled "${CMAKE_BINARY_DIR}/ml-dsa-probe" "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/ml_dsa_probe.cpp"
            COMPILE_DEFINITIONS "-DPROBE_ALGORITHM=\"${algorithm}\""
            CMAKE_FLAGS "-DCMAKE_CXX_STANDARD=17"
            LINK_LIBRARIES OpenSSL::Crypto Threads::Threads
            COMPILE_OUTPUT_VARIABLE compile_out
            RUN_OUTPUT_VARIABLE run_out)
    if(NOT probe_compiled)
        message(FATAL_ERROR "The ML-DSA-44 probe did not compile against OpenSSL ${OPENSSL_VERSION}. ${need}\n${compile_out}")
    elseif(NOT "${probe_run}" STREQUAL "0")
        message(FATAL_ERROR "The linked OpenSSL (${run_out}) has no working ML-DSA-44. ${need}")
    endif()
    message(STATUS "ML-DSA-44 works in the linked OpenSSL (${run_out})")
endfunction()

zoobc_check_ml_dsa()
