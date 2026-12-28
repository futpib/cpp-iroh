// Use portable C implementations with FTLC.
#undef MBEDTLS_HAVE_ASM
#undef MBEDTLS_AESNI_C
#undef MBEDTLS_PADLOCK_C
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_PTHREAD
// Self-test counters are process-global and updated by every concurrent handshake.
#undef MBEDTLS_SELF_TEST
