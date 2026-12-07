/*
 * Single compilation unit for ML-DSA-44 (mldsa-native v2.1.0, unmodified sources in ./mldsa).
 * Built with the portable C backend only, without the randomized API: Hive derives keys from
 * a 32-byte seed and signs deterministically, so no randombytes() implementation is needed.
 */
#define MLD_CONFIG_FILE "hive_mldsa44_config.h"
#define MLD_CONFIG_NO_RANDOMIZED_API
#include "mldsa/mldsa_native.c"
