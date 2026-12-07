/*
 * Single compilation unit for ML-KEM-768 (mlkem-native v2.1.0, unmodified sources in ./mlkem).
 * Built with the portable C backend only, without the randomized API: Hive derives keys from
 * a 32-byte seed and callers pass the encapsulation randomness, so no randombytes() is needed.
 */
#define MLK_CONFIG_FILE "hive_mlkem768_config.h"
#define MLK_CONFIG_NO_RANDOMIZED_API
#include "mlkem/mlkem_native.c"
