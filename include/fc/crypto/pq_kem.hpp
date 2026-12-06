#pragma once

#include <fc/array.hpp>
#include <fc/crypto/sha256.hpp>

/**
 * Post-quantum key encapsulation.
 *
 * ML-KEM-768 (FIPS 203, formerly CRYSTALS-Kyber768) through the vendored mlkem-native implementation
 * (vendor/mlkem-native, PQ Code Package, Apache-2.0 OR ISC OR MIT).
 *
 * As with the ML-DSA keys, the private key is 32 bytes: FIPS 203 key generation takes 64 bytes (d || z), which are
 * sha512( "hive-pq-mlkem768-keygen-v1" || seed ). The expanded decapsulation key is re-derived when needed and wiped
 * afterwards. Encapsulation takes its 32 random bytes from the caller, so it is deterministic and testable.
 */
namespace fc { namespace pq { namespace mlkem768 {

  constexpr size_t seed_size          = 32;
  constexpr size_t public_key_size    = 1184;
  constexpr size_t ciphertext_size    = 1088;
  constexpr size_t shared_secret_size = 32;
  constexpr size_t randomness_size    = 32;

  typedef fc::array< char, public_key_size >  public_key_data;
  typedef fc::array< char, ciphertext_size >  ciphertext_data;

  /// Encapsulation (public) key for the given 32-byte seed.
  public_key_data public_key_from_seed( const fc::sha256& seed );

  /// FIPS 203 ML-KEM.Encaps with caller-supplied randomness: the ciphertext and the 32-byte shared secret.
  /// Throws for a public key that fails the FIPS 203 modulus check.
  std::pair< ciphertext_data, fc::sha256 > encapsulate( const public_key_data& key, const fc::sha256& randomness );

  /// FIPS 203 ML-KEM.Decaps. Never fails for a well-formed ciphertext: a ciphertext made for another key gives an
  /// unrelated (implicitly rejected) secret, so callers need their own check.
  fc::sha256 decapsulate( const fc::sha256& seed, const ciphertext_data& ciphertext );

} } } // fc::pq::mlkem768
