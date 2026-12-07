#pragma once

#include <fc/array.hpp>
#include <fc/crypto/sha256.hpp>

#include <string>

/**
 * Post-quantum digital signatures.
 *
 * ML-DSA-44 (FIPS 204, formerly CRYSTALS-Dilithium2) through the vendored mldsa-native
 * implementation (vendor/mldsa-native, PQ Code Package, Apache-2.0 OR ISC OR MIT).
 *
 * The private key is the 32-byte FIPS 204 key generation seed: the expanded secret key is
 * re-derived for every signature and wiped afterwards, so callers only ever hold 32 bytes,
 * the same as a secp256k1 secret. Signing is deterministic (FIPS 204 "deterministic variant",
 * rnd = 0^32): the same key, message and context always give the same signature.
 */
namespace fc { namespace pq { namespace mldsa44 {

  constexpr size_t seed_size       = 32;
  constexpr size_t public_key_size = 1312;
  constexpr size_t signature_size  = 2420;
  /// FIPS 204 limits the context string to 255 bytes
  constexpr size_t max_context_size = 255;

  typedef fc::array< char, public_key_size > public_key_data;
  typedef fc::array< char, signature_size >  signature_data;

  /// Public key for the given key generation seed (FIPS 204 ML-DSA.KeyGen_internal).
  public_key_data public_key_from_seed( const fc::sha256& seed );

  /// Deterministic signature of msg under context (FIPS 204 ML-DSA.Sign, pure mode).
  signature_data sign( const fc::sha256& seed, const char* msg, size_t msg_len, const std::string& context );

  /// FIPS 204 ML-DSA.Verify, pure mode. Never throws for a malformed key or signature: it returns false.
  bool verify( const public_key_data& key, const char* msg, size_t msg_len, const signature_data& signature,
               const std::string& context );

} } } // fc::pq::mldsa44
