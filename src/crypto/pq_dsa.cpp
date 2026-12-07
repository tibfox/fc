#include <fc/crypto/pq_dsa.hpp>
#include <fc/exception/exception.hpp>

#include <openssl/crypto.h>

#include <cstring>

extern "C" {
#define MLD_CONFIG_FILE "hive_mldsa44_config.h"
#define MLD_CONFIG_NO_RANDOMIZED_API
#include "mldsa/mldsa_native.h"
}

namespace fc { namespace pq { namespace mldsa44 {

  static_assert( MLDSA44_PUBLICKEYBYTES == public_key_size, "ML-DSA-44 public key size mismatch" );
  static_assert( MLDSA44_BYTES == signature_size, "ML-DSA-44 signature size mismatch" );
  static_assert( MLDSA_SEEDBYTES == seed_size, "ML-DSA seed size mismatch" );
  static_assert( sizeof( fc::sha256 ) == seed_size, "fc::sha256 must hold exactly one seed" );

  namespace
  {
    /// expanded secret key, wiped when it goes out of scope
    struct secret_key
    {
      uint8_t data[ MLDSA44_SECRETKEYBYTES ];
      ~secret_key() { OPENSSL_cleanse( data, sizeof( data ) ); }
    };
  }

  public_key_data public_key_from_seed( const fc::sha256& seed )
  {
    public_key_data pk;
    secret_key sk;
    int rc = hive_mldsa44_keypair_internal( (uint8_t*)pk.data, sk.data, (const uint8_t*)seed.data() );
    FC_ASSERT( rc == 0, "ML-DSA-44 key generation failed", ("rc", rc) );
    return pk;
  }

  signature_data sign( const fc::sha256& seed, const char* msg, size_t msg_len, const std::string& context )
  {
    FC_ASSERT( context.size() <= max_context_size, "ML-DSA context string longer than 255 bytes" );

    public_key_data pk;
    secret_key sk;
    int rc = hive_mldsa44_keypair_internal( (uint8_t*)pk.data, sk.data, (const uint8_t*)seed.data() );
    FC_ASSERT( rc == 0, "ML-DSA-44 key generation failed", ("rc", rc) );

    // FIPS 204 Algorithm 2 (pure ML-DSA): M' = 0 || len(ctx) || ctx || M; the deterministic variant uses rnd = 0^32
    uint8_t prefix[ 2 + max_context_size ];
    prefix[0] = 0;
    prefix[1] = (uint8_t)context.size();
    memcpy( prefix + 2, context.data(), context.size() );
    const uint8_t rnd[ MLDSA_RNDBYTES ] = {};

    signature_data sig;
    rc = hive_mldsa44_signature_internal( (uint8_t*)sig.data, (const uint8_t*)msg, msg_len, prefix, 2 + context.size(),
                                          rnd, sk.data, 0 );
    FC_ASSERT( rc == 0, "ML-DSA-44 signing failed", ("rc", rc) );
    return sig;
  }

  bool verify( const public_key_data& key, const char* msg, size_t msg_len, const signature_data& signature,
               const std::string& context )
  {
    if( context.size() > max_context_size )
      return false;
    return hive_mldsa44_verify( (const uint8_t*)signature.data, (const uint8_t*)msg, msg_len,
                                (const uint8_t*)context.data(), context.size(), (const uint8_t*)key.data ) == 0;
  }

} } } // fc::pq::mldsa44
