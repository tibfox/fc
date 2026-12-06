#include <fc/crypto/pq_kem.hpp>
#include <fc/crypto/sha512.hpp>
#include <fc/exception/exception.hpp>

#include <openssl/crypto.h>

#include <cstring>

extern "C" {
#define MLK_CONFIG_FILE "hive_mlkem768_config.h"
#define MLK_CONFIG_NO_RANDOMIZED_API
#include "mlkem/mlkem_native.h"
}

namespace fc { namespace pq { namespace mlkem768 {

  static_assert( MLKEM768_PUBLICKEYBYTES == public_key_size, "ML-KEM-768 public key size mismatch" );
  static_assert( MLKEM768_CIPHERTEXTBYTES == ciphertext_size, "ML-KEM-768 ciphertext size mismatch" );
  static_assert( MLKEM_BYTES == shared_secret_size, "ML-KEM shared secret size mismatch" );
  static_assert( MLKEM_SYMBYTES == randomness_size, "ML-KEM randomness size mismatch" );
  static_assert( sizeof( fc::sha512 ) == 2 * MLKEM_SYMBYTES, "fc::sha512 must hold exactly the key generation coins" );

  namespace
  {
    /// expanded decapsulation key and key generation coins, wiped when they go out of scope
    struct secret_key
    {
      uint8_t data[ MLKEM768_SECRETKEYBYTES ];
      fc::sha512 coins;
      ~secret_key()
      {
        OPENSSL_cleanse( data, sizeof( data ) );
        OPENSSL_cleanse( coins.data(), coins.data_size() );
      }
    };

    void expand( const fc::sha256& seed, public_key_data& pk, secret_key& sk )
    {
      static const std::string domain( "hive-pq-mlkem768-keygen-v1" );
      fc::sha512::encoder enc;
      enc.write( domain.data(), domain.size() );
      enc.write( seed.data(), seed.data_size() );
      sk.coins = enc.result();
      const int rc = hive_mlkem768_keypair_derand( (uint8_t*)pk.data, sk.data, (const uint8_t*)sk.coins.data() );
      FC_ASSERT( rc == 0, "ML-KEM-768 key generation failed", ("rc", rc) );
    }
  }

  public_key_data public_key_from_seed( const fc::sha256& seed )
  {
    public_key_data pk;
    secret_key sk;
    expand( seed, pk, sk );
    return pk;
  }

  std::pair< ciphertext_data, fc::sha256 > encapsulate( const public_key_data& key, const fc::sha256& randomness )
  {
    std::pair< ciphertext_data, fc::sha256 > result;
    const int rc = hive_mlkem768_enc_derand( (uint8_t*)result.first.data, (uint8_t*)result.second.data(),
                                             (const uint8_t*)key.data, (const uint8_t*)randomness.data() );
    FC_ASSERT( rc == 0, "ML-KEM-768 encapsulation failed (invalid public key)", ("rc", rc) );
    return result;
  }

  fc::sha256 decapsulate( const fc::sha256& seed, const ciphertext_data& ciphertext )
  {
    public_key_data pk;
    secret_key sk;
    expand( seed, pk, sk );
    fc::sha256 ss;
    const int rc = hive_mlkem768_dec( (uint8_t*)ss.data(), (const uint8_t*)ciphertext.data, sk.data );
    FC_ASSERT( rc == 0, "ML-KEM-768 decapsulation failed", ("rc", rc) );
    return ss;
  }

} } } // fc::pq::mlkem768
