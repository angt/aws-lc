// SPDX-License-Identifier: Apache-2.0 OR ISC

#if defined(AWSLC_ENABLE_AEGIS)

#include <aegis.h>

#include <openssl/cipher.h>
#include <openssl/err.h>

#include "../crypto/fipsmodule/cipher/internal.h"
#include "internal.h"

BSSL_NAMESPACE_BEGIN
namespace {

constexpr size_t kKeyLen = 16;
constexpr size_t kNonceLen = 16;
constexpr size_t kTagLen = 16;

int Init(EVP_AEAD_CTX *ctx, const uint8_t *key, size_t key_len,
         size_t tag_len) {
  if (key_len != kKeyLen) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BAD_KEY_LENGTH);
    return 0;
  }
  if (tag_len != EVP_AEAD_DEFAULT_TAG_LENGTH && tag_len != kTagLen) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_UNSUPPORTED_TAG_SIZE);
    return 0;
  }
  static CRYPTO_once_t once = CRYPTO_ONCE_INIT;
  static int status;
  CRYPTO_once(&once, [] { status = aegis_init(); });
  if (status != 0) {
    OPENSSL_PUT_ERROR(CIPHER, ERR_R_INTERNAL_ERROR);
    return 0;
  }
  OPENSSL_memcpy(ctx->state.opaque, key, key_len);
  ctx->tag_len = kTagLen;
  return 1;
}

void Cleanup(EVP_AEAD_CTX *ctx) { OPENSSL_cleanse(ctx->state.opaque, kKeyLen); }

int Copy(EVP_AEAD_CTX *out, const EVP_AEAD_CTX *in) {
  OPENSSL_memcpy(out->state.opaque, in->state.opaque, kKeyLen);
  return 1;
}

template <typename State,
          void (*Start)(State *, const uint8_t *, size_t, const uint8_t *,
                        const uint8_t *),
          int (*Update)(State *, uint8_t *, const uint8_t *, size_t),
          int (*Final)(State *, uint8_t *, size_t)>
int Seal(const EVP_AEAD_CTX *ctx, uint8_t *out, uint8_t *out_tag,
         size_t *out_tag_len, size_t max_out_tag_len, const uint8_t *nonce,
         size_t nonce_len, const uint8_t *in, size_t in_len,
         const uint8_t *extra_in, size_t extra_in_len, const uint8_t *ad,
         size_t ad_len) {
  if (nonce_len != kNonceLen) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_UNSUPPORTED_NONCE_SIZE);
    return 0;
  }
  if (extra_in_len > max_out_tag_len ||
      max_out_tag_len - extra_in_len < kTagLen) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BUFFER_TOO_SMALL);
    return 0;
  }

  // TLS supplies the inner content type separately from the record payload.
  State state;
  Start(&state, ad, ad_len, nonce, ctx->state.opaque);
  bool ok = (in_len == 0 || Update(&state, out, in, in_len) == 0) &&
            (extra_in_len == 0 ||
             Update(&state, out_tag, extra_in, extra_in_len) == 0) &&
            Final(&state, out_tag + extra_in_len, kTagLen) == 0;
  OPENSSL_cleanse(&state, sizeof(state));
  if (!ok) {
    OPENSSL_PUT_ERROR(CIPHER, ERR_R_INTERNAL_ERROR);
    return 0;
  }
  *out_tag_len = extra_in_len + kTagLen;
  return 1;
}

template <decltype(aegis128l_decrypt_detached) *Decrypt>
int Open(const EVP_AEAD_CTX *ctx, uint8_t *out, const uint8_t *nonce,
         size_t nonce_len, const uint8_t *in, size_t in_len, const uint8_t *tag,
         size_t tag_len, const uint8_t *ad, size_t ad_len) {
  if (nonce_len != kNonceLen) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_UNSUPPORTED_NONCE_SIZE);
    return 0;
  }
  if (tag_len != kTagLen || Decrypt(out, in, in_len, tag, tag_len, ad, ad_len,
                                    nonce, ctx->state.opaque) != 0) {
    OPENSSL_PUT_ERROR(CIPHER, CIPHER_R_BAD_DECRYPT);
    return 0;
  }
  return 1;
}

constexpr EVP_AEAD MakeAegis(decltype(EVP_AEAD::seal_scatter) seal,
                             decltype(EVP_AEAD::open_gather) open) {
  return {kKeyLen, kNonceLen, kTagLen, kTagLen, AEAD_UNKNOWN_ID,
          1,       Init,      nullptr, Cleanup, nullptr,
          seal,    open,      nullptr, nullptr, nullptr,
          nullptr, Copy};
}

}  // namespace

const EVP_AEAD kAegis128L = MakeAegis(
    Seal<aegis128l_state, aegis128l_state_init, aegis128l_state_encrypt_update,
         aegis128l_state_encrypt_final>,
    Open<aegis128l_decrypt_detached>);
const EVP_AEAD kAegis128X2 = MakeAegis(
    Seal<aegis128x2_state, aegis128x2_state_init,
         aegis128x2_state_encrypt_update, aegis128x2_state_encrypt_final>,
    Open<aegis128x2_decrypt_detached>);
const EVP_AEAD kAegis128X4 = MakeAegis(
    Seal<aegis128x4_state, aegis128x4_state_init,
         aegis128x4_state_encrypt_update, aegis128x4_state_encrypt_final>,
    Open<aegis128x4_decrypt_detached>);

BSSL_NAMESPACE_END

#endif  // AWSLC_ENABLE_AEGIS
