#pragma once

#include <array>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <optional>
#include <stdint.h>
#include <string>
#include <string_view>

#include <sys/random.h>

#ifdef __x86_64__
#include <immintrin.h>
#endif

#include <secp256k1.h>
#include <secp256k1_recovery.h>

namespace yyraft
{

namespace encryption
{

// Start value of the running CRC32-C register for a fresh stream.
static constexpr uint32_t crc32_init() {
  return 0xFFFFFFFF;
}

// Fold the running register of a CRC32-C stream into its final standardized value.
static constexpr uint32_t crc32_final(uint32_t crc) {
  return crc ^ 0xFFFFFFFF;
}

// Feed one more chunk into a running CRC32-C stream. `crc` is the register returned by
// the previous call (or crc32_init() for the first chunk); the updated register is
// returned without the final xor so it can be handed straight to the next chunk. The
// SSE4.2 intrinsics fold each operand's bytes little-endian, so any chunk boundary
// yields the same value as hashing the whole buffer at once.
#ifdef __x86_64__
__attribute__((target("sse4.2")))
#endif
static uint32_t crc32_update(uint32_t crc, const void* data, size_t len) {
  const char* base = static_cast<const char*>(data);
  size_t offset = 0;

#ifdef __x86_64__
  // Process 8 bytes at a time using SSE4.2 CRC32-C (Castagnoli) hardware
  // instruction
  while (len >= 8) {
    uint64_t val = 0;
    memcpy(&val, base + offset, sizeof(val));
    crc = static_cast<uint32_t>(
        _mm_crc32_u64(static_cast<uint64_t>(crc), val));
    offset += 8;
    len -= 8;
  }
#endif

  // Process remaining bytes in 4-byte chunks
  while (len >= 4) {
    uint32_t val = 0;
    memcpy(&val, base + offset, sizeof(val));
    crc = _mm_crc32_u32(crc, val);
    offset += 4;
    len -= 4;
  }

  // Process remaining 2 bytes
  if (len >= 2) {
    uint16_t val = 0;
    memcpy(&val, base + offset, sizeof(val));
    crc = _mm_crc32_u16(crc, val);
    offset += 2;
    len -= 2;
  }

  // Process remaining 1 byte
  if (len >= 1) {
    crc = _mm_crc32_u8(crc, static_cast<uint8_t>(base[offset]));
  }

  return crc;
}

// One-shot checksum over a raw byte range: what a caller that already holds the bytes -- or a
// slice of a larger buffer -- hashes without materializing a copy of them first.
inline uint32_t crc32(const void* data, size_t len) {
  return crc32_final(crc32_update(crc32_init(), data, len));
}

// The same over a view: this is what keeps a slice free of copies. Hashing bytes by way of a
// std::string would build a temporary out of them first, which is the copy this exists to avoid.
// A std::string -- and a plain string literal -- still converts into a view on its own, so the
// callers that already hold one do not change.
inline uint32_t crc32(std::string_view data) {
  return crc32(data.data(), data.size());
}


// ============================================================================
// SHA-256 (FIPS 180-4)
// ============================================================================

using sha256_t = std::array<uint8_t, 32>;

namespace sha256_detail
{

inline uint32_t ror(uint32_t x, unsigned n) {
  return (x >> n) | (x << (32 - n));
}

// round constants, first 32 bits of the fractional parts of the cube roots of
// the first 64 primes
inline constexpr uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

// fold one 64 byte block into the running state
inline void transform(uint32_t state[8], const uint8_t* block) {
  uint32_t w[64];
  for (int i = 0; i < 16; ++i) {
    const uint8_t* p = block + i * 4;
    w[i] = (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
  }
  for (int i = 16; i < 64; ++i) {
    uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }

  uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
  uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

  for (int i = 0; i < 64; ++i) {
    uint32_t s1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25);
    uint32_t ch = (e & f) ^ (~e & g);
    uint32_t t1 = h + s1 + ch + K[i] + w[i];
    uint32_t s0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = s0 + maj;
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }

  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}

}  // namespace sha256_detail

// takes a view so a caller packing onto its own buffer can hash it without first
// copying it into a string. std::string converts in, as does a literal.
inline sha256_t sha256(std::string_view data) {
  uint32_t state[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

  const uint8_t* p = reinterpret_cast<const uint8_t*>(data.data());
  size_t remaining = data.size();
  while (remaining >= 64) {
    sha256_detail::transform(state, p);
    p += 64;
    remaining -= 64;
  }

  // the tail is the leftover bytes, a single 0x80, zeroes, and the 64 bit big
  // endian length. it is either one block or, once the leftover reaches 56
  // bytes, two.
  uint8_t tail[128] = {0};
  memcpy(tail, p, remaining);
  tail[remaining] = 0x80;
  const size_t block = (remaining <= 55) ? 64 : 128;
  const uint64_t bits = uint64_t(data.size()) * 8;
  for (int i = 0; i < 8; ++i) {
    tail[block - 8 + i] = uint8_t(bits >> (56 - 8 * i));
  }
  for (size_t offset = 0; offset < block; offset += 64) {
    sha256_detail::transform(state, tail + offset);
  }

  sha256_t result{};
  for (int i = 0; i < 8; ++i) {
    result[i * 4] = uint8_t(state[i] >> 24);
    result[i * 4 + 1] = uint8_t(state[i] >> 16);
    result[i * 4 + 2] = uint8_t(state[i] >> 8);
    result[i * 4 + 3] = uint8_t(state[i]);
  }
  return result;
}

// ============================================================================
// ECDSA over secp256k1, with public key recovery
//
// Signing uses the deterministic nonce of RFC 6979, so a signature over the same
// digest is reproducible and no randomness is needed for correctness. Key
// generation does need it, and generate_private_key() below is the only place in
// this module that draws from the system entropy source: a node that already has
// an identity still reads its key file, so the draw is for tests and for a first
// start with nothing on disk yet. The secp256k1 context is deliberately not
// randomized -- that step hardens scalar multiplication against side channel
// observation of the secret, which is orthogonal to correctness and is not
// something a process-wide singleton should decide on its own.
//
// secp256k1 always signs a 32 byte digest, and that digest is the caller's input
// rather than something computed in here: the caller hashes its own bytes with
// sha256() above and hands the result over. Whoever builds a transaction id, a dedup
// key or a replay guard out of sha256 of the signable bytes is then signing exactly the
// value it already has, and this module keeps no opinion about how those bytes are
// framed on the wire.
// ============================================================================

// 32 byte secret scalar, as stored in the key file
constexpr std::size_t SECKEY_SIZE = 32;

// public key is the compressed curve point: 0x02/0x03 prefix plus the 32 byte
// x coordinate. it is both the wire form and the input to pubkey_hash.
constexpr std::size_t PUBKEY_SIZE = 33;

using seckey_t = std::array<uint8_t, SECKEY_SIZE>;
using pubkey_t = std::array<uint8_t, PUBKEY_SIZE>;

// 65 bytes in either scheme, so the wire layout does not move when the build switches:
//   secp256k1 (default): r (32) || s (32) || recovery id (1). the recovery id is what makes
//   recover_pubkey possible; it is 0..3, not the 27..30 offset some chains use.
//   YYRAFT_SIGNATURE_NONE: public key (33) || the digest the claim was made for (32).
using signature_t = std::array<uint8_t, SECKEY_SIZE * 2 + 1>;

// both schemes fill the field exactly, which is what lets one message definition serve both
static_assert(PUBKEY_SIZE + sizeof(sha256_t) == sizeof(signature_t),
              "the signature field has to hold a public key and a digest for either scheme");

inline secp256k1_context* context() {
  struct Holder {
    secp256k1_context* ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    ~Holder() {
      if (ctx) {
        secp256k1_context_destroy(ctx);
      }
    }
  };
  static Holder holder;
  return holder.ctx;
}

// a secret key is usable when it is neither zero nor >= the curve order. the
// only way a key file gets here unvetted is a truncated or hand edited one,
// and secp256k1 would reject it at sign time anyway; checking up front keeps
// the failure at the file instead of the first message.
inline bool seckey_is_valid(const seckey_t& seckey) {
  secp256k1_context* ctx = context();
  return ctx != nullptr &&
         secp256k1_ec_seckey_verify(ctx, seckey.data()) == 1;
}

// the same gate on the receiving side, for a point that came off the wire: a
// prefix byte that is not 0x02/0x03, or an x coordinate that is not on the
// curve, is rejected here rather than at verify time
inline bool pubkey_is_valid(const pubkey_t& pubkey) {
  secp256k1_context* ctx = context();
  if (ctx == nullptr) {
    return false;
  }
  secp256k1_pubkey parsed;
  return secp256k1_ec_pubkey_parse(ctx, &parsed, pubkey.data(),
                                   pubkey.size()) == 1;
}

inline bool pubkey_from_seckey(const seckey_t& seckey, pubkey_t* pubkey) {
  secp256k1_context* ctx = context();
  if (ctx == nullptr || pubkey == nullptr || !seckey_is_valid(seckey)) {
    return false;
  }
  secp256k1_pubkey point;
  if (secp256k1_ec_pubkey_create(ctx, &point, seckey.data()) != 1) {
    return false;
  }
  *pubkey = pubkey_t{};
  size_t len = pubkey->size();
  return secp256k1_ec_pubkey_serialize(ctx, pubkey->data(), &len, &point,
                                       SECP256K1_EC_COMPRESSED) == 1 &&
         len == pubkey->size();
}

// Fill <out> from the kernel CSPRNG. getrandom() blocks only until the pool has been
// seeded, which is exactly the wait a key wants; a short read is continued and EINTR is
// retried, because neither is a broken platform.
inline bool fill_random(uint8_t* out, std::size_t size) {
  std::size_t filled = 0;
  while (filled < size) {
    const ssize_t got = ::getrandom(out + filled, size - filled, 0);
    if (got < 0) {
      if (errno == EINTR) {
        continue;
      }
      return false;
    }
    if (got == 0) {
      return false;  // a non-empty request never reads zero bytes
    }
    filled += static_cast<std::size_t>(got);
  }
  return true;
}

// Draw the private half of a fresh key pair from the system entropy source, and reject
// whatever secp256k1 will not take as a scalar (zero, or >= the group order). The
// rejection is a formality -- it fires with probability around 2^-128 -- but it is what
// makes the result usable everywhere a stored key is: pubkey_from_seckey() on it always
// succeeds, and sign_digest() never yields the all zero signature it uses for failure.
// The public half is one call away rather than returned here, so a caller that only needs
// the secret does not pay for a point multiplication it will not use.
// Nothing is reported back. The context is created once at first use and cannot be
// missing, and a draw the kernel refused outright leaves no key to hand back and no fix
// a caller could apply, so the loop simply draws again until one lands.
inline seckey_t generate_private_key() {
  seckey_t seckey{};
  while (!fill_random(seckey.data(), seckey.size()) || !seckey_is_valid(seckey)) {
  }
  return seckey;
}

#if YYRAFT_SIGNATURE_NONE
// ============================================================================
// the no-signature scheme, selected at build time (-DYYRAFT_SIGNATURE_NONE=ON)
//
// Nothing here signs. The field that travels in place of a signature carries the sender's own
// claim: its 33 byte compressed public key followed by the 32 byte digest the message was built
// over. What it buys is the curve maths on the ingest side, the side that scales with the number
// of peers: recovering a key is a point multiplication and a modular inverse, where this is a
// memcpy. What it costs is authentication. These bytes bind to no sender, so any node can name
// any key, and the witness check raft.cpp runs on the result degrades to "the name it gave is on
// the list". This is a build for measuring and for driving a network you control, not a build for
// a network you do not.
//
// The digest travels beside the key for two reasons the callers depend on. It keeps one node's
// signatures different from message to message, which is what the dedup cache, the feed queues and
// the unapplied journal key on: a constant byte string per node would fold one node's votes on ten
// transactions into a single entry. And it lets recover_pubkey refuse a claim relayed onto another
// message -- the same shape of check the ECDSA path gives, minus the authentication.
// ============================================================================

// The public key is derived from the secret here rather than handed in, so every caller keeps the
// signature it already has. That is one point multiplication, against the one a sign costs and the
// one a recover costs on the other build. A secret the curve will not take leaves the all zero
// signature, which recover_pubkey below refuses because 0x00 is not a prefix the curve uses: the
// failure form is the same one the signing path has.
inline signature_t sign_digest(const seckey_t& seckey, const sha256_t& digest) {
  signature_t signature{};
  secp256k1_context* ctx = context();
  if (ctx == nullptr) {
    return signature;
  }
  secp256k1_pubkey point;
  if (secp256k1_ec_pubkey_create(ctx, &point, seckey.data()) != 1) {
    return signature;
  }
  size_t len = PUBKEY_SIZE;
  if (secp256k1_ec_pubkey_serialize(ctx, signature.data(), &len, &point,
                                    SECP256K1_EC_COMPRESSED) != 1 ||
      len != PUBKEY_SIZE) {
    return signature_t{};
  }
  std::memcpy(signature.data() + PUBKEY_SIZE, digest.data(), digest.size());
  return signature;
}

// Read the claim back. Nothing authorizes it: as on the other build the caller still has to
// accept the key it got, which for a transaction means checking that its pubkey_hash is a known
// witness -- a check that can no longer tell a witness from someone who named one. The bytes are
// only checked to be a plausible compressed point (a prefix the format uses), not parsed: this
// build gives up authentication anyway, and paying a modular square root per received signature
// to learn that a made-up key is made up would defeat the purpose of the switch.
inline bool recover_pubkey(const sha256_t& digest, const signature_t& signature,
                           pubkey_t* pubkey) {
  if (pubkey == nullptr) {
    return false;
  }
  pubkey_t claimed {};
  std::memcpy(claimed.data(), signature.data(), PUBKEY_SIZE);
  // a prefix the compressed form does not use is refused, which also refuses the all
  // zero form a failed sign_digest leaves behind. deliberately not pubkey_is_valid:
  // parsing the point costs a modular square root (the single hottest secp256k1
  // symbol in this build's profile), and a name that is not a curve point at all is
  // only ever a wrong NodeId here. whoever signed these bytes could pick a key that
  // no secret derives from even with the parse, so the check bought nothing
  if (claimed[0] != 0x02 && claimed[0] != 0x03) {
    return false;
  }
  // the claim has to name the message it is arriving on
  if (std::memcmp(signature.data() + PUBKEY_SIZE, digest.data(), digest.size()) != 0) {
    return false;
  }
  *pubkey = claimed;
  return true;
}

#else
// ============================================================================
// secp256k1: the field really does hold a signature over the digest
// ============================================================================

// Sign a digest with a deterministic nonce. Any failure leaves an all zero
// signature, which no public key verifies, so callers do not need to check a
// length or a return code of their own
inline signature_t sign_digest(const seckey_t& seckey, const sha256_t& digest) {
  signature_t signature{};
  secp256k1_context* ctx = context();
  if (ctx == nullptr || !seckey_is_valid(seckey)) {
    return signature;
  }

  secp256k1_ecdsa_recoverable_signature recoverable;
  if (secp256k1_ecdsa_sign_recoverable(ctx, &recoverable, digest.data(), seckey.data(),
                                       nullptr, nullptr) != 1) {
    return signature;
  }
  int recid = 0;
  if (secp256k1_ecdsa_recoverable_signature_serialize_compact(
          ctx, signature.data(), &recid, &recoverable) != 1) {
    return signature;
  }
  signature[SECKEY_SIZE * 2] = static_cast<uint8_t>(recid);
  return signature;
}

// Recover the signer's public key from the signature alone. This does not
// authorize anything: the caller still has to accept the recovered key, which
// for a transaction means checking that its pubkey_hash is a known witness.
// A high-s signature is refused: libsecp256k1 recovers the same point from the
// malleated counterpart, so accepting it would let one message carry two
// different signature byte strings, and the dedup cache and a tx id built over
// the signature are keyed on those bytes. sign_digest() always emits the low-s
// form, so this only rejects input from a signer that did not normalize.
inline bool recover_pubkey(const sha256_t& digest, const signature_t& signature,
                           pubkey_t* pubkey) {
  secp256k1_context* ctx = context();
  if (ctx == nullptr || pubkey == nullptr) {
    return false;
  }
  const int recid = signature[SECKEY_SIZE * 2];
  if (recid < 0 || recid > 3) {
    return false;
  }
  // normalize() returns 1 when it had to move s to the other half, which is how
  // a high-s input is recognised without comparing against the order by hand
  secp256k1_ecdsa_signature plain;
  if (secp256k1_ecdsa_signature_parse_compact(ctx, &plain, signature.data()) != 1) {
    return false;
  }
  secp256k1_ecdsa_signature normalized;
  if (secp256k1_ecdsa_signature_normalize(ctx, &normalized, &plain) == 1) {
    return false;  // the input was high-s
  }
  secp256k1_ecdsa_recoverable_signature parsed;
  if (secp256k1_ecdsa_recoverable_signature_parse_compact(
          ctx, &parsed, signature.data(), recid) != 1) {
    return false;
  }

  secp256k1_pubkey point;
  if (secp256k1_ecdsa_recover(ctx, &point, &parsed, digest.data()) != 1) {
    return false;
  }
  *pubkey = pubkey_t{};
  size_t len = pubkey->size();
  return secp256k1_ec_pubkey_serialize(ctx, pubkey->data(), &len, &point,
                                       SECP256K1_EC_COMPRESSED) == 1 &&
         len == pubkey->size();
}
#endif  // YYRAFT_SIGNATURE_NONE

// ============================================================================
// key files and identity
//
// A private key file is exactly SECKEY_SIZE raw bytes, a public key file exactly
// PUBKEY_SIZE. Generate one with generate_private_key() + save_private_key(), or
// with the system tooling -- never by hand:
//   openssl rand -out key.bin 32
//   head -c 32 /dev/urandom > key.bin
// To inspect such a key with openssl, wrap it in a minimal SEC1 DER (the public
// key field is optional, openssl derives the point itself):
//   printf '302e0201010420<hex64>a00706052b8104000a' | xxd -r -p > key.der
//   openssl ec -inform DER -in key.der -text -noout
// openssl prints the uncompressed point; the node identity uses the compressed
// form, prefix 0x02 for an even y and 0x03 for an odd one. p2p::Node derives and
// logs that form at startup, so an operator never has to convert it by hand.
// ============================================================================

// read a fixed size key file; false if it is missing, unreadable, or not exactly
// size bytes. the exact length matters: a pem or a hex dump of the same key starts with
// bytes that would otherwise be accepted as a valid scalar.
inline bool load_key_file(const std::string& path, uint8_t* out,
                          std::size_t size) {
  FILE* fp = fopen(path.c_str(), "rb");
  if (!fp) {
    return false;
  }
  const size_t got = fread(out, 1, size, fp);
  const int extra = fgetc(fp);  // there must be nothing left in the file
  fclose(fp);
  return got == size && extra == EOF;
}

inline bool save_key_file(const std::string& path, const uint8_t* data,
                          std::size_t size) {
  FILE* fp = fopen(path.c_str(), "wb");
  if (!fp) {
    return false;
  }
  const size_t written = fwrite(data, 1, size, fp);
  fclose(fp);
  return written == size;
}

// returns nullopt if the file is missing, not exactly SECKEY_SIZE bytes, or
// holds a scalar that is not a usable secret key
inline std::optional<seckey_t> load_private_key(const std::string& path) {
  seckey_t seckey{};
  if (!load_key_file(path, seckey.data(), seckey.size()) ||
      !seckey_is_valid(seckey)) {
    return std::nullopt;
  }
  return seckey;
}

inline std::optional<pubkey_t> load_public_key(const std::string& path) {
  pubkey_t pubkey{};
  if (!load_key_file(path, pubkey.data(), pubkey.size()) ||
      !pubkey_is_valid(pubkey)) {
    return std::nullopt;
  }
  return pubkey;
}

inline bool save_private_key(const seckey_t& seckey, const std::string& path) {
  return save_key_file(path, seckey.data(), seckey.size());
}

inline bool save_public_key(const pubkey_t& pubkey, const std::string& path) {
  return save_key_file(path, pubkey.data(), pubkey.size());
}

// Compute SHA-256 of the compressed public key. This is the node id, so the
// bytes that go into it are the same bytes that travel on the wire.
inline sha256_t pubkey_hash(const pubkey_t& pubkey) {
  return sha256(std::string(reinterpret_cast<const char*>(pubkey.data()),
                           pubkey.size()));
}

} // namespace encryption

} // namespace yyraft
