#define BOOST_TEST_MODULE EncryptionTest
#include <boost/test/unit_test.hpp>
#include <boost/test/data/test_case.hpp>
#include <boost/test/data/monomorphic.hpp>
#include <algorithm>
#include <string>
#include <iomanip>
#include <sstream>
#include <cstdio>
#include <fstream>
#include <vector>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>
#include <openssl/sha.h>

#include "encryption.h"

using namespace yyraft::encryption;

namespace {
std::string to_hex(const uint8_t* p, size_t n) {
    std::ostringstream ss;
    for (size_t i = 0; i < n; ++i) {
        ss << std::hex << std::setw(2) << std::setfill('0') << int(p[i]);
    }
    return ss.str();
}

template <size_t N> std::string to_hex(const std::array<uint8_t, N>& bytes) {
    return to_hex(bytes.data(), bytes.size());
}

std::string seckey_from_hex(const std::string& hex) {
    std::string out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        out += char(std::stoul(hex.substr(i, 2), nullptr, 16));
    }
    return out;
}

// the order of secp256k1, whose half is what decides whether a signature's s is low.
// test_secp256k1_order_matches_curve pins the constant, so a typo cannot quietly make a
// low-s assertion pass for the wrong reason.
constexpr char kSecp256k1OrderHex[] =
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141";

// the field layout of the secp256k1 build only: under YYRAFT_SIGNATURE_NONE the same bytes
// carry a public key and a digest, where neither of these two windows means anything
#if !YYRAFT_SIGNATURE_NONE
std::string s_of(const signature_t& sig) { return to_hex(sig.data() + 32, 32); }
#endif

// the signer a signature recovers to, or an empty string when recovery fails. this is the
// only identity check the library offers, so every "did this authenticate as X" assertion
// below is phrased through it. under the claim build it phrases a weaker thing -- see
// NoSignatureSchemeTests -- but the shape of the assertion is the same.
std::string recovered_signer(const sha256_t& digest, const signature_t& sig) {
    pubkey_t out{};
    return recover_pubkey(digest, sig, &out) ? to_hex(out) : std::string();
}

// encode r||s as a DER ECDSA_SIG and let openssl verify it against a public key we hand
// it as a compressed point. this is the independent implementation check, and it is one only
// the signing build can answer: the claim build never produces an (r, s) pair.
#if !YYRAFT_SIGNATURE_NONE
bool openssl_verifies(const pubkey_t& pubkey, const uint8_t digest[32],
                      const signature_t& sig) {
    bool result = false;
    EC_KEY* ec = EC_KEY_new_by_curve_name(NID_secp256k1);
    if (!ec) {
        return false;
    }
    EC_POINT* point = EC_POINT_new(EC_KEY_get0_group(ec));
    const unsigned char* in = pubkey.data();
    if (EC_POINT_oct2point(EC_KEY_get0_group(ec), point, in, pubkey.size(), nullptr) != 1
        || EC_KEY_set_public_key(ec, point) != 1) {
        goto done;
    }
    {
        ECDSA_SIG* der_sig = ECDSA_SIG_new();
        BIGNUM* r = BN_bin2bn(sig.data(), 32, nullptr);
        BIGNUM* s = BN_bin2bn(sig.data() + 32, 32, nullptr);
        ECDSA_SIG_set0(der_sig, r, s);
        unsigned char der[80];
        unsigned char* out = der;
        int der_len = i2d_ECDSA_SIG(der_sig, &out);
        if (der_len > 0) {
            result = ECDSA_verify(-1, digest, 32, der, der_len, ec) == 1;
        }
        ECDSA_SIG_free(der_sig);
    }
done:
    EC_POINT_free(point);
    EC_KEY_free(ec);
    return result;
}
#endif
} // anonymous namespace

BOOST_AUTO_TEST_SUITE(CRC32Tests)

BOOST_AUTO_TEST_CASE(test_crc32_empty_string) {
    BOOST_CHECK_EQUAL(crc32(""), 0x00000000);
}

BOOST_AUTO_TEST_CASE(test_crc32_known_value) {
    // CRC32-C (Castagnoli) of "123456789"
    BOOST_CHECK_EQUAL(crc32("123456789"), 0xE3069283);
}

BOOST_AUTO_TEST_CASE(test_crc32_single_byte) {
    // Just verify it produces a consistent result
    uint32_t result1 = crc32("a");
    uint32_t result2 = crc32("a");
    BOOST_CHECK_EQUAL(result1, result2);
    BOOST_CHECK_NE(result1, 0u);
}

BOOST_AUTO_TEST_CASE(test_crc32_deterministic) {
    std::string data = "hello world";
    BOOST_CHECK_EQUAL(crc32(data), crc32(data));
}

BOOST_AUTO_TEST_CASE(test_crc32_different_inputs) {
    BOOST_CHECK_NE(crc32("abc"), crc32("abd"));
}

// an empty stream: final(init) is the standardized value of "", and update with zero
// bytes must not disturb the register
BOOST_AUTO_TEST_CASE(test_crc32_update_empty_stream) {
    BOOST_CHECK_EQUAL(crc32_final(crc32_init()), 0x00000000);
    BOOST_CHECK_EQUAL(crc32_final(crc32_update(crc32_init(), "", 0)), crc32(""));
}

// a single chunk must still reach the published CRC32-C check value
BOOST_AUTO_TEST_CASE(test_crc32_update_known_value) {
    uint32_t state = crc32_update(crc32_init(), "123456789", 9);
    BOOST_CHECK_EQUAL(crc32_final(state), 0xE3069283);
}

// feeding byte by byte equals feeding the whole buffer, because the intrinsics fold each
// operand little-endian and the register only depends on the byte sequence so far
BOOST_AUTO_TEST_CASE(test_crc32_update_byte_at_a_time) {
    const std::string data = "the quick brown fox jumps over the lazy dog";
    uint32_t state = crc32_init();
    for (char c : data) {
        state = crc32_update(state, &c, 1);
    }
    BOOST_CHECK_EQUAL(crc32_final(state), crc32(data));
}

// every two-way split and several fixed chunk sizes must reproduce the one-shot digest,
// which is exactly what a chunked file read depends on
BOOST_AUTO_TEST_CASE(test_crc32_update_matches_one_shot_over_splits) {
    std::string data;
    for (size_t i = 0; i < 300; ++i) {
        data += char('a' + int(i % 26));
    }
    const uint32_t whole = crc32(data);

    for (size_t split = 0; split <= data.size(); ++split) {
        uint32_t state = crc32_update(crc32_init(), data.data(), split);
        state = crc32_update(state, data.data() + split, data.size() - split);
        BOOST_CHECK_MESSAGE(crc32_final(state) == whole,
                            "two-chunk split differs at boundary " << split);
    }

    for (size_t chunk = 1; chunk <= 64; ++chunk) {
        uint32_t state = crc32_init();
        for (size_t off = 0; off < data.size(); off += chunk) {
            const size_t n = std::min(chunk, data.size() - off);
            state = crc32_update(state, data.data() + off, n);
        }
        BOOST_CHECK_MESSAGE(crc32_final(state) == whole,
                            "fixed chunk size " << chunk << " differs");
    }
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(SHA256Tests)

BOOST_AUTO_TEST_CASE(test_sha256_known_vectors) {
    BOOST_CHECK_EQUAL(to_hex(sha256("")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    BOOST_CHECK_EQUAL(to_hex(sha256("abc")), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    BOOST_CHECK_EQUAL(to_hex(sha256("hello world")),
                      "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9");
}

// every block boundary and every tail length, against openssl's own SHA256. the padding
// rules around 55/56 and 119/120 bytes are where a hand written implementation breaks.
BOOST_AUTO_TEST_CASE(test_sha256_matches_openssl_over_all_lengths) {
    for (size_t len = 0; len <= 300; ++len) {
        std::string data;
        for (size_t i = 0; i < len; ++i) {
            data += char('a' + int((i + len) % 26));
        }
        unsigned char reference[32];
        SHA256(reinterpret_cast<const unsigned char*>(data.data()), data.size(), reference);
        BOOST_CHECK_MESSAGE(to_hex(sha256(data)) == to_hex(reference, 32),
                            "sha256 differs for input length " << len);
    }
}

BOOST_AUTO_TEST_CASE(test_sha256_distinguishes_inputs) {
    BOOST_CHECK_NE(to_hex(sha256("a")), to_hex(sha256("b")));
    // the length field is part of the digest, so equal prefixes of different length differ
    BOOST_CHECK_NE(to_hex(sha256(std::string(63, 'x'))), to_hex(sha256(std::string(64, 'x'))));
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(Secp256k1Tests)

BOOST_AUTO_TEST_CASE(test_secp256k1_order_matches_curve) {
    BIGNUM* expected = nullptr;
    BOOST_REQUIRE(BN_hex2bn(&expected, kSecp256k1OrderHex) > 0);
    EC_GROUP* group = EC_GROUP_new_by_curve_name(NID_secp256k1);
    BOOST_REQUIRE(group != nullptr);
    BIGNUM* order = BN_new();
    BOOST_REQUIRE(EC_GROUP_get_order(group, order, nullptr) == 1);
    BOOST_CHECK_EQUAL(BN_cmp(order, expected), 0);
    BN_free(order);
    BN_free(expected);
    EC_GROUP_free(group);
}

BOOST_AUTO_TEST_CASE(test_pubkey_derivation_matches_generator) {
    // private key 1 must give the curve generator, whose y is even so the compressed
    // prefix is 0x02. this is the SEC 2 published constant.
    seckey_t one = {};
    one[31] = 1;
    pubkey_t pubkey{};
    BOOST_REQUIRE(pubkey_from_seckey(one, &pubkey));
    BOOST_CHECK_EQUAL(to_hex(pubkey),
                      "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    BOOST_CHECK(pubkey_is_valid(pubkey));
}

BOOST_AUTO_TEST_CASE(test_seckey_is_valid) {
    seckey_t zero = {};
    BOOST_CHECK(!seckey_is_valid(zero)); // the scalar 0 has no public key

    // the order itself is out of range, as is anything above it
    seckey_t order = {};
    std::string order_bytes = seckey_from_hex(kSecp256k1OrderHex);
    BOOST_REQUIRE_EQUAL(order_bytes.size(), SECKEY_SIZE);
    memcpy(order.data(), order_bytes.data(), SECKEY_SIZE);
    BOOST_CHECK(!seckey_is_valid(order));

    seckey_t above = order;
    BOOST_CHECK(!seckey_is_valid(above));

    seckey_t just_below = order;
    just_below[31] = 0x40; // below ...4141, the largest legal value shown here
    BOOST_CHECK(just_below < seckey_t(order));
    BOOST_CHECK(seckey_is_valid(just_below));

    BOOST_CHECK(!pubkey_is_valid(pubkey_t{}));
    pubkey_t bad_prefix;
    bad_prefix[0] = 0x04;
    for (size_t i = 1; i < bad_prefix.size(); ++i) {
        bad_prefix[i] = uint8_t(i);
    }
    BOOST_CHECK(!pubkey_is_valid(bad_prefix)); // 0x04 uncompressed does not fit 33 bytes
}

// a secret key that the loader rejects must never reach the sign path, and a signature
// over an unusable key is all zero, from which no signer can be recovered
BOOST_AUTO_TEST_CASE(test_sign_with_unusable_key_is_inert) {
    seckey_t zero = {};
    const sha256_t digest = sha256("must not sign");
    auto signature = sign_digest(zero, digest);
    BOOST_CHECK_EQUAL(to_hex(signature.data(), signature.size()),
                      std::string(130, '0'));

    pubkey_t dummy{};
    BOOST_CHECK(!recover_pubkey(digest, signature, &dummy));
}

BOOST_AUTO_TEST_CASE(test_sign_recover_roundtrip) {
    seckey_t seckey;
    std::string bytes = seckey_from_hex(
        "0000000000000000000000000000000000000000000000000000000000000002");
    memcpy(seckey.data(), bytes.data(), bytes.size());

    pubkey_t pubkey{};
    BOOST_REQUIRE(pubkey_from_seckey(seckey, &pubkey));

    std::string data = "hello world";
    const sha256_t digest = sha256(data);
    auto signature = sign_digest(seckey, digest);
    BOOST_CHECK_EQUAL(signature.size(), 65u);
#if !YYRAFT_SIGNATURE_NONE
    BOOST_CHECK_NE(to_hex(signature.data(), 32), std::string(64, '0')); // r is not zero
    BOOST_CHECK_NE(s_of(signature), std::string(64, '0'));
    BOOST_CHECK_LE(signature[64], 3);
#endif

    BOOST_CHECK_EQUAL(recovered_signer(digest, signature), to_hex(pubkey));

    // another digest must not hand back this signer
    BOOST_CHECK_NE(recovered_signer(sha256("wrong data"), signature), to_hex(pubkey));

    // tamper with each of the three fields
    auto bad_r = signature;
    bad_r[0] ^= 0xFF;
    BOOST_CHECK_NE(recovered_signer(digest, bad_r), to_hex(pubkey));

    auto bad_s = signature;
    bad_s[63] ^= 0xFF;
    BOOST_CHECK_NE(recovered_signer(digest, bad_s), to_hex(pubkey));

    // the last byte belongs to what travels on either build, so touching it has to stop
    // handing back this signer: on the signing build the recovery id picks a different
    // candidate point, on the claim build the digest the claim named no longer matches
    auto bad_recid = signature;
    bad_recid[64] = uint8_t((signature[64] + 1) % 4);
    BOOST_CHECK_NE(recovered_signer(digest, bad_recid), to_hex(pubkey));
}

// RFC 6979 makes the nonce deterministic, so one key plus one message has one signature
BOOST_AUTO_TEST_CASE(test_sign_is_deterministic) {
    seckey_t seckey = {};
    seckey[31] = 7;
    const sha256_t digest = sha256("the same payload");
    auto first = sign_digest(seckey, digest);
    auto second = sign_digest(seckey, digest);
    BOOST_CHECK_EQUAL(to_hex(first.data(), first.size()),
                      to_hex(second.data(), second.size()));
}

BOOST_AUTO_TEST_CASE(test_recover_returns_the_signer) {
    seckey_t seckey = {};
    seckey[31] = 9;
    pubkey_t expected{};
    BOOST_REQUIRE(pubkey_from_seckey(seckey, &expected));

    std::string data = "recover me";
    const sha256_t digest = sha256(data);
    auto signature = sign_digest(seckey, digest);

    pubkey_t recovered{};
    BOOST_REQUIRE(recover_pubkey(digest, signature, &recovered));
    BOOST_CHECK_EQUAL(to_hex(recovered), to_hex(expected));

    // a different message recovers a different (garbage or valid, but not ours) key
    pubkey_t other{};
    if (recover_pubkey(sha256("other message"), signature, &other)) {
        BOOST_CHECK(to_hex(other) != to_hex(expected));
    }
}

// every signature we emit has to be the normalized one already, otherwise recovery is
// ambiguous for our own messages
#if !YYRAFT_SIGNATURE_NONE
BOOST_AUTO_TEST_CASE(test_signing_always_emits_low_s) {
    BIGNUM* n = nullptr;
    BOOST_REQUIRE(BN_hex2bn(&n, kSecp256k1OrderHex) > 0);
    BIGNUM* half = BN_new();
    BN_copy(half, n);
    BN_rshift1(half, half);

    for (int i = 1; i <= 30; ++i) {
        seckey_t seckey = {};
        seckey[31] = uint8_t(i);
        auto signature = sign_digest(seckey, sha256("payload " + std::to_string(i)));
        BIGNUM* s = BN_bin2bn(signature.data() + 32, 32, nullptr);
        BOOST_CHECK_MESSAGE(BN_cmp(s, half) <= 0, "high s emitted for key " << i);
        BN_free(s);
    }
    BN_free(half);
    BN_free(n);
}
#endif

// cross implementation check: openssl verifies the DER form of our signature against our
// compressed public key, and rejects the malleated one because we refuse to emit it
#if !YYRAFT_SIGNATURE_NONE
BOOST_AUTO_TEST_CASE(test_signature_verifies_under_openssl) {
    seckey_t seckey = {};
    std::string bytes = seckey_from_hex(
        "4b688df4e2fd488d63ef3a1ee82f64799d4b3699b4a97fa3e8655a0f4dd0ecc6");
    memcpy(seckey.data(), bytes.data(), bytes.size());
    BOOST_REQUIRE(seckey_is_valid(seckey));

    pubkey_t pubkey{};
    BOOST_REQUIRE(pubkey_from_seckey(seckey, &pubkey));

    std::string data = "cross implementation";
    const sha256_t digest = sha256(data);
    auto signature = sign_digest(seckey, digest);
    BOOST_CHECK(openssl_verifies(pubkey, digest.data(), signature));

    // the same digest signed for a different key must not verify under this one
    seckey_t other = {};
    other[31] = 2;
    auto foreign = sign_digest(other, digest);
    BOOST_CHECK(!openssl_verifies(pubkey, digest.data(), foreign));
}
#endif

BOOST_AUTO_TEST_CASE(test_pubkey_hash_is_sha256_of_the_compressed_point) {
    seckey_t seckey = {};
    seckey[31] = 5;
    pubkey_t pubkey{};
    BOOST_REQUIRE(pubkey_from_seckey(seckey, &pubkey));

    sha256_t expected = sha256(std::string(reinterpret_cast<char*>(pubkey.data()),
                                          pubkey.size()));
    BOOST_CHECK_EQUAL(to_hex(pubkey_hash(pubkey)), to_hex(expected));
    // two different keys, two different ids
    seckey_t other = {};
    other[31] = 6;
    pubkey_t other_pub{};
    BOOST_REQUIRE(pubkey_from_seckey(other, &other_pub));
    BOOST_CHECK_NE(to_hex(pubkey_hash(pubkey)), to_hex(pubkey_hash(other_pub)));
}

BOOST_AUTO_TEST_CASE(test_private_key_file_roundtrip) {
    const std::string path = "/tmp/yyraft_test_seckey.bin";
    seckey_t seckey = {};
    seckey[31] = 3;
    BOOST_REQUIRE(save_private_key(seckey, path));

    auto loaded = load_private_key(path);
    BOOST_REQUIRE(loaded.has_value());
    BOOST_CHECK_EQUAL(to_hex(loaded->data(), loaded->size()), to_hex(seckey.data(), 32));

    std::remove(path.c_str());
    BOOST_CHECK(!load_private_key(path).has_value()); // missing file
}

// the loader is the one place a hand shipped key file gets vetted, so a short or long
// file must never be read as a key
BOOST_AUTO_TEST_CASE(test_key_file_rejects_wrong_size) {
    const std::string short_path = "/tmp/yyraft_test_seckey_short.bin";
    const std::string long_path = "/tmp/yyraft_test_seckey_long.bin";
    const std::string zero_path = "/tmp/yyraft_test_seckey_zero.bin";

    {
        FILE* fp = fopen(short_path.c_str(), "wb");
        BOOST_REQUIRE(fp);
        BOOST_CHECK_EQUAL(fwrite("1234", 1, 4, fp), 4u);
        fclose(fp);
    }
    {
        FILE* fp = fopen(long_path.c_str(), "wb");
        BOOST_REQUIRE(fp);
        std::string blob(SECKEY_SIZE + 8, char(0x7f));
        BOOST_CHECK_EQUAL(fwrite(blob.data(), 1, blob.size(), fp), blob.size());
        fclose(fp);
    }
    {
        FILE* fp = fopen(zero_path.c_str(), "wb");
        BOOST_REQUIRE(fp);
        std::string blob(SECKEY_SIZE, char(0));
        BOOST_CHECK_EQUAL(fwrite(blob.data(), 1, blob.size(), fp), blob.size());
        fclose(fp);
    }

    BOOST_CHECK(!load_private_key(short_path).has_value());
    BOOST_CHECK(!load_private_key(long_path).has_value());
    BOOST_CHECK(!load_private_key(zero_path).has_value()); // right size, unusable scalar

    std::remove(short_path.c_str());
    std::remove(long_path.c_str());
    std::remove(zero_path.c_str());
}

BOOST_AUTO_TEST_CASE(test_public_key_file_roundtrip) {
    seckey_t seckey = {};
    seckey[31] = 13;
    pubkey_t pubkey{};
    BOOST_REQUIRE(pubkey_from_seckey(seckey, &pubkey));

    const std::string path = "/tmp/yyraft_test_pubkey.bin";
    BOOST_REQUIRE(save_public_key(pubkey, path));

    auto loaded = load_public_key(path);
    BOOST_REQUIRE(loaded.has_value());
    BOOST_CHECK_EQUAL(to_hex(loaded->data(), loaded->size()), to_hex(pubkey));

    std::string data = "signed for the file test";
    const sha256_t digest = sha256(data);
    auto signature = sign_digest(seckey, digest);
    BOOST_CHECK_EQUAL(recovered_signer(digest, signature), to_hex(*loaded));

    // a point whose x coordinate is outside the field is not on the curve, and gets
    // dropped like a malformed file. tampering a byte of a real key is not enough: most
    // x values still land on the curve, just on somebody else's key.
    pubkey_t out_of_range;
    out_of_range[0] = 0x02;
    for (size_t i = 1; i < out_of_range.size(); ++i) {
        out_of_range[i] = uint8_t(0xff);
    }
    BOOST_REQUIRE(!pubkey_is_valid(out_of_range));
    BOOST_REQUIRE(save_public_key(out_of_range, path));
    BOOST_CHECK(!load_public_key(path).has_value());

    std::remove(path.c_str());
}

// a generated key has to be usable end to end: a scalar secp256k1 takes, a public key that
// derives from it, and a signature that recovers back to that key
BOOST_AUTO_TEST_CASE(test_generate_private_key_yields_a_usable_pair) {
    const seckey_t seckey = generate_private_key();
    BOOST_CHECK(seckey_is_valid(seckey));
    BOOST_CHECK_NE(to_hex(seckey), std::string(SECKEY_SIZE * 2, '0')); // not the zero scalar

    pubkey_t pubkey{};
    BOOST_REQUIRE(pubkey_from_seckey(seckey, &pubkey));
    BOOST_CHECK(pubkey_is_valid(pubkey));

    const sha256_t digest = sha256("a generated key signs");
    const signature_t signature = sign_digest(seckey, digest);

    pubkey_t recovered{};
    BOOST_REQUIRE(recover_pubkey(digest, signature, &recovered));
    BOOST_CHECK_EQUAL(to_hex(recovered), to_hex(pubkey));
}

// a generator that returns a constant -- or never reached the entropy source -- has to fail
// here. a collision among eight draws is a 2^-256 event, so this cannot flake.
BOOST_AUTO_TEST_CASE(test_generate_private_key_does_not_repeat) {
    std::vector<std::string> drawn;
    for (int i = 0; i < 8; ++i) {
        const seckey_t seckey = generate_private_key();
        drawn.push_back(to_hex(seckey));
    }

    for (size_t i = 0; i < drawn.size(); ++i) {
        for (size_t j = i + 1; j < drawn.size(); ++j) {
            BOOST_CHECK_NE(drawn[i], drawn[j]);
        }
    }
}

// what a test actually needs it for: a key on disk that the loader hands back unchanged, so a
// node can be started from a generated identity instead of a hard coded scalar
BOOST_AUTO_TEST_CASE(test_generate_private_key_roundtrips_through_the_key_file) {
    const seckey_t seckey = generate_private_key();

    const std::string path = "/tmp/yyraft_test_generated_seckey.bin";
    BOOST_REQUIRE(save_private_key(seckey, path));
    auto loaded = load_private_key(path);
    std::remove(path.c_str());

    BOOST_REQUIRE(loaded.has_value());
    BOOST_CHECK_EQUAL(to_hex(*loaded), to_hex(seckey));
}

BOOST_AUTO_TEST_CASE(test_signature_layout) {
    // r || s || recovery id, fixed width; message::SIGNATURE_SIZE derives from this
    BOOST_CHECK_EQUAL(sizeof(signature_t), 65u);
    BOOST_CHECK_EQUAL(SECKEY_SIZE, 32u);
    BOOST_CHECK_EQUAL(PUBKEY_SIZE, 33u);
}

BOOST_AUTO_TEST_SUITE_END()

// ============================================================================
// the claim scheme, compiled in by -DYYRAFT_SIGNATURE_NONE=ON
//
// Same two entry points, no curve maths behind them: what travels in place of a signature
// is the sender's own public key followed by the digest it says it spoke for. These cases
// pin the shape of that -- and, in the last one, the one thing it does not do.
// ============================================================================
#if YYRAFT_SIGNATURE_NONE
BOOST_AUTO_TEST_SUITE(NoSignatureSchemeTests)

BOOST_AUTO_TEST_CASE(test_claim_layout) {
    seckey_t seckey = {};
    seckey[31] = 11;
    pubkey_t pubkey{};
    BOOST_REQUIRE(pubkey_from_seckey(seckey, &pubkey));

    const sha256_t digest = sha256("a claim names a key and a message");
    const signature_t signature = sign_digest(seckey, digest);

    BOOST_CHECK_EQUAL(to_hex(signature.data(), PUBKEY_SIZE), to_hex(pubkey));
    BOOST_CHECK_EQUAL(to_hex(signature.data() + PUBKEY_SIZE, digest.size()), to_hex(digest));
    // filled end to end, which is what lets one message definition serve both builds
    BOOST_CHECK_NE(to_hex(signature.data() + PUBKEY_SIZE, digest.size()),
                   std::string(digest.size() * 2, '0'));
}

// one node's claims differ from message to message. the dedup cache, the feed queues and the
// unapplied journal all key on these bytes, so a constant per node would fold that node's
// votes on ten transactions into a single entry
BOOST_AUTO_TEST_CASE(test_claims_vary_per_message_and_per_key) {
    seckey_t mine = {};
    mine[31] = 12;
    seckey_t other = {};
    other[31] = 13;
    const sha256_t digest = sha256("one payload, two keys");

    const signature_t here = sign_digest(mine, digest);
    const signature_t next_message = sign_digest(mine, sha256("the next payload"));
    const signature_t other_key = sign_digest(other, digest);
    BOOST_CHECK_NE(to_hex(here), to_hex(next_message));
    BOOST_CHECK_NE(to_hex(here), to_hex(other_key));

    // ...and each is still read back as the key that produced it, so a vote set built out of
    // these bytes holds one entry per signer rather than one per node
    pubkey_t mine_pub{};
    pubkey_t other_pub{};
    BOOST_REQUIRE(pubkey_from_seckey(mine, &mine_pub));
    BOOST_REQUIRE(pubkey_from_seckey(other, &other_pub));
    BOOST_CHECK_EQUAL(recovered_signer(digest, here), to_hex(mine_pub));
    BOOST_CHECK_EQUAL(recovered_signer(digest, other_key), to_hex(other_pub));
}

// a claim only speaks for the message it was built over: relayed onto another one, the
// digest beside the key no longer matches and the read is refused
BOOST_AUTO_TEST_CASE(test_a_claim_only_speaks_for_its_own_digest) {
    seckey_t seckey = {};
    seckey[31] = 21;
    pubkey_t pubkey{};
    BOOST_REQUIRE(pubkey_from_seckey(seckey, &pubkey));

    const sha256_t digest = sha256("the message the claim was made for");
    const signature_t signature = sign_digest(seckey, digest);

    pubkey_t recovered{};
    BOOST_REQUIRE(recover_pubkey(digest, signature, &recovered));
    BOOST_CHECK_EQUAL(to_hex(recovered), to_hex(pubkey));
    BOOST_CHECK(!recover_pubkey(sha256("some other message"), signature, &recovered));
}

// the all zero form a refused sign leaves behind, and a prefix the curve does not use, are
// both refused on the way back rather than coming out as some key of nobody
BOOST_AUTO_TEST_CASE(test_malformed_claims_are_refused) {
    const sha256_t digest = sha256("refuse me");
    pubkey_t recovered{};
    BOOST_CHECK(!recover_pubkey(digest, signature_t{}, &recovered));

    seckey_t seckey = {};
    seckey[31] = 22;
    const signature_t signature = sign_digest(seckey, digest);
    pubkey_t claimed{};
    memcpy(claimed.data(), signature.data(), PUBKEY_SIZE);
    BOOST_REQUIRE(pubkey_is_valid(claimed)); // so the refusal below is about the prefix alone

    signature_t bad_prefix = signature;
    bad_prefix[0] = 0x04;
    BOOST_CHECK(!recover_pubkey(digest, bad_prefix, &recovered));
}

// the cost of the scheme, pinned so it cannot be read back as authentication later: the key
// that comes out is whatever the bytes name, and any node can name any key. the witness
// check raft.cpp runs on the answer degrades to "the name it gave is on the list"
BOOST_AUTO_TEST_CASE(test_a_claim_authenticates_nobody) {
    seckey_t mine = {};
    mine[31] = 23;
    seckey_t theirs = {};
    theirs[31] = 24;
    pubkey_t their_pub{};
    BOOST_REQUIRE(pubkey_from_seckey(theirs, &their_pub));

    const sha256_t digest = sha256("a message I never held their key for");
    signature_t named{};
    memcpy(named.data(), their_pub.data(), PUBKEY_SIZE);
    memcpy(named.data() + PUBKEY_SIZE, digest.data(), digest.size());

    BOOST_CHECK_NE(recovered_signer(digest, sign_digest(mine, digest)), to_hex(their_pub));
    BOOST_CHECK_EQUAL(recovered_signer(digest, named), to_hex(their_pub));
}

// the claim path checks the prefix and stops there. parsing the point would cost a modular
// square root on every received signature, and a name that is not a curve point is only ever
// a NodeId nobody holds -- which this build cannot distinguish from a real one anyway. written
// down so the loosening is a recorded decision rather than an oversight
BOOST_AUTO_TEST_CASE(test_a_name_off_the_curve_is_still_read_back) {
    const sha256_t digest = sha256("a key no secret derives from");

    signature_t off_curve {};
    off_curve[0] = 0x02;                      // a prefix the compressed form does use
    for (size_t i = 1; i < PUBKEY_SIZE; ++i) {
        off_curve[i] = uint8_t(0xff);         // an x coordinate past the field
    }
    for (size_t i = 0; i < digest.size(); ++i) {
        off_curve[PUBKEY_SIZE + i] = digest[i];
    }

    pubkey_t named {};
    std::memcpy(named.data(), off_curve.data(), PUBKEY_SIZE);
    BOOST_REQUIRE(!pubkey_is_valid(named));    // so the acceptance below is about the parse

    pubkey_t recovered {};
    BOOST_CHECK(recover_pubkey(digest, off_curve, &recovered));
    BOOST_CHECK_EQUAL(to_hex(recovered), to_hex(named));

    // and the digest binding still holds: the same name on another message is refused
    BOOST_CHECK(!recover_pubkey(sha256("some other message"), off_curve, &recovered));
}

BOOST_AUTO_TEST_SUITE_END()
#endif  // YYRAFT_SIGNATURE_NONE
