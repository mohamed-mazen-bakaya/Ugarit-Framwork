#include "ugarit/framework/auth.hpp"
#include "ugarit/framework/crypto_openssl.h"
#include "ugarit/framework/wire_frame.h"

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

using namespace ugarit::framework;

#define UGARIT_CHECK(cond)                                                              \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            std::cerr << "CHECK FAILED: " << #cond << " at " << __FILE__ << ":"        \
                      << __LINE__ << "\n";                                              \
            std::abort();                                                               \
        }                                                                               \
    } while (false)

namespace {

void add_x509_ext(X509 *cert, X509 *issuer, int nid, const char *value) {
    X509V3_CTX ctx{};
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION *ex = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
    UGARIT_CHECK(ex != nullptr);
    UGARIT_CHECK(X509_add_ext(cert, ex, -1) == 1);
    X509_EXTENSION_free(ex);
}

struct TempCertPair {
    std::string dir;
    std::string server_cert;
    std::string server_key;
    std::string client_cert;
    std::string client_key;

    ~TempCertPair() {
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
};

TempCertPair generate_test_certs() {
    TempCertPair out{};
    out.dir = (std::filesystem::temp_directory_path() / "ugarit_c7_certs").string();
    std::filesystem::create_directories(out.dir);
    out.server_cert = out.dir + "/server.crt";
    out.server_key = out.dir + "/server.key";
    out.client_cert = out.dir + "/client.crt";
    out.client_key = out.dir + "/client.key";

    auto make_cert = [](const char *cn, const char *san, const char *eku,
                        const std::string &cert_path, const std::string &key_path) {
        EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
        UGARIT_CHECK(pctx != nullptr);
        UGARIT_CHECK(EVP_PKEY_keygen_init(pctx) == 1);
        UGARIT_CHECK(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) == 1);
        EVP_PKEY *pkey = nullptr;
        UGARIT_CHECK(EVP_PKEY_keygen(pctx, &pkey) == 1);
        EVP_PKEY_CTX_free(pctx);

        X509 *x = X509_new();
        UGARIT_CHECK(x != nullptr);
        UGARIT_CHECK(X509_set_version(x, 2L) == 1);
        ASN1_INTEGER_set(X509_get_serialNumber(x), 1L);
        X509_gmtime_adj(X509_get_notBefore(x), -60L);
        X509_gmtime_adj(X509_get_notAfter(x), 3600L);
        X509_set_pubkey(x, pkey);

        X509_NAME *name = X509_NAME_new();
        UGARIT_CHECK(name != nullptr);
        X509_NAME_add_entry_by_txt(
            name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char *>(cn), -1, -1, 0);
        UGARIT_CHECK(X509_set_subject_name(x, name) == 1);
        UGARIT_CHECK(X509_set_issuer_name(x, name) == 1);
        X509_NAME_free(name);

        add_x509_ext(x, x, NID_basic_constraints, "critical,CA:TRUE");
        add_x509_ext(x, x, NID_subject_alt_name, san);
        add_x509_ext(x, x, NID_ext_key_usage, eku);
        UGARIT_CHECK(X509_sign(x, pkey, EVP_sha256()) > 0);

        auto write_bio_to_file = [](BIO *bio, const std::string &path) {
            BUF_MEM *bptr = nullptr;
            BIO_get_mem_ptr(bio, &bptr);
            UGARIT_CHECK(bptr != nullptr && bptr->data != nullptr && bptr->length > 0U);
            FILE *fp = std::fopen(path.c_str(), "wb");
            UGARIT_CHECK(fp != nullptr);
            UGARIT_CHECK(std::fwrite(bptr->data, 1U, bptr->length, fp) == bptr->length);
            std::fclose(fp);
        };

        BIO *cbio = BIO_new(BIO_s_mem());
        UGARIT_CHECK(cbio != nullptr);
        UGARIT_CHECK(PEM_write_bio_X509(cbio, x) == 1);
        write_bio_to_file(cbio, cert_path);
        BIO_free(cbio);

        BIO *kbio = BIO_new(BIO_s_mem());
        UGARIT_CHECK(kbio != nullptr);
        UGARIT_CHECK(PEM_write_bio_PrivateKey(kbio, pkey, nullptr, nullptr, 0, nullptr, nullptr) == 1);
        write_bio_to_file(kbio, key_path);
        BIO_free(kbio);

        X509_free(x);
        EVP_PKEY_free(pkey);
    };

    make_cert("ugarit-srv", "DNS:localhost,IP:127.0.0.1", "serverAuth",
              out.server_cert, out.server_key);
    make_cert("ugarit-cli", "DNS:client.local", "clientAuth",
              out.client_cert, out.client_key);
    return out;
}

void send_framed_tls(ugarit_tls_channel_t *ch,
                     std::uint16_t msg_type,
                     const std::string &payload) {
    ugarit_write_queue_t q{};
    UGARIT_CHECK(ugarit_write_queue_init(&q, UGARIT_MAX_CONN_WRITE_QUEUE_BYTES) == UGARIT_OK);
    const std::uint16_t vf = static_cast<std::uint16_t>(UGARIT_WIRE_PROTOCOL_V1 << 8U);
    UGARIT_CHECK(ugarit_write_queue_enqueue(
        &q, vf, msg_type,
        reinterpret_cast<const std::uint8_t *>(payload.data()),
        static_cast<std::uint32_t>(payload.size())) == UGARIT_OK);
    std::size_t off = 0;
    const uint8_t *qdata = nullptr;
    std::size_t qlen = 0;
    UGARIT_CHECK(ugarit_write_queue_peek(&q, &qdata, &qlen) == UGARIT_OK);
    while (off < qlen) {
        std::size_t wr = 0;
        UGARIT_CHECK(ugarit_tls_channel_write(ch, qdata + off, qlen - off, &wr) == UGARIT_OK);
        off += wr;
    }
    UGARIT_CHECK(ugarit_write_queue_consume(&q, off) == UGARIT_OK);
    ugarit_write_queue_destroy(&q);
}

std::string recv_framed_tls(ugarit_tls_channel_t *ch, std::uint16_t expected_type) {
    ugarit_frame_decoder_t dec{};
    UGARIT_CHECK(ugarit_frame_decoder_init(&dec, UGARIT_MAX_CONN_READ_BUFFER_BYTES) == UGARIT_OK);
    std::vector<std::uint8_t> tmp(4096U, 0);
    for (;;) {
        int ready = 0;
        ugarit_wire_header_t hdr{};
        std::uint8_t *pl = nullptr;
        UGARIT_CHECK(ugarit_frame_decoder_next(&dec, &ready, &hdr, &pl) == UGARIT_OK);
        if (ready == 1) {
            UGARIT_CHECK(hdr.msg_type == expected_type);
            std::string out;
            if (pl != nullptr) {
                out.assign(reinterpret_cast<const char *>(pl), hdr.payload_len);
                std::free(pl);
            }
            ugarit_frame_decoder_destroy(&dec);
            return out;
        }
        std::size_t rd = 0;
        UGARIT_CHECK(ugarit_tls_channel_read(ch, tmp.data(), tmp.size(), &rd) == UGARIT_OK);
        UGARIT_CHECK(rd > 0U);
        UGARIT_CHECK(ugarit_frame_decoder_feed(&dec, tmp.data(), rd) == UGARIT_OK);
    }
}

void test_wire_framing_and_caps() {
    std::cout << "[C7] test_wire_framing_and_caps\n";
    const std::uint16_t vf = static_cast<std::uint16_t>(UGARIT_WIRE_PROTOCOL_V1 << 8U);

    // Encode / decode round-trip.
    ugarit_wire_header_t h_in{vf, UGARIT_WIRE_MSG_QUERY, 42U};
    std::uint8_t raw[12]{};
    UGARIT_CHECK(ugarit_wire_encode_header(&h_in, raw) == UGARIT_OK);
    ugarit_wire_header_t h_out{};
    UGARIT_CHECK(ugarit_wire_decode_header(raw, &h_out) == UGARIT_OK);
    UGARIT_CHECK(h_out.version_flags == vf);
    UGARIT_CHECK(h_out.msg_type == UGARIT_WIRE_MSG_QUERY);
    UGARIT_CHECK(h_out.payload_len == 42U);

    // Oversized > 16 MiB rejected with UGARIT_ERR_LIMIT_EXCEEDED (10).
    ugarit_wire_header_t h_big{vf, UGARIT_WIRE_MSG_QUERY, UGARIT_MAX_WIRE_FRAME_BYTES + 1U};
    UGARIT_CHECK(ugarit_wire_encode_header(&h_big, raw) == UGARIT_ERR_LIMIT_EXCEEDED);
    raw[0] = 'U'; raw[1] = 'G'; raw[2] = 'W'; raw[3] = 'F';
    raw[4] = 0x01; raw[5] = 0x00; raw[6] = 0x00; raw[7] = 0x10;
    raw[8] = 0x01; raw[9] = 0x00; raw[10] = 0x00; raw[11] = 0x01; // 16 MiB + 1
    UGARIT_CHECK(ugarit_wire_decode_header(raw, &h_out) == UGARIT_ERR_LIMIT_EXCEEDED);

    // Bad magic -> UGARIT_ERR_CORRUPTION (5).
    raw[0] = 'X';
    UGARIT_CHECK(ugarit_wire_decode_header(raw, &h_out) == UGARIT_ERR_CORRUPTION);

    // 1-byte streaming feed across multiple frames.
    ugarit_frame_decoder_t dec{};
    UGARIT_CHECK(ugarit_frame_decoder_init(&dec, UGARIT_MAX_CONN_READ_BUFFER_BYTES) == UGARIT_OK);
    const std::string msg = "SELECT 1;";
    h_in.payload_len = static_cast<std::uint32_t>(msg.size());
    UGARIT_CHECK(ugarit_wire_encode_header(&h_in, raw) == UGARIT_OK);
    std::vector<std::uint8_t> stream(raw, raw + 12);
    stream.insert(stream.end(), msg.begin(), msg.end());
    for (std::uint8_t b : stream) {
        UGARIT_CHECK(ugarit_frame_decoder_feed(&dec, &b, 1U) == UGARIT_OK);
    }
    int ready = 0;
    std::uint8_t *pl = nullptr;
    UGARIT_CHECK(ugarit_frame_decoder_next(&dec, &ready, &h_out, &pl) == UGARIT_OK);
    UGARIT_CHECK(ready == 1 && h_out.payload_len == msg.size());
    UGARIT_CHECK(std::memcmp(pl, msg.data(), msg.size()) == 0);
    std::free(pl);
    ugarit_frame_decoder_destroy(&dec);

    // Write-queue 32 MiB cap enforcement.
    ugarit_write_queue_t wq{};
    UGARIT_CHECK(ugarit_write_queue_init(&wq, 1024U) == UGARIT_OK);
    std::vector<std::uint8_t> chunk(600U, 0xAB);
    UGARIT_CHECK(ugarit_write_queue_enqueue(&wq, vf, UGARIT_WIRE_MSG_RESULT, chunk.data(), 600U) == UGARIT_OK);
    UGARIT_CHECK(ugarit_write_queue_enqueue(&wq, vf, UGARIT_WIRE_MSG_RESULT, chunk.data(), 600U) == UGARIT_ERR_LIMIT_EXCEEDED);
    ugarit_write_queue_destroy(&wq);
}

void test_framed_tls13_scram_plus_and_antidowngrade() {
    std::cout << "[C7] test_framed_tls13_scram_plus_and_antidowngrade\n";
    TempCertPair certs = generate_test_certs();

    ugarit_tls_ctx_t *srv_ctx = nullptr;
    ugarit_tls_ctx_t *cli_ctx = nullptr;
    UGARIT_CHECK(ugarit_tls_server_ctx_create(
        certs.server_cert.c_str(), certs.server_key.c_str(),
        certs.client_cert.c_str(), UGARIT_TLS_CLIENT_AUTH_OPTIONAL, &srv_ctx) == UGARIT_OK);
    UGARIT_CHECK(ugarit_tls_client_ctx_create(
        certs.server_cert.c_str(), certs.client_cert.c_str(), certs.client_key.c_str(), &cli_ctx) == UGARIT_OK);

    ugarit_tls_channel_t *srv_ch = nullptr;
    ugarit_tls_channel_t *cli_ch = nullptr;
    UGARIT_CHECK(ugarit_tls_loopback_connect(srv_ctx, cli_ctx, "127.0.0.1", &srv_ch, &cli_ch) == UGARIT_OK);
    UGARIT_CHECK(ugarit_tls_channel_peer_has_client_cert(srv_ch) == 1);

    std::vector<std::uint8_t> srv_exp(32U, 0);
    std::vector<std::uint8_t> cli_exp(32U, 0);
    UGARIT_CHECK(ugarit_tls_channel_export_binding(srv_ch, srv_exp.data()) == UGARIT_OK);
    UGARIT_CHECK(ugarit_tls_channel_export_binding(cli_ch, cli_exp.data()) == UGARIT_OK);
    UGARIT_CHECK(srv_exp == cli_exp);

    AuthUserStore store;
    UGARIT_CHECK(store.create_user("alice", "SuperSecret!Pass#2026", UGARIT_SCRAM_MIN_ITERATIONS).ok());

    ScramClientSession cli("alice", "SuperSecret!Pass#2026", cli_exp, true);
    ScramServerSession srv(
        [&store](const std::string &name, AuthUserRecord *record, bool *real) {
            UGARIT_CHECK(name == "alice");
            return store.challenge_for_user(name, record, real);
        }, srv_exp, true);

    std::string cf;
    UGARIT_CHECK(cli.start(&cf).ok());
    send_framed_tls(cli_ch, UGARIT_WIRE_MSG_AUTH_CLIENT_FIRST, cf);

    const std::string srv_cf = recv_framed_tls(srv_ch, UGARIT_WIRE_MSG_AUTH_CLIENT_FIRST);
    std::string sf;
    UGARIT_CHECK(srv.process_client_first(srv_cf, &sf).ok());
    send_framed_tls(srv_ch, UGARIT_WIRE_MSG_AUTH_SERVER_FIRST, sf);

    const std::string cli_sf = recv_framed_tls(cli_ch, UGARIT_WIRE_MSG_AUTH_SERVER_FIRST);
    std::string cfin;
    UGARIT_CHECK(cli.process_server_first(cli_sf, &cfin).ok());
    send_framed_tls(cli_ch, UGARIT_WIRE_MSG_AUTH_CLIENT_FINAL, cfin);

    const std::string srv_cfin = recv_framed_tls(srv_ch, UGARIT_WIRE_MSG_AUTH_CLIENT_FINAL);
    std::string sfin;
    UGARIT_CHECK(srv.process_client_final(srv_cfin, &sfin).ok());
    UGARIT_CHECK(srv.authenticated_user() == "alice");
    send_framed_tls(srv_ch, UGARIT_WIRE_MSG_AUTH_SERVER_FINAL, sfin);

    const std::string cli_sfin = recv_framed_tls(cli_ch, UGARIT_WIRE_MSG_AUTH_SERVER_FINAL);
    UGARIT_CHECK(cli.verify_server_final(cli_sfin).ok());

    // Anti-downgrade: non-PLUS (n,, / y,,) rejected when PLUS is available/required.
    ScramClientSession downgrade_cli("alice", "SuperSecret!Pass#2026", {}, false);
    std::string bad_cf;
    UGARIT_CHECK(downgrade_cli.start(&bad_cf).ok());
    ScramServerSession strict_srv(store, srv_exp, true);
    std::string ignored;
    Status dst = strict_srv.process_client_first(bad_cf, &ignored);
    UGARIT_CHECK(!dst.ok() && dst.code == UGARIT_ERR_PERMISSION_DENIED);

    // Mismatched tls-exporter binding rejected at client-final.
    std::vector<std::uint8_t> wrong_exp = cli_exp;
    wrong_exp[0] ^= 0xFFU;
    ScramClientSession bad_bind_cli("alice", "SuperSecret!Pass#2026", wrong_exp, true);
    ScramServerSession srv2(store, srv_exp, true);
    std::string cf2, sf2, cfin2, sfin2;
    UGARIT_CHECK(bad_bind_cli.start(&cf2).ok());
    UGARIT_CHECK(srv2.process_client_first(cf2, &sf2).ok());
    UGARIT_CHECK(bad_bind_cli.process_server_first(sf2, &cfin2).ok());
    Status bst = srv2.process_client_final(cfin2, &sfin2);
    UGARIT_CHECK(!bst.ok() && bst.code == UGARIT_ERR_PERMISSION_DENIED);

    ugarit_tls_channel_destroy(srv_ch);
    ugarit_tls_channel_destroy(cli_ch);
    ugarit_tls_ctx_destroy(srv_ctx);
    ugarit_tls_ctx_destroy(cli_ctx);
}

void test_iterations_fake_salt_queue_limiter_and_gateway() {
    std::cout << "[C7] test_iterations_fake_salt_queue_limiter_and_gateway\n";
    AuthUserStore store;
    PasswordDerivationQueue deriv_q(2U);

    std::promise<void> entered, resume;
    std::future<Status> running, waiting1, waiting2, excess;
    UGARIT_CHECK(deriv_q.enqueue([&] {
        entered.set_value();
        resume.get_future().wait();
        return Status::Ok();
    }, &running).ok());
    entered.get_future().wait();
    auto work = [] { return Status::Ok(); };
    const auto one = deriv_q.enqueue(work, &waiting1);
    const auto two = deriv_q.enqueue(work, &waiting2);
    const auto full = deriv_q.enqueue(work, &excess);
    resume.set_value();
    UGARIT_CHECK(one.ok() && two.ok() && full.code == UGARIT_ERR_LIMIT_EXCEEDED);
    UGARIT_CHECK(running.get().ok() && waiting1.get().ok() && waiting2.get().ok());

    AuthRateLimiter source_gate(2U, 250U, 30000U, 32U, 2U);
    source_gate.record_failure("", "local", 1U);
    UGARIT_CHECK(source_gate.check_allowed("", "local", 2U).ok());
    source_gate.record_failure("", "local", 2U);
    UGARIT_CHECK(!source_gate.check_allowed("known", "local", 3U).ok());
    UGARIT_CHECK(source_gate.check_allowed("known", "other", 3U).ok());

    // Off-worker-pool async CREATE USER via bounded queue.
    std::future<Status> f1;
    UGARIT_CHECK(deriv_q.enqueue_create_user(&store, "bob", "Pw1!", 1300000U, &f1).ok());
    UGARIT_CHECK(f1.get().ok());

    // Client 1.2M iteration cap rejects 1.3M stored iteration count.
    std::vector<std::uint8_t> exp(32U, 0x42U);
    ScramClientSession cli_cap("bob", "Pw1!", exp, true);
    ScramServerSession srv_cap(store, exp, true);
    std::string cf, sf, cfin;
    UGARIT_CHECK(cli_cap.start(&cf).ok());
    UGARIT_CHECK(srv_cap.process_client_first(cf, &sf).ok());
    Status cap_st = cli_cap.process_server_first(sf, &cfin);
    UGARIT_CHECK(!cap_st.ok() && cap_st.code == UGARIT_ERR_LIMIT_EXCEEDED);

    // Iteration count changes ONLY on password change.
    AuthUserRecord before_rec{};
    UGARIT_CHECK(store.get_user("bob", &before_rec).ok());
    UGARIT_CHECK(before_rec.iterations == 1300000U);

    std::future<Status> f2;
    UGARIT_CHECK(deriv_q.enqueue_change_password(
        &store, "bob", "Pw2!", UGARIT_SCRAM_MIN_ITERATIONS, &f2).ok());
    UGARIT_CHECK(f2.get().ok());
    AuthUserRecord after_rec{};
    UGARIT_CHECK(store.get_user("bob", &after_rec).ok());
    UGARIT_CHECK(after_rec.iterations == UGARIT_SCRAM_MIN_ITERATIONS);

    // Deterministic fake salt for unknown user + compromise-only rotation.
    AuthUserRecord u1{}, u2{}, u3{};
    bool real1 = true, real2 = true, real3 = true;
    UGARIT_CHECK(store.challenge_for_user("nobody", &u1, &real1).ok() && !real1);
    UGARIT_CHECK(store.challenge_for_user("nobody", &u2, &real2).ok() && !real2);
    UGARIT_CHECK(u1.salt == u2.salt && u1.iterations == UGARIT_SCRAM_DEFAULT_ITERATIONS);
    UGARIT_CHECK(store.rotate_fake_salt_secret().ok());
    UGARIT_CHECK(store.challenge_for_user("nobody", &u3, &real3).ok() && !real3);
    UGARIT_CHECK(u3.salt != u1.salt);

    // Per-(user, source) backoff & global handshake concurrency cap.
    AuthRateLimiter limiter(1U, 500ULL, 4000ULL);
    UGARIT_CHECK(limiter.try_acquire_handshake_slot().ok());
    UGARIT_CHECK(limiter.try_acquire_handshake_slot().code == UGARIT_ERR_LIMIT_EXCEEDED);
    limiter.release_handshake_slot();

    limiter.record_failure("bob", "10.0.0.5", 1000ULL);
    UGARIT_CHECK(limiter.check_allowed("bob", "10.0.0.5", 1200ULL).code == UGARIT_ERR_PERMISSION_DENIED);
    UGARIT_CHECK(limiter.check_allowed("bob", "10.0.0.5", 1600ULL).ok());

    // Gateway mTLS + signed-header auth & untrusted forwarded source rejection.
    std::string id;
    UGARIT_CHECK(GatewayAuthenticator::authenticate_mtls(true, "gateway.internal", &id).ok());
    UGARIT_CHECK(id == "gateway.internal");
    UGARIT_CHECK(GatewayAuthenticator::authenticate_mtls(false, "gateway.internal", &id).code ==
                 UGARIT_ERR_PERMISSION_DENIED);

    std::array<std::uint8_t, 32> gw_key{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(gw_key.data(), gw_key.size()) == UGARIT_OK);
    std::string hdr;
    UGARIT_CHECK(GatewayAuthenticator::sign_gateway_header(gw_key, 5000ULL, "alice", "10.1.2.3", &hdr).ok());

    std::string out_user, out_src;
    UGARIT_CHECK(GatewayAuthenticator::verify_gateway_header(
        true, gw_key, hdr, 5010ULL, 60ULL, &out_user, &out_src).ok());
    UGARIT_CHECK(out_user == "alice" && out_src == "10.1.2.3");

    // Untrusted peer forwarding header MUST fail closed.
    UGARIT_CHECK(GatewayAuthenticator::verify_gateway_header(
        false, gw_key, hdr, 5010ULL, 60ULL, &out_user, &out_src).code == UGARIT_ERR_PERMISSION_DENIED);
}

void test_gateway_header_injection_rejected() {
    std::cout << "[C7-r2] test_gateway_header_injection_rejected\n";
    std::array<std::uint8_t, 32> gw_key{};
    UGARIT_CHECK(ugarit_crypto_random_bytes(gw_key.data(), gw_key.size()) == UGARIT_OK);

    std::string hdr;
    UGARIT_CHECK(GatewayAuthenticator::sign_gateway_header(
        gw_key, 5000ULL, "alice;user=admin", "10.0.0.5", &hdr).code == UGARIT_ERR_INVALID_ARG);
    UGARIT_CHECK(GatewayAuthenticator::sign_gateway_header(
        gw_key, 5000ULL, "alice", "10.0.0.5;user=admin", &hdr).code == UGARIT_ERR_INVALID_ARG);
    UGARIT_CHECK(GatewayAuthenticator::sign_gateway_header(
        gw_key, 5000ULL, "alice\nuser=admin", "10.0.0.5", &hdr).code == UGARIT_ERR_INVALID_ARG);

    // Manually craft a signed header with duplicate `user=` key -> verify MUST reject!
    const std::string body = "ts=5000;user=alice;user=admin;src=10.0.0.5";
    std::array<std::uint8_t, 32> mac{};
    UGARIT_CHECK(ugarit_crypto_hmac_sha256(
        gw_key.data(), gw_key.size(),
        reinterpret_cast<const std::uint8_t *>(body.data()), body.size(),
        mac.data()) == UGARIT_OK);
    static constexpr char kHex[] = "0123456789abcdef";
    std::string sig_hex;
    for (std::uint8_t b : mac) {
        sig_hex.push_back(kHex[(b >> 4U) & 0xFU]);
        sig_hex.push_back(kHex[b & 0xFU]);
    }
    const std::string crafted = body + ";sig=" + sig_hex;
    std::string out_u, out_s;
    UGARIT_CHECK(GatewayAuthenticator::verify_gateway_header(
        true, gw_key, crafted, 5005ULL, 60ULL, &out_u, &out_s).code == UGARIT_ERR_PERMISSION_DENIED);
}

void test_frame_decoder_and_write_queue_linear_time() {
    std::cout << "[C7-r2] test_frame_decoder_and_write_queue_linear_time\n";
    const std::uint16_t vf = static_cast<std::uint16_t>(UGARIT_WIRE_PROTOCOL_V1 << 8U);

    // Drain 8 MiB of 12-byte PING frames (699,050 frames) in linear time (< 2.0 s).
    constexpr std::size_t kTotalBytes = 8U * 1024U * 1024U;
    constexpr std::size_t kNumPings = kTotalBytes / 12U;
    ugarit_wire_header_t ping_hdr{vf, UGARIT_WIRE_MSG_PING, 0U};
    std::uint8_t raw_ping[12]{};
    UGARIT_CHECK(ugarit_wire_encode_header(&ping_hdr, raw_ping) == UGARIT_OK);

    std::vector<std::uint8_t> bulk(kNumPings * 12U);
    for (std::size_t i = 0; i < kNumPings; ++i) {
        std::memcpy(bulk.data() + i * 12U, raw_ping, 12U);
    }

    ugarit_frame_decoder_t dec{};
    UGARIT_CHECK(ugarit_frame_decoder_init(&dec, UGARIT_MAX_CONN_READ_BUFFER_BYTES) == UGARIT_OK);

    const auto t0 = std::chrono::steady_clock::now();
    UGARIT_CHECK(ugarit_frame_decoder_feed(&dec, bulk.data(), bulk.size()) == UGARIT_OK);
    std::size_t decoded = 0;
    for (;;) {
        int ready = 0;
        ugarit_wire_header_t hdr{};
        std::uint8_t *pl = nullptr;
        UGARIT_CHECK(ugarit_frame_decoder_next(&dec, &ready, &hdr, &pl) == UGARIT_OK);
        if (ready == 0) break;
        UGARIT_CHECK(hdr.msg_type == UGARIT_WIRE_MSG_PING && pl == nullptr);
        ++decoded;
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double dec_sec = std::chrono::duration<double>(t1 - t0).count();
    UGARIT_CHECK(decoded == kNumPings);
    UGARIT_CHECK(dec_sec < 2.0);
    ugarit_frame_decoder_destroy(&dec);

    // Drain 8 MiB write queue in 4 KiB chunks in linear time (< 2.0 s).
    ugarit_write_queue_t wq{};
    UGARIT_CHECK(ugarit_write_queue_init(&wq, UGARIT_MAX_CONN_WRITE_QUEUE_BYTES) == UGARIT_OK);
    std::vector<std::uint8_t> frame_pl(4084U, 0x55);
    const auto t2 = std::chrono::steady_clock::now();
    for (std::size_t i = 0; i < 2048U; ++i) {
        UGARIT_CHECK(ugarit_write_queue_enqueue(
            &wq, vf, UGARIT_WIRE_MSG_RESULT, frame_pl.data(), 4084U) == UGARIT_OK);
    }
    while (ugarit_write_queue_size(&wq) > 0U) {
        const uint8_t *p = nullptr;
        std::size_t avail = 0U;
        UGARIT_CHECK(ugarit_write_queue_peek(&wq, &p, &avail) == UGARIT_OK);
        const std::size_t step = avail > 4096U ? 4096U : avail;
        UGARIT_CHECK(ugarit_write_queue_consume(&wq, step) == UGARIT_OK);
    }
    const auto t3 = std::chrono::steady_clock::now();
    const double wq_sec = std::chrono::duration<double>(t3 - t2).count();
    UGARIT_CHECK(wq_sec < 2.0);
    ugarit_write_queue_destroy(&wq);
}

void test_rate_limiter_memory_cap_and_spray_protection() {
    std::cout << "[C7-r2] test_rate_limiter_memory_cap_and_spray_protection\n";
    AuthRateLimiter limiter(8U, 250ULL, 30000ULL, 64U, 5U);

    // Feed 500 distinct usernames from one attacking source: entry count MUST stay <= 64,
    // and after 5 failures from that source, a brand-new username is throttled!
    for (int i = 0; i < 500; ++i) {
        const std::string huge_user = "attacker_" + std::to_string(i) + "_" + std::string(4096U, 'x');
        limiter.record_failure(huge_user, "203.0.113.9", 1000ULL + static_cast<std::uint64_t>(i));
        UGARIT_CHECK(limiter.tracked_pair_count() <= 64U);
        UGARIT_CHECK(limiter.tracked_source_count() <= 64U);
    }

    Status sprayed = limiter.check_allowed("never_seen_before", "203.0.113.9", 1500ULL);
    UGARIT_CHECK(!sprayed.ok() && sprayed.code == UGARIT_ERR_PERMISSION_DENIED);
}

void test_unknown_user_and_wrong_password_identical_error() {
    std::cout << "[C7-r2] test_unknown_user_and_wrong_password_identical_error\n";
    AuthUserStore store;
    UGARIT_CHECK(store.create_user("alice", "RealPassword!1", UGARIT_SCRAM_MIN_ITERATIONS).ok());
    std::vector<std::uint8_t> exp(32U, 0x7AU);

    auto run_bad_login = [&](const std::string &user, const std::string &pw) -> Status {
        ScramClientSession cli(user, pw, exp, true);
        ScramServerSession srv(store, exp, true);
        std::string cf, sf, cfin, sfin;
        UGARIT_CHECK(cli.start(&cf).ok());
        UGARIT_CHECK(srv.process_client_first(cf, &sf).ok());
        UGARIT_CHECK(cli.process_server_first(sf, &cfin).ok());
        return srv.process_client_final(cfin, &sfin);
    };

    Status s_unknown = run_bad_login("unknown_user", "AnyPassword");
    Status s_wrong_pw = run_bad_login("alice", "WrongPassword");
    UGARIT_CHECK(!s_unknown.ok() && !s_wrong_pw.ok());
    UGARIT_CHECK(s_unknown.code == s_wrong_pw.code);
    UGARIT_CHECK(s_unknown.detail == s_wrong_pw.detail);
    UGARIT_CHECK(s_unknown.message == s_wrong_pw.message);

    // Reject mandatory `m=` extension and oversized username in client-first.
    ScramServerSession srv_ext(store, exp, true);
    std::string ignored;
    Status ext_st = srv_ext.process_client_first("p=tls-exporter,,m=unsupported,n=alice,r=abc", &ignored);
    UGARIT_CHECK(!ext_st.ok() && ext_st.code == UGARIT_ERR_CORRUPTION);

    const std::string long_cf = "p=tls-exporter,,n=" + std::string(300U, 'a') + ",r=abc";
    Status long_st = srv_ext.process_client_first(long_cf, &ignored);
    UGARIT_CHECK(!long_st.ok() && long_st.code == UGARIT_ERR_CORRUPTION);
}

} // namespace

int main() {
    test_wire_framing_and_caps();
    test_framed_tls13_scram_plus_and_antidowngrade();
    test_iterations_fake_salt_queue_limiter_and_gateway();
    test_gateway_header_injection_rejected();
    test_frame_decoder_and_write_queue_linear_time();
    test_rate_limiter_memory_cap_and_spray_protection();
    test_unknown_user_and_wrong_password_identical_error();
    std::cout << "[C7] ALL TESTS PASSED\n";
    return 0;
}
