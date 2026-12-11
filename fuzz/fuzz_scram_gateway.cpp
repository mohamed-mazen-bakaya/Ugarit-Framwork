#include "ugarit/framework/auth.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

using namespace ugarit::framework;

extern "C" int ugarit_fuzz_scram_gateway(const uint8_t *data, size_t size) {
    if (!data || size == 0U || size > 4096U) return 0;

    static AuthUserStore *store = []() {
        auto *s = new AuthUserStore();
        (void)s->create_user("alice", "FuzzSecret!1", UGARIT_SCRAM_MIN_ITERATIONS);
        return s;
    }();

    const std::vector<uint8_t> exp(32U, 0x42U);
    const std::string input(reinterpret_cast<const char *>(data), size);

    {
        ScramServerSession srv(*store, exp, true);
        std::string sf;
        if (srv.process_client_first(input, &sf).ok()) {
            std::string sfin;
            (void)srv.process_client_final(input, &sfin);
        }
    }

    {
        const std::size_t split = size / 2U;
        const std::string f1(reinterpret_cast<const char *>(data), split);
        const std::string f2(reinterpret_cast<const char *>(data + split), size - split);
        std::array<uint8_t, 32> gw_key{};
        gw_key.fill(0x11U);
        std::string hdr;
        (void)GatewayAuthenticator::sign_gateway_header(gw_key, 5000ULL, f1, f2, &hdr);
        std::string u, s;
        (void)GatewayAuthenticator::verify_gateway_header(true, gw_key, input, 5000ULL, 60ULL, &u, &s);
    }
    return 0;
}

#ifdef UGARIT_LIBFUZZER_MAIN
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return ugarit_fuzz_scram_gateway(data, size);
}
#endif
