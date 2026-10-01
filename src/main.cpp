#include "fast_tp/protocol.hpp"
#include "fast_tp/psi_ca.hpp"
#include "comm_tp/protocol.hpp"
#include "benchmark_input.hpp"
#include "benchmark_fixture.hpp"

#include <coproto/Socket/AsioSocket.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <macoro/sync_wait.h>
#include <array>
#include <charconv>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <limits>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {
constexpr std::uint64_t kRunMagic = 0x5450505349000005ULL;
constexpr std::size_t kIntersectionSize = 20;
constexpr auto kP1P2 = "127.0.0.1:23000";
constexpr auto kP1Q = "127.0.0.1:23001";
constexpr auto kP2Q = "127.0.0.1:23002";
using Header = std::array<std::uint64_t, 5>;
enum class Protocol : std::uint64_t { fast_tp = 1, comm_tp = 2 };
using Operation = comm_tp::Operation;
enum class Role { p1, p2, q };

struct Options {
    Protocol protocol;
    Operation operation;
    Role role;
    std::size_t size;
    std::string name;
};

void usage() {
    std::cout
        << "Usage: tp --inputsize <exponent> --role <p1|p2|q> --protocol <name>\n"
        << "  Input size is an exponent: --inputsize 12 generates 2^12 = 4096 elements.\n"
        << "  Protocols: fast-psi, fast-psd, fast-psi-ca, comm-psi, comm-psd, comm-psi-ca\n"
        << "Local synthetic benchmark: 20 common elements; P1 shares a fresh random input seed.\n"
        << "Addresses: P1-P2 127.0.0.1:23000, P1-Q :23001, P2-Q :23002. One run at a time.\n"
        << "Fast-PSI-CA prepares a fresh isolated test-dealer fixture automatically.\n"
        << "Only Q prints the verified result; timings and test metadata go to stderr.\n";
}

Options parse_options(int argc, char** argv) {
    std::map<std::string, std::string> values;
    for (int i = 1; i < argc; i += 2) {
        const std::string_view key(argv[i]);
        if (i + 1 == argc || (key != "--inputsize" && key != "--role" && key != "--protocol")
            || std::string_view(argv[i + 1]).empty() || std::string_view(argv[i + 1]).starts_with("--")
            || !values.emplace(argv[i], argv[i + 1]).second)
            throw std::invalid_argument("unknown, repeated, or incomplete option: " + std::string(key));
    }
    const auto required = [&](const char* key) -> const std::string& {
        const auto it = values.find(key);
        if (it == values.end()) throw std::invalid_argument(std::string(key) + " is required");
        return it->second;
    };
    Options options{};
    options.name = required("--protocol");
    const std::map<std::string, std::pair<Protocol, Operation>> protocols {
        {"fast-psi", {Protocol::fast_tp, Operation::psi}},
        {"fast-psd", {Protocol::fast_tp, Operation::psd}},
        {"fast-psi-ca", {Protocol::fast_tp, Operation::psi_ca}},
        {"comm-psi", {Protocol::comm_tp, Operation::psi}},
        {"comm-psd", {Protocol::comm_tp, Operation::psd}},
        {"comm-psi-ca", {Protocol::comm_tp, Operation::psi_ca}}
    };
    const auto protocol = protocols.find(options.name);
    if (protocol == protocols.end()) throw std::invalid_argument("unknown protocol: " + options.name);
    options.protocol = protocol->second.first;
    options.operation = protocol->second.second;
    const auto& role = required("--role");
    if (role == "p1" || role == "P1") options.role = Role::p1;
    else if (role == "p2" || role == "P2") options.role = Role::p2;
    else if (role == "q" || role == "Q") options.role = Role::q;
    else throw std::invalid_argument("--role must be p1, p2, or q");
    const auto& size = required("--inputsize");
    unsigned exponent = 0;
    const auto parsed = std::from_chars(size.data(), size.data() + size.size(), exponent);
    if (parsed.ec != std::errc{} || parsed.ptr != size.data() + size.size()
        || exponent >= std::numeric_limits<std::size_t>::digits)
        throw std::invalid_argument("--inputsize must be a nonnegative integer exponent smaller than "
            + std::to_string(std::numeric_limits<std::size_t>::digits));
    options.size = std::size_t{1} << exponent;
    return options;
}

std::string block_hex(const oc::block& block) {
    constexpr char alphabet[] = "0123456789abcdef";
    std::string result(32, '0');
    const auto* bytes = block.data();
    for (std::size_t i = 0; i < 16; ++i) {
        result[2 * i] = alphabet[bytes[i] >> 4];
        result[2 * i + 1] = alphabet[bytes[i] & 0xf];
    }
    return result;
}

std::string_view role_name(Role role) {
    return role == Role::p1 ? "P1" : role == Role::p2 ? "P2" : "Q";
}

void agree(coproto::Socket& peer, const Header& local, bool send_first) {
    Header remote{};
    if (send_first) {
        macoro::sync_wait(peer.send(local));
        macoro::sync_wait(peer.recv(remote));
    } else {
        macoro::sync_wait(peer.recv(remote));
        macoro::sync_wait(peer.send(local));
    }
    macoro::sync_wait(peer.flush());
    if (remote != local) throw std::invalid_argument("peers disagree on protocol, input size, or test setup");
}

oc::block share_seed(Role role, coproto::Socket& first, coproto::Socket& second) {
    oc::block seed;
    if (role == Role::p1) {
        seed = oc::sysRandomSeed();
        // Replay public synthetic inputs only; all protocol randomness stays fresh.
        if (const char* replay = std::getenv("TPPSI_BENCHMARK_SEED")) {
            const std::string_view hex(replay);
            if (hex.size() != 32)
                throw std::invalid_argument("TPPSI_BENCHMARK_SEED must contain 32 hex digits");
            for (std::size_t i = 0; i < 16; ++i) {
                unsigned value = 0;
                const auto* begin = hex.data() + 2 * i;
                const auto parsed = std::from_chars(begin, begin + 2, value, 16);
                if (parsed.ec != std::errc{} || parsed.ptr != begin + 2)
                    throw std::invalid_argument("invalid TPPSI_BENCHMARK_SEED hex digit");
                seed.data()[i] = static_cast<oc::u8>(value);
            }
        }
        macoro::sync_wait(first.send(seed));
        macoro::sync_wait(second.send(seed));
    } else {
        macoro::sync_wait(first.recv(seed));
        if (role == Role::p2) macoro::sync_wait(second.send(seed));
        else {
            oc::block other;
            macoro::sync_wait(second.recv(other));
            if (seed != other) throw std::invalid_argument("peers disagree on test seed");
        }
    }
    macoro::sync_wait(first.flush());
    macoro::sync_wait(second.flush());
    return seed;
}

void finish(Role role, coproto::Socket& first, coproto::Socket& second) {
    macoro::sync_wait(first.flush());
    macoro::sync_wait(second.flush());
    std::cerr << "communication role=" << role_name(role)
        << " peer=" << (role == Role::p1 ? "P2" : "P1")
        << " coproto_sent_bytes=" << first.bytesSent() << " coproto_received_bytes=" << first.bytesReceived() << '\n'
        << "communication role=" << role_name(role) << " peer=" << (role == Role::q ? "P2" : "Q")
        << " coproto_sent_bytes=" << second.bytesSent() << " coproto_received_bytes=" << second.bytesReceived() << '\n'
        << "communication role=" << role_name(role)
        << " total_coproto_sent_bytes=" << first.bytesSent() + second.bytesSent()
        << " total_coproto_received_bytes=" << first.bytesReceived() + second.bytesReceived() << '\n'
        << "transport sent_bytes=" << first.bytesSent() + second.bytesSent()
        << " received_bytes=" << first.bytesReceived() + second.bytesReceived() << '\n';
    macoro::sync_wait(first.close());
    macoro::sync_wait(second.close());
}

void run_holder(const Options& options, std::span<const oc::block> items,
                coproto::Socket& peer, coproto::Socket& q, const std::filesystem::path& correlation) {
    const bool p1 = options.role == Role::p1;
    if (options.protocol == Protocol::fast_tp) {
        if (options.operation != Operation::psi_ca) {
            const auto op = options.operation == Operation::psi ? fast_tp::Operation::psi : fast_tp::Operation::psd;
            if (p1) fast_tp::run_p1(items, peer, q);
            else fast_tp::run_p2(items, items.size(), peer, q, op);
        } else {
            if (p1) fast_tp::psi_ca::party1(items, peer, q, correlation);
            else fast_tp::psi_ca::party2(items, peer, q, correlation);
        }
    } else {
        if (p1) comm_tp::run_p1(items, options.operation, peer, q);
        else comm_tp::run_p2(items, items.size(), options.operation, peer, q);
    }
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 2 && (std::string_view(argv[1]) == "--help" || std::string_view(argv[1]) == "-h")) {
            usage();
            return 0;
        }
        const auto options = parse_options(argc, argv);
        const auto role = options.role;
        const bool ca = options.protocol == Protocol::fast_tp && options.operation == Operation::psi_ca;
        std::cerr << "protocol=" << options.name << " mode=synthetic-loopback role=" << role_name(role) << " trials=1\n";
        // Fork the isolated dealer before Asio or any protocol starts threads.
        std::optional<benchmark::Fixture> fixture;
        if (ca && role == Role::p1) fixture.emplace(options.size);
        auto first = coproto::asioConnect(role == Role::q ? kP1Q : kP1P2, role == Role::p1);
        auto second = coproto::asioConnect(role == Role::q ? kP2Q : role == Role::p1 ? kP1Q : kP2Q, role != Role::q);
        const Header header {kRunMagic, options.size, static_cast<std::uint64_t>(options.protocol),
            static_cast<std::uint64_t>(options.operation), kIntersectionSize};
        agree(first, header, role == Role::p1);
        agree(second, header, role != Role::q);
        const auto seed = share_seed(role, first, second);
        const benchmark::Input input(seed, options.size, kIntersectionSize);
        std::filesystem::path correlation;
        if (ca && role != Role::q) {
            if (role == Role::p1) {
                correlation = fixture->correlation(1);
                const auto p2_path = fixture->correlation(2).string();
                macoro::sync_wait(first.send(p2_path));
                macoro::sync_wait(first.flush());
            } else {
                std::string path;
                macoro::sync_wait(first.recvResize(path));
                correlation = path;
            }
        }
        auto items = role == Role::q ? std::vector<oc::block>{} : input.holder(role == Role::p1);
        const auto expected = role == Role::q && options.operation != Operation::psi_ca
            ? input.expected(options.operation == Operation::psd) : std::vector<oc::block>{};
        // Keep input generation and the test oracle outside protocol-stage timers.
        agree(first, header, role == Role::p1);
        agree(second, header, role != Role::q);
        std::cerr << "input=random role=" << role_name(role) << " size=" << options.size
            << " overlap=" << kIntersectionSize << " test_seed=" << block_hex(seed) << '\n'
            << "startup sent_received_bytes=" << first.bytesSent() + first.bytesReceived()
                + second.bytesSent() + second.bytesReceived() << '\n';
        if (role != Role::q) {
            run_holder(options, items, first, second, correlation);
            finish(role, first, second);
        } else {
            std::size_t cardinality = 0;
            if (options.protocol == Protocol::fast_tp) {
                if (options.operation == Operation::psi_ca) cardinality = fast_tp::psi_ca::querier(options.size, first, second);
                else items = fast_tp::run_q(options.size, first, second,
                    options.operation == Operation::psi ? fast_tp::Operation::psi : fast_tp::Operation::psd);
            } else {
                auto result = comm_tp::run_q(options.size, options.operation, first, second);
                items = std::move(result.items);
                cardinality = result.cardinality;
            }
            finish(role, first, second);
            if (options.operation == Operation::psi_ca) {
                if (cardinality != kIntersectionSize) throw std::runtime_error("incorrect test cardinality");
                std::cout << cardinality << '\n';
            } else {
                benchmark::Input::sort(items);
                if (items != expected) throw std::runtime_error("incorrect test output");
                for (const auto& item : items) std::cout << block_hex(item) << '\n';
            }
            std::cout.flush();
            std::cerr << "correct=true input=random size=" << options.size << " overlap=" << kIntersectionSize
                << " test_seed=" << block_hex(seed) << " trials=1\n";
        }
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "error: " << error.what() << '\n';
        return 2;
    }
}
