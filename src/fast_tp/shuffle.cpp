#include "fast_tp/shuffle.hpp"
#include "shuffle_backend/shuffle/MShuffle.h"
#include <macoro/sync_wait.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <exception>
#include <fstream>
#include <stdexcept>

namespace fast_tp {
namespace {
using Clock = std::chrono::steady_clock;
double elapsed(Clock::time_point start) {
    return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}

void exchange(bool first, coproto::Socket& peer, oc::u8 status) {
    oc::u8 remote = 0;
    if (first) {
        macoro::sync_wait(peer.send(status));
        macoro::sync_wait(peer.recv(remote));
    } else {
        macoro::sync_wait(peer.recv(remote));
        macoro::sync_wait(peer.send(status));
    }
    macoro::sync_wait(peer.flush());
    if (remote != 1U) throw std::runtime_error("peer failed to load MPSO correlation");
}

// The byte layout is exactly ShareCorrelation[ Xor ]::writeToFile for k=2.
// Atomic directory creation claims a file before opening it, preventing two
// concurrent calls from using the same path. A failed load is consumed too.
template<class Party>
void load_once(Party& party, const std::filesystem::path& path) {
    auto claim = path;
    claim += ".claimed";
    if (!std::filesystem::create_directory(claim))
        throw std::runtime_error("MPSO correlation already claimed: " + path.string());
    try {
        using Word = typename decltype(party.ma)::value_type;
        const auto n = party.mNumElements;
        const auto expected = n * (sizeof(oc::u32) + 2U * sizeof(Word));
        if (std::filesystem::file_size(path) != expected)
            throw std::runtime_error("incorrect MPSO correlation file size");
        std::ifstream stream(path, std::ios::binary);
        stream.exceptions(std::ios::failbit | std::ios::badbit);
        auto read = [&](auto& values) {
            using Value = typename std::decay_t<decltype(values)>::value_type;
            if (!values.empty()) stream.read(reinterpret_cast<char*>(values.data()),
                static_cast<std::streamsize>(values.size() * sizeof(Value)));
        };
        read(party.mPi);
        read(party.ma);
        read(party.maprime);
        read(party.mb);
        read(party.mdelta);
        std::vector<bool> seen(n, false);
        for (const auto index : party.mPi) {
            if (index >= n || seen[index]) throw std::runtime_error("invalid MPSO permutation");
            seen[index] = true;
        }
        stream.close();
        std::filesystem::remove(path);
    } catch (...) {
        // Keep claim in place: partial/failed consumption cannot be retried.
        throw;
    }
}

template<class Party>
oc::Matrix<oc::u8> run(bool first, const oc::Matrix<oc::u8>& input,
    std::size_t bits, coproto::Socket& peer, const std::filesystem::path& path,
    ShuffleStats* stats, Clock::time_point start,
    std::uint64_t initial_sent, std::uint64_t initial_received) {
    const auto n = input.rows();
    Party party(first ? 0U : 1U, 2U, static_cast<oc::u32>(n));
    std::exception_ptr failure;
    try { load_once(party, path); } catch (...) { failure = std::current_exception(); }
    exchange(first, peer, failure ? 0U : 1U);
    if (failure) std::rethrow_exception(failure);
    const auto offline_ms = elapsed(start);
    const auto sent = peer.bytesSent(), received = peer.bytesReceived();
    const auto online_start = Clock::now();

    using Word = typename decltype(party.ma)::value_type;
    std::vector<Word> data(n);
    for (std::size_t i = 0; i < n; ++i) {
        std::memset(&data[i], 0, sizeof(Word));
        std::memcpy(&data[i], input[i].data(), input.cols());
    }
    // Socket copies share the same underlying transport. Invoke upstream code
    // directly; its protocol, permutation order, and 64/128-bit wire sizes stay intact.
    std::vector<coproto::Socket> channels {peer};
    if constexpr (std::is_same_v<Word, oc::u64>)
        macoro::sync_wait(party.runXOR(channels, data));
    else
        macoro::sync_wait(party.run(channels, data));
    oc::Matrix<oc::u8> output(n, input.cols());
    const auto mask = static_cast<oc::u8>(0xffU >> ((8U - bits % 8U) % 8U));
    for (std::size_t i = 0; i < n; ++i) {
        std::memcpy(output[i].data(), &data[i], input.cols());
        output[i].back() &= mask;
    }
    exchange(first, peer, 1U);
    if (stats) {
        stats->offline_load = {offline_ms, sent - initial_sent, received - initial_received};
        stats->online = {elapsed(online_start), peer.bytesSent() - sent, peer.bytesReceived() - received};
        stats->wall_milliseconds = elapsed(start);
    }
    return output;
}
} // namespace

oc::Matrix<oc::u8> secret_shared_shuffle(ShuffleRole role,
    const oc::Matrix<oc::u8>& input, std::size_t bits, coproto::Socket& peer,
    const std::filesystem::path& correlation_file, ShuffleStats* stats) {
    const auto start = Clock::now();
    const auto sent = peer.bytesSent(), received = peer.bytesReceived();
    if (stats) *stats = {};
    if (role != ShuffleRole::p1 && role != ShuffleRole::p2)
        throw std::invalid_argument("invalid shuffle role");
    if (bits == 0U || bits > 128U || input.rows() < 2U || input.rows() > (1U << 20U)
        || input.cols() != (bits + 7U) / 8U)
        throw std::invalid_argument("invalid shuffle dimensions or bit length");
    const auto mask = static_cast<oc::u8>(0xffU >> ((8U - bits % 8U) % 8U));
    for (std::size_t i = 0; i < input.rows(); ++i)
        if ((input[i].back() & ~mask) != 0U)
            throw std::invalid_argument("nonzero unused high bits");
    const bool first = role == ShuffleRole::p1;
    const std::array<oc::u64, 4> header {0x4d50534f00000001ULL, input.rows(), bits, first ? 0U : 1U};
    std::array<oc::u64, 4> remote {};
    if (first) {
        macoro::sync_wait(peer.send(header));
        macoro::sync_wait(peer.recv(remote));
    } else {
        macoro::sync_wait(peer.recv(remote));
        macoro::sync_wait(peer.send(header));
    }
    for (std::size_t i = 0; i < header.size(); ++i)
        if (remote[i] != (i == 3U ? (header[i] ^ 1U) : header[i]))
            throw std::invalid_argument("MPSO peers disagree on public parameters");
    if (bits <= 64U)
        return run<MShuffleParty64>(first, input, bits, peer, correlation_file, stats, start, sent, received);
    return run<MShuffleParty>(first, input, bits, peer, correlation_file, stats, start, sent, received);
}
} // namespace fast_tp
