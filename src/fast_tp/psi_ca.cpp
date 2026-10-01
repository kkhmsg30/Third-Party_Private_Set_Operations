#include "fast_tp/psi_ca.hpp"
#include "fast_tp/psi_ca_timer.hpp"
#include "fast_tp/peqt.hpp"
#include "fast_tp/shuffle.hpp"
#include "fast_tp/label_field.hpp"

#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Common/Matrix.h>
#include <cryptoTools/Crypto/AES.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <libOTe/config.h>
#include <macoro/sync_wait.h>
#include <macoro/when_all.h>
#include <secure-join/Prf/AltModPrfProto.h>
#include <volePSI/Paxos.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <stdexcept>
#include <string_view>
#include <tuple>
#include <vector>

#ifdef ENABLE_MOCK_OT
#error "FastTP-PSI-CA requires real base OT"
#endif

// Paper: docs/main.tex, fig:fasttp-psi-ca, Steps 1--7.
// Notation: X/Y are input sets; t0/t1 denote t_i^0/t_i^1; t0_tilde denotes
// tilde(t_i^0); v0/v1 denote refreshed v_i^0/v_i^1; e is the PEQT vector;
// z is the output cardinality. Vector indices are zero-based in C++.
namespace fast_tp::psi_ca {
namespace {
using Block = oc::block;
using Bytes = oc::Matrix<oc::u8>;
using Key = secJoin::AltModPrf::KeyType;
constexpr oc::u64 statistical_security = LabelField::statistical_security;

struct Field : LabelField {
    explicit Field(std::size_t n) : LabelField(n) {
        if (!supported_size(n)) throw std::invalid_argument("set size must be a power of two between 2 and 1048576");
    }
};

struct SenderOutput {
    std::vector<Block> shares;
    Key key;
};

// FPSI src/SoOPRF.cpp: AltModWPrf, SenderOnly key / ReceiverOnly input,
// F4 OT and a concurrently running CorGenerator. Let secure-join generate
// fresh keys and real key OTs instead of the artifact's benchmark fixtures.
SenderOutput shared_prf_sender(std::size_t n, coproto::Socket& peer) {
    oc::PRNG randomness(oc::sysRandomSeed());
    secJoin::CorGenerator generator;
    generator.init(peer.fork(), randomness, 0, 1, 1ULL << 18, false);
    secJoin::AltModWPrfSender sender;
    sender.mUseMod2F4Ot = true;
    sender.init(n, generator, secJoin::AltModPrfKeyMode::SenderOnly,
        secJoin::AltModPrfInputMode::ReceiverOnly);
    std::vector<Block> shares(n);
    auto jobs = macoro::sync_wait(macoro::when_all_ready(generator.start(),
        sender.evaluate({}, shares, peer, randomness)));
    std::get<0>(jobs).result();
    std::get<1>(jobs).result();
    return {std::move(shares), sender.getKey()};
}

std::vector<Block> shared_prf_receiver(std::span<const Block> inputs, coproto::Socket& peer) {
    oc::PRNG randomness(oc::sysRandomSeed());
    secJoin::CorGenerator generator;
    generator.init(peer.fork(), randomness, 1, 1, 1ULL << 18, false);
    secJoin::AltModWPrfReceiver receiver;
    receiver.mUseMod2F4Ot = true;
    receiver.init(inputs.size(), generator, secJoin::AltModPrfKeyMode::SenderOnly,
        secJoin::AltModPrfInputMode::ReceiverOnly);
    std::vector<Block> shares(inputs.size());
    auto jobs = macoro::sync_wait(macoro::when_all_ready(generator.start(),
        receiver.evaluate(inputs, shares, peer, randomness)));
    std::get<0>(jobs).result();
    std::get<1>(jobs).result();
    return shares;
}

std::vector<Block> evaluate(const Key& key, std::span<const Block> inputs) {
    secJoin::AltModPrf oracle(key);
    // The dependency exposes a mutable span even for local evaluation.
    std::vector<Block> mutable_inputs(inputs.begin(), inputs.end());
    std::vector<Block> output(inputs.size());
    oracle.eval(mutable_inputs, output);
    return output;
}

volePSI::Baxos make_okvs(std::size_t n, Block seed) {
    volePSI::Baxos okvs;
    okvs.init(n, 1ULL << 14, 3, statistical_security, volePSI::PaxosParam::Binary, seed);
    return okvs;
}

// Preflight the pinned Baxos single-thread bin allocation. Overflow is an
// Encode failure and must trigger a fresh seed BEFORE upstream writes bins.
bool bins_fit(volePSI::Baxos& okvs, std::span<const Block> keys) {
    if (okvs.mNumBins == 1) return true;
    const auto capacity = std::min(okvs.mItemsPerBin,
        volePSI::Baxos::getBinSize(okvs.mNumBins, keys.size(), statistical_security));
    std::vector<oc::u64> counts(okvs.mNumBins, 0);
    oc::AES hash(okvs.mSeed);
    std::array<Block, 32> hashes;
    for (std::size_t offset = 0; offset < keys.size(); offset += hashes.size()) {
        const auto count = std::min(hashes.size(), keys.size() - offset);
        hash.hashBlocks(keys.data() + offset, count, hashes.data());
        for (std::size_t j = 0; j < count; ++j)
            if (++counts[okvs.modNumBins(hashes[j])] > capacity) return false;
    }
    return true;
}

void program_and_send(std::span<const Block> X, const Key& key, const Field& field,
    coproto::Socket& p2) {
    // Step 2: w_i = O^F(x_i); parallel arrays (X, w) represent M = {(x_i, w_i)}.
    auto w = field.project(evaluate(key, X));
    oc::PRNG randomness(oc::sysRandomSeed());
    for (;;) {
        const auto seed = randomness.get<Block>();
        auto okvs = make_okvs(X.size(), seed);
        if (!bins_fit(okvs, X)) continue;
        Bytes D(okvs.size(), field.bytes);
        try {
            okvs.solve<oc::u8>(X, w, D, &randomness, 1);
        } catch (const std::runtime_error& error) {
            // Both an oversized gap and a singular dense system mean Encode=bot.
            // CMake resolves the gap throw location from the dependency header.
            const std::string_view message(error.what());
            if (message.starts_with("failed to find invertible matrix.")
                || message.ends_with("/" FAST_TP_PAXOS_GAP_FAILURE)) continue;
            throw;
        }
        // All bits of each field byte are significant, including free variables.
        macoro::sync_wait(p2.send(seed));
        macoro::sync_wait(p2.send(D));
        return;
    }
}

Bytes decode(std::span<const Block> Y, const Field& field, coproto::Socket& p1) {
    Block seed;
    macoro::sync_wait(p1.recv(seed));
    auto okvs = make_okvs(Y.size(), seed);
    // Step 3: c_i = Decode(D, y_i).
    Bytes D(okvs.size(), field.bytes);
    Bytes c(Y.size(), field.bytes);
    macoro::sync_wait(p1.recv(D));
    okvs.decode<oc::u8>(Y, c, D, 1);
    return c;
}

} // namespace

bool supported_size(std::size_t n) {
    return n >= 2 && n <= (1U << 20) && std::has_single_bit(n);
}

void party1(
    std::span<const Block> X,
    coproto::Socket& p2,
    coproto::Socket& q,
    const std::filesystem::path& correlation)
{
    const Field field(X.size());
    Timing timing(p2, q);

    // fig:fasttp-psi-ca, Step 1: P1 obtains t^1 and oracle access O^F.
    // oprf.key instantiates O^F; project the backend shares to ell bits.
    auto oprf = shared_prf_sender(X.size(), p2);
    auto t1 = field.project(oprf.shares);
    timing.mark("ssOPRF");

    // Step 2: w_i = F(x_i); D = Encode({(x_i, w_i)}); retry on bottom; send D.
    program_and_send(X, oprf.key, field, p2);
    timing.mark("PRF + OKVS");

    // Step 4: Shuffle(t1, t0_tilde) returns v1 to P1 and v0 to P2,
    // with v1 XOR v0 = pi(t1 XOR t0_tilde). Neither role receives pi.
    // This backend requires fresh external correlations; see scripts/shuffle_source.md.
    ShuffleStats stats;
    auto v1 = secret_shared_shuffle(
        ShuffleRole::p1, t1, field.bits, p2, correlation, &stats);
    timing.shuffle(stats);

    // Step 5: P1 sends the refreshed share v^1 to Q.
    macoro::sync_wait(q.send(v1));
    timing.mark("Send share");
    timing.print("P1", X.size());
}

void party2(
    std::span<const Block> Y,
    coproto::Socket& p1,
    coproto::Socket& q,
    const std::filesystem::path& correlation)
{
    const Field field(Y.size());
    Timing timing(p1, q);

    // fig:fasttp-psi-ca, Step 1: query Y in its given order and obtain t^0,
    // with t_i^0 XOR t_i^1 = F(y_i).
    auto t0 = field.project(shared_prf_receiver(Y, p1));
    timing.mark("ssOPRF");

    // Step 3: c_i = Decode(D, y_i); t0_tilde[i] = c_i XOR t_i^0.
    // Reuse the decoded c buffer for t0_tilde; XOR runs over its field bytes.
    auto t0_tilde = decode(Y, field, p1);
    for (oc::u64 byte = 0; byte < t0_tilde.size(); ++byte) {
        t0_tilde.data()[byte] ^= t0.data()[byte];
    }
    timing.mark("OKVS decode");

    // Step 4: receive v^0, with v1 XOR v0 = pi(t1 XOR t0_tilde).
    ShuffleStats stats;
    auto v0 = secret_shared_shuffle(
        ShuffleRole::p2, t0_tilde, field.bits, p1, correlation, &stats);
    timing.shuffle(stats);

    // Step 6: P2 is the PEQT sender with input v^0; only Q obtains e.
    fast_tp::peqt_send(v0, Y.size(), q);
    timing.mark("PEQT");
    timing.print("P2", Y.size());
}

std::size_t querier(std::size_t n, coproto::Socket& p1, coproto::Socket& p2)
{
    const Field field(n);
    Timing timing(p1, p2);

    // fig:fasttp-psi-ca, Step 5: receive P1's refreshed share v^1.
    Bytes v1(n, field.bytes);
    macoro::sync_wait(p1.recv(v1));
    timing.mark("Receive share");

    // Step 6: Q receives e_i = [v0[i] == v1[i]] in the hidden shuffle order.
    const auto e = fast_tp::peqt_receive(v1, n, p2);
    timing.mark("PEQT");

    // Step 7: output z = sum_i e_i = |X intersect Y|.
    std::size_t z = 0;
    for (oc::u64 i = 0; i < e.size(); ++i) {
        z += e[i];
    }
    timing.mark("Sum");
    timing.print("Q", n);
    return z;
}

} // namespace fast_tp::psi_ca
