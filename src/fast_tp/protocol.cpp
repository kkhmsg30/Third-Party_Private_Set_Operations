#include "fast_tp/protocol.hpp"
#include "fast_tp/timer.hpp"
#include "fast_tp/peqt.hpp"
#include "fast_tp/label_field.hpp"

#include <coproto/coproto.h>
#include <cryptoTools/Common/Aligned.h>
#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Common/Matrix.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtSender.h>
#include <macoro/sync_wait.h>
#include <macoro/when_all.h>
#include <secure-join/Prf/AltModPrfProto.h>
#include <volePSI/Paxos.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <stdexcept>
#include <tuple>
#include <utility>
#include <vector>

// Paper: docs/main.tex, fig:fasttp-psipsd (TP-PSI and TP-PSD).
// Step numbers below refer to that formal figure, not the overview diagram.
// Notation: X/Y are input sets; y_bar[i] = y_{rho(i)}; t0/t1 are t_i^0/t_i^1;
// t0_tilde is tilde(t_i^0); D is the OKVS; e is the PEQT bit vector; Z is output.
// Vectors use zero-based indices in place of the paper's i in [n].
namespace fast_tp {
namespace {

constexpr oc::u64 kStatisticalSecurity = LabelField::statistical_security;
constexpr oc::u64 kBaxosBinSize = 1ULL << 14U;
constexpr oc::u64 kBaxosWeight = 3;
constexpr oc::u64 kCorrelationBatchSize = 1ULL << 18U;

oc::u8 item_choice(Operation op)
{
    switch (op) {
    case Operation::psi: return 1U;
    case Operation::psd: return 0U;
    }
    throw std::invalid_argument("invalid Fast PSI/PSD operation");
}

struct OprfSenderOutput {
    std::vector<oc::block> shares;
    secJoin::AltModPrf::KeyType key;
};

oc::u64 label_bits(std::size_t size)
{
    return LabelField(size).bits;
}

oc::u64 label_bytes(std::size_t size)
{
    return LabelField(size).bytes;
}

oc::Matrix<oc::u8> low_labels(
    std::span<const oc::block> values,
    std::size_t set_size)
{
    return LabelField(set_size).project(values);
}

OprfSenderOutput ssoprf_send(std::size_t size, coproto::Socket& socket)
{
    oc::PRNG prng(oc::sysRandomSeed());
    secJoin::CorGenerator correlations;
    correlations.init(socket.fork(), prng, 0U, 1U, kCorrelationBatchSize, false);

    secJoin::AltModWPrfSender sender;
    sender.mUseMod2F4Ot = true;
    sender.init(
        size,
        correlations,
        secJoin::AltModPrfKeyMode::SenderOnly,
        secJoin::AltModPrfInputMode::ReceiverOnly);

    std::vector<oc::block> shares(size);
    const std::span<const oc::block> no_inputs;
    auto results = macoro::sync_wait(macoro::when_all_ready(
        correlations.start(),
        sender.evaluate(no_inputs, shares, socket, prng)));
    std::get<0>(results).result();
    std::get<1>(results).result();
    return { std::move(shares), sender.getKey() };
}

std::vector<oc::block> ssoprf_receive(
    std::span<const oc::block> inputs,
    coproto::Socket& socket)
{
    oc::PRNG prng(oc::sysRandomSeed());
    secJoin::CorGenerator correlations;
    correlations.init(socket.fork(), prng, 1U, 1U, kCorrelationBatchSize, false);

    secJoin::AltModWPrfReceiver receiver;
    receiver.mUseMod2F4Ot = true;
    receiver.init(
        inputs.size(),
        correlations,
        secJoin::AltModPrfKeyMode::SenderOnly,
        secJoin::AltModPrfInputMode::ReceiverOnly);

    std::vector<oc::block> shares(inputs.size());
    auto results = macoro::sync_wait(macoro::when_all_ready(
        correlations.start(),
        receiver.evaluate(inputs, shares, socket, prng)));
    std::get<0>(results).result();
    std::get<1>(results).result();
    return shares;
}

oc::Matrix<oc::u8> encode_programmed_prf(
    std::span<const oc::block> X,
    const secJoin::AltModPrf::KeyType& key,
    oc::block public_seed)
{
    std::vector<oc::block> mutable_X(X.begin(), X.end());
    std::vector<oc::block> w_blocks(X.size());
    secJoin::AltModPrf O_F(key);

    // Step 3: w_i = O^F(x_i). M is represented by parallel arrays (mutable_X, w).
    // The backend evaluates all inputs in one vector call.
    O_F.eval(mutable_X, w_blocks);
    auto w = low_labels(w_blocks, X.size());

    volePSI::Baxos okvs;
    okvs.init(
        X.size(),
        kBaxosBinSize,
        kBaxosWeight,
        kStatisticalSecurity,
        volePSI::PaxosParam::Binary,
        public_seed);

    oc::Matrix<oc::u8> D(okvs.size(), label_bytes(X.size()));
    oc::PRNG prng(oc::sysRandomSeed());
    // Step 3: D = Encode(M). Existing gap: this PSI/PSD path attempts Encode once;
    // the figure requires fresh-randomness retries when Encode returns bottom.
    okvs.solve<oc::u8>(mutable_X, w, D, &prng, 1U);
    return D;
}

oc::Matrix<oc::u8> receive_and_decode_okvs(
    std::span<const oc::block> y_bar,
    coproto::Socket& socket)
{
    oc::block public_seed;
    macoro::sync_wait(socket.recv(public_seed));

    volePSI::Baxos okvs;
    okvs.init(
        y_bar.size(),
        kBaxosBinSize,
        kBaxosWeight,
        kStatisticalSecurity,
        volePSI::PaxosParam::Binary,
        public_seed);

    oc::Matrix<oc::u8> D(okvs.size(), label_bytes(y_bar.size()));
    macoro::sync_wait(socket.recv(D));

    std::vector<oc::block> mutable_y_bar(y_bar.begin(), y_bar.end());
    oc::Matrix<oc::u8> c(
        y_bar.size(), label_bytes(y_bar.size()));
    okvs.decode<oc::u8>(mutable_y_bar, c, D, 1U);
    return c;
}

void ot_send(
    std::span<const oc::block> y_bar,
    oc::u8 item_branch,
    coproto::Socket& socket)
{
    const auto count = y_bar.size();
    oc::PRNG prng(oc::sysRandomSeed());
    oc::SilentOtExtSender sender;
    sender.configure(count, 128U, 1U, oc::SilentSecType::SemiHonest);
    macoro::sync_wait(sender.genBaseOts(prng, socket));

    oc::AlignedUnVector<std::array<oc::block, 2>> random_messages(y_bar.size());
    macoro::sync_wait(sender.silentSend(random_messages, prng, socket));

    oc::BitVector corrections(count);
    macoro::sync_wait(socket.recv(corrections));

    // Step 6: PSI uses (bottom, y_bar[i]); PSD uses (y_bar[i], bottom).
    // Only the item branch needs a payload; e identifies the bottom branch.
    std::vector<oc::block> ciphertexts(y_bar.size());
    for (std::size_t index = 0; index < y_bar.size(); ++index) {
        const auto branch = corrections[index] ^ item_branch;
        ciphertexts[index] = random_messages[index][branch] ^ y_bar[index];
    }
    macoro::sync_wait(socket.send(ciphertexts));
}

std::vector<oc::block> ot_receive(
    const oc::BitVector& e,
    oc::u8 item_branch,
    coproto::Socket& socket)
{
    const auto count = e.size();
    oc::PRNG prng(oc::sysRandomSeed());
    oc::SilentOtExtReceiver receiver;
    receiver.configure(count, 128U, 1U, oc::SilentSecType::SemiHonest);
    macoro::sync_wait(receiver.genBaseOts(prng, socket));

    oc::BitVector random_choices(count);
    oc::AlignedUnVector<oc::block> random_messages(count);
    macoro::sync_wait(receiver.silentReceive(
        random_choices, random_messages, prng, socket, oc::OTType::Random));

    oc::BitVector corrections = random_choices;
    corrections ^= e;
    macoro::sync_wait(socket.send(corrections));

    std::vector<oc::block> ciphertexts(count);
    macoro::sync_wait(socket.recv(ciphertexts));

    std::vector<oc::block> Z;
    Z.reserve(count);
    for (std::size_t index = 0; index < count; ++index) {
        if (e[index] == item_branch) {
            Z.push_back(ciphertexts[index] ^ random_messages[index]);
        }
    }
    return Z;
}

oc::u64 uniform_index(oc::PRNG& prng, oc::u64 upper_exclusive)
{
    const auto cutoff = std::numeric_limits<oc::u64>::max()
        - (std::numeric_limits<oc::u64>::max() % upper_exclusive);
    for (;;) {
        const auto value = prng.get<oc::u64>();
        if (value < cutoff) {
            return value % upper_exclusive;
        }
    }
}

void permute(std::vector<oc::block>& values)
{
    oc::PRNG prng(oc::sysRandomSeed());
    for (std::size_t remaining = values.size(); remaining > 1U; --remaining) {
        const auto index = uniform_index(prng, remaining);
        std::swap(values[remaining - 1U], values[index]);
    }
}

} // namespace

void run_p1(
    std::span<const oc::block> X,
    coproto::Socket& p2,
    coproto::Socket& q)
{
    label_bits(X.size());
    StageTimer timer("P1");

    // fig:fasttp-psipsd, Step 2: P1 obtains t^1 and oracle access O^F.
    // oprf.key instantiates O^F; oprf.shares contains the backend's t^1 blocks.
    auto oprf = ssoprf_send(X.size(), p2);
    timer.mark("ssoprf");

    // Step 3: w_i = O^F(x_i), M = {(x_i, w_i)}, D = Encode(M); send D to P2.
    // public_seed describes the concrete OKVS hash functions alongside D.
    const auto public_seed = oc::sysRandomSeed();
    auto D = encode_programmed_prf(X, oprf.key, public_seed);
    macoro::sync_wait(p2.send(public_seed));
    macoro::sync_wait(p2.send(D));
    timer.mark("vector-prf-binary-baxos");

    // Step 3 (continued): send the ell-bit shares t^1 to Q.
    auto t1 = low_labels(oprf.shares, X.size());
    macoro::sync_wait(q.send(t1));
    timer.mark("send-p1-labels");
}

void run_p2(
    std::span<const oc::block> Y,
    std::size_t n,
    coproto::Socket& p1,
    coproto::Socket& q,
    Operation op)
{
    const auto item_branch = item_choice(op);
    if (Y.size() != n) {
        throw std::invalid_argument("Fast requires equal-size input sets");
    }
    label_bits(n);
    StageTimer timer("P2");

    // fig:fasttp-psipsd, Step 1: sample rho; y_bar[i] = y_{rho(i)}.
    // permute applies rho in place; no separate index vector is retained.
    std::vector<oc::block> y_bar(Y.begin(), Y.end());
    permute(y_bar);
    timer.mark("permute-y");

    // Step 2: P2 obtains t^0, with t_i^0 XOR t_i^1 = F(y_bar[i]).
    // t0_blocks retains the backend representation until ell-bit projection below.
    auto t0_blocks = ssoprf_receive(y_bar, p1);
    timer.mark("ssoprf");

    // Step 4: c_i = Decode(D, y_bar[i]); t0_tilde[i] = c_i XOR t_i^0.
    // Reuse the decoded c buffer for t0_tilde; every field byte is significant.
    auto t0_tilde = receive_and_decode_okvs(y_bar, p1);
    const auto byte_count = label_bytes(n);
    for (std::size_t i = 0; i < n; ++i) {
        const auto* t0_i = t0_blocks[i].data();
        for (std::size_t byte = 0; byte < byte_count; ++byte) {
            t0_tilde[i][byte] ^= t0_i[byte];
        }
    }
    timer.mark("receive-decode-binary-baxos");

    // Step 5: P2 is the PEQT sender with input t0_tilde; only Q obtains e.
    peqt_send(t0_tilde, n, q);
    timer.mark("peqt");

    // Step 6: PSI sends (bottom, y_bar[i]); PSD reverses the pair.
    ot_send(y_bar, item_branch, q);
    timer.mark("ot");
}

std::vector<oc::block> run_q(
    std::size_t n,
    coproto::Socket& p1,
    coproto::Socket& p2,
    Operation op)
{
    const auto item_branch = item_choice(op);
    label_bits(n);
    StageTimer timer("Q");

    // fig:fasttp-psipsd, Step 3: receive P1's ell-bit shares t^1.
    oc::Matrix<oc::u8> t1(n, label_bytes(n));
    macoro::sync_wait(p1.recv(t1));
    timer.mark("receive-p1-labels");

    // Step 5: e_i = [t0_tilde[i] == t1[i]], delivered only to Q.
    const auto e = peqt_receive(t1, n, p2);
    timer.mark("peqt");

    // Step 6: Z = X intersect Y for PSI, or Y minus X for PSD.
    auto Z = ot_receive(e, item_branch, p2);
    timer.mark("ot");
    return Z;
}

} // namespace fast_tp
