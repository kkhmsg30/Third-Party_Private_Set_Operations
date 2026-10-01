#include "fast_tp/peqt.hpp"
#include "fast_tp/label_field.hpp"

#include <cryptoTools/Crypto/PRNG.h>
#include <libOTe/config.h>
#include <macoro/sync_wait.h>
#include <volePSI/RsOprf.h>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <vector>

#ifdef ENABLE_MOCK_OT
#error "PEQT requires real OT"
#endif

// docs/source.md, # PEQT: OPRF -> sender evaluates and sends -> receiver compares.
// docs/main.tex, fig:peqt: only the receiver learns e_i = [a_i == b_i].
namespace fast_tp {
namespace {
constexpr oc::u64 kStatisticalSecurity = LabelField::statistical_security;

std::vector<oc::block> oprf_inputs(const oc::Matrix<oc::u8>& labels, std::size_t n)
{
    const auto label_bytes = LabelField(n).bytes;
    if (labels.rows() != n || labels.cols() != label_bytes) {
        throw std::invalid_argument("PEQT label matrix has an invalid shape");
    }

    // OPRF input = (value, position). Equal values at different positions use
    // distinct inputs so PRF outputs do not reveal equality across positions.
    // Of the 16 bytes, the first 8 hold the zero-padded value and the last 8 the position.
    std::vector<oc::block> inputs(n, oc::ZeroBlock);
    for (std::size_t i = 0; i < n; ++i) {
        const std::uint64_t position = i;
        std::memcpy(inputs[i].data(), labels[i].data(), label_bytes);
        std::memcpy(inputs[i].data() + 8, &position, sizeof(position));
    }
    return inputs;
}
} // namespace

void peqt_send(const oc::Matrix<oc::u8>& a, std::size_t n, coproto::Socket& socket)
{
    auto inputs = oprf_inputs(a, n);
    oc::PRNG prng(oc::sysRandomSeed());

    // 1. Run the OPRF: the sender obtains oracle F.
    volePSI::RsOprfSender oprf;
    oprf.mSsp = kStatisticalSecurity;
    macoro::sync_wait(oprf.send(n, prng, socket, 1));

    // 2. Evaluate F(a_i) on the sender's inputs and send the results to the receiver.
    std::vector<oc::block> sender_prf(n);
    oprf.eval(inputs, sender_prf, 1);
    macoro::sync_wait(socket.send(sender_prf));
    macoro::sync_wait(socket.flush());
}

oc::BitVector peqt_receive(const oc::Matrix<oc::u8>& b, std::size_t n,
    coproto::Socket& socket)
{
    auto inputs = oprf_inputs(b, n);
    oc::PRNG prng(oc::sysRandomSeed());

    // 1. Run the OPRF: the receiver obtains F(b_i) for its inputs.
    volePSI::RsOprfReceiver oprf;
    oprf.mSsp = kStatisticalSecurity;
    std::vector<oc::block> receiver_prf(n);
    macoro::sync_wait(oprf.receive(inputs, receiver_prf, prng, socket, 1));

    // 2. Receive F(a_i) evaluated by the sender.
    std::vector<oc::block> sender_prf(n);
    macoro::sync_wait(socket.recv(sender_prf));

    // 3. Compare PRF values at matching positions: e_i = [F(a_i) == F(b_i)].
    oc::BitVector e(n);
    for (std::size_t i = 0; i < n; ++i) {
        e[i] = sender_prf[i] == receiver_prf[i];
    }
    return e;
}

} // namespace fast_tp
