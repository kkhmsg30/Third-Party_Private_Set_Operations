#pragma once

#include <coproto/Socket/Socket.h>
#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Common/Matrix.h>
#include <cstddef>

namespace fast_tp {

// docs/main.tex, fig:peqt: sender a_i, receiver b_i, receiver-only e_i = [a_i == b_i].
// Shared by PSI Step 5 and PSI-CA Step 6. Inputs are n rows of
// ceil((40 + ceil(log2(n))) / 8) bytes, with every bit significant.
// 1. OPRF: sender obtains the oracle; receiver obtains its PRF values.
// 2. Sender evaluates its inputs and sends the full 128-bit PRF values.
// 3. Receiver compares values at each position and returns the equality bits.
// OPRF inputs include the public position to separate different positions.
void peqt_send(const oc::Matrix<oc::u8>& a, std::size_t n,
    coproto::Socket& socket);
oc::BitVector peqt_receive(const oc::Matrix<oc::u8>& b, std::size_t n,
    coproto::Socket& socket);

} // namespace fast_tp
