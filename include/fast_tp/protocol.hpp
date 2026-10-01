#pragma once

#include <cryptoTools/Common/Defines.h>

#include <coproto/Socket/Socket.h>

#include <cstddef>
#include <span>
#include <vector>

namespace fast_tp {

enum class Operation { psi, psd };

// docs/main.tex, fig:fasttp-psipsd (Steps 1--6).
// P1 holds X, P2 holds Y, and Q alone receives X intersect Y (PSI)
// or Y minus X (PSD). P1's procedure is identical for both operations.
// All three entry points are run by different OS processes.
void run_p1(
    std::span<const oc::block> X,
    coproto::Socket& p2,
    coproto::Socket& q);

void run_p2(
    std::span<const oc::block> Y,
    std::size_t n,
    coproto::Socket& p1,
    coproto::Socket& q,
    Operation op = Operation::psi);

std::vector<oc::block> run_q(
    std::size_t n,
    coproto::Socket& p1,
    coproto::Socket& p2,
    Operation op = Operation::psi);

} // namespace fast_tp
