#pragma once

#include <cryptoTools/Common/Defines.h>
#include <coproto/Socket/Socket.h>
#include <cstddef>
#include <span>
#include <vector>

namespace comm_tp {
enum class Operation : oc::u64 { psi = 1, psd = 2, psi_ca = 3 };
struct Result {
    std::vector<oc::block> items;
    std::size_t cardinality = 0;
};
// docs/main.tex: fig:commtp-psipsd (Steps 1--6), fig:commtp-psi-ca (Steps 1--5).
// P1 and P2 hold equal-size sets of 128-bit items; only Q obtains a result.
void run_p1(std::span<const oc::block> X, Operation op,
    coproto::Socket& p2, coproto::Socket& q);
void run_p2(std::span<const oc::block> Y, std::size_t n, Operation op,
    coproto::Socket& p1, coproto::Socket& q);
Result run_q(std::size_t n, Operation op, coproto::Socket& p1, coproto::Socket& p2);
} // namespace comm_tp
