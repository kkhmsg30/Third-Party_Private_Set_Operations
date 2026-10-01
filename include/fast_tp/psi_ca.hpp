#pragma once

#include <coproto/Socket/Socket.h>
#include <cryptoTools/Common/Defines.h>
#include <filesystem>
#include <span>

namespace fast_tp::psi_ca {

// docs/main.tex, fig:fasttp-psi-ca (Steps 1--7). Equal-size sets of distinct 128-bit items.
// Each role runs in a separate process. Only Q receives the cardinality.
// P1/P2 require their OWN fresh, externally supplied MPSO correlation file.
// See scripts/psi_ca_source.md for the existing shuffle preprocessing boundary.
bool supported_size(std::size_t n);
void party1(std::span<const oc::block> X, coproto::Socket& p2,
    coproto::Socket& q, const std::filesystem::path& correlation);
void party2(std::span<const oc::block> Y, coproto::Socket& p1,
    coproto::Socket& q, const std::filesystem::path& correlation);
std::size_t querier(std::size_t n, coproto::Socket& p1, coproto::Socket& p2);

} // namespace fast_tp::psi_ca
