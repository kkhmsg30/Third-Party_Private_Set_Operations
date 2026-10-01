#pragma once
#include <coproto/Socket/Socket.h>
#include <cryptoTools/Common/Matrix.h>
#include <cstddef>
#include <cstdint>
#include <filesystem>

namespace fast_tp {
enum class ShuffleRole { p1, p2 };
struct ShuffleStage {
    double milliseconds = 0;
    std::uint64_t sent_bytes = 0, received_bytes = 0;
};
struct ShuffleStats {
    // Local loading/validation of existing correlations, NOT secure generation.
    ShuffleStage offline_load;
    ShuffleStage online;
    double wall_milliseconds = 0;
};

// MPSO's two-party XOR shuffle. Calls upstream MShuffleParty64::runXOR
// for 1..64-bit elements and MShuffleParty::run for 65..128-bit elements.
// Each party supplies ONLY its own fresh MPSO correlation file. This function
// consumes the file; correlations must never be reused or shared between roles.
// The upstream generator is a centralized dealer fixture, not a distributed
// secure offline protocol. Do not give that dealer's secrets to either party.
// Matrix rows: 2..2^20; cols: ceil(bit_length/8); unused high bits: zero.
// Returns same-shaped XOR shares. Both parties call with matching parameters.
oc::Matrix<oc::u8> secret_shared_shuffle(
    ShuffleRole role, const oc::Matrix<oc::u8>& input_share,
    std::size_t bit_length, coproto::Socket& peer,
    const std::filesystem::path& correlation_file,
    ShuffleStats* stats = nullptr);
} // namespace fast_tp
