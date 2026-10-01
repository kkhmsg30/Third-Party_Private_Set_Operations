#pragma once

#include "fast_tp/shuffle.hpp"

#include <chrono>
#include <cstddef>
#include <string>
#include <vector>

namespace fast_tp::psi_ca {

class Timing {
    using Clock = std::chrono::steady_clock;
    struct Measurement {
        std::string name;
        double ms;
        oc::u64 bytes;
    };
    coproto::Socket& first_;
    coproto::Socket& second_;
    Clock::time_point start_ = Clock::now(), last_ = start_;
    oc::u64 previous_;
    std::vector<Measurement> stages_;
    oc::u64 traffic() const;
public:
    Timing(coproto::Socket& first, coproto::Socket& second);
    void mark(const char* name);
    void shuffle(const ShuffleStats& stats);
    void print(const char* role, std::size_t n) const;
};

} // namespace fast_tp::psi_ca
