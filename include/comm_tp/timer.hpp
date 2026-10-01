#pragma once

#include "comm_tp/protocol.hpp"

#include <chrono>
#include <cstddef>
#include <string_view>

namespace comm_tp {

class Timer {
    using Clock = std::chrono::steady_clock;
    coproto::Socket& first_;
    coproto::Socket& second_;
    Clock::time_point start_ = Clock::now(), last_ = start_;
    oc::u64 sent_, received_;
public:
    Timer(std::string_view role, std::size_t n, Operation op,
          coproto::Socket& first, coproto::Socket& second);
    void mark(std::string_view name);
    void finish();
};

} // namespace comm_tp
