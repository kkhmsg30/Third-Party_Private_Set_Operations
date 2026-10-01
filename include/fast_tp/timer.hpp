#pragma once

#include <chrono>
#include <string_view>

namespace fast_tp {

class StageTimer {
public:
    explicit StageTimer(std::string_view role);

    void mark(std::string_view stage);

private:
    using Clock = std::chrono::steady_clock;
    std::string_view role_;
    Clock::time_point last_;
};

} // namespace fast_tp
