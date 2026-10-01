#include "fast_tp/timer.hpp"

#include <iostream>

namespace fast_tp {

StageTimer::StageTimer(std::string_view role)
    : role_(role)
    , last_(Clock::now())
{
}

void StageTimer::mark(std::string_view stage)
{
    const auto now = Clock::now();
    const auto milliseconds = std::chrono::duration<double, std::milli>(now - last_).count();
    std::cerr << "stage role=" << role_ << " name=" << stage
              << " wall_ms=" << milliseconds << '\n';
    last_ = now;
}

} // namespace fast_tp
