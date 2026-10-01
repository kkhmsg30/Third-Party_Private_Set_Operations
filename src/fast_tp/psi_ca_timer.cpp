#include "fast_tp/psi_ca_timer.hpp"

#include <macoro/sync_wait.h>

#include <bit>
#include <iomanip>
#include <iostream>

namespace fast_tp::psi_ca {

oc::u64 Timing::traffic() const {
    return first_.bytesSent() + first_.bytesReceived()
        + second_.bytesSent() + second_.bytesReceived();
}

Timing::Timing(coproto::Socket& first, coproto::Socket& second)
    : first_(first), second_(second), previous_(traffic()) {}

void Timing::mark(const char* name) {
    macoro::sync_wait(first_.flush());
    macoro::sync_wait(second_.flush());
    const auto now = Clock::now();
    const auto current = traffic();
    stages_.push_back({name, std::chrono::duration<double, std::milli>(now - last_).count(), current - previous_});
    previous_ = current;
    last_ = now;
}

void Timing::shuffle(const ShuffleStats& stats) {
    // Record the wrapper's loading and online phases without double counting.
    stages_.push_back({"Shuffle load", stats.offline_load.milliseconds,
        stats.offline_load.sent_bytes + stats.offline_load.received_bytes});
    stages_.push_back({"Shuffle online", stats.online.milliseconds,
        stats.online.sent_bytes + stats.online.received_bytes});
    previous_ = traffic();
    last_ = Clock::now();
}

void Timing::print(const char* role, std::size_t n) const {
    const auto wall = std::chrono::duration<double, std::milli>(Clock::now() - start_).count();
    double total = 0;
    oc::u64 bytes = 0;
    std::cerr << std::fixed << std::setprecision(3)
        << "========================================================\n"
        << "  Protocol: Fast-PSI-CA | Role: " << role
        << " | Set Size: 2^" << std::countr_zero(n) << " = " << n << '\n'
        << "--------------------------------------------------------\n";
    for (const auto& stage : stages_) {
        std::cerr << "  [" << std::left << std::setw(16) << stage.name << "] "
            << std::right << std::setw(12) << stage.ms << " ms | "
            << std::setw(10) << static_cast<double>(stage.bytes) / 1e6 << " MB\n";
        total += stage.ms;
        bytes += stage.bytes;
    }
    std::cerr << "--------------------------------------------------------\n"
        << "  [TOTAL]        " << total << " ms | " << static_cast<double>(bytes) / 1e6 << " MB\n"
        << "  [WALL CLOCK]   " << wall << " ms\n"
        << "========================================================\n"
        << "measured sent_received_bytes=" << bytes << '\n';
}

} // namespace fast_tp::psi_ca
