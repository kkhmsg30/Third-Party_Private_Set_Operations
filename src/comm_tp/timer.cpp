#include "comm_tp/timer.hpp"

#include <macoro/sync_wait.h>

#include <bit>
#include <iomanip>
#include <iostream>

namespace comm_tp {

Timer::Timer(std::string_view role, std::size_t n, Operation op,
             coproto::Socket& first, coproto::Socket& second)
    : first_(first), second_(second),
      sent_(first.bytesSent() + second.bytesSent()),
      received_(first.bytesReceived() + second.bytesReceived())
{
    std::cerr << "========================================================\n"
              << "  Protocol: Comm-" << (op == Operation::psi ? "PSI" :
                  op == Operation::psd ? "PSD" : "PSI-CA")
              << " | Role: " << role << " | Set Size: 2^" << std::countr_zero(n)
              << " = " << n << "\n--------------------------------------------------------\n";
}

void Timer::mark(std::string_view name)
{
    // Flush before measuring: include completion of outgoing transfers.
    macoro::sync_wait(first_.flush());
    macoro::sync_wait(second_.flush());
    auto now = Clock::now();
    auto sent = first_.bytesSent() + second_.bytesSent();
    auto received = first_.bytesReceived() + second_.bytesReceived();
    std::cerr << std::fixed << std::setprecision(3)
              << "  [" << std::left << std::setw(20) << name << "] "
              << std::right << std::setw(12)
              << std::chrono::duration<double, std::milli>(now-last_).count()
              << " ms | " << static_cast<double>(sent-sent_)/1e6 << " MB sent | "
              << static_cast<double>(received-received_)/1e6 << " MB received\n";
    last_ = now; sent_ = sent; received_ = received;
}

void Timer::finish()
{
    std::cerr << "--------------------------------------------------------\n"
              << "  [TOTAL / WALL CLOCK] "
              << std::chrono::duration<double, std::milli>(last_-start_).count()
              << " ms\n========================================================\n";
}

} // namespace comm_tp
