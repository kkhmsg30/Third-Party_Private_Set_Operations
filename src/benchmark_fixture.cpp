#include "benchmark_fixture.hpp"
#include "shuffle/ShareCorrelationGen.h"

#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <system_error>
#include <vector>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

namespace benchmark {

Fixture::Fixture(std::size_t size) : size_(size) {
    auto pattern = (std::filesystem::temp_directory_path() / "tp-ca-XXXXXX").string();
    std::vector<char> name(pattern.begin(), pattern.end());
    name.push_back('\0');
    if (!mkdtemp(name.data())) throw std::system_error(errno, std::generic_category(), "create test dealer directory");
    directory_ = name.data();
    try {
        const auto start = std::chrono::steady_clock::now();
        const auto parent = getpid();
        const auto child = fork();
        if (child < 0) throw std::system_error(errno, std::generic_category(), "start test dealer");
        if (child == 0) {
            // A cancelled benchmark must not leave a dealer process running.
            if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != parent) _exit(1);
            if (dup2(STDERR_FILENO, STDOUT_FILENO) < 0) _exit(1);
            try {
                std::filesystem::current_path(directory_);
                std::filesystem::create_directory("offline");
                ShareCorrelationXor correlation(2, static_cast<oc::u32>(size));
                correlation.generate();
                correlation.writeToFile("ca");
                _exit(0);
            } catch (const std::exception& error) {
                std::cerr << "test dealer: " << error.what() << '\n';
                _exit(1);
            }
        }
        int status = 0;
        while (waitpid(child, &status, 0) < 0) {
            if (errno != EINTR) throw std::system_error(errno, std::generic_category(), "wait for test dealer");
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) throw std::runtime_error("test dealer failed");
        for (unsigned role : {1U, 2U}) {
            const auto path = correlation(role);
            if (std::filesystem::file_size(path) != size * 20)
                throw std::runtime_error("incorrect test correlation size");
            std::filesystem::permissions(path, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
        }
        const auto ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - start).count();
        std::cerr << std::fixed << std::setprecision(3)
            << "  [OFFLINE DEALER] " << ms << " ms | 0.000 MB network\n"
            << "  [FILES] " << static_cast<double>(size * 40) / 1e6 << " MB\n"
            << "  Isolated local test fixture; secure distributed preprocessing is not measured.\n";
    } catch (...) {
        std::error_code ignored;
        std::filesystem::remove_all(directory_, ignored);
        throw;
    }
}

Fixture::~Fixture() {
    std::error_code ignored;
    std::filesystem::remove_all(directory_, ignored);
}

std::filesystem::path Fixture::correlation(unsigned role) const {
    return directory_ / "offline" / ("sc_ca_2_" + std::to_string(size_) + "_P" + std::to_string(role));
}

} // namespace benchmark
