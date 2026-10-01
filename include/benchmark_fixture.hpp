#pragma once

#include <cstddef>
#include <filesystem>

namespace benchmark {

// Local test dealer, isolated from the data-holder process. Call before
// starting networking threads. This is not distributed secure preprocessing.
class Fixture {
public:
    explicit Fixture(std::size_t size);
    ~Fixture();
    Fixture(const Fixture&) = delete;
    Fixture& operator=(const Fixture&) = delete;
    std::filesystem::path correlation(unsigned role) const;
private:
    std::filesystem::path directory_;
    std::size_t size_;
};

} // namespace benchmark
