#pragma once

#include <cryptoTools/Crypto/AES.h>
#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstring>
#include <random>
#include <stdexcept>
#include <vector>

namespace benchmark {

// Public, reproducible synthetic inputs only. Never use this seed for protocol randomness.
class Input {
public:
    Input(oc::block seed, std::size_t size, std::size_t overlap)
        : seed_(seed), size_(size), overlap_(overlap) {
        if (size < 2 || size > (1U << 20) || !std::has_single_bit(size) || overlap > size)
            throw std::invalid_argument("invalid test input size or intersection size");
    }

    std::vector<oc::block> holder(bool p1) const {
        auto items = sequence(0, p1 ? size_ : overlap_);
        if (!p1) {
            auto unique = sequence(size_, size_ - overlap_);
            items.insert(items.end(), unique.begin(), unique.end());
        }
        // AES is a permutation: distinct counters guarantee distinct elements
        // and exactly overlap_ common elements, with no accidental collisions.
        const auto words = seed_.get<oc::u64>();
        std::seed_seq seed {static_cast<unsigned>(words[0]), static_cast<unsigned>(words[0] >> 32),
            static_cast<unsigned>(words[1]), static_cast<unsigned>(words[1] >> 32), p1 ? 1U : 2U};
        std::mt19937_64 order(seed);
        std::shuffle(items.begin(), items.end(), order);
        return items;
    }

    std::vector<oc::block> expected(bool difference) const {
        auto items = sequence(difference ? size_ : 0, difference ? size_ - overlap_ : overlap_);
        sort(items);
        return items;
    }

    static void sort(std::vector<oc::block>& items) {
        std::sort(items.begin(), items.end(), [](const auto& a, const auto& b) {
            return std::memcmp(a.data(), b.data(), sizeof(oc::block)) < 0;
        });
    }

private:
    std::vector<oc::block> sequence(std::size_t start, std::size_t count) const {
        std::vector<oc::block> items(count);
        if (count) oc::AES(seed_).ecbEncCounterMode(start, count, items.data());
        return items;
    }
    oc::block seed_;
    std::size_t size_, overlap_;
};

} // namespace benchmark
