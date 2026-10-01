#pragma once

#include <cryptoTools/Common/Matrix.h>
#include <bit>
#include <cstddef>
#include <cstring>
#include <span>
#include <stdexcept>

namespace fast_tp {

// The paper permits ell >= lambda + ceil(log2(n)). Use whole bytes as
// field elements throughout ssOPRF, OKVS, shuffle and PEQT; no padding bits.
struct LabelField {
    static constexpr oc::u64 statistical_security = 40;
    std::size_t bits, bytes;

    explicit LabelField(std::size_t n) {
        if (n == 0 || n > (1U << 22))
            throw std::invalid_argument("set size is outside the supported range");
        bytes = (statistical_security + std::bit_width(n - 1) + 7) / 8;
        bits = 8 * bytes;
    }

    oc::Matrix<oc::u8> project(std::span<const oc::block> values) const {
        oc::Matrix<oc::u8> result(values.size(), bytes);
        for (std::size_t i = 0; i < values.size(); ++i)
            std::memcpy(result[i].data(), values[i].data(), bytes);
        return result;
    }
};

} // namespace fast_tp
