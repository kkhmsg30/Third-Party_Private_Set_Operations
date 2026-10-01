#include "comm_tp/protocol.hpp"
#include "comm_tp/timer.hpp"
#include "curve25519.h"
#include <cryptoTools/Common/Aligned.h>
#include <cryptoTools/Common/BitVector.h>
#include <cryptoTools/Crypto/AES.h>
#include <cryptoTools/Crypto/PRNG.h>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h>
#include <libOTe/TwoChooseOne/Silent/SilentOtExtSender.h>
#include <macoro/sync_wait.h>
#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <unordered_set>

#if defined(ENABLE_MOCK_OT)
#error "CommTP requires real base OTs"
#endif

// Paper: docs/main.tex, fig:commtp-psipsd and fig:commtp-psi-ca.
// Step numbers below refer to those formal figures. C++ indices start at zero.
// A/B are singly blinded points; a/b are P1/P2's secret exponents.
// PSI/PSD: C_i = A_i^b, D_i = B_i^a are points; c_i/d_i are H2 tags.
// PSI-CA: C_i/D_i themselves denote H2 tags, collected as C_X/C_Y.
// Shared code stores both operations' tag sequences in c/d, with this distinction
// stated at each cross-exponentiation step. Permutations are applied in place.
namespace comm_tp {
namespace {
using Point = std::array<unsigned char, 32>;
using Tag = std::array<unsigned char, 16>;
using Scalar = std::array<unsigned char, 32>;

extern "C" int x25519_fe64_eligible(void);

void validate(std::size_t n, Operation op)
{
    if (n < 2 || n > (1U << 20) || !std::has_single_bit(n))
        throw std::invalid_argument("Comm set size must be a power of two between 2 and 1048576");
    if (op != Operation::psi && op != Operation::psd && op != Operation::psi_ca)
        throw std::invalid_argument("invalid Comm operation");
    if (OPENSSL_init_crypto(0, nullptr) != 1)
        throw std::runtime_error("OpenSSL initialization failed");
    if (!x25519_fe64_eligible())
        throw std::runtime_error("Zenodo x25519_scalar_mulx requires BMI2/ADX support");
}

Scalar sample_scalar()
{
    // Zenodo pECRG samples 32 random bytes; x25519_scalar_mulx clamps internally.
    Scalar scalar;
    oc::PRNG prng(oc::sysRandomSeed());
    prng.get(scalar.data(), scalar.size());
    return scalar;
}

// Sample and apply a fresh independent permutation; retain only the permuted values.
template<class T> void permute(std::vector<T>& values)
{
    oc::PRNG prng(oc::sysRandomSeed());
    for (std::size_t remaining = values.size(); remaining > 1; --remaining) {
        const oc::u64 bound = remaining;
        const auto threshold = (oc::u64{0} - bound) % bound;
        oc::u64 value;
        do { value = prng.get<oc::u64>(); } while (value < threshold);
        std::swap(values[remaining - 1], values[value % bound]);
    }
}

std::vector<Point> blind(std::span<const oc::block> items, oc::block key, Scalar& scalar)
{
    // Compute H(tau(items[i]))^scalar; tau is instantiated as AES_key(items[i]).
    // Zenodo balanced_ePSU/pnmcrg/pnMCRG.cpp, pECRG:
    // original Hash::BlockToBytes followed by OpenSSL x25519_scalar_mulx.
    oc::AES aes(key);
    std::vector<Point> points(items.size());
    for (std::size_t i = 0; i < items.size(); ++i) {
        const auto tau = aes.ecbEncBlock(items[i]);
        Point hashed;
        if (Hash::BlockToBytes(tau, hashed.data(), hashed.size()) != 1)
            throw std::runtime_error("Zenodo BlockToBytes failed");
        x25519_scalar_mulx(points[i].data(), scalar.data(), hashed.data());
    }
    return points;
}

// Both figures: ell_2 = lambda + 1 + 2 ceil(log2(n)), with lambda = 40.
std::size_t tag_bits(std::size_t n)
{
    return 41 + 2 * (std::bit_width(n - 1));
}
std::size_t tag_bytes(std::size_t n)
{
    return (tag_bits(n) + 7) / 8;
}

// Compute H2(points[i]^scalar) for every position in the supplied order.
// The intermediate C_i/D_i point is local to the loop, not a separate vector.
std::vector<oc::u8> cross_tags(std::vector<Point>& points, Scalar& scalar)
{
    const auto width = tag_bytes(points.size());
    const auto remainder = tag_bits(points.size()) % 8;
    std::vector<oc::u8> tags(points.size() * width);
    for (std::size_t i = 0; i < points.size(); ++i) {
        std::vector<std::uint8_t> encoded(32);
        x25519_scalar_mulx(encoded.data(), scalar.data(), points[i].data());
        // Original pECRG hashes all 32 coordinate bytes with SHA-256 and
        // retains the first block. CommTP uses ell_2 bits of that same block.
        const auto digest = Hash::BytesToBlock(encoded);
        auto* dest = tags.data() + i * width;
        std::copy_n(digest.data(), width, dest);
        if (remainder) dest[width - 1] &= static_cast<oc::u8>((1U << remainder) - 1);
    }
    return tags;
}

void ot_send(std::span<const oc::block> items, Operation op, coproto::Socket& socket)
{
    oc::PRNG prng(oc::sysRandomSeed());
    oc::SilentOtExtSender sender;
    sender.configure(items.size(), 128, 1, oc::SilentSecType::SemiHonest);
    macoro::sync_wait(sender.genBaseOts(prng, socket));
    oc::AlignedUnVector<std::array<oc::block, 2>> pads(items.size());
    macoro::sync_wait(sender.silentSend(pads, prng, socket));
    oc::BitVector corrections(items.size());
    macoro::sync_wait(socket.recv(corrections));
    // fig:commtp-psipsd, Step 6: items[i] = y_{pi_2(i)}.
    // PSI: (m_{i,0}, m_{i,1}) = (bottom, items[i]); PSD reverses this pair.
    // The other message is the public symbol bottom. Q knows which branch
    // is bottom from its choice; zero-valued input items remain valid items.
    const oc::u8 item_branch = op == Operation::psi ? 1 : 0;
    std::vector<oc::block> ciphertexts(items.size());
    for (std::size_t i = 0; i < items.size(); ++i)
        ciphertexts[i] = items[i] ^ pads[i][corrections[i] ^ item_branch];
    macoro::sync_wait(socket.send(ciphertexts));
}

std::vector<oc::block> ot_receive(const oc::BitVector& e, Operation op,
    coproto::Socket& socket)
{
    oc::PRNG prng(oc::sysRandomSeed());
    oc::SilentOtExtReceiver receiver;
    receiver.configure(e.size(), 128, 1, oc::SilentSecType::SemiHonest);
    macoro::sync_wait(receiver.genBaseOts(prng, socket));
    oc::BitVector random_choices(e.size());
    oc::AlignedUnVector<oc::block> pads(e.size());
    macoro::sync_wait(receiver.silentReceive(random_choices, pads, prng, socket, oc::OTType::Random));
    random_choices ^= e;
    macoro::sync_wait(socket.send(random_choices));
    std::vector<oc::block> ciphertexts(e.size());
    std::vector<oc::block> Z;
    macoro::sync_wait(socket.recv(ciphertexts));
    const oc::u8 item_branch = op == Operation::psi ? 1 : 0;
    for (std::size_t i = 0; i < ciphertexts.size(); ++i)
        if (e[i] == item_branch) {
            Z.push_back(ciphertexts[i] ^ pads[i]);
        }
    return Z;
}

struct TagHash {
    std::size_t operator()(const Tag& tag) const noexcept {
        std::size_t value;
        std::memcpy(&value, tag.data(), sizeof(value));
        return value;
    }
};
Tag read_tag(const std::vector<oc::u8>& bytes, std::size_t i, std::size_t width)
{
    Tag tag{};
    std::copy_n(bytes.data() + i * width, width, tag.data());
    return tag;
}
} // namespace

void run_p1(
    std::span<const oc::block> X,
    Operation op,
    coproto::Socket& p2,
    coproto::Socket& q)
{
    validate(X.size(), op);
    Timer timer("P1", X.size(), op, p2, q);

    // Instantiate the figures' common representation tau(x) = AES_tau_key(x).
    auto tau_key = oc::sysRandomSeed();
    macoro::sync_wait(p2.send(tau_key));

    // Step 1: instantiate a with the selected pECRG's random/clamped scalar.
    // PSI/PSD keeps x_i order; PSI-CA samples rho_1 and uses x_{rho_1(i)}.
    auto a = sample_scalar();
    std::vector<oc::block> X_ordered(X.begin(), X.end());
    if (op == Operation::psi_ca) {
        permute(X_ordered);
    }
    timer.mark("setup/tau-key");

    // Step 1: A_i = H(tau(X_ordered[i]))^a; send A to P2.
    auto A = blind(X_ordered, tau_key, a);
    timer.mark("AES/H/blind");

    // Step 2: receive B from P2. Complementary socket ordering avoids deadlock.
    macoro::sync_wait(p2.send(A));
    std::vector<Point> B(X.size());
    macoro::sync_wait(p2.recv(B));
    timer.mark("exchange-points");

    // fig:commtp-psi-ca, Step 4: independently sample pi_2 and apply it to B.
    // fig:commtp-psipsd, Step 4: preserve B's y_{pi_2(i)} order for Q's OT.
    if (op == Operation::psi_ca) {
        permute(B);
    }

    // PSI/PSD Step 4: D_i = B_i^a, d_i = H2(D_i).
    // PSI-CA Step 4: d stores D_i = H2(B_{pi_2(i)}^a), i.e. C_Y.
    auto d = cross_tags(B, a);
    macoro::sync_wait(q.send(d));
    timer.mark("cross/H2/send-tags");

    OPENSSL_cleanse(a.data(), sizeof(a));
    OPENSSL_cleanse(&tau_key, sizeof(tau_key));
    timer.finish();
}

void run_p2(
    std::span<const oc::block> Y,
    std::size_t n,
    Operation op,
    coproto::Socket& p1,
    coproto::Socket& q)
{
    validate(n, op);
    if (Y.size() != n) {
        throw std::invalid_argument("Comm requires equal-size input sets");
    }
    Timer timer("P2", n, op, p1, q);

    // Receive the key for the common representation tau.
    oc::block tau_key;
    macoro::sync_wait(p1.recv(tau_key));

    // Step 2: instantiate b with the selected pECRG scalar and permute Y.
    // PSI/PSD: Y_ordered[i] = y_{pi_2(i)}; PSI-CA: Y_ordered[i] = y_{rho_2(i)}.
    auto b = sample_scalar();
    std::vector<oc::block> Y_ordered(Y.begin(), Y.end());
    permute(Y_ordered);
    timer.mark("setup/tau-key");

    // Step 2: B_i = H(tau(Y_ordered[i]))^b.
    auto B = blind(Y_ordered, tau_key, b);
    timer.mark("AES/H/blind");

    // Steps 1--2: receive A from P1 and send B to P1.
    std::vector<Point> A(n);
    macoro::sync_wait(p1.recv(A));
    macoro::sync_wait(p1.send(B));
    timer.mark("exchange-points");

    // Step 3: independently sample/apply pi_1 to the received A sequence.
    // PSI/PSD lists sampling pi_1 in Step 2; this code samples it at use.
    // Elementwise exponentiation/H2 commutes with this in-place permutation.
    permute(A);

    // PSI/PSD Step 3: C_i = A_i^b, c_i = H2(C_{pi_1(i)}).
    // PSI-CA Step 3: c stores C_i = H2(A_{pi_1(i)}^b), i.e. C_X.
    auto c = cross_tags(A, b);
    macoro::sync_wait(q.send(c));
    timer.mark("cross/H2/send-tags");

    OPENSSL_cleanse(b.data(), sizeof(b));
    OPENSSL_cleanse(&tau_key, sizeof(tau_key));

    if (op != Operation::psi_ca) {
        // fig:commtp-psipsd, Step 6: OT payloads retain B's pi_2 order.
        // PSI sends (bottom, y_{pi_2(i)}); PSD sends (y_{pi_2(i)}, bottom).
        ot_send(Y_ordered, op, q);
        timer.mark("OT");
    }
    timer.finish();
}

Result run_q(std::size_t n, Operation op, coproto::Socket& p1, coproto::Socket& p2)
{
    validate(n, op);
    Timer timer("Q", n, op, p1, p2);

    // Steps 3--4: c comes from P2, d from P1.
    // PSI-CA names these tag collections C_X = {C_i} and C_Y = {D_i}.
    const auto width = tag_bytes(n);
    std::vector<oc::u8> d(n * width);
    std::vector<oc::u8> c(n * width);
    macoro::sync_wait(p1.recv(d));
    macoro::sync_wait(p2.recv(c));
    timer.mark("receive-tags");

    // Build the tag set {c_j}; for PSI-CA this is the paper's C_X.
    std::unordered_set<Tag, TagHash> C_X;
    C_X.reserve(n);
    for (std::size_t i = 0; i < n; ++i) {
        C_X.insert(read_tag(c, i, width));
    }

    Result result;
    if (op == Operation::psi_ca) {
        // fig:commtp-psi-ca, Step 5: z = |C_X intersect C_Y|.
        // Erase each match so even repeated tags contribute once (set semantics).
        const auto& C_Y = d;
        auto& z = result.cardinality;
        for (std::size_t i = 0; i < n; ++i) {
            z += C_X.erase(read_tag(C_Y, i, width));
        }
        timer.mark("intersection-count");
    } else {
        // fig:commtp-psipsd, Step 5: e_i = [d_i in {c_j}_{j in [n]}].
        oc::BitVector e(n);
        for (std::size_t i = 0; i < n; ++i) {
            e[i] = C_X.contains(read_tag(d, i, width));
        }
        timer.mark("membership");

        // Step 6: Z = {m_{i,e_i} : m_{i,e_i} != bottom}.
        // The public API stores Z in result.items and its size in cardinality.
        result.items = ot_receive(e, op, p2);
        result.cardinality = result.items.size();
        timer.mark("OT");
    }
    timer.finish();
    return result;
}

} // namespace comm_tp
