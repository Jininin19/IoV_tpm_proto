#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <map>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include <mcl/bn.hpp>

using namespace mcl::bn;

namespace {

using Clock = std::chrono::steady_clock;
using GT = Fp12;

struct Measurement {
    double avg_ms = 0.0;
    double median_ms = 0.0;
    double p95_ms = 0.0;
    double min_ms = 0.0;
    double max_ms = 0.0;
    double stddev_ms = 0.0;
    std::size_t runs = 0;
};

struct BenchmarkConfig {
    std::size_t warmup = 100;
    std::size_t runs = 1000;
};

volatile std::size_t g_sink = 0;

Measurement summarize(const std::vector<double>& values)
{
    Measurement m;
    if (values.empty()) {
        return m;
    }
    std::vector<double> sorted = values;
    std::sort(sorted.begin(), sorted.end());
    const double sum = std::accumulate(sorted.begin(), sorted.end(), 0.0);
    const double mean = sum / static_cast<double>(sorted.size());
    double accum = 0.0;
    for (double v : sorted) {
        const double diff = v - mean;
        accum += diff * diff;
    }
    const std::size_t p95_index = std::min<std::size_t>(
        sorted.size() - 1,
        std::max<std::size_t>(0, static_cast<std::size_t>(std::ceil(sorted.size() * 0.95)) - 1)
    );

    m.avg_ms = mean;
    m.median_ms = sorted[sorted.size() / 2];
    m.p95_ms = sorted[p95_index];
    m.min_ms = sorted.front();
    m.max_ms = sorted.back();
    m.stddev_ms = std::sqrt(accum / static_cast<double>(sorted.size()));
    m.runs = sorted.size();
    return m;
}

std::string to_hex(const Fr& x) { return x.getStr(16); }
std::string to_hex(const G1& x) { return x.getStr(16); }
std::string to_hex(const G2& x) { return x.getStr(16); }
std::string to_hex(const GT& x) { return x.getStr(16); }

Fr random_fr()
{
    Fr x;
    x.setByCSPRNG();
    return x;
}

std::array<std::uint8_t, 32> sha256_bytes(const std::string& data)
{
    std::array<std::uint8_t, 32> md{};
    mcl::fp::sha256(md.data(), md.size(), data.data(), data.size());
    return md;
}

Fr hash_to_fr(const std::string& data)
{
    const auto md = sha256_bytes(data);
    Fr out;
    out.setBigEndianMod(md.data(), md.size());
    return out;
}

G1 hash_to_g1(const std::string& label)
{
    G1 out;
    hashAndMapToG1(out, label.data(), label.size());
    return out;
}

G2 hash_to_g2(const std::string& label)
{
    G2 out;
    hashAndMapToG2(out, label.data(), label.size());
    return out;
}

G1 g1_mul(const G1& base, const Fr& scalar)
{
    G1 out;
    G1::mul(out, base, scalar);
    return out;
}

GT pairing_apply(const G1& a, const G2& b)
{
    GT out;
    pairing(out, a, b);
    return out;
}

template <typename F>
Measurement benchmark(std::size_t warmup, std::size_t runs, F&& fn)
{
    for (std::size_t i = 0; i < warmup; ++i) {
        fn(i);
    }
    std::vector<double> samples;
    samples.reserve(runs);
    for (std::size_t i = 0; i < runs; ++i) {
        const auto t0 = Clock::now();
        fn(i);
        const auto t1 = Clock::now();
        samples.push_back(std::chrono::duration<double, std::milli>(t1 - t0).count());
    }
    return summarize(samples);
}

BenchmarkConfig parse_args(int argc, char** argv)
{
    BenchmarkConfig cfg;
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--warmup" && i + 1 < argc) {
            cfg.warmup = static_cast<std::size_t>(std::stoul(argv[++i]));
        } else if (arg == "--runs" && i + 1 < argc) {
            cfg.runs = static_cast<std::size_t>(std::stoul(argv[++i]));
        } else {
            throw std::runtime_error("Unknown argument: " + arg);
        }
    }
    return cfg;
}

void print_metric(const std::string& name, const Measurement& m)
{
    std::cout
        << "    \"" << name << "\": {"
        << "\"avg_ms\": " << std::fixed << std::setprecision(6) << m.avg_ms << ", "
        << "\"median_ms\": " << m.median_ms << ", "
        << "\"p95_ms\": " << m.p95_ms << ", "
        << "\"min_ms\": " << m.min_ms << ", "
        << "\"max_ms\": " << m.max_ms << ", "
        << "\"stddev_ms\": " << m.stddev_ms << ", "
        << "\"runs\": " << m.runs
        << "}";
}

} // namespace

int main(int argc, char** argv)
{
    try {
        const BenchmarkConfig cfg = parse_args(argc, argv);
        initPairing(mcl::BLS12_381);

        const G1 g1 = hash_to_g1("micro:g1");
        const G2 g2 = hash_to_g2("micro:g2");

        std::vector<Fr> fr_pool;
        std::vector<G1> g1_pool;
        std::vector<G2> g2_pool;
        std::vector<std::string> message_pool;
        fr_pool.reserve(cfg.warmup + cfg.runs + 8);
        g1_pool.reserve(cfg.warmup + cfg.runs + 8);
        g2_pool.reserve(cfg.warmup + cfg.runs + 8);
        message_pool.reserve(cfg.warmup + cfg.runs + 8);
        for (std::size_t i = 0; i < cfg.warmup + cfg.runs + 8; ++i) {
            const Fr fr = random_fr();
            fr_pool.push_back(fr);
            g1_pool.push_back(g1_mul(g1, fr));
            g2_pool.push_back(hash_to_g2("micro:g2:" + std::to_string(i)));
            message_pool.push_back("micro-message-" + std::to_string(i));
        }

        const Measurement random_fr_metric = benchmark(cfg.warmup, cfg.runs, [&](std::size_t) {
            const Fr out = random_fr();
            g_sink += to_hex(out).size();
        });

        const Measurement pairing_metric = benchmark(cfg.warmup, cfg.runs, [&](std::size_t i) {
            const GT out = pairing_apply(g1_pool[i], g2_pool[i]);
            g_sink += to_hex(out).size();
        });

        const Measurement scalar_mul_metric = benchmark(cfg.warmup, cfg.runs, [&](std::size_t i) {
            const G1 out = g1_mul(g1, fr_pool[i]);
            g_sink += to_hex(out).size();
        });

        const Measurement sha256_metric = benchmark(cfg.warmup, cfg.runs, [&](std::size_t i) {
            const auto out = sha256_bytes(message_pool[i]);
            g_sink += out[0];
        });

        const Measurement hash_to_fr_metric = benchmark(cfg.warmup, cfg.runs, [&](std::size_t i) {
            const Fr out = hash_to_fr(message_pool[i]);
            g_sink += to_hex(out).size();
        });

        const Measurement hash_to_g1_metric = benchmark(cfg.warmup, cfg.runs, [&](std::size_t i) {
            const G1 out = hash_to_g1(message_pool[i]);
            g_sink += to_hex(out).size();
        });

        const Measurement hash_to_g2_metric = benchmark(cfg.warmup, cfg.runs, [&](std::size_t i) {
            const G2 out = hash_to_g2(message_pool[i]);
            g_sink += to_hex(out).size();
        });

        std::cout << "{\n";
        std::cout << "  \"curve\": \"BLS12_381\",\n";
        std::cout << "  \"library\": \"mcl\",\n";
        std::cout << "  \"group_scalar_mul_target\": \"G1\",\n";
        std::cout << "  \"warmup\": " << cfg.warmup << ",\n";
        std::cout << "  \"runs\": " << cfg.runs << ",\n";
        std::cout << "  \"metrics\": {\n";
        print_metric("random_fr_ms", random_fr_metric);
        std::cout << ",\n";
        print_metric("pairing_ms", pairing_metric);
        std::cout << ",\n";
        print_metric("group_scalar_mul_ms", scalar_mul_metric);
        std::cout << ",\n";
        print_metric("sha256_ms", sha256_metric);
        std::cout << ",\n";
        print_metric("hash_to_fr_ms", hash_to_fr_metric);
        std::cout << ",\n";
        print_metric("hash_to_g1_ms", hash_to_g1_metric);
        std::cout << ",\n";
        print_metric("hash_to_g2_ms", hash_to_g2_metric);
        std::cout << "\n  },\n";
        std::cout << "  \"sink\": " << g_sink << "\n";
        std::cout << "}\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "benchmark failed: " << ex.what() << "\n";
        return 1;
    }
}

