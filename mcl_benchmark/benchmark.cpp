#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdlib>
#include <iomanip>
#include <iostream>
#include <map>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <mcl/bn.hpp>

using namespace mcl::bn;

namespace {

using Clock = std::chrono::steady_clock;
using GT = Fp12;

volatile std::size_t g_sink = 0;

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
    std::size_t warmup = 50;
    std::size_t runs = 200;
};

struct SystemParams {
    G1 g1;
    G1 h1;
    G1 h2;
    G1 h_tag;
    G1 h_trace;
    G1 h_nym;
    G2 g2;
    Fr issuer_sk;
    G2 issuer_pk;
    Fr ta_sk;
    G1 ta_pk_g1;
};

struct MemberSecrets {
    Fr xi;
    Fr ki;
    Fr ri;
};

struct Credential {
    G1 A;
    Fr e;
    Fr s;
    Fr msg;
    G1 commitment;
};

struct RandomizedCredential {
    G1 a_bar;
    G1 b_bar;
    G1 nym;
};

struct TraceHandle {
    G1 u;
    G1 v;
};

struct StrongAuthProof {
    G1 t_commit;
    G1 t_tag;
    G1 t_u;
    G1 t_v;
    Fr challenge;
    Fr zf;
    Fr zk;
    Fr zr;
    Fr zt;
};

struct StrongAuthInstance {
    RandomizedCredential show;
    G1 revocation_tag;
    TraceHandle trace_handle;
    StrongAuthProof proof;
    std::size_t bytes = 0;
};

struct FastAuthArtifact {
    G2 pk_tok;
    G1 challenge_point;
    G1 signature;
    std::size_t bytes = 0;
};

struct StepSamples {
    std::map<std::string, std::vector<double>> timing_ms;
    std::map<std::string, std::vector<double>> size_bytes;
};

template <typename T>
void touch(const T& value)
{
    std::ostringstream oss;
    oss << value;
    g_sink += oss.str().size();
}

std::string to_hex(const Fr& x)
{
    return x.getStr(16);
}

std::string to_hex(const G1& x)
{
    return x.getStr(16);
}

std::string to_hex(const G2& x)
{
    return x.getStr(16);
}

std::string to_hex(const GT& x)
{
    return x.getStr(16);
}

template <typename T>
std::size_t serialized_size(const T& x)
{
    return to_hex(x).size();
}

Fr hash_to_fr(const std::string& data)
{
    std::uint8_t md[32];
    mcl::fp::sha256(md, sizeof(md), data.data(), data.size());
    Fr out;
    out.setBigEndianMod(md, sizeof(md));
    return out;
}

template <typename... Args>
Fr challenge_hash(const Args&... args)
{
    std::ostringstream oss;
    ((oss << to_hex(args) << "|"), ...);
    return hash_to_fr(oss.str());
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

Fr random_fr()
{
    Fr x;
    x.setByCSPRNG();
    return x;
}

Fr fr_add(const Fr& a, const Fr& b)
{
    Fr out;
    Fr::add(out, a, b);
    return out;
}

Fr fr_sub(const Fr& a, const Fr& b)
{
    Fr out;
    Fr::sub(out, a, b);
    return out;
}

Fr fr_mul(const Fr& a, const Fr& b)
{
    Fr out;
    Fr::mul(out, a, b);
    return out;
}

Fr fr_inv(const Fr& x)
{
    Fr out;
    Fr::inv(out, x);
    return out;
}

Fr fr_from_u64(std::uint64_t x)
{
    Fr out;
    out.setStr(std::to_string(x), 10);
    return out;
}

G1 g1_mul(const G1& base, const Fr& scalar)
{
    G1 out;
    G1::mul(out, base, scalar);
    return out;
}

G2 g2_mul(const G2& base, const Fr& scalar)
{
    G2 out;
    G2::mul(out, base, scalar);
    return out;
}

G1 g1_add(const G1& a, const G1& b)
{
    G1 out;
    G1::add(out, a, b);
    return out;
}

G1 g1_sub(const G1& a, const G1& b)
{
    G1 out;
    G1::sub(out, a, b);
    return out;
}

G2 g2_add(const G2& a, const G2& b)
{
    G2 out;
    G2::add(out, a, b);
    return out;
}

GT pairing_apply(const G1& a, const G2& b)
{
    GT out;
    pairing(out, a, b);
    return out;
}

GT gt_pow(const GT& base, const Fr& exponent)
{
    GT out;
    GT::pow(out, base, exponent);
    return out;
}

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
    const std::size_t p95_index = static_cast<std::size_t>(std::ceil(sorted.size() * 0.95)) - 1;

    m.avg_ms = mean;
    m.median_ms = sorted[sorted.size() / 2];
    m.p95_ms = sorted[std::min(p95_index, sorted.size() - 1)];
    m.min_ms = sorted.front();
    m.max_ms = sorted.back();
    m.stddev_ms = std::sqrt(accum / static_cast<double>(sorted.size()));
    m.runs = sorted.size();
    return m;
}

template <typename F>
Measurement benchmark_primitive(std::size_t warmup, std::size_t runs, F&& fn)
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

SystemParams build_system_params()
{
    SystemParams params;
    params.g1 = hash_to_g1("thesis:g1");
    params.h1 = hash_to_g1("thesis:h1");
    params.h2 = hash_to_g1("thesis:h2");
    params.h_tag = hash_to_g1("thesis:revocation-tag");
    params.h_trace = hash_to_g1("thesis:trace-handle");
    params.h_nym = hash_to_g1("thesis:nym");
    params.g2 = hash_to_g2("thesis:g2");
    params.issuer_sk = random_fr();
    params.issuer_pk = g2_mul(params.g2, params.issuer_sk);
    params.ta_sk = random_fr();
    params.ta_pk_g1 = g1_mul(params.h_trace, params.ta_sk);
    return params;
}

MemberSecrets issue_member_secrets()
{
    return MemberSecrets{
        random_fr(),
        random_fr(),
        random_fr(),
    };
}

G1 build_commitment(const SystemParams& params, const MemberSecrets& secrets)
{
    const G1 xi_part = g1_mul(params.g1, secrets.xi);
    const G1 ki_part = g1_mul(params.h1, secrets.ki);
    const G1 ri_part = g1_mul(params.h2, secrets.ri);
    return g1_add(g1_add(xi_part, ki_part), ri_part);
}

Credential issue_credential(
    const SystemParams& params,
    const MemberSecrets& secrets)
{
    const G1 commitment = build_commitment(params, secrets);
    const Fr msg = challenge_hash(commitment);
    const Fr e = random_fr();
    const Fr s = random_fr();
    const Fr numerator = fr_add(fr_add(fr_from_u64(1), msg), s);
    const Fr denominator = fr_add(params.issuer_sk, e);
    const Fr exponent = fr_mul(numerator, fr_inv(denominator));

    return Credential{
        g1_mul(params.g1, exponent),
        e,
        s,
        msg,
        commitment,
    };
}

bool verify_credential(const SystemParams& params, const Credential& credential)
{
    const Fr numerator = fr_add(fr_add(fr_from_u64(1), credential.msg), credential.s);
    const G1 rhs_base = g1_mul(params.g1, numerator);
    const G2 e_g2 = g2_mul(params.g2, credential.e);
    const G2 rhs_key = g2_add(params.issuer_pk, e_g2);

    const GT left = pairing_apply(credential.A, rhs_key);
    const GT right = pairing_apply(rhs_base, params.g2);
    return left == right;
}

RandomizedCredential randomize_credential(
    const SystemParams& params,
    const Credential& credential,
    const MemberSecrets& secrets)
{
    const Fr rho = random_fr();
    const Fr numerator = fr_add(fr_add(fr_from_u64(1), credential.msg), credential.s);
    const G1 base_b = g1_mul(params.g1, numerator);

    return RandomizedCredential{
        g1_mul(credential.A, rho),
        g1_mul(base_b, rho),
        g1_add(g1_mul(params.h_nym, secrets.xi), g1_mul(params.g1, rho)),
    };
}

bool verify_randomized_credential(
    const SystemParams& params,
    const Credential& credential,
    const RandomizedCredential& show)
{
    const G2 e_g2 = g2_mul(params.g2, credential.e);
    const G2 rhs_key = g2_add(params.issuer_pk, e_g2);
    const GT left = pairing_apply(show.a_bar, rhs_key);
    const GT right = pairing_apply(show.b_bar, params.g2);
    return left == right;
}

StrongAuthInstance build_strong_auth_instance(
    const SystemParams& params,
    const Credential& credential,
    const MemberSecrets& secrets,
    const std::string& domain,
    std::uint64_t version,
    const std::string& nonce,
    StepSamples* samples = nullptr)
{
    StrongAuthInstance out;

    auto mark = [&](const std::string& key, const Clock::time_point& start, const Clock::time_point& end) {
        if (samples) {
            samples->timing_ms[key].push_back(std::chrono::duration<double, std::milli>(end - start).count());
        }
    };

    const auto t_rand0 = Clock::now();
    out.show = randomize_credential(params, credential, secrets);
    const auto t_rand1 = Clock::now();
    mark("credential_randomization_ms", t_rand0, t_rand1);

    const auto t_tag0 = Clock::now();
    out.revocation_tag = g1_mul(params.h_tag, secrets.ki);
    const auto t_tag1 = Clock::now();
    mark("revocation_tag_generation_ms", t_tag0, t_tag1);

    const auto t_trace0 = Clock::now();
    const Fr trace_randomness = random_fr();
    out.trace_handle.u = g1_mul(params.h_trace, trace_randomness);
    out.trace_handle.v = g1_add(g1_mul(params.g1, secrets.xi), g1_mul(params.ta_pk_g1, trace_randomness));
    const auto t_trace1 = Clock::now();
    mark("trace_handle_generation_ms", t_trace0, t_trace1);

    const auto t_commit0 = Clock::now();
    const Fr wf = random_fr();
    const Fr wk = random_fr();
    const Fr wr = random_fr();
    const Fr wt = random_fr();
    out.proof.t_commit = g1_add(
        g1_add(g1_mul(params.g1, wf), g1_mul(params.h1, wk)),
        g1_mul(params.h2, wr)
    );
    out.proof.t_tag = g1_mul(params.h_tag, wk);
    out.proof.t_u = g1_mul(params.h_trace, wt);
    out.proof.t_v = g1_add(g1_mul(params.g1, wf), g1_mul(params.ta_pk_g1, wt));
    const auto t_commit1 = Clock::now();
    mark("nizk_commitment_phase_ms", t_commit0, t_commit1);

    const auto t_chal0 = Clock::now();
    const Fr version_fr = fr_from_u64(version);
    out.proof.challenge = challenge_hash(
        credential.commitment,
        out.show.a_bar,
        out.show.b_bar,
        out.show.nym,
        out.revocation_tag,
        out.trace_handle.u,
        out.trace_handle.v,
        out.proof.t_commit,
        out.proof.t_tag,
        out.proof.t_u,
        out.proof.t_v,
        hash_to_fr(domain),
        version_fr,
        hash_to_fr(nonce)
    );
    const auto t_chal1 = Clock::now();
    mark("challenge_hash_ms", t_chal0, t_chal1);

    const auto t_resp0 = Clock::now();
    out.proof.zf = fr_add(wf, fr_mul(out.proof.challenge, secrets.xi));
    out.proof.zk = fr_add(wk, fr_mul(out.proof.challenge, secrets.ki));
    out.proof.zr = fr_add(wr, fr_mul(out.proof.challenge, secrets.ri));
    out.proof.zt = fr_add(wt, fr_mul(out.proof.challenge, trace_randomness));
    const auto t_resp1 = Clock::now();
    mark("response_phase_ms", t_resp0, t_resp1);

    out.bytes =
        serialized_size(out.show.a_bar) +
        serialized_size(out.show.b_bar) +
        serialized_size(out.show.nym) +
        serialized_size(out.revocation_tag) +
        serialized_size(out.trace_handle.u) +
        serialized_size(out.trace_handle.v) +
        serialized_size(out.proof.t_commit) +
        serialized_size(out.proof.t_tag) +
        serialized_size(out.proof.t_u) +
        serialized_size(out.proof.t_v) +
        serialized_size(out.proof.challenge) +
        serialized_size(out.proof.zf) +
        serialized_size(out.proof.zk) +
        serialized_size(out.proof.zr) +
        serialized_size(out.proof.zt);

    if (samples) {
        samples->size_bytes["strong_auth_request_bytes"].push_back(static_cast<double>(out.bytes));
    }

    return out;
}

bool verify_strong_auth_instance(
    const SystemParams& params,
    const Credential& credential,
    const std::string& domain,
    std::uint64_t version,
    const std::string& nonce,
    const StrongAuthInstance& instance,
    StepSamples* samples = nullptr)
{
    auto mark = [&](const std::string& key, const Clock::time_point& start, const Clock::time_point& end) {
        if (samples) {
            samples->timing_ms[key].push_back(std::chrono::duration<double, std::milli>(end - start).count());
        }
    };

    const auto t_show0 = Clock::now();
    const bool cred_ok = verify_randomized_credential(params, credential, instance.show);
    const auto t_show1 = Clock::now();
    mark("randomized_credential_verify_ms", t_show0, t_show1);
    if (!cred_ok) {
        return false;
    }

    const auto t_chal0 = Clock::now();
    const Fr expected = challenge_hash(
        credential.commitment,
        instance.show.a_bar,
        instance.show.b_bar,
        instance.show.nym,
        instance.revocation_tag,
        instance.trace_handle.u,
        instance.trace_handle.v,
        instance.proof.t_commit,
        instance.proof.t_tag,
        instance.proof.t_u,
        instance.proof.t_v,
        hash_to_fr(domain),
        fr_from_u64(version),
        hash_to_fr(nonce)
    );
    const auto t_chal1 = Clock::now();
    mark("challenge_recompute_ms", t_chal0, t_chal1);
    if (!(expected == instance.proof.challenge)) {
        return false;
    }

    const auto t_eq0 = Clock::now();
    const G1 lhs_commit = g1_add(
        g1_add(g1_mul(params.g1, instance.proof.zf), g1_mul(params.h1, instance.proof.zk)),
        g1_mul(params.h2, instance.proof.zr)
    );
    const G1 rhs_commit = g1_add(instance.proof.t_commit, g1_mul(credential.commitment, instance.proof.challenge));

    const G1 lhs_tag = g1_mul(params.h_tag, instance.proof.zk);
    const G1 rhs_tag = g1_add(instance.proof.t_tag, g1_mul(instance.revocation_tag, instance.proof.challenge));

    const G1 lhs_u = g1_mul(params.h_trace, instance.proof.zt);
    const G1 rhs_u = g1_add(instance.proof.t_u, g1_mul(instance.trace_handle.u, instance.proof.challenge));

    const G1 lhs_v = g1_add(g1_mul(params.g1, instance.proof.zf), g1_mul(params.ta_pk_g1, instance.proof.zt));
    const G1 rhs_v = g1_add(instance.proof.t_v, g1_mul(instance.trace_handle.v, instance.proof.challenge));
    const auto t_eq1 = Clock::now();
    mark("proof_equation_verify_ms", t_eq0, t_eq1);

    const auto t_pair0 = Clock::now();
    const GT pairing_left = pairing_apply(instance.show.a_bar, params.issuer_pk);
    const GT pairing_right = pairing_apply(instance.show.b_bar, params.g2);
    const auto t_pair1 = Clock::now();
    mark("pairing_cross_check_ms", t_pair0, t_pair1);
    g_sink += to_hex(pairing_left).size() + to_hex(pairing_right).size();

    return
        lhs_commit == rhs_commit &&
        lhs_tag == rhs_tag &&
        lhs_u == rhs_u &&
        lhs_v == rhs_v;
}

FastAuthArtifact build_fast_auth_artifact(const SystemParams& params, const std::string& challenge, StepSamples* samples = nullptr)
{
    auto mark = [&](const std::string& key, const Clock::time_point& start, const Clock::time_point& end) {
        if (samples) {
            samples->timing_ms[key].push_back(std::chrono::duration<double, std::milli>(end - start).count());
        }
    };

    FastAuthArtifact out;
    const auto t_key0 = Clock::now();
    const Fr sk_tok = random_fr();
    out.pk_tok = g2_mul(params.g2, sk_tok);
    const auto t_key1 = Clock::now();
    mark("fast_auth_token_keygen_ms", t_key0, t_key1);

    const auto t_hash0 = Clock::now();
    out.challenge_point = hash_to_g1(challenge);
    const auto t_hash1 = Clock::now();
    mark("fast_auth_challenge_hash_ms", t_hash0, t_hash1);

    const auto t_sign0 = Clock::now();
    out.signature = g1_mul(out.challenge_point, sk_tok);
    const auto t_sign1 = Clock::now();
    mark("fast_auth_signature_ms", t_sign0, t_sign1);

    out.bytes =
        serialized_size(out.pk_tok) +
        serialized_size(out.challenge_point) +
        serialized_size(out.signature);

    if (samples) {
        samples->size_bytes["fast_auth_request_bytes"].push_back(static_cast<double>(out.bytes));
    }
    return out;
}

bool verify_fast_auth_artifact(const SystemParams& params, const FastAuthArtifact& artifact, StepSamples* samples = nullptr)
{
    auto mark = [&](const std::string& key, const Clock::time_point& start, const Clock::time_point& end) {
        if (samples) {
            samples->timing_ms[key].push_back(std::chrono::duration<double, std::milli>(end - start).count());
        }
    };

    const auto t_pair0 = Clock::now();
    const GT left = pairing_apply(artifact.signature, params.g2);
    const GT right = pairing_apply(artifact.challenge_point, artifact.pk_tok);
    const auto t_pair1 = Clock::now();
    mark("fast_auth_pairing_verify_ms", t_pair0, t_pair1);
    return left == right;
}

template <typename Builder, typename Verifier>
void run_protocol_benchmark(
    const std::string& name,
    const BenchmarkConfig& cfg,
    Builder&& builder,
    Verifier&& verifier,
    StepSamples& samples)
{
    for (std::size_t i = 0; i < cfg.warmup; ++i) {
        auto artifact = builder(i, nullptr);
        const bool ok = verifier(i, artifact, nullptr);
        if (!ok) {
            throw std::runtime_error(name + " warmup verification failed");
        }
    }

    for (std::size_t i = 0; i < cfg.runs; ++i) {
        const auto total0 = Clock::now();
        auto artifact = builder(i, &samples);
        const auto build1 = Clock::now();
        const bool ok = verifier(i, artifact, &samples);
        const auto total1 = Clock::now();
        if (!ok) {
            throw std::runtime_error(name + " verification failed");
        }
        samples.timing_ms[name + "_build_total_ms"].push_back(
            std::chrono::duration<double, std::milli>(build1 - total0).count()
        );
        samples.timing_ms[name + "_verify_total_ms"].push_back(
            std::chrono::duration<double, std::milli>(total1 - build1).count()
        );
        samples.timing_ms[name + "_end_to_end_ms"].push_back(
            std::chrono::duration<double, std::milli>(total1 - total0).count()
        );
    }
}

void print_measurement_line(const std::string& name, const Measurement& m)
{
    std::cout
        << "  \"" << name << "\": {"
        << "\"avg_ms\": " << std::fixed << std::setprecision(3) << m.avg_ms << ", "
        << "\"median_ms\": " << m.median_ms << ", "
        << "\"p95_ms\": " << m.p95_ms << ", "
        << "\"min_ms\": " << m.min_ms << ", "
        << "\"max_ms\": " << m.max_ms << ", "
        << "\"stddev_ms\": " << m.stddev_ms << ", "
        << "\"runs\": " << m.runs
        << "}";
}

void print_step_map(const std::map<std::string, std::vector<double>>& values)
{
    bool first = true;
    for (const auto& [key, samples] : values) {
        if (!first) {
            std::cout << ",\n";
        }
        first = false;
        print_measurement_line(key, summarize(samples));
    }
}

void print_size_map(const std::map<std::string, std::vector<double>>& values)
{
    bool first = true;
    for (const auto& [key, samples] : values) {
        if (!first) {
            std::cout << ",\n";
        }
        first = false;
        const Measurement m = summarize(samples);
        std::cout
            << "  \"" << key << "\": {"
            << "\"avg_bytes\": " << std::fixed << std::setprecision(1) << m.avg_ms << ", "
            << "\"median_bytes\": " << m.median_ms << ", "
            << "\"p95_bytes\": " << m.p95_ms << ", "
            << "\"min_bytes\": " << m.min_ms << ", "
            << "\"max_bytes\": " << m.max_ms << ", "
            << "\"runs\": " << m.runs
            << "}";
    }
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

} // namespace

int main(int argc, char** argv)
{
    try {
        const BenchmarkConfig cfg = parse_args(argc, argv);
        initPairing(mcl::BLS12_381);

        const SystemParams params = build_system_params();
        const MemberSecrets secrets = issue_member_secrets();
        const Credential credential = issue_credential(params, secrets);
        if (!verify_credential(params, credential)) {
            throw std::runtime_error("credential self-check failed");
        }

        std::vector<Fr> scalar_pool;
        std::vector<G1> g1_pool;
        std::vector<G2> g2_pool;
        scalar_pool.reserve(cfg.runs + cfg.warmup + 8);
        g1_pool.reserve(cfg.runs + cfg.warmup + 8);
        g2_pool.reserve(cfg.runs + cfg.warmup + 8);
        for (std::size_t i = 0; i < cfg.runs + cfg.warmup + 8; ++i) {
            scalar_pool.push_back(random_fr());
            g1_pool.push_back(g1_mul(params.g1, scalar_pool.back()));
            g2_pool.push_back(g2_mul(params.g2, scalar_pool.back()));
        }
        const GT base_gt = pairing_apply(params.g1, params.g2);

        std::map<std::string, Measurement> primitive_results;
        primitive_results["fr_random_ms"] = benchmark_primitive(cfg.warmup, cfg.runs, [&](std::size_t) {
            const Fr x = random_fr();
            g_sink += to_hex(x).size();
        });
        primitive_results["hash_to_fr_ms"] = benchmark_primitive(cfg.warmup, cfg.runs, [&](std::size_t i) {
            const Fr x = hash_to_fr("bench-hash-" + std::to_string(i));
            g_sink += to_hex(x).size();
        });
        primitive_results["g1_scalar_mul_ms"] = benchmark_primitive(cfg.warmup, cfg.runs, [&](std::size_t i) {
            const G1 p = g1_mul(params.h1, scalar_pool[i]);
            g_sink += to_hex(p).size();
        });
        primitive_results["g2_scalar_mul_ms"] = benchmark_primitive(cfg.warmup, cfg.runs, [&](std::size_t i) {
            const G2 q = g2_mul(params.g2, scalar_pool[i]);
            g_sink += to_hex(q).size();
        });
        primitive_results["pairing_ms"] = benchmark_primitive(cfg.warmup, cfg.runs, [&](std::size_t i) {
            const GT e = pairing_apply(g1_pool[i], g2_pool[i]);
            g_sink += to_hex(e).size();
        });
        primitive_results["gt_pow_ms"] = benchmark_primitive(cfg.warmup, cfg.runs, [&](std::size_t i) {
            const GT out = gt_pow(base_gt, scalar_pool[i]);
            g_sink += to_hex(out).size();
        });

        StepSamples strong_samples;
        run_protocol_benchmark(
            "strong_auth",
            cfg,
            [&](std::size_t i, StepSamples* samples) {
                return build_strong_auth_instance(
                    params,
                    credential,
                    secrets,
                    "iot-auth-domain",
                    1,
                    "nonce-" + std::to_string(i),
                    samples
                );
            },
            [&](std::size_t i, const StrongAuthInstance& artifact, StepSamples* samples) {
                return verify_strong_auth_instance(
                    params,
                    credential,
                    "iot-auth-domain",
                    1,
                    "nonce-" + std::to_string(i),
                    artifact,
                    samples
                );
            },
            strong_samples
        );

        StepSamples fast_samples;
        run_protocol_benchmark(
            "fast_auth",
            cfg,
            [&](std::size_t i, StepSamples* samples) {
                return build_fast_auth_artifact(params, "fast-auth-challenge-" + std::to_string(i), samples);
            },
            [&](std::size_t, const FastAuthArtifact& artifact, StepSamples* samples) {
                return verify_fast_auth_artifact(params, artifact, samples);
            },
            fast_samples
        );

        const double strong_avg = summarize(strong_samples.timing_ms.at("strong_auth_end_to_end_ms")).avg_ms;
        const double fast_avg = summarize(fast_samples.timing_ms.at("fast_auth_end_to_end_ms")).avg_ms;

        std::cout << "{\n";
        std::cout << "  \"curve\": \"BLS12_381\",\n";
        std::cout << "  \"library\": \"mcl\",\n";
        std::cout << "  \"warmup\": " << cfg.warmup << ",\n";
        std::cout << "  \"runs\": " << cfg.runs << ",\n";
        std::cout << "  \"primitive_metrics\": {\n";
        bool first = true;
        for (const auto& [name, measurement] : primitive_results) {
            if (!first) {
                std::cout << ",\n";
            }
            first = false;
            print_measurement_line(name, measurement);
        }
        std::cout << "\n  },\n";

        std::cout << "  \"strong_auth_metrics\": {\n";
        print_step_map(strong_samples.timing_ms);
        std::cout << "\n  },\n";
        std::cout << "  \"strong_auth_sizes\": {\n";
        print_size_map(strong_samples.size_bytes);
        std::cout << "\n  },\n";

        std::cout << "  \"fast_auth_metrics\": {\n";
        print_step_map(fast_samples.timing_ms);
        std::cout << "\n  },\n";
        std::cout << "  \"fast_auth_sizes\": {\n";
        print_size_map(fast_samples.size_bytes);
        std::cout << "\n  },\n";

        std::cout << "  \"comparison\": {\n";
        std::cout << "    \"strong_auth_avg_ms\": " << std::fixed << std::setprecision(3) << strong_avg << ",\n";
        std::cout << "    \"fast_auth_avg_ms\": " << fast_avg << ",\n";
        std::cout << "    \"strong_vs_fast_ratio\": " << (fast_avg > 0.0 ? strong_avg / fast_avg : 0.0) << "\n";
        std::cout << "  },\n";
        std::cout << "  \"sink\": " << g_sink << "\n";
        std::cout << "}\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "benchmark failed: " << ex.what() << "\n";
        return 1;
    }
}
