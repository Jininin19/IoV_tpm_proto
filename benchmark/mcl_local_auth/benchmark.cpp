#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <numeric>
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

struct Config {
    std::size_t warmup = 100;
    std::size_t runs = 1000;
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
    G2 token_base_pk;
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

struct StrongAuthArtifact {
    RandomizedCredential show;
    G1 revocation_tag;
    TraceHandle trace_handle;
    StrongAuthProof proof;
};

struct FastAuthArtifact {
    G2 pk_tok;
    G1 challenge_point;
    G1 signature;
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
    std::string data;
    ((data.append(to_hex(args)).append("|")), ...);
    return hash_to_fr(data);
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

Fr fr_add(const Fr& a, const Fr& b) { Fr out; Fr::add(out, a, b); return out; }
Fr fr_mul(const Fr& a, const Fr& b) { Fr out; Fr::mul(out, a, b); return out; }
Fr fr_inv(const Fr& x) { Fr out; Fr::inv(out, x); return out; }
Fr fr_from_u64(std::uint64_t x) { Fr out; out.setStr(std::to_string(x), 10); return out; }

G1 g1_mul(const G1& base, const Fr& scalar) { G1 out; G1::mul(out, base, scalar); return out; }
G2 g2_mul(const G2& base, const Fr& scalar) { G2 out; G2::mul(out, base, scalar); return out; }
G1 g1_add(const G1& a, const G1& b) { G1 out; G1::add(out, a, b); return out; }
G2 g2_add(const G2& a, const G2& b) { G2 out; G2::add(out, a, b); return out; }
GT pairing_apply(const G1& a, const G2& b) { GT out; pairing(out, a, b); return out; }

SystemParams build_system_params()
{
    SystemParams params;
    params.g1 = hash_to_g1("local-auth:g1");
    params.h1 = hash_to_g1("local-auth:h1");
    params.h2 = hash_to_g1("local-auth:h2");
    params.h_tag = hash_to_g1("local-auth:tag");
    params.h_trace = hash_to_g1("local-auth:trace");
    params.h_nym = hash_to_g1("local-auth:nym");
    params.g2 = hash_to_g2("local-auth:g2");
    params.issuer_sk = random_fr();
    params.issuer_pk = g2_mul(params.g2, params.issuer_sk);
    params.token_base_pk = hash_to_g2("local-auth:token-pk");
    return params;
}

MemberSecrets issue_member_secrets()
{
    return MemberSecrets{random_fr(), random_fr(), random_fr()};
}

G1 build_commitment(const SystemParams& params, const MemberSecrets& secrets)
{
    return g1_add(
        g1_add(g1_mul(params.g1, secrets.xi), g1_mul(params.h1, secrets.ki)),
        g1_mul(params.h2, secrets.ri)
    );
}

Credential issue_credential(const SystemParams& params, const MemberSecrets& secrets)
{
    const G1 commitment = build_commitment(params, secrets);
    const Fr msg = challenge_hash(commitment);
    const Fr e = random_fr();
    const Fr s = random_fr();
    const Fr numerator = fr_add(fr_add(fr_from_u64(1), msg), s);
    const Fr denominator = fr_add(params.issuer_sk, e);
    const Fr exponent = fr_mul(numerator, fr_inv(denominator));
    return Credential{g1_mul(params.g1, exponent), e, s, msg, commitment};
}

bool verify_credential(const SystemParams& params, const Credential& credential)
{
    const Fr numerator = fr_add(fr_add(fr_from_u64(1), credential.msg), credential.s);
    const G1 rhs_base = g1_mul(params.g1, numerator);
    const G2 rhs_key = g2_add(params.issuer_pk, g2_mul(params.g2, credential.e));
    return pairing_apply(credential.A, rhs_key) == pairing_apply(rhs_base, params.g2);
}

// Phase 1 (Vehicle / Strong Auth):
// 1. Randomize the credential for unlinkability.
// 2. Generate revocation tag from ki.
// 3. Generate trace handle from xi.
// 4. Produce Fiat-Shamir style proof transcript.
StrongAuthArtifact strong_vehicle_phase(
    const SystemParams& params,
    const Credential& credential,
    const MemberSecrets& secrets,
    const std::string& domain,
    std::uint64_t version,
    const std::string& nonce)
{
    const Fr rho = random_fr();
    const Fr numerator = fr_add(fr_add(fr_from_u64(1), credential.msg), credential.s);

    StrongAuthArtifact out;
    out.show.a_bar = g1_mul(credential.A, rho);
    out.show.b_bar = g1_mul(params.g1, fr_mul(numerator, rho));
    out.show.nym = g1_add(g1_mul(params.h_nym, secrets.xi), g1_mul(params.g1, rho));

    out.revocation_tag = g1_mul(params.h_tag, secrets.ki);

    const Fr trace_r = random_fr();
    out.trace_handle.u = g1_mul(params.h_trace, trace_r);
    out.trace_handle.v = g1_add(g1_mul(params.g1, secrets.xi), g1_mul(params.h_trace, trace_r));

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
    out.proof.t_v = g1_add(g1_mul(params.g1, wf), g1_mul(params.h_trace, wt));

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
        fr_from_u64(version),
        hash_to_fr(nonce)
    );
    out.proof.zf = fr_add(wf, fr_mul(out.proof.challenge, secrets.xi));
    out.proof.zk = fr_add(wk, fr_mul(out.proof.challenge, secrets.ki));
    out.proof.zr = fr_add(wr, fr_mul(out.proof.challenge, secrets.ri));
    out.proof.zt = fr_add(wt, fr_mul(out.proof.challenge, trace_r));
    return out;
}

// Phase 2 (RSU / Strong Auth):
// 1. Verify randomized credential by pairing equation.
// 2. Recompute challenge.
// 3. Verify commitment/tag/trace proof equations.
bool strong_rsu_phase(
    const SystemParams& params,
    const Credential& credential,
    const StrongAuthArtifact& artifact,
    const std::string& domain,
    std::uint64_t version,
    const std::string& nonce)
{
    const G2 rhs_key = g2_add(params.issuer_pk, g2_mul(params.g2, credential.e));
    if (pairing_apply(artifact.show.a_bar, rhs_key) != pairing_apply(artifact.show.b_bar, params.g2)) {
        return false;
    }

    const Fr expected = challenge_hash(
        credential.commitment,
        artifact.show.a_bar,
        artifact.show.b_bar,
        artifact.show.nym,
        artifact.revocation_tag,
        artifact.trace_handle.u,
        artifact.trace_handle.v,
        artifact.proof.t_commit,
        artifact.proof.t_tag,
        artifact.proof.t_u,
        artifact.proof.t_v,
        hash_to_fr(domain),
        fr_from_u64(version),
        hash_to_fr(nonce)
    );
    if (!(expected == artifact.proof.challenge)) {
        return false;
    }

    const G1 lhs_commit = g1_add(
        g1_add(g1_mul(params.g1, artifact.proof.zf), g1_mul(params.h1, artifact.proof.zk)),
        g1_mul(params.h2, artifact.proof.zr)
    );
    const G1 rhs_commit = g1_add(artifact.proof.t_commit, g1_mul(credential.commitment, artifact.proof.challenge));

    const G1 lhs_tag = g1_mul(params.h_tag, artifact.proof.zk);
    const G1 rhs_tag = g1_add(artifact.proof.t_tag, g1_mul(artifact.revocation_tag, artifact.proof.challenge));

    const G1 lhs_u = g1_mul(params.h_trace, artifact.proof.zt);
    const G1 rhs_u = g1_add(artifact.proof.t_u, g1_mul(artifact.trace_handle.u, artifact.proof.challenge));

    const G1 lhs_v = g1_add(g1_mul(params.g1, artifact.proof.zf), g1_mul(params.h_trace, artifact.proof.zt));
    const G1 rhs_v = g1_add(artifact.proof.t_v, g1_mul(artifact.trace_handle.v, artifact.proof.challenge));

    g_sink += to_hex(pairing_apply(artifact.show.a_bar, params.issuer_pk)).size();
    return lhs_commit == rhs_commit && lhs_tag == rhs_tag && lhs_u == rhs_u && lhs_v == rhs_v;
}

// Phase 3 (Vehicle / Fast Auth):
// 1. Generate a temporary token key pair.
// 2. Hash the challenge to a group element.
// 3. Sign the challenge with the token private key.
FastAuthArtifact fast_vehicle_phase(
    const SystemParams& params,
    const std::string& challenge_text)
{
    const Fr sk_tok = random_fr();
    FastAuthArtifact out;
    out.pk_tok = g2_mul(params.token_base_pk, sk_tok);
    out.challenge_point = hash_to_g1(challenge_text);
    out.signature = g1_mul(out.challenge_point, sk_tok);
    return out;
}

// Phase 4 (RSU / Fast Auth):
// 1. Verify the token-holder signature by pairing equation.
bool fast_rsu_phase(
    const SystemParams& params,
    const FastAuthArtifact& artifact)
{
    return pairing_apply(artifact.signature, params.token_base_pk) ==
           pairing_apply(artifact.challenge_point, artifact.pk_tok);
}

Config parse_args(int argc, char** argv)
{
    Config cfg;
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
        << "\"avg_ms\": " << std::fixed << std::setprecision(3) << m.avg_ms << ", "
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
        const Config cfg = parse_args(argc, argv);
        initPairing(mcl::BLS12_381);

        const SystemParams params = build_system_params();
        const MemberSecrets secrets = issue_member_secrets();
        const Credential credential = issue_credential(params, secrets);
        if (!verify_credential(params, credential)) {
            throw std::runtime_error("credential self-check failed");
        }

        std::vector<double> veh_strong_samples;
        std::vector<double> rsu_strong_samples;
        std::vector<double> veh_fast_samples;
        std::vector<double> rsu_fast_samples;
        veh_strong_samples.reserve(cfg.runs);
        rsu_strong_samples.reserve(cfg.runs);
        veh_fast_samples.reserve(cfg.runs);
        rsu_fast_samples.reserve(cfg.runs);

        for (std::size_t i = 0; i < cfg.warmup + cfg.runs; ++i) {
            const std::string nonce = "nonce-" + std::to_string(i);
            const std::string challenge = "fast-challenge-" + std::to_string(i);

            const auto strong_v0 = Clock::now();
            const StrongAuthArtifact strong_artifact = strong_vehicle_phase(
                params, credential, secrets, "local-domain", 1, nonce
            );
            const auto strong_v1 = Clock::now();

            const auto strong_r0 = Clock::now();
            const bool strong_ok = strong_rsu_phase(
                params, credential, strong_artifact, "local-domain", 1, nonce
            );
            const auto strong_r1 = Clock::now();
            if (!strong_ok) {
                throw std::runtime_error("strong auth local verification failed");
            }

            const auto fast_v0 = Clock::now();
            const FastAuthArtifact fast_artifact = fast_vehicle_phase(params, challenge);
            const auto fast_v1 = Clock::now();

            const auto fast_r0 = Clock::now();
            const bool fast_ok = fast_rsu_phase(params, fast_artifact);
            const auto fast_r1 = Clock::now();
            if (!fast_ok) {
                throw std::runtime_error("fast auth local verification failed");
            }

            if (i >= cfg.warmup) {
                veh_strong_samples.push_back(std::chrono::duration<double, std::milli>(strong_v1 - strong_v0).count());
                rsu_strong_samples.push_back(std::chrono::duration<double, std::milli>(strong_r1 - strong_r0).count());
                veh_fast_samples.push_back(std::chrono::duration<double, std::milli>(fast_v1 - fast_v0).count());
                rsu_fast_samples.push_back(std::chrono::duration<double, std::milli>(fast_r1 - fast_r0).count());
            }
        }

        std::cout << "{\n";
        std::cout << "  \"curve\": \"BLS12_381\",\n";
        std::cout << "  \"library\": \"mcl\",\n";
        std::cout << "  \"note\": \"local phases only, no TPM, no JSON, no network\",\n";
        std::cout << "  \"warmup\": " << cfg.warmup << ",\n";
        std::cout << "  \"runs\": " << cfg.runs << ",\n";
        std::cout << "  \"metrics\": {\n";
        print_metric("veh_strong_ms", summarize(veh_strong_samples));
        std::cout << ",\n";
        print_metric("rsu_strong_ms", summarize(rsu_strong_samples));
        std::cout << ",\n";
        print_metric("veh_fast_ms", summarize(veh_fast_samples));
        std::cout << ",\n";
        print_metric("rsu_fast_ms", summarize(rsu_fast_samples));
        std::cout << "\n  },\n";
        std::cout << "  \"sink\": " << g_sink << "\n";
        std::cout << "}\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "benchmark failed: " << ex.what() << "\n";
        return 1;
    }
}
