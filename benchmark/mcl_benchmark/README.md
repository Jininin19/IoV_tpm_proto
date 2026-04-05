# mcl Pairing Benchmark

这个目录用于在树莓派上单独测量真实 `pairing` 路线下的强认证核心密码学开销，不依赖当前 Python 服务联调。

## 1. 安装和构建 mcl

在树莓派上执行：

```bash
sudo apt update
sudo apt install -y git build-essential cmake libgmp-dev libssl-dev clang
git clone https://github.com/herumi/mcl.git
cd mcl
make -j4
```

官方仓库说明：
- `mcl` 支持 `ARM / ARM64 Linux`
- `BLS12-381` 是受支持曲线
- Linux/ARM 下可直接 `make`

来源：
- https://github.com/herumi/mcl

## 2. 构建本基准程序

假设：
- `mcl` 在 `~/mcl`
- 本项目在 `~/iov/iov_tpm_proto`

```bash
cd ~/iov/iov_tpm_proto/mcl_benchmark
export MCL_ROOT=~/mcl
cmake -S . -B build -DMCL_ROOT=$MCL_ROOT
cmake --build build -j4
```

## 3. 运行

```bash
./build/mcl_pairing_benchmark
./build/mcl_pairing_benchmark --warmup 100 --runs 1000
```

程序会输出 JSON，主要分成：
- `primitive_metrics`
  - `fr_random_ms`
  - `hash_to_fr_ms`
  - `g1_scalar_mul_ms`
  - `g2_scalar_mul_ms`
  - `pairing_ms`
  - `gt_pow_ms`
- `strong_auth_metrics`
  - 凭证随机化、撤销标签、追踪句柄、NIZK 承诺、challenge、响应、总生成时间
  - RSU 侧随机化凭证验证、challenge 重计算、证明等式校验、pairing 交叉检查、总验证时间
- `fast_auth_metrics`
  - token 密钥生成、challenge 映射、签名、pairing 验证、总时间
- `comparison`
  - `strong_auth_avg_ms`
  - `fast_auth_avg_ms`
  - `strong_vs_fast_ratio`

## 4. 这份基准的定位

这不是你现有 Python 系统的替代品，而是补充实验：

- Python/TPM 原型负责测端到端系统时延
- `mcl + C++` 负责测真实双线性对密码学内核的开销

把两者放在论文里一起写，会更容易解释：
- 为什么强认证理论上更重
- 为什么快速认证在多次接入下更有优势
