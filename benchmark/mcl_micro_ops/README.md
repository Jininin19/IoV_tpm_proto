# mcl Micro Ops Benchmark

这个目录是单独新建的基础密码学微基准，只测 3 个数据：

- 单次双线性配对运算时间
- 单次群标量乘运算时间
- 单次密码学哈希运算时间

输出经过多轮测试后的统计结果，适合你分别在树莓派和主机端运行并对比。

## 1. 树莓派安装 mcl

官方仓库说明 `mcl` 支持 `x86-64 / ARM / ARM64 Linux`，Linux 下可以直接 `make` 构建。  
来源：[herumi/mcl](https://github.com/herumi/mcl)

树莓派执行：

```bash
sudo apt update
sudo apt install -y git build-essential cmake libgmp-dev libssl-dev clang
git clone https://github.com/herumi/mcl.git
cd mcl
make -j4
```

然后构建本基准：

```bash
cd ~/iov/iov_tpm_proto/mcl_micro_ops
export MCL_ROOT=~/mcl
cmake -S . -B build -DMCL_ROOT=$MCL_ROOT
cmake --build build -j4
./build/mcl_micro_ops --warmup 100 --runs 1000
```

## 2. Windows 主机构建 mcl

`mcl` 官方 README 给了 Windows/Visual Studio 的构建方式，包含：
- `cmake .. -A x64`
- `msbuild mcl.sln /p:Configuration=Release /m`
- 或直接使用仓库里的 `mklib`

来源：[herumi/mcl](https://github.com/herumi/mcl)

建议流程：

```powershell
git clone https://github.com/herumi/mcl.git
cd mcl
mkdir build
cd build
cmake .. -A x64
msbuild mcl.sln /p:Configuration=Release /m
```

然后构建本基准：

```powershell
cd D:\code\iov_tpm_proto\mcl_micro_ops
$env:MCL_ROOT='D:\path\to\mcl'
cmake -S . -B build -DMCL_ROOT=$env:MCL_ROOT
cmake --build build --config Release
.\build\Release\mcl_micro_ops.exe --warmup 100 --runs 1000
```

如果你的 `mcl.lib` 不在 `lib\mcl.lib`，把 `MCL_ROOT` 指到实际包含 `include\mcl\bn.hpp` 和 `lib\mcl.lib` 的目录即可。

## 3. 输出说明

程序会输出 JSON：

```json
{
  "curve": "BLS12_381",
  "library": "mcl",
  "group_scalar_mul_target": "G1",
  "warmup": 100,
  "runs": 1000,
  "metrics": {
    "pairing_ms": { "...": "..." },
    "group_scalar_mul_ms": { "...": "..." },
    "hash_ms": { "...": "..." }
  }
}
```

每个指标都包含：

- `avg_ms`
- `median_ms`
- `p95_ms`
- `min_ms`
- `max_ms`
- `stddev_ms`
- `runs`

## 4. 这份基准的定位

这份程序只测最基础的密码学原语，不掺入：

- TPM 调用
- JSON 编解码
- HTTP/网络
- Python 服务框架

所以它适合拿来做：

- 树莓派 vs 主机 的基础密码学性能对比
- 后续 4.2 微观性能实验的底层支撑数据
