# mcl Local Auth Benchmark

这个目录专门用于测量：

- 车辆端强认证本地生成时间
- RSU 端强认证本地验证时间
- 车辆端快速认证本地生成时间
- RSU 端快速认证本地验证时间

约束口径：

- 使用真实 `mcl` 双线性对库
- 不使用 TPM
- 不包含 JSON 转换
- 不包含 HTTP/网络
- 只保留本地纯功能实现

## 构建

树莓派：

```bash
cd ~/iov/iov_tpm_proto/mcl_local_auth
export MCL_ROOT=~/mcl
cmake -S . -B build -DMCL_ROOT=$MCL_ROOT
cmake --build build -j4
./build/mcl_local_auth --warmup 100 --runs 1000
```

Windows：

```powershell
cd D:\code\iov_tpm_proto\mcl_local_auth
cmake -S . -B build -DMCL_ROOT="D:\code\mcl"
cmake --build build --config Release
.\build\Release\mcl_local_auth.exe --warmup 100 --runs 1000
```

## 代码结构说明

`benchmark.cpp` 里已经直接标注了四个阶段：

1. `strong_vehicle_phase`
   - 车辆端强认证生成
   - 凭证随机化、撤销标签、追踪句柄、Fiat-Shamir 证明

2. `strong_rsu_phase`
   - RSU 端强认证验证
   - pairing 检查、challenge 重计算、证明等式验证

3. `fast_vehicle_phase`
   - 车辆端快速认证生成
   - 短期 token 私钥、challenge 映射、签名

4. `fast_rsu_phase`
   - RSU 端快速认证验证
   - pairing 验证
