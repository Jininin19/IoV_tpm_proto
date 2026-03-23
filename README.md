# IoV TPM-DAA 原型说明

这个仓库包含 4 个角色：

- `vehicle_agent` / `experiment_runner.py`：车辆节点，建议运行在树莓派
- `issuer_server.py`：成员注册与凭证签发方
- `rsu_server.py`：路侧单元，负责强认证与快速认证
- `ta_server.py`：可信追踪机构，负责追踪与撤销

当前代码默认按 `TPM 模拟器 + tpm2-tools` 路线运行，不再默认自动退回纯软件模式。
为减轻 `swtpm` 的瞬时对象压力，车辆侧 TPM 设备密钥已改为 `ECC P-256 / ECDSA-SHA256`。

## 1. Python 依赖

主机和树莓派都执行：

```bash
pip install -r requirements.txt
```

## 2. 树莓派安装 TPM 模拟器

如果树莓派没有真实 TPM，请安装 `swtpm` 和 `tpm2-tools`：

```bash
sudo apt update
sudo apt install -y swtpm tpm2-tools libtpms0
```

如果系统仓库里有 `libtss2-tcti-swtpm0`，建议也一起安装：

```bash
sudo apt install -y libtss2-tcti-swtpm0
```

## 3. 启动 swtpm 模拟器

在树莓派上单独开一个终端，执行：

```bash
mkdir -p ~/swtpm-state
swtpm socket \
  --tpm2 \
  --tpmstate dir=$HOME/swtpm-state \
  --ctrl type=tcp,port=2322 \
  --server type=tcp,port=2321 \
  --flags startup-clear
```

说明：

- 这个命令是前台常驻进程，启动后不会自动退出，这是正常的
- 如果希望它在后台运行，可以在命令末尾加 `&`

## 4. 配置树莓派环境变量

在树莓派另一个终端中执行：

```bash
export TPM_MODE=tpm2
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"
export ISSUER_URL='http://<HOST-IP>:5001'
export RSU_URL='http://<HOST-IP>:5002'
export TA_URL='http://<HOST-IP>:5003'
```

其中 `<HOST-IP>` 替换成主机在局域网中的真实地址，例如：

```bash
export ISSUER_URL='http://192.168.31.213:5001'
export RSU_URL='http://192.168.31.213:5002'
export TA_URL='http://192.168.31.213:5003'
```

## 5. 验证 TPM 模拟器连通

在树莓派上执行：

```bash
tpm2_getcap properties-fixed
```

如果命令能正常返回 TPM 固定属性，说明 `swtpm + tpm2-tools` 配置成功。

如果失败，请重点检查：

- `swtpm` 是否还在运行
- `TPM2TOOLS_TCTI` 是否已正确导出
- 2321 端口是否被占用或未监听

## 6. 启动主机侧服务

在主机上分别启动：

```bash
python issuer_server.py
python rsu_server.py
python ta_server.py
```

默认监听端口：

- `Issuer`：`5001`
- `RSU`：`5002`
- `TA`：`5003`

## 7. 车辆侧实验命令

树莓派上执行：

```bash
python experiment_runner.py register --vehicle-id veh-001
python experiment_runner.py strong-auth --vehicle-id veh-001
python experiment_runner.py fast-auth --vehicle-id veh-001
```

如果需要对强认证做分步性能分析，可在树莓派上执行：

```bash
python strong_auth_breakdown.py --vehicle-id veh-001
python strong_auth_breakdown.py --vehicle-id veh-001 --runs 5
```

## 10. 4.2 微观性能实验脚本

TPM 纯调用微基准：
```bash
python tpm_micro_benchmark.py --vehicle-id veh-001 --warmup 20 --runs 100
```

协议微观性能完整汇总：
```bash
python protocol_micro_benchmark.py \
  --vehicle-id veh-001 \
  --tpm-warmup 20 \
  --tpm-runs 100 \
  --mcl-executable mcl_benchmark/build/mcl_pairing_benchmark \
  --mcl-warmup 100 \
  --mcl-runs 1000
```

真实双线性对微基准：
```bash
./mcl_benchmark/build/mcl_pairing_benchmark --warmup 100 --runs 1000
```

该工具会拆分输出：

- TPM 签名时间
- NIZK 生成时间
- RSU 侧验证时间
- 估算网络传输时间
- 上下文请求 RTT
- 各阶段报文大小

如果要执行追踪与撤销，需要先记下强认证阶段返回的 `event_id`：

```bash
python experiment_runner.py trace-revoke --vehicle-id veh-001 --event-id <event_id>
```

## 8. 关于纯软件模式

如果只是临时调试，也保留了纯软件模式：

```bash
export TPM_MODE=software
```

但如果你的实验目标是“基于 TPM 模拟器”的论文演示，建议始终使用：

```bash
export TPM_MODE=tpm2
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"
```

## 9. 常见错误

### `No standard TCTI could be loaded`

说明 `tpm2-tools` 没找到可用 TPM 后端。通常是：

- 没有真实 TPM
- `swtpm` 没启动
- `TPM2TOOLS_TCTI` 没设置

### `/dev/tpm0` 或 `/dev/tpmrm0` 不存在

这只说明没有真实 TPM，不影响使用 `swtpm`。只要你已经设置：

```bash
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=2321"
```

并且 `swtpm` 正在运行，就可以继续实验。

### `Connection refused 127.0.0.1:2321`

说明 `swtpm` 没有启动，或者已经退出。
