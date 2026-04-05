# 第五章功能测试逻辑说明

本文档配合 `thesis_showcase/index.html` 使用，重点服务于论文第五章的功能测试部分。每个模块都给出代码主调用链、逻辑流程图和关键函数职责。

## 1. 注册模块

### 代码主调用链

`experiment_runner.py -> execute_register() -> VehicleAgent.ensure_identity() -> _ensure_member_secrets() -> build_member_commitment() -> prove_member_commitment() -> build_revocation_trapdoor() -> TPMManager.sign() -> issuer_server.register() -> issue_member_credential() -> VehicleAgent.save_state()`

### 逻辑说明

注册模块的目标是让车载终端获得匿名成员凭证。系统先通过 TPM 生成或恢复设备身份公钥，再基于成员秘密 `f_secret`、撤销秘密 `k_secret` 与盲化随机数 `blind_r` 构造成员承诺值 `commitment`。随后车端生成 commitment 的零知识证明，并把 `k_secret` 加密成 `revocation_trapdoor`，一并提交给 Issuer。Issuer 在验签、验 trace reference、验承诺证明全部通过后签发 `credential`，最后车端把凭证和成员标识写回本地状态。

```mermaid
flowchart LR
    A["ensure_identity()<br/>建立 TPM 身份"] --> B["_ensure_member_secrets()<br/>生成 f、k、r"]
    B --> C["build_member_commitment()<br/>构造成员承诺"]
    C --> D["prove_member_commitment()<br/>生成注册证明"]
    D --> E["build_revocation_trapdoor()<br/>生成撤销陷门"]
    E --> F["TPMManager.sign()<br/>对注册报文签名"]
    F --> G["issuer_server.register()<br/>Issuer 验证注册请求"]
    G --> H["issue_member_credential()<br/>签发成员凭证"]
    H --> I["save_state()<br/>保存 credential / member_id"]
```

| 函数 | 所在文件 | 作用 |
| --- | --- | --- |
| `VehicleAgent.ensure_identity` | `vehicle_agent.py` | 建立或恢复车端 TPM 身份，并把 `tpm_pub_pem`、`tpm_mode` 写入状态。 |
| `_ensure_member_secrets` | `register_protocol.py` | 生成并缓存成员秘密，包括 `f_secret`、`k_secret`、`blind_r`。 |
| `build_member_commitment` | `crypto_utils.py` | 把成员秘密与设备绑定值合成为 commitment。 |
| `prove_member_commitment` | `crypto_utils.py` | 针对 commitment 生成零知识证明。 |
| `build_revocation_trapdoor` | `crypto_utils.py` | 加密 `k_secret`，为后续追溯撤销留下入口。 |
| `issuer_server.register` | `issuer_server.py` | 处理注册请求，完成字段检查、签名验证和凭证签发。 |

## 2. 强认证模块

### 代码主调用链

`experiment_runner.py -> execute_strong_auth() -> VehicleAgent.rsu_get('/context') -> build_trace_handle() -> build_revocation_tag() -> build_strong_auth_proof() -> TPMManager.sign() -> rsu_server.strong_auth() -> verify_member_credential() -> verify_strong_auth_proof() -> verify_rsa_signature() -> issue_token() -> VehicleAgent.save_state()`

### 逻辑说明

强认证用于车辆首次接入 RSU 时的完整匿名认证。车端先从 RSU 获取 `domain`、`version` 和 `nonce`，再构造 `trace_handle`、`revocation_tag` 和完整强认证证明。随后车端利用 TPM 对认证载荷签名。RSU 接收到请求后，依次完成版本检查、撤销检查、凭证检查、强认证证明检查和 TPM 签名检查，最后签发短期 `token` 和 `event_id`。

```mermaid
flowchart LR
    A["rsu_get('/context')<br/>获取 domain / version / nonce"] --> B["build_trace_handle()<br/>构造可追溯句柄"]
    B --> C["build_revocation_tag()<br/>生成版本化撤销标签"]
    C --> D["build_strong_auth_proof()<br/>输出强认证零知识证明"]
    D --> E["TPMManager.sign()<br/>对认证请求做持有者签名"]
    E --> F["rsu_server.strong_auth()<br/>RSU 处理强认证请求"]
    F --> G["verify_member_credential()<br/>验证成员凭证"]
    G --> H["verify_strong_auth_proof()<br/>验证匿名证明"]
    H --> I["verify_rsa_signature()<br/>验证 TPM 持有者签名"]
    I --> J["issue_token()<br/>签发快速认证 token"]
```

| 函数 | 所在文件 | 作用 |
| --- | --- | --- |
| `execute_strong_auth` | `strong_auth_protocol.py` | 强认证主流程入口，负责串联上下文请求、证明构造与状态保存。 |
| `build_trace_handle` | `crypto_utils.py` | 把 `f_secret` 加密成 TA 可打开的追溯句柄。 |
| `build_revocation_tag` | `crypto_utils.py` | 把 `k_secret` 与 `domain/version` 绑定，形成撤销标签。 |
| `build_strong_auth_proof` | `crypto_utils.py` | 生成强认证 NIZK，统一证明 credential、trace_handle、revocation_tag 的正确性。 |
| `rsu_server.strong_auth` | `rsu_server.py` | 强认证接口主入口，负责校验与 token 签发。 |
| `issue_token` | `crypto_utils.py` | 认证成功后签发短期 token，供快速认证复用。 |

## 3. 快速认证模块

### 代码主调用链

`experiment_runner.py -> execute_fast_auth() -> verify_token() -> VehicleAgent.rsu_get('/context') -> TPMManager.sign() -> rsu_server.fast_auth() -> verify_token() -> verify_rsa_signature() -> load_revocations()`

### 逻辑说明

快速认证是在完成强认证之后对高频接入场景的轻量化优化。系统不再重复发送完整成员凭证和强认证证明，而是直接使用上一轮强认证签发的 `token`。车端先在本地预校验 token，再从 RSU 获取新的 `nonce` 并构造 `challenge`。随后车端使用 TPM 对 challenge 做签名，证明自己是 token 的真正持有者。RSU 接到请求后，只需要验证 token、检查 challenge 是否与 token 一致，再验证 TPM 签名即可。如果 token 所属版本已经落后于最新撤销列表版本，则返回 `token-version-stale`。

```mermaid
flowchart LR
    A["verify_token()<br/>本地预校验 token"] --> B["rsu_get('/context')<br/>获取新的 nonce / version"]
    B --> C["构造 challenge<br/>拼接 token_id / event_id / nonce"]
    C --> D["TPMManager.sign()<br/>对 challenge 签名"]
    D --> E["rsu_server.fast_auth()<br/>RSU 处理快速认证"]
    E --> F["verify_token()<br/>校验 token MAC 与有效期"]
    F --> G["比对 domain/version/token_id/event_id<br/>检查上下文一致性"]
    G --> H["verify_rsa_signature()<br/>验证 holder_signature"]
    H --> I["load_revocations()<br/>检查 token 版本是否过期"]
```

| 函数 | 所在文件 | 作用 |
| --- | --- | --- |
| `execute_fast_auth` | `fast_auth_protocol.py` | 快速认证主入口，组织 token、challenge 和 holder_signature。 |
| `verify_token` | `crypto_utils.py` | 验证 token 的完整性、时效性和持有者绑定信息。 |
| `canonical_json` | `crypto_utils.py` | 对 challenge 和请求报文做稳定序列化，防止签名双方字节串不一致。 |
| `TPMManager.sign` | `tpm_utils.py` | 对 challenge 做 TPM 签名，产生 `holder_signature`。 |
| `rsu_server.fast_auth` | `rsu_server.py` | 快速认证接口主入口，完成 token 和 challenge 的轻量校验。 |
| `load_revocations` | `rsu_server.py` | 读取撤销列表最新版本，用于判断 token 是否过期。 |

## 4. 追溯与撤销模块

### 代码主调用链

`experiment_runner.py -> execute_trace_and_revoke() -> ta_server.trace_and_revoke() -> _load_latest_event() -> open_trace_handle() -> build_member_public_key() -> build_trace_reference() -> Issuer resolve_member -> decrypt_revocation_trapdoor() -> RSU /context -> build_revocation_tag() -> rsu_server.admin_revoke() -> execute_strong_auth()`

### 逻辑说明

追溯与撤销模块负责在匿名性与可追责性之间建立闭环。TA 首先根据 `event_id` 在 RSU 的强认证日志中定位对应匿名事件，然后打开 `trace_handle` 恢复成员秘密 `f_secret`，进一步重建 `member_public_key` 并生成 `trace_reference`。接着，TA 通过 `trace_reference` 查询 Issuer 注册表，得到真实的 `member_id` 和 `revocation_trapdoor`。TA 再利用撤销陷门恢复 `k_secret`，结合新的撤销版本号重新计算 `revocation_tag`，并通过 RSU 管理接口把新标签加入撤销列表。最后，系统再次执行认证验证，证明旧 token 因版本过时失效，而新的强认证因标签命中撤销列表而被拒绝。

```mermaid
flowchart LR
    A["_load_latest_event()<br/>按 event_id 定位强认证日志"] --> B["open_trace_handle()<br/>恢复 f_secret"]
    B --> C["build_member_public_key()<br/>重建成员公钥"]
    C --> D["build_trace_reference()<br/>生成 trace_reference"]
    D --> E["Issuer /member/resolve<br/>解析 member_id 与 trapdoor"]
    E --> F["decrypt_revocation_trapdoor()<br/>恢复 k_secret"]
    F --> G["RSU /context<br/>读取当前版本"]
    G --> H["build_revocation_tag()<br/>计算新版本撤销标签"]
    H --> I["rsu_server.admin_revoke()<br/>更新 revocation_list"]
    I --> J["execute_strong_auth()<br/>撤销后复验返回 revoked"]
```

| 函数 | 所在文件 | 作用 |
| --- | --- | --- |
| `execute_trace_and_revoke` | `trace_revoke_protocol.py` | 追溯与撤销测试入口，先调 TA，再触发认证复验。 |
| `_load_latest_event` | `ta_server.py` | 从 RSU 日志文件中定位目标 `event_id` 对应的匿名认证事件。 |
| `open_trace_handle` | `crypto_utils.py` | 由 TA 打开 `trace_handle`，恢复可用于重建成员索引的 `f_secret`。 |
| `build_trace_reference` | `crypto_utils.py` | 根据成员公钥生成追溯索引，映射到 Issuer 注册表。 |
| `decrypt_revocation_trapdoor` | `crypto_utils.py` | 从 `revocation_trapdoor` 中恢复撤销秘密 `k_secret`。 |
| `build_revocation_tag` | `crypto_utils.py` | 结合新版本号重新计算撤销标签。 |
| `rsu_server.admin_revoke` | `rsu_server.py` | 写入新的撤销版本和撤销标签，完成撤销列表更新。 |

## 5. 章节写作建议

1. 每个模块先放业务输入界面图，再放逻辑流程图。
2. 强认证和追溯撤销模块额外补状态结果页或日志页。
3. 正文中尽量使用“函数职责 + 数据流向 + 验证结果”的句式，让文字和图一一对应。
