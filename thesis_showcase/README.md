# Thesis Showcase

这套页面现在不再是“论文说明页”，而是一个可与后端代码联动的展示控制台。

## 运行方式

先启动你的后端服务：

- `python issuer_server.py`
- `python rsu_server.py`
- `python ta_server.py`

再启动展示前端服务：

- `python showcase_server.py`

然后在浏览器打开：

- `http://127.0.0.1:5080`

## 页面结构

- 左侧保留模块导航
- 右侧按模块切换真实业务输入界面
- 每个模块都包含状态结果摘要
- 下方统一展示执行结果、状态快照和日志

## 说明

- 前端不会直接拼装 TPM 证明、承诺值、签名等底层字段
- 页面通过 `showcase_server.py` 调用现有协议函数
- 对前端来说就是输入 `vehicle_id`、`event_id` 这类业务参数，再展示真实输出结果
