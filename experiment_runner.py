from __future__ import annotations

import argparse
import json
from datetime import datetime
from typing import Any, Callable

from fast_auth_protocol import execute_fast_auth
from register_protocol import execute_register
from strong_auth_protocol import execute_strong_auth
from trace_revoke_protocol import execute_trace_and_revoke
from vehicle_agent import VehicleAgent

REASON_TEXT = {
    "ok": "成功",
    "missing-fields": "缺少必要字段",
    "invalid-binding-signature": "TPM绑定签名无效",
    "invalid-commitment-proof": "注册承诺证明无效",
    "invalid-credential": "成员凭证无效",
    "invalid-strong-proof": "强认证零知识证明无效",
    "invalid-proof-signature": "强认证报文TPM签名无效",
    "invalid-token-signature": "快速认证票据签名无效",
    "invalid-holder-signature": "票据持有者签名无效",
    "replay-detected": "检测到重放请求",
    "unknown-nonce": "认证上下文不存在或已失效",
    "stale-nonce": "认证上下文已过期",
    "malformed-token": "票据格式错误",
    "token-expired": "票据已过期",
    "token-holder-mismatch": "票据与当前车辆不匹配",
    "token-version-stale": "票据版本已过期",
    "domain-mismatch": "认证域不匹配",
    "version-mismatch": "撤销版本不匹配",
    "token-id-mismatch": "票据编号不匹配",
    "event-id-mismatch": "事件编号不匹配",
    "revoked": "该车辆已被撤销",
    "event-not-found": "未找到对应认证事件",
    "missing-event-id": "缺少事件编号",
    "http-error": "远程服务调用失败",
}


def _now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _status_text(ok: bool) -> str:
    return "成功" if ok else "失败"


def _reason_text(reason: str | None) -> str:
    if not reason:
        return "成功"
    return REASON_TEXT.get(reason, reason)


def _print_stage_header(title: str, vehicle_id: str) -> None:
    print(f"\n========== {title} ==========")
    print(f"时间：{_now_text()}")
    print(f"车辆节点：{vehicle_id}")
    print("状态：开始执行")


def _print_stage_footer(result: dict[str, Any]) -> None:
    overall_ok = bool(result.get("ok", result.get("trace_ok", False)))
    print("状态：执行完成")
    print(f"结果：{_status_text(overall_ok)}")

    if "reason" in result:
        print(f"说明：{_reason_text(result.get('reason'))}")

    if "trace_ok" in result:
        print(f"追踪撤销：{_status_text(bool(result.get('trace_ok')))}")
        print(f"撤销后重试强认证：{_status_text(bool(result.get('retry_ok')))}")
        print(f"重试说明：{_reason_text(result.get('retry_reason'))}")

    if "elapsed_ms" in result:
        print(f"总耗时：{result['elapsed_ms']} ms")
    if "request_bytes" in result:
        print(f"请求报文大小：{result['request_bytes']} 字节")
    if "response_bytes" in result:
        print(f"响应报文大小：{result['response_bytes']} 字节")
    if result.get("member_id"):
        print(f"成员编号：{result['member_id']}")
    if result.get("tpm_mode"):
        print(f"TPM运行模式：{result['tpm_mode']}")
    if result.get("trace_reference"):
        print(f"追踪索引：{result['trace_reference']}")
    if result.get("event_id"):
        print(f"认证事件编号：{result['event_id']}")
    if result.get("version") is not None:
        print(f"当前撤销版本：{result['version']}")
    if result.get("revocation_tag"):
        print(f"撤销标签：{result['revocation_tag']}")
    if result.get("trace_member_id"):
        print(f"追踪得到的成员编号：{result['trace_member_id']}")

    print("详细结果：")
    print(json.dumps(result, ensure_ascii=False, indent=2))


def _run_and_report(title: str, vehicle_id: str, runner: Callable[[], dict[str, Any]]) -> dict[str, Any]:
    _print_stage_header(title, vehicle_id)
    result = runner()
    _print_stage_footer(result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="IoV TPM-DAA 原型实验执行器")
    parser.add_argument("command", choices=["register", "strong-auth", "fast-auth", "trace-revoke", "all"])
    parser.add_argument("--vehicle-id", default="veh-001")
    parser.add_argument("--event-id", default="")
    args = parser.parse_args()

    agent = VehicleAgent(args.vehicle_id)

    if args.command == "register":
        _run_and_report("阶段一：车辆注册", args.vehicle_id, lambda: execute_register(agent))
    elif args.command == "strong-auth":
        _run_and_report("阶段二：强认证", args.vehicle_id, lambda: execute_strong_auth(agent))
    elif args.command == "fast-auth":
        _run_and_report("阶段三：快速认证", args.vehicle_id, lambda: execute_fast_auth(agent))
    elif args.command == "trace-revoke":
        if not args.event_id:
            raise SystemExit("执行追踪撤销时必须提供 --event-id")
        _run_and_report("阶段四：追踪与撤销", args.vehicle_id, lambda: execute_trace_and_revoke(agent, args.event_id))
    else:
        reg = _run_and_report("阶段一：车辆注册", args.vehicle_id, lambda: execute_register(agent))
        strong = _run_and_report("阶段二：强认证", args.vehicle_id, lambda: execute_strong_auth(agent))
        fast = _run_and_report("阶段三：快速认证", args.vehicle_id, lambda: execute_fast_auth(agent))
        print("\n========== 汇总结果 ==========")
        print(json.dumps({"register": reg, "strong_auth": strong, "fast_auth": fast}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
