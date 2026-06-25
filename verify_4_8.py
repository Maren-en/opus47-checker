#!/usr/bin/env python3
"""
Claude Opus 4.8 真伪检测工具 v7.1
用法:
  交互式: python3 verify_4_8.py
  命令行: python3 verify_4_8.py --url https://api.example.com --key sk-xxx --model claude-opus-4-8
  快速:   python3 verify_4_8.py --url ... --key ... --quick
  JSON:   python3 verify_4_8.py --url ... --key ... --json

零依赖，纯 Python 标准库

设计思路：六层加权检测（在 4.7 v6.0 基础上为 Opus 4.8 调整）
  第0层：协议指纹（权重35%）—— 响应是否符合 Anthropic 原生格式（4.7/4.8 通用）
  第1层：4.8 硬指纹（权重20%，核心）—— 2026 新增响应字段命中率（context_management
         等 5 项；继承自 4.7，4.8 应仍透传）+ 4.8 行为探针
  第2层：工作流指纹（权重25%）—— streaming SSE 序列 + tool_use 结构 + prompt
         cache 命中 + 响应稳定性，全部都是中转最容易掉链子的地方
  第3层：元数据（权重10%）—— model 字段、中转框架、上游头
  第4层：速度指纹（权重5%）—— 5次测速，修剪均值
  第5层：能力测试（权重5%）—— 6题随机化，仅参考

一票否决规则：
  1. model 字段出现其他厂商名 → 直接🔴
  2. 协议指纹 <50% 通过 → 直接🔴
  3. 发现 choices/finish_reason 等 OpenAI 字段 → 直接🔴

一票通过规则：
  - 4.8 硬指纹 5/5 齐全 + 协议层 ≥6/8 + 工作流层 ≥18/25 → 强制🟢高置信
    （这三层全过 = 极难伪造组合）

═══ 为什么不能只测 4.7、4.8 必须单独跑 ═══
  Opus 4.8（2026-05-28 发布，model id claude-opus-4-8）有几个会影响判定的变化：
  1. 【关键】不支持手动 extended thinking budget：请求带
     thinking:{type:"enabled", budget_tokens:N} 会返回 HTTP 400。
     → 4.7 脚本第1层若带 budget 触发字段，在真 4.8 上会 400 拿 0/5，
       把真 4.8 误杀成🟠/🔴。本脚本第1层不带 budget。
  2. cache 最低门槛从 4096 降到 1024 token —— padding 逻辑无需改但行为不同。
  3. model 字段校验改认 4-8 / 4.8。
  4. effort 取代 budget：output_config.effort ∈ {low,medium,high,xhigh,max}，
     默认 high；adaptive thinking。

═══ 4.8 行为指纹（v7.1，比字段指纹更难伪造）═══
  公开文档尚未列出 4.8 响应体新字段，因此 4.8 强证据靠"行为差异"：
  - 探针 A：发 thinking.budget_tokens 请求 → 真 4.8 必须返回 400（拒绝手动预算）；
    返回 200 反而说明上游不是 4.8（很可能是 4.7 或更老）。
  - 探针 B：发 output_config.effort=xhigh → 真 4.8 应接受（200）。
  ⚠ 上述行为阈值基于 2026-05 公开文档推断，HARDPRINT 5 项沿用 4.7，
    待 mitmproxy 抓到真 4.8 流量后校准（见 verify_relay_workflow 流程）。

与 4.7 v6.0 差异：
  - model 默认/校验改为 claude-opus-4-8
  - 第1层去掉会触发 400 的 thinking budget；新增 4.8 行为探针（400/effort）
  - 速度阈值微调（4.8 fast mode 存在，但本脚本默认非 fast）
"""

import json
import time
import sys
import re
import os
import random
import urllib.request
import urllib.error
import ssl
import socket
import getpass
import argparse
from collections import namedtuple

# ════════════════════════════════════════════════════
#  常量
# ════════════════════════════════════════════════════

# 速度阈值（ms），估算于 2026-05，基于 Opus 4.7 直连观测，4.8 暂沿用
# 注意：4.8 有 fast mode（speed:"fast"，约 2.5x 吞吐），本脚本默认不开 fast，
# 故仍按标准 Opus 区间判断；若中转默认走 fast，延迟会偏低属正常。
SPEED_THRESHOLDS = {
    "too_fast": 1200,       # 低于此值不太可能是 Opus（除非 fast mode）
    "sonnet_range": 2800,   # Sonnet 典型上限
    "opus_low": 5000,       # Opus 典型下限
    "opus_high": 22000,     # Opus 典型上限
    "slow_but_ok": 38000,   # 可能有网络延迟
}

# Opus 4.8 / 2026 硬指纹字段
# 沿用 4.7 的 5 项（4.8 是 4.7 的同代升级，这些 server-side 字段应仍存在）。
# 这些字段不在公开 SDK 文档里，造假者通常不知道；缓存字段的数值需要内部计算
# 逻辑才能合理产生，纯 proxy 伪造代价极高。
# ⚠ 待真 4.8 流量校准：若抓到真 4.8 有新增独有字段，追加到本表。
HARDPRINT_FIELDS = [
    ("context_management.applied_edits",
     "Context Management 行为字段（4.7 起）"),
    ("usage.cache_creation.ephemeral_5m_input_tokens",
     "2026 新增 5m 缓存嵌套字段"),
    ("usage.cache_creation.ephemeral_1h_input_tokens",
     "2026 新增 1h 缓存嵌套字段"),
    ("usage.service_tier",
     "2025 末推出的服务等级字段"),
    ("usage.inference_geo",
     "2026 推出的推理区域字段"),
]

# API 调用结果
CallResult = namedtuple("CallResult", [
    "text", "model_field", "headers", "ms", "status", "body"
])


# ════════════════════════════════════════════════════
#  CLI 参数解析
# ════════════════════════════════════════════════════


def parse_args():
    p = argparse.ArgumentParser(
        description="Claude Opus 4.8 真伪检测工具 v7.1",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--url", help="中转 API 地址，例: https://api.example.com")
    p.add_argument("--key", help="API Key（也可用 VERIFY_API_KEY 环境变量）")
    p.add_argument("--model", default="claude-opus-4-8", help="模型名称（默认 claude-opus-4-8）")
    p.add_argument("--format", choices=["auto", "anthropic", "openai"], default="auto",
                   help="接口格式（默认 auto）")
    p.add_argument("--quick", action="store_true",
                   help="快速模式：跳过能力测试和速度测试，约 30 秒出结果")
    p.add_argument("--json", dest="json_output", action="store_true",
                   help="JSON 输出模式，方便脚本化调用")
    p.add_argument("--no-capability", action="store_true", help="跳过能力测试")
    p.add_argument("--offline",
                   help="离线分析模式：传入 mitmproxy 抓到的响应 JSON 文件路径，"
                        "直接对其做协议+硬指纹检测，不发任何网络请求")
    return p.parse_args()


# ════════════════════════════════════════════════════
#  交互式收集用户信息
# ════════════════════════════════════════════════════


def prompt_yes_no(msg, default=True):
    s = "Y/n" if default else "y/N"
    ans = input(f"{msg} [{s}] ").strip().lower()
    if not ans:
        return default
    return ans.startswith("y")


def ask_user_info():
    print()
    print("╔═══════════════════════════════════════════════════╗")
    print("║      Claude Opus 4.8 真伪检测工具 v7.1           ║")
    print("╠═══════════════════════════════════════════════════╣")
    print("║  六层加权检测，约 4-6 分钟出结果                  ║")
    print("╚═══════════════════════════════════════════════════╝")
    print()

    print("【1/5】你的中转 API 地址？")
    print("  例: https://api.example.com 或 http://example.com:9000")
    base_url = input("  > ").strip().rstrip("/")
    if not base_url:
        print("[ERROR] 地址不能为空")
        sys.exit(1)

    print()
    print("【2/5】你的 API Key？")
    env_key = os.getenv("VERIFY_API_KEY")
    if env_key:
        print("  已从环境变量 VERIFY_API_KEY 读取")
        api_key = env_key.strip()
    else:
        print("  提示：可先设置 VERIFY_API_KEY 环境变量以避免进入历史记录")
        api_key = getpass.getpass("  > ").strip()
    if not api_key:
        print("[ERROR] Key 不能为空")
        sys.exit(1)

    print()
    print("【3/5】模型名称？（直接回车 = claude-opus-4-8）")
    model = input("  > ").strip() or "claude-opus-4-8"

    print()
    print("【4/5】接口格式？（直接回车 = 自动检测）")
    print("  1 = 自动检测   2 = Anthropic原生   3 = OpenAI兼容")
    c = input("  > ").strip()
    fmt = {"2": "anthropic", "3": "openai"}.get(c, "auto")

    print()
    print("【5/5】是否执行能力测试？（可选，耗时/费用更高）")
    do_capability = prompt_yes_no("  执行能力测试？", default=True)

    print()
    print("[NOTICE] 测完后请重置 API Key（若在终端输入会进入历史记录）")
    print()
    return base_url, api_key, model, fmt, do_capability


# ════════════════════════════════════════════════════
#  网络请求工具
# ════════════════════════════════════════════════════


def _make_ssl_context():
    if os.getenv("VERIFY_SKIP_SSL", "").strip() in ("1", "true", "yes"):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context()


def http_post(url, headers, data, timeout=120):
    ctx = _make_ssl_context()
    if "User-Agent" not in headers and "user-agent" not in headers:
        headers["User-Agent"] = (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
        )
    req = urllib.request.Request(
        url, data=json.dumps(data).encode(), headers=headers, method="POST"
    )
    start = time.time()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            ms = int((time.time() - start) * 1000)
            return r.status, dict(r.headers), json.loads(r.read()), ms
    except ssl.SSLCertVerificationError as e:
        ms = int((time.time() - start) * 1000)
        return 0, {}, {
            "_error": f"SSL 证书验证失败: {e}。"
                      "如果中转站使用自签证书，请设置环境变量 VERIFY_SKIP_SSL=1 跳过验证"
        }, ms
    except urllib.error.HTTPError as e:
        ms = int((time.time() - start) * 1000)
        raw = e.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except Exception:
            body = {"_raw": raw[:500]}
        return e.code, dict(getattr(e, "headers", {})), body, ms
    except urllib.error.URLError as e:
        ms = int((time.time() - start) * 1000)
        reason = str(e.reason) if hasattr(e, "reason") else str(e)
        if "Name or service not known" in reason or "nodename nor servname" in reason:
            msg = f"DNS 解析失败: {reason}。请检查地址是否正确"
        elif "Connection refused" in reason:
            msg = f"连接被拒绝: {reason}。请检查地址和端口"
        else:
            msg = f"网络错误: {reason}"
        return 0, {}, {"_error": msg}, ms
    except socket.timeout:
        ms = int((time.time() - start) * 1000)
        return 0, {}, {"_error": f"请求超时（{timeout}s）。服务器无响应或网络不通"}, ms
    except Exception as e:
        ms = int((time.time() - start) * 1000)
        return 0, {}, {"_error": str(e)}, ms


def get_nested(d, path):
    """按 'a.b.c' 路径取嵌套值，缺失返回 None。"""
    if not isinstance(d, dict):
        return None
    cur = d
    for part in path.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def http_post_stream(url, headers, data, timeout=120):
    """SSE streaming 请求，返回 (status, [(event_name, parsed_data)])。"""
    ctx = _make_ssl_context()
    if "User-Agent" not in headers and "user-agent" not in headers:
        headers["User-Agent"] = (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
        )
    req = urllib.request.Request(
        url, data=json.dumps(data).encode(), headers=headers, method="POST"
    )
    events = []
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            status = r.status
            current_event = None
            for raw in r:
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                if line.startswith("event:"):
                    current_event = line[6:].strip()
                elif line.startswith("data:"):
                    payload = line[5:].strip()
                    try:
                        parsed = json.loads(payload)
                    except Exception:
                        parsed = {"_raw": payload[:200]}
                    events.append((current_event, parsed))
                    current_event = None
                elif line == "":
                    current_event = None
            return status, events
    except Exception as e:
        return 0, [("_error", {"msg": str(e)[:200]})]


def _build_request(base_url, api_key, model, fmt, prompt, max_tokens):
    if fmt == "anthropic":
        url = f"{base_url}/v1/messages"
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
    else:
        url = f"{base_url}/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "content-type": "application/json",
        }
    data = {
        "model": model,
        "max_tokens": max_tokens,
        "messages": [{"role": "user", "content": prompt}],
    }
    return url, headers, data


def _extract_text(body, fmt):
    if fmt == "anthropic":
        return "".join(
            b.get("text", "") for b in body.get("content", [])
            if b.get("type") == "text"
        )
    choices = body.get("choices", [])
    return choices[0].get("message", {}).get("content", "") if choices else ""


def call_api(base_url, api_key, model, fmt, prompt, max_tokens=256, timeout=120):
    url, headers, data = _build_request(base_url, api_key, model, fmt, prompt, max_tokens)
    status, rh, body, ms = http_post(url, headers, data, timeout)

    if status != 200:
        return CallResult(text=None, model_field=None, headers=rh, ms=ms,
                          status=status, body=body)

    text = _extract_text(body, fmt)
    model_field = body.get("model", "")
    return CallResult(text=text, model_field=model_field, headers=rh, ms=ms,
                      status=status, body=body)


def call_api_raw(base_url, api_key, model, fmt, data_override, timeout=120):
    """发送自定义 data（用于协议层的边界测试）。"""
    if fmt == "anthropic":
        url = f"{base_url}/v1/messages"
        headers = {
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
    else:
        url = f"{base_url}/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {api_key}",
            "content-type": "application/json",
        }
    return http_post(url, headers, data_override, timeout)


def detect_format(base_url, api_key, model):
    print("\n[INFO] 自动检测接口格式...")
    error_bodies = []
    for fmt, label in [("anthropic", "Anthropic /v1/messages"),
                       ("openai", "OpenAI /v1/chat/completions")]:
        r = call_api(base_url, api_key, model, fmt, "Hi", max_tokens=5, timeout=30)
        if r.status == 200 and r.text is not None:
            print(f"  -> {label} OK")
            return fmt
        error_bodies.append((fmt, r.status, r.body))

    print()
    print("  [ERROR] 两种格式都无法正常调用")
    print()

    for fmt, status, body in error_bodies:
        err_msg = ""
        if isinstance(body, dict):
            err = body.get("error", {})
            if isinstance(err, dict):
                err_msg = err.get("message", "")
            elif isinstance(err, str):
                err_msg = err
            if not err_msg:
                err_msg = body.get("_raw", body.get("_error", ""))

        if status == 403 and "1010" in str(body):
            print("  ⚠ 检测到 Cloudflare 1010 拦截（IP/地域被屏蔽）")
            print("    → 请确认你的网络能正常访问该地址")
            print()
        elif "Claude Code" in err_msg or "claude code" in err_msg.lower():
            print("  ╔═══════════════════════════════════════════════════╗")
            print("  ║  此中转仅支持 Claude Code 客户端直连              ║")
            print("  ║  本脚本无法直接测试，请改用以下方式验证：          ║")
            print("  ╠═══════════════════════════════════════════════════╣")
            print("  ║  在终端运行：                                     ║")
            print(f"  ║  ANTHROPIC_BASE_URL={base_url}")
            print(f"  ║  ANTHROPIC_API_KEY=<你的Key>")
            print("  ║  claude                                           ║")
            print("  ║                                                   ║")
            print("  ║  然后在 Claude Code 中用复杂问题人工判断模型能力   ║")
            print("  ╚═══════════════════════════════════════════════════╝")
            print()
            sys.exit(0)
        elif "SSL" in err_msg or "certificate" in err_msg.lower():
            print(f"  ⚠ SSL 证书错误: {err_msg[:80]}")
            print("    → 如果中转站使用自签证书，请设置 VERIFY_SKIP_SSL=1 后重试")
        elif status == 401:
            print("  ⚠ HTTP 401 → API Key 无效或已过期")
        elif status == 403:
            if "no access" in err_msg.lower() or "额度" in err_msg:
                print(f"  ⚠ HTTP 403 → Key 无权限或额度不足: {err_msg[:80]}")
            else:
                print(f"  ⚠ HTTP 403 → 访问被拒绝: {err_msg[:80] if err_msg else '未知原因'}")
        elif status == 429:
            print("  ⚠ HTTP 429 → 请求被限流，请稍后再试")
        elif status == 0:
            print(f"  ⚠ 网络连接失败: {err_msg[:80] if err_msg else '无法连接到服务器'}")
        else:
            print(f"  ⚠ HTTP {status}: {err_msg[:80] if err_msg else '未知错误'}")

    print()
    print("  请检查：1. 地址是否正确  2. Key 是否有效  3. 网络是否畅通")
    sys.exit(1)


# ════════════════════════════════════════════════════
#  第0层：协议指纹（核心，权重50%）
# ════════════════════════════════════════════════════


def layer0_protocol(base_url, api_key, model, fmt):
    """
    检查响应是否完全符合 Anthropic 原生 API 格式。
    这是最核心的检测——中转站要完美模拟非常困难。
    """
    print()
    print("=" * 55)
    print(" 第0层：协议指纹检测（权重35%）")
    print("=" * 55)

    findings = []
    passed = 0
    total = 8
    veto_triggered = False

    if fmt != "anthropic":
        findings.append(("WARN", "接口为 OpenAI 兼容格式，无法进行协议指纹检测"))
        findings.append(("INFO", "（若后端是 OpenAI 模型伪装，此层无法发现）"))
        return findings, 0, total, False, None

    # [A] 正常请求响应结构
    print("\n  [A] 正常请求响应结构...")
    r = call_api(base_url, api_key, model, fmt, "Say hello.", max_tokens=20, timeout=60)

    if r.status != 200:
        findings.append(("ERROR", f"协议测试请求失败 (HTTP {r.status})"))
        return findings, 0, total, False, None

    body = r.body

    # 1. id 前缀检查
    msg_id = body.get("id", "")
    if isinstance(msg_id, str) and msg_id.startswith("msg_"):
        passed += 1
        findings.append(("OK", f"id 前缀: {msg_id[:30]}... (msg_ 开头 ✓)"))
    else:
        findings.append(("FAIL", f"id: {str(msg_id)[:30]} (不是 msg_ 开头)"))

    # 2. type 字段检查
    body_type = body.get("type", "")
    if body_type == "message":
        passed += 1
        findings.append(("OK", 'type: "message" ✓'))
    else:
        findings.append(("FAIL", f'type: "{body_type}" (应为 "message")'))

    # 3. content 数组结构检查
    content = body.get("content", None)
    if (isinstance(content, list) and len(content) > 0
            and isinstance(content[0], dict)
            and content[0].get("type") == "text"):
        passed += 1
        findings.append(("OK", 'content 结构: [{type:"text", text:"..."}] ✓'))
    else:
        findings.append(("FAIL", f"content 结构异常: {str(content)[:60]}"))

    # 4. stop_reason 检查（非 finish_reason）
    stop_reason = body.get("stop_reason", None)
    finish_reason = body.get("finish_reason", None)
    has_choices = "choices" in body
    if stop_reason in ("end_turn", "max_tokens", "stop_sequence") and not has_choices:
        passed += 1
        findings.append(("OK", f'stop_reason: "{stop_reason}" ✓ (Anthropic 格式)'))
    elif finish_reason is not None or has_choices:
        findings.append(("FAIL", "发现 finish_reason/choices → OpenAI 格式伪装"))
        veto_triggered = True
    else:
        findings.append(("FAIL", f"stop_reason: {stop_reason} (非标准值)"))

    # 5. usage 字段名检查
    usage = body.get("usage", {})
    has_input_tokens = "input_tokens" in usage
    has_output_tokens = "output_tokens" in usage
    has_prompt_tokens = "prompt_tokens" in usage
    if has_input_tokens and has_output_tokens:
        passed += 1
        it = usage.get("input_tokens", "?")
        ot = usage.get("output_tokens", "?")
        findings.append(("OK", f"usage: input_tokens={it}, output_tokens={ot} ✓"))
        if "cache_creation_input_tokens" in usage or "cache_read_input_tokens" in usage:
            findings.append(("OK", "发现 cache token 字段 → Anthropic 特有 ✓"))
    elif has_prompt_tokens:
        findings.append(("FAIL", "usage 用 prompt_tokens → OpenAI 格式，非 Anthropic"))
        veto_triggered = True
    else:
        findings.append(("FAIL", f"usage 字段异常: {json.dumps(usage)[:60]}"))

    # 6. 不应有 OpenAI 特有字段
    openai_fields = [k for k in ["object", "choices", "created", "system_fingerprint"]
                     if k in body]
    if not openai_fields:
        passed += 1
        findings.append(("OK", "无 OpenAI 特有字段 (object/choices/created) ✓"))
    else:
        findings.append(("FAIL", f"发现 OpenAI 字段: {openai_fields} → 非 Anthropic 原生"))
        veto_triggered = True

    # 7. max_tokens 截断行为测试
    print("  [B] max_tokens 截断行为...")
    r2 = call_api(base_url, api_key, model, fmt,
                  "Write a very long story about a dragon, at least 1000 words.",
                  max_tokens=5, timeout=60)
    if r2.status == 200:
        sr2 = r2.body.get("stop_reason", "")
        if sr2 == "max_tokens":
            passed += 1
            findings.append(("OK", 'max_tokens 截断 → stop_reason="max_tokens" ✓'))
        else:
            findings.append(("FAIL", f'max_tokens 截断 → stop_reason="{sr2}" (应为 "max_tokens")'))
    else:
        findings.append(("FAIL", f"截断测试请求失败 (HTTP {r2.status})"))

    # 8. 错误响应格式测试
    print("  [C] 错误响应格式...")
    s3, _, b3, _ = call_api_raw(
        base_url, api_key, model, fmt,
        {"model": model, "max_tokens": 10, "messages": []},
        timeout=30,
    )
    if s3 != 200 and isinstance(b3, dict):
        err_type = b3.get("type", "")
        err_obj = b3.get("error", {})
        has_anthropic_err = (err_type == "error"
                            and isinstance(err_obj, dict)
                            and "type" in err_obj
                            and "message" in err_obj)
        if has_anthropic_err:
            passed += 1
            et = err_obj.get("type", "")
            findings.append(("OK", f'错误格式: {{type:"error",error:{{type:"{et}"}}}} ✓'))
        else:
            findings.append(("FAIL", f"错误格式非标准: {json.dumps(b3)[:60]}"))
    elif s3 == 200:
        findings.append(("FAIL", "空 messages 请求返回 200（Anthropic 应报错）"))
    else:
        findings.append(("FAIL", f"错误测试返回非 JSON (HTTP {s3})"))

    findings.insert(0, ("INFO", f"协议指纹通过率: {passed}/{total}"))
    if passed < total // 2:
        veto_triggered = True

    return findings, passed, total, veto_triggered, body


# ════════════════════════════════════════════════════
#  第1层：4.8 硬指纹检测（权重20%，核心）
# ════════════════════════════════════════════════════


def layer_hardprint(base_url, api_key, model, fmt):
    """
    检查 Opus 4.8 / 2026 独有响应字段 + 4.8 行为指纹。
    字段沿用 4.7 5 项（4.8 应仍透传），逆向中转极难伪造。
    5/5 齐全可触发"硬指纹一票通过"。

    ⚠ 关键：本函数发的请求【绝不带 thinking.budget_tokens】——4.8 对手动
      thinking budget 返回 400，带上会让真 4.8 这层直接失败。手动 budget 的
      "应返回 400"检测放在独立的行为探针 layer_behavior_4_8 里（返回 400 才加分）。
    """
    print()
    print("=" * 55)
    print(" 第1层：4.8 硬指纹检测（权重20%，核心）")
    print("=" * 55)

    findings = []

    if fmt != "anthropic":
        findings.append(("WARN", "非 Anthropic 格式，跳过硬指纹检测"))
        return findings, 0, 0, False

    # 发请求时同时带 cache_control + context-management beta，
    # 尽可能触发完整的嵌套 usage / context_management 字段
    print("\n  发送带 cache_control + extended beta 的请求...")
    url = f"{base_url}/v1/messages"
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "anthropic-beta": ("context-management-2025-10-21,"
                           "extended-cache-ttl-2025-04-11"),
        "content-type": "application/json",
    }
    # 长 system，让 cache_creation 实际生效
    long_system = ("You are a careful expert assistant. "
                   "Always answer concisely. ") * 200
    data = {
        "model": model,
        "max_tokens": 30,
        "system": [{
            "type": "text",
            "text": long_system,
            "cache_control": {"type": "ephemeral"},
        }],
        "messages": [{"role": "user", "content": "Reply with just: OK"}],
    }
    status, _, body, _ = http_post(url, headers, data, timeout=60)

    if status != 200 or not isinstance(body, dict):
        findings.append(("ERROR", f"硬指纹测试请求失败 (HTTP {status})"))
        return findings, 0, 0, False

    hit = 0
    total = len(HARDPRINT_FIELDS)
    for path, desc in HARDPRINT_FIELDS:
        val = get_nested(body, path)
        if val is not None:
            hit += 1
            vs = json.dumps(val) if not isinstance(val, str) else val
            findings.append(("OK", f"{path} = {vs[:40]} ({desc})"))
        else:
            findings.append(("FAIL", f"缺失 {path}"))

    # 顺带检查 id 是否是真 base58（msg_01 + 22+ 位 base58）
    msg_id = body.get("id", "")
    base58_re = r"^msg_01[1-9A-HJ-NP-Za-km-z]{20,}$"
    if isinstance(msg_id, str) and re.match(base58_re, msg_id):
        findings.append(("OK", f"id 是真 base58: {msg_id[:24]}... ✓"))
    elif isinstance(msg_id, str) and msg_id.startswith("msg_"):
        findings.append(("WARN", f"id 前缀对但格式可疑: {msg_id[:30]}"))
    else:
        findings.append(("WARN", f"id 格式异常: {str(msg_id)[:30]}"))

    # 每项硬指纹 4 分，满分 20
    score = hit * 4
    hard_pass = (hit >= 5)

    if hard_pass:
        findings.insert(0, ("INFO", f"硬指纹 {hit}/{total} 齐全 → 触发一票通过候选"))
    elif hit >= 3:
        findings.insert(0, ("INFO", f"硬指纹 {hit}/{total}（部分透传，可能被中转剥字段）"))
    else:
        findings.insert(0, ("INFO", f"硬指纹 {hit}/{total} → 大概率不是真 4.8"))

    return findings, score, hit, hard_pass


# ════════════════════════════════════════════════════
#  第1.5层：4.8 行为指纹（v7.1，不计入主分，作为加成/红旗）
# ════════════════════════════════════════════════════


def layer_behavior_4_8(base_url, api_key, model, fmt):
    """
    4.8 独有的【行为】指纹——比字段更难伪造，中转必须真接 4.8 上游才能复现。

    探针 A（核心）：发手动 thinking budget 请求。
      - 真 4.8 拒绝手动 budget → 返回 400（adaptive thinking + effort 取代了它）。
      - 返回 200 → 上游接受手动 budget。可能是非 4.8，也可能是真 4.8 但中转
        （OneAPI/new-api 等）静默吞掉了 thinking 字段——靠探针 C 区分。
    探针 B：发 output_config.effort=xhigh。
      - 真 4.8 应接受（200）。effort 是 4.8 的请求侧能力。
      - 报错不一定是假——有的中转/SDK 版本未透传 effort，仅作参考。
    探针 C（v7.1 新增）：发 adaptive thinking + 需要推理的题，查
      response.usage.output_tokens_details.thinking_tokens。
      - thinking_tokens > 0 → thinking 真的在工作（真 4.8 内核活着）。
      - thinking_tokens == 0（但字段存在）→ 上游是真 4.8 但 thinking 被中转
        关闭/阉割（典型：1314mc 的 -F fast 变体，thinking_tokens 恒 0）。
      - 字段完全缺失 → 上游可能根本不是 4.8（4.8 才有这个 2026 新字段）。

    返回 (findings, behavior_score 0~10, red_flag_bool, thinking_alive)
      thinking_alive: True=思考有效 / False=被阉割 / None=无法判定
      behavior_score 不并入主 100 分；red_flag + thinking_alive 共同决定 verdict。
    """
    print()
    print("=" * 55)
    print(" 第1.5层：4.8 行为指纹（不计主分，加成/红旗）")
    print("=" * 55)

    findings = []
    score = 0
    red_flag = False
    thinking_alive = None

    if fmt != "anthropic":
        findings.append(("WARN", "非 Anthropic 格式，跳过 4.8 行为探针"))
        return findings, 0, False, None

    # ── 探针 A：手动 thinking budget 应被 4.8 拒绝（400）──
    print("\n  [A] 手动 thinking budget → 期望 4.8 返回 400...")
    s_a, _, b_a, _ = call_api_raw(
        base_url, api_key, model, fmt,
        {
            "model": model,
            "max_tokens": 2048,  # 必须 > budget_tokens，否则会因别的原因 400
            "thinking": {"type": "enabled", "budget_tokens": 1024},
            "messages": [{"role": "user", "content": "Hi"}],
        },
        timeout=60,
    )
    err_msg_a = ""
    if isinstance(b_a, dict):
        e = b_a.get("error", {})
        err_msg_a = e.get("message", "") if isinstance(e, dict) else str(e)

    if s_a == 400:
        # 进一步看错误是否确实在抱怨 budget/thinking（更强证据）
        low = err_msg_a.lower()
        if "budget" in low or "thinking" in low or "adaptive" in low or "effort" in low:
            findings.append(("OK", f"手动 budget → 400 且错误指向 thinking/budget ✓"
                                   f"（真 4.8 行为）: {err_msg_a[:50]}"))
            score += 7
        else:
            findings.append(("OK", f"手动 budget → 400（符合 4.8 拒绝手动预算）"
                                   f": {err_msg_a[:50]}"))
            score += 5
    elif s_a == 200:
        findings.append(("ALERT", "手动 budget → 200！上游接受手动 thinking 预算 → "
                                  "几乎肯定不是 4.8（4.7/更老/兼容层）"))
        red_flag = True
    else:
        # 其它错误码：可能是中转在 budget 之前就因别的校验挂了，存疑不加分
        findings.append(("WARN", f"手动 budget → HTTP {s_a}（非 400/200，无法判定）"
                                 f": {err_msg_a[:50]}"))

    # ── 探针 B：effort=xhigh 应被 4.8 接受（参考项）──
    print("  [B] output_config.effort=xhigh → 期望 4.8 接受...")
    s_b, _, b_b, _ = call_api_raw(
        base_url, api_key, model, fmt,
        {
            "model": model,
            "max_tokens": 20,
            "output_config": {"effort": "xhigh"},
            "messages": [{"role": "user", "content": "Reply with just: OK"}],
        },
        timeout=60,
    )
    if s_b == 200:
        findings.append(("OK", "effort=xhigh 被接受（200）✓ 符合 4.8 能力"))
        score += 3
    else:
        em = ""
        if isinstance(b_b, dict):
            e = b_b.get("error", {})
            em = e.get("message", "") if isinstance(e, dict) else str(e)
        findings.append(("INFO", f"effort=xhigh → HTTP {s_b}（中转可能未透传 effort，"
                                 f"仅参考）: {em[:40]}"))

    # ── 探针 C：adaptive thinking 是否真生效（查 thinking_tokens）──
    print("  [C] adaptive thinking → 查 output_tokens_details.thinking_tokens...")
    s_c, _, b_c, _ = call_api_raw(
        base_url, api_key, model, fmt,
        {
            "model": model,
            "max_tokens": 1024,
            "thinking": {"type": "adaptive"},
            # 给一道必须推理的题，逼出思考；effort=high 进一步鼓励思考
            "output_config": {"effort": "high"},
            "messages": [{"role": "user", "content":
                          "A bat and ball cost $1.10 total. The bat costs $1.00 "
                          "more than the ball. How much is the ball? Think it through."}],
        },
        timeout=90,
    )
    if s_c == 200 and isinstance(b_c, dict):
        usage_c = b_c.get("usage", {})
        details = usage_c.get("output_tokens_details", {})
        tt = details.get("thinking_tokens") if isinstance(details, dict) else None
        has_thinking_block = any(
            isinstance(c, dict) and c.get("type") == "thinking"
            for c in b_c.get("content", [])
        )
        if tt is None and not has_thinking_block:
            # 4.8 才有 output_tokens_details.thinking_tokens 这个 2026 字段
            findings.append(("WARN", "无 thinking_tokens 字段也无 thinking 块 → "
                                     "上游可能不是真 4.8（缺 2026 新字段）"))
            thinking_alive = None
        elif (tt or 0) > 0 or has_thinking_block:
            findings.append(("OK", f"thinking 真生效（thinking_tokens={tt}, "
                                   f"thinking块={has_thinking_block}）✓ 真 4.8 内核活着"))
            thinking_alive = True
            score += 2
        else:
            findings.append(("ALERT", f"thinking_tokens=0 且无 thinking 块 → "
                                      f"上游是真 4.8 但 thinking 被中转关闭/阉割"
                                      f"（典型：fast/-F 变体）"))
            thinking_alive = False
    else:
        em = ""
        if isinstance(b_c, dict):
            e = b_c.get("error", {})
            em = e.get("message", "") if isinstance(e, dict) else str(e)
        findings.append(("INFO", f"adaptive thinking → HTTP {s_c}（无法判定 thinking）"
                                 f": {em[:40]}"))

    flag_note = "  ⚠ 含红旗" if red_flag else ""
    if thinking_alive is False:
        flag_note += "  ⚠ thinking 被阉割"
    findings.insert(0, ("INFO", f"4.8 行为分 {score}/10{flag_note}"))
    return findings, score, red_flag, thinking_alive


# ════════════════════════════════════════════════════
#  第2层：工作流指纹（权重25%）
# ════════════════════════════════════════════════════


def _wf_streaming(base_url, api_key, model):
    """SSE 事件序列完整性 + message_start/delta 字段。满分 8。"""
    findings = []
    score = 0

    url = f"{base_url}/v1/messages"
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
        "accept": "text/event-stream",
    }
    data = {
        "model": model,
        "max_tokens": 30,
        "stream": True,
        "messages": [{"role": "user", "content": "Say hi in 5 words."}],
    }
    status, events = http_post_stream(url, headers, data, timeout=60)

    if status != 200 or not events:
        findings.append(("FAIL", f"streaming 请求失败 (HTTP {status})"))
        return 0, findings

    event_types = [e[0] for e in events if e[0]]
    required = ["message_start", "content_block_start", "content_block_delta",
                "content_block_stop", "message_delta", "message_stop"]
    missing = [r for r in required if r not in event_types]

    if not missing:
        findings.append(("OK", f"SSE 事件序列完整（{len(event_types)} 个事件）✓"))
        score += 4
    else:
        findings.append(("FAIL", f"SSE 缺事件类型: {missing}"))

    # message_start.message.usage 含 cache_creation 嵌套
    for evt_name, evt_data in events:
        if evt_name == "message_start":
            msg = evt_data.get("message", {}) if isinstance(evt_data, dict) else {}
            usage = msg.get("usage", {})
            cc = usage.get("cache_creation")
            if isinstance(cc, dict) and (
                "ephemeral_5m_input_tokens" in cc or "ephemeral_1h_input_tokens" in cc
            ):
                findings.append(("OK", "message_start.usage 含嵌套 cache_creation ✓"))
                score += 2
            elif "cache_creation_input_tokens" in usage:
                findings.append(("WARN", "message_start 用扁平 cache 字段（旧格式）"))
                score += 1
            else:
                findings.append(("WARN", "message_start 无 cache 字段"))
            break

    # message_delta 含 usage 增量
    has_delta_usage = any(
        evt == "message_delta" and isinstance(d, dict) and "usage" in d
        for evt, d in events
    )
    if has_delta_usage:
        findings.append(("OK", "message_delta 含 usage 增量 ✓"))
        score += 2
    else:
        findings.append(("WARN", "message_delta 无 usage 增量（可能被中转剥）"))

    return min(8, score), findings


def _wf_tool_use(base_url, api_key, model):
    """tool_use 响应结构 + toolu_ id + stop_reason。满分 8。"""
    findings = []
    score = 0

    url = f"{base_url}/v1/messages"
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    data = {
        "model": model,
        "max_tokens": 200,
        "tools": [{
            "name": "get_weather",
            "description": "Get current weather for a location.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "location": {"type": "string"},
                    "unit": {"type": "string", "enum": ["celsius", "fahrenheit"]},
                },
                "required": ["location"],
            },
        }],
        "messages": [{
            "role": "user",
            "content": "What's the weather in Tokyo right now in celsius?",
        }],
    }
    status, _, body, _ = http_post(url, headers, data, timeout=60)

    if status != 200 or not isinstance(body, dict):
        findings.append(("FAIL", f"tool_use 请求失败 (HTTP {status})"))
        return 0, findings

    content = body.get("content", [])
    tool_blocks = [c for c in content
                   if isinstance(c, dict) and c.get("type") == "tool_use"]

    if not tool_blocks:
        sr = body.get("stop_reason", "")
        findings.append(("WARN",
                         f"模型未调用 tool（stop_reason={sr}），可能上游不支持"))
        return 0, findings

    tb = tool_blocks[0]

    # toolu_ id 应是 base58
    tu_id = tb.get("id", "")
    if isinstance(tu_id, str) and re.match(
        r"^toolu_01[1-9A-HJ-NP-Za-km-z]{15,}$", tu_id
    ):
        findings.append(("OK", f"tool_use.id 是真 base58: {tu_id[:24]}... ✓"))
        score += 3
    elif isinstance(tu_id, str) and tu_id.startswith("toolu_"):
        findings.append(("WARN", f"tool_use.id 前缀对但格式可疑: {tu_id[:30]}"))
        score += 1
    else:
        findings.append(("FAIL", f"tool_use.id 异常: {str(tu_id)[:30]}"))

    # input 必须是结构化 JSON
    tu_input = tb.get("input")
    if isinstance(tu_input, dict) and tu_input.get("location"):
        findings.append(("OK", f"tool_use.input 结构化 JSON ✓: {tu_input}"))
        score += 3
    else:
        findings.append(("FAIL", f"tool_use.input 异常: {str(tu_input)[:60]}"))

    # stop_reason 应为 tool_use
    sr = body.get("stop_reason", "")
    if sr == "tool_use":
        findings.append(("OK", 'stop_reason: "tool_use" ✓'))
        score += 2
    else:
        findings.append(("FAIL", f'stop_reason="{sr}"（期望 "tool_use"）'))

    return min(8, score), findings


def _wf_cache(base_url, api_key, model):
    """连发两次同 system，第二次应有 cache_read。满分 6。"""
    findings = []
    score = 0

    url = f"{base_url}/v1/messages"
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    long_system = ("You are a careful expert assistant. "
                   "Always answer concisely. ") * 200
    data = {
        "model": model,
        "max_tokens": 20,
        "system": [{
            "type": "text",
            "text": long_system,
            "cache_control": {"type": "ephemeral"},
        }],
        "messages": [{"role": "user", "content": "Reply with just: OK"}],
    }

    # 第一次：写缓存
    s1, _, b1, _ = http_post(url, headers, data, timeout=60)
    if s1 != 200 or not isinstance(b1, dict):
        findings.append(("FAIL", f"cache 第1次请求失败 (HTTP {s1})"))
        return 0, findings

    u1 = b1.get("usage", {})
    cc1_flat = u1.get("cache_creation_input_tokens", 0) or 0
    cc1_nested = 0
    cc_obj = u1.get("cache_creation")
    if isinstance(cc_obj, dict):
        cc1_nested = (cc_obj.get("ephemeral_5m_input_tokens", 0) or 0) + \
                     (cc_obj.get("ephemeral_1h_input_tokens", 0) or 0)
    cc1 = max(cc1_flat, cc1_nested)

    if cc1 > 0:
        findings.append(("OK", f"第1次 cache_creation={cc1} → cache_control 已透传 ✓"))
        score += 2
    else:
        findings.append(("FAIL",
                         "第1次 cache_creation=0 → cache_control 未透传（逆向常见）"))
        return score, findings

    time.sleep(2)  # 避免限流，同时给上游时间落盘

    # 第二次：应命中
    s2, _, b2, _ = http_post(url, headers, data, timeout=60)
    if s2 != 200 or not isinstance(b2, dict):
        findings.append(("WARN", f"cache 第2次请求失败 (HTTP {s2})"))
        return score, findings

    u2 = b2.get("usage", {})
    cr2 = u2.get("cache_read_input_tokens", 0) or 0
    if cr2 > 0:
        findings.append(("OK", f"第2次 cache_read={cr2} → cache 命中 ✓"))
        score += 4
    else:
        findings.append(("FAIL",
                         "第2次 cache_read=0 → cache 未生效（可能多上游路由）"))

    return min(6, score), findings


def _wf_stability(base_url, api_key, model):
    """temp=0 同请求三次，内容应高度一致。满分 3。"""
    from difflib import SequenceMatcher

    findings = []
    score = 0

    url = f"{base_url}/v1/messages"
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    data = {
        "model": model,
        "max_tokens": 60,
        "temperature": 0,
        "messages": [{
            "role": "user",
            "content": "List exactly the first 8 prime numbers, "
                       "comma-separated on one line, no explanation.",
        }],
    }

    responses = []
    for _ in range(3):
        s, _, b, _ = http_post(url, headers, data, timeout=60)
        if s == 200 and isinstance(b, dict):
            text = "".join(
                c.get("text", "") for c in b.get("content", [])
                if isinstance(c, dict) and c.get("type") == "text"
            ).strip()
            if text:
                responses.append(text)
        time.sleep(1)

    if len(responses) < 2:
        findings.append(("WARN", "稳定性测试有效响应不足"))
        return 0, findings

    sims = []
    for i in range(len(responses)):
        for j in range(i + 1, len(responses)):
            sims.append(SequenceMatcher(None, responses[i], responses[j]).ratio())
    avg = sum(sims) / len(sims)

    if avg >= 0.95:
        findings.append(("OK", f"temp=0 稳定性 {avg*100:.0f}% ✓"))
        score += 3
    elif avg >= 0.7:
        findings.append(("WARN", f"temp=0 稳定性 {avg*100:.0f}%（可能多上游）"))
        score += 1
    else:
        findings.append(("FAIL",
                         f"temp=0 稳定性仅 {avg*100:.0f}% → 路由到多个不同模型"))

    return score, findings


def layer_workflow(base_url, api_key, model, fmt):
    """
    工作流指纹：streaming + tool_use + cache + stability。
    都是中转最容易掉链子的地方，加起来满分 25。
    """
    print()
    print("=" * 55)
    print(" 第2层：工作流指纹检测（权重25%）")
    print("=" * 55)

    findings = []
    if fmt != "anthropic":
        findings.append(("WARN", "非 Anthropic 格式，跳过工作流指纹"))
        return findings, 0

    total_score = 0

    print("\n  [A] Streaming SSE 事件序列...")
    s_score, s_findings = _wf_streaming(base_url, api_key, model)
    findings.append(("INFO", f"-- Streaming ({s_score}/8) --"))
    findings.extend(s_findings)
    total_score += s_score

    print("  [B] tool_use 响应结构...")
    t_score, t_findings = _wf_tool_use(base_url, api_key, model)
    findings.append(("INFO", f"-- tool_use ({t_score}/8) --"))
    findings.extend(t_findings)
    total_score += t_score

    print("  [C] prompt cache 命中实测...")
    c_score, c_findings = _wf_cache(base_url, api_key, model)
    findings.append(("INFO", f"-- prompt cache ({c_score}/6) --"))
    findings.extend(c_findings)
    total_score += c_score

    print("  [D] temperature=0 响应稳定性...")
    st_score, st_findings = _wf_stability(base_url, api_key, model)
    findings.append(("INFO", f"-- stability ({st_score}/3) --"))
    findings.extend(st_findings)
    total_score += st_score

    return findings, min(25, total_score)


# ════════════════════════════════════════════════════
#  第3层：元数据检测（权重10%）
# ════════════════════════════════════════════════════


def layer1_metadata(base_url, api_key, model, fmt, protocol_body):
    print()
    print("=" * 55)
    print(" 第3层：元数据检测（权重10%）")
    print("=" * 55)

    findings = []
    score = 0  # 满分25分
    veto_triggered = False

    # A. model 字段检查
    print("\n  [A] 检查 model 字段...")
    if protocol_body and isinstance(protocol_body, dict):
        model_field = protocol_body.get("model", "")
        mf_lower = str(model_field).lower()

        other_models = ["gpt", "gemini", "qwen", "deepseek", "glm", "llama", "mistral",
                       "yi-", "moonshot", "doubao", "ernie", "spark"]
        for brand in other_models:
            if brand in mf_lower:
                findings.append(("ALERT", f"model 字段: {model_field} —— 实锤是其他厂商模型！"))
                veto_triggered = True
                break

        if not veto_triggered:
            if mf_lower == model.lower():
                findings.append(("OK", f"model 字段完全匹配: {model_field}"))
                score += 8
                if fmt == "openai":
                    findings.append(("WARN", "⚡ 注意: OpenAI 格式下完全一致可能是回显"))
            elif ("opus" in mf_lower) and ("4-8" in mf_lower or "4.8" in mf_lower):
                findings.append(("OK", f"model 字段含 opus + 4.8 版本号: {model_field}"))
                score += 7
            elif "opus" in mf_lower:
                findings.append(("WARN", f"model 字段含 opus 但版本不符: {model_field}"))
                score += 4
            elif "claude" in mf_lower:
                findings.append(("OK", f"model 字段包含 claude: {model_field}"))
                score += 3
            else:
                findings.append(("WARN", f"model 字段: {model_field}（无法确认）"))
                score += 1
    else:
        findings.append(("ERROR", "无法获取 model 字段（协议层失败）"))

    # B. 假模型名测试
    print("  [B] 假模型名测试...")
    fake = f"{model}-fake-99999"
    r = call_api(base_url, api_key, model, fmt, "Hi", max_tokens=5, timeout=30)
    # 用假模型名重新请求
    fake_r = call_api(base_url, api_key, fake, fmt, "Hi", max_tokens=5, timeout=30)
    if fake_r.status != 200:
        findings.append(("OK", f"假模型名被拦截 (HTTP {fake_r.status})"))
        score += 4
    else:
        findings.append(("WARN", "假模型名返回 200 → 中转可能不校验模型名"))
        score += 1

    # C. 中转框架指纹（复用协议层已有请求的 headers，再发一次轻量请求）
    print("  [C] 中转框架指纹...")
    r = call_api(base_url, api_key, model, fmt, "Hi", max_tokens=10, timeout=30)
    if r.status == 200:
        headers = r.headers
        hs = json.dumps(headers, ensure_ascii=False).lower()
        relay = None
        for sig, name in [("x-oneapi", "OneAPI"), ("oneapi", "OneAPI"),
                          ("new-api", "NewAPI"), ("x-relay", "未知中转")]:
            if sig in hs:
                relay = name
                break
        if relay:
            findings.append(("WARN", f"检测到 {relay} 中转框架"))
            score += 1
        else:
            findings.append(("OK", "未检测到已知中转框架指纹"))
            score += 2

        server = headers.get("Server", headers.get("server", ""))
        if server:
            findings.append(("INFO", f"Server: {server}"))
            if "anthropic" in server.lower():
                findings.append(("OK", "服务器标识包含 anthropic（上游特征）"))
                score += 2

        anth_h = [k for k in headers if "anthropic" in k.lower() or k.lower() == "x-request-id"]
        if anth_h:
            findings.append(("OK", f"上游特征头: {', '.join(anth_h[:3])}"))
            score += 3
        else:
            findings.append(("WARN", "无 Anthropic 上游特征头"))
            score += 1
    else:
        findings.append(("ERROR", "无法获取响应头"))

    return findings, min(25, score), veto_triggered


# ════════════════════════════════════════════════════
#  第4层：速度指纹（权重5%）
# ════════════════════════════════════════════════════


def layer2_speed(base_url, api_key, model, fmt):
    print()
    print("=" * 55)
    print(" 第4层：速度指纹检测（权重5%）")
    print("=" * 55)

    findings = []
    score = 0  # 满分15分
    prompt = (
        "Please write a detailed analysis of the impact of artificial intelligence "
        "on modern education in exactly 200 words. Include specific examples."
    )

    latencies = []
    print("\n  响应速度测试（5次）...")
    for i in range(5):
        print(f"    第 {i+1}/5 次...", end=" ", flush=True)
        r = call_api(base_url, api_key, model, fmt, prompt, max_tokens=400, timeout=120)
        if r.text:
            latencies.append(r.ms)
            print(f"{r.ms}ms · {len(r.text)}字符")
        else:
            print(f"失败 (HTTP {r.status})")

    if len(latencies) < 3:
        findings.append(("ERROR", "有效测试不足，无法判断"))
        return findings, 0

    latencies.sort()

    # 5次全成功：去掉最高和最低，取中间3次
    # 4次成功：去掉最高和最低，取中间2次
    # 3次成功：取全部
    if len(latencies) >= 5:
        middle = latencies[1:-1]
    elif len(latencies) == 4:
        middle = latencies[1:-1]
    else:
        middle = latencies

    avg_latency = sum(middle) // len(middle)
    spread = max(middle) - min(middle)

    findings.append(("INFO", f"有效延迟: {middle} ms"))
    findings.append(("INFO", f"平均延迟: {avg_latency} ms（波动: {spread} ms）"))

    T = SPEED_THRESHOLDS
    if avg_latency < T["too_fast"]:
        findings.append(("WARN", f"极快(<{T['too_fast']}ms) → 不符合 Opus 物理特征"))
        score += 2
    elif avg_latency < T["sonnet_range"]:
        findings.append(("WARN", f"偏快({T['too_fast']}-{T['sonnet_range']}ms) → 更像 Sonnet/Haiku"))
        score += 4
    elif avg_latency < T["opus_low"]:
        findings.append(("INFO", f"中等({T['sonnet_range']}-{T['opus_low']}ms) → Sonnet 或负载较低的 Opus"))
        score += 7
    elif avg_latency < T["opus_high"]:
        findings.append(("OK", f"符合 Opus 范围({T['opus_low']}-{T['opus_high']}ms)"))
        score += 12
    elif avg_latency < T["slow_but_ok"]:
        findings.append(("OK", f"较慢({T['opus_high']}-{T['slow_but_ok']}ms) → 符合 Opus（可能有网络延迟）"))
        score += 10
    else:
        findings.append(("WARN", f"异常慢(>{T['slow_but_ok']}ms) → 可能是网络问题或排队"))
        score += 5

    return findings, min(15, score)


# ════════════════════════════════════════════════════
#  第5层：能力测试（权重5%）
# ════════════════════════════════════════════════════


def make_chain_test():
    x = random.randint(3, 9)
    m1 = random.randint(2, 5)
    a1 = random.randint(1, 7)
    y = x * m1 + a1
    a2 = random.randint(1, 9)
    z = y - a2
    w = z * z
    v = w + z - x
    prompt = (
        "请直接计算并只回复最终数字，不要写过程。\n"
        f"X={x}, Y=X×{m1}+{a1}, Z=Y-{a2}, W=Z×Z, V=W+Z-X. V等于几？"
    )
    return prompt, str(v)


def make_constraint_test():
    prompt = (
        "严格推理，只输出答案。\n"
        "五人A,B,C,D,E排名1-5无并列。条件："
        "1.B比D好 2.E比A好 3.C第3 4.A比D好 5.B非第1\n"
        "格式：1.X 2.X 3.X 4.X 5.X"
    )
    pattern = r"1[.．、:\s]*E.*2[.．、:\s]*B.*3[.．、:\s]*C.*4[.．、:\s]*A.*5[.．、:\s]*D"
    readable = "1.E 2.B 3.C 4.A 5.D"
    return prompt, pattern, readable


def make_needle_test():
    code_name = random.choice(["翡翠蜂鸟", "琥珀海燕", "白银流星", "玄青海豚"])
    lr = random.choice(["0.00042", "0.00037", "0.00058", "0.00063"])
    boost = random.choice(["37", "29", "41", "33"])
    prompt = (
        "仔细阅读后回答。\n\n"
        "机器学习模型训练涉及数据预处理、架构设计、超参数调优等阶段。"
        "学习率和批量大小是关键参数。"
        f"值得注意的是，代号「{code_name}」的项目发现学习率{lr}时收敛速度提升{boost}%。"
        "训练中需监控损失曲线，早停法可防过拟合。"
        "评估用准确率、召回率和F1。分布式训练和混合精度可加速。\n\n"
        "项目代号、最优学习率、提升百分比？格式：代号：X，学习率：X，提升：X%"
    )
    pattern = re.escape(code_name) + r".*" + re.escape(lr) + r".*" + re.escape(boost)
    readable = f"{code_name}, {lr}, {boost}%"
    return prompt, pattern, readable


def make_multistep_math_test():
    """多步条件数学推理：需要追踪状态和分支判断。"""
    a = random.randint(10, 30)
    b = random.randint(5, 15)
    s = a + b
    if s % 2 == 0:
        s = s // 2
        step1_desc = "偶数则除以2"
    else:
        s = s * 3 + 1
        step1_desc = "奇数则乘3加1"
    if s > 25:
        s = s - 10
        step2_desc = "大于25则减10"
    else:
        s = s + 7
        step2_desc = "否则加7"
    final = s * 2
    prompt = (
        "请直接计算并只回复最终数字，不要写过程。\n"
        f"第一步: A={a}, B={b}, S=A+B\n"
        f"第二步: 如果S是偶数，S=S÷2；如果S是奇数，S=S×3+1\n"
        f"第三步: 如果S>25，S=S-10；否则S=S+7\n"
        f"第四步: 结果=S×2\n"
        f"最终结果是？"
    )
    return prompt, str(final)


def make_counterfactual_test():
    """反事实推理：要求模型在假设条件下进行推理。"""
    scenarios = [
        {
            "prompt": (
                "严格按逻辑推理，只回答'是'或'否'。\n\n"
                "已知事实：所有会飞的鸟都有翅膀。企鹅有翅膀但不会飞。麻雀会飞。\n"
                "假设：如果'有翅膀'是'会飞'的充分条件（而非必要条件），"
                "那么企鹅会飞吗？只回答'是'或'否'。"
            ),
            "pattern": r"是",
            "readable": "是",
        },
        {
            "prompt": (
                "严格按逻辑推理，只回答'是'或'否'。\n\n"
                "已知：张三比李四高，李四比王五高，王五比赵六高。\n"
                "假设：如果李四和王五交换身高，那么张三还是比王五高吗？"
                "注意：交换后王五拥有原来李四的身高。只回答'是'或'否'。"
            ),
            # 张三 > 李四原身高 = 交换后王五的身高，所以张三仍 > 王五
            "pattern": r"是",
            "readable": "是",
        },
        {
            "prompt": (
                "严格按逻辑推理，只回答一个数字。\n\n"
                "一个班有30个学生。其中20人喜欢数学，15人喜欢物理，10人两门都喜欢。\n"
                "假设：如果两门都喜欢的人数变为5人（其他条件不变），"
                "那么至少喜欢一门的学生有多少人？只回答数字。"
            ),
            "pattern": r"30",
            "readable": "30",
        },
    ]
    s = random.choice(scenarios)
    return s["prompt"], s["pattern"], s["readable"]


def extract_int(text):
    m = re.search(r"-?\d+", text)
    return m.group(0) if m else None


def _run_test(base_url, api_key, model, fmt, name, prompt, checker_fn,
              max_tokens=50, timeout=60):
    """
    通用测试运行器。
    checker_fn(text) -> (bool, expected_str)
    返回 (icon, message, passed_bool)
    """
    r = call_api(base_url, api_key, model, fmt, prompt, max_tokens=max_tokens, timeout=timeout)
    if r.text is None:
        return "ERROR", f"{name}: 请求失败 (HTTP {r.status})", False
    ok, expected = checker_fn(r.text)
    if ok:
        return "OK", f"{name}: 正确 ({r.ms}ms)", True
    else:
        return "WARN", f"{name}: 期望 {expected}，实际: {r.text.strip()[:50]}", False


def layer3_capability(base_url, api_key, model, fmt):
    print()
    print("=" * 55)
    print(" 第5层：能力测试（权重5%，仅供参考）")
    print("=" * 55)
    print("  [NOTICE] Sonnet 也可能答对大部分，本层不能单独定论")

    findings = []
    tests_passed = 0
    total_tests = 0

    # 构建测试列表
    chain1_prompt, chain1_ans = make_chain_test()
    chain2_prompt, chain2_ans = make_chain_test()
    constraint_prompt, constraint_pat, constraint_read = make_constraint_test()
    needle_prompt, needle_pat, needle_read = make_needle_test()
    multistep_prompt, multistep_ans = make_multistep_math_test()
    counter_prompt, counter_pat, counter_read = make_counterfactual_test()

    tests = [
        ("链式计算-1", chain1_prompt,
         lambda t: (extract_int(t) == chain1_ans, chain1_ans), 50, 60),
        ("链式计算-2", chain2_prompt,
         lambda t: (extract_int(t) == chain2_ans, chain2_ans), 50, 60),
        ("约束推理", constraint_prompt,
         lambda t: (bool(re.search(constraint_pat, t, re.DOTALL | re.IGNORECASE)),
                    constraint_read), 100, 90),
        ("大海捞针", needle_prompt,
         lambda t: (bool(re.search(needle_pat, t, re.DOTALL | re.IGNORECASE)),
                    needle_read), 120, 90),
        ("多步条件数学", multistep_prompt,
         lambda t: (extract_int(t) == multistep_ans, multistep_ans), 50, 60),
        ("反事实推理", counter_prompt,
         lambda t: (bool(re.search(counter_pat, t.strip()[:10])), counter_read), 50, 60),
    ]

    for name, prompt, checker, max_tok, tout in tests:
        total_tests += 1
        print(f"  [{name}]...", end=" ", flush=True)
        icon, msg, ok = _run_test(
            base_url, api_key, model, fmt, name, prompt, checker,
            max_tokens=max_tok, timeout=tout
        )
        if ok:
            tests_passed += 1
            print("OK")
        else:
            print("FAIL")
        findings.append((icon, msg))

    # 计算得分：通过率 * 10分
    score = int((tests_passed / total_tests) * 10) if total_tests > 0 else 0

    findings.insert(0, ("INFO", f"能力测试通过率: {tests_passed}/{total_tests}"))

    if tests_passed == total_tests:
        findings.append(("OK", "全对 → 符合 Opus 水平（但 Sonnet 也可能做到）"))
    elif tests_passed >= total_tests - 1:
        findings.append(("OK", "基本正确 → Opus/Sonnet 水平"))
    elif tests_passed >= total_tests // 2:
        findings.append(("WARN", "部分错误 → 可能是 Sonnet 或更低"))
    else:
        findings.append(("WARN", "大量错误 → 不太像 Opus 级别"))

    return findings, score


# ════════════════════════════════════════════════════
#  综合报告
# ════════════════════════════════════════════════════


def generate_verdict(l0_passed, l0_total, l0_veto,
                     lh_score, lh_hit, lh_pass,
                     lw_score,
                     l1_score, l1_veto,
                     l2_score, l3_score,
                     beh_red_flag=False, thinking_alive=None):
    """
    v7.1 加权打分 (满分 100):
      L0 协议      35%  →  (l0_passed / l0_total) * 35
      L_hard 硬指纹 20%  →  lh_score (本身就是 0-20)
      L_wf 工作流  25%  →  lw_score (本身就是 0-25)
      L1 元数据    10%  →  l1_score * 10/25
      L2 速度      5%   →  l2_score * 5/15
      L3 能力      5%   →  l3_score * 5/10
    4.8 行为分不并入 100 分（保持与 4.7 评分可比），但 beh_red_flag
    （手动 thinking budget 返回 200）会强制降级——这是"上游不是 4.8"的硬证据。
    """
    total_score = 0
    if not l0_veto and not l1_veto:
        protocol_score = (l0_passed / l0_total) * 35 if l0_total > 0 else 0
        meta_score = l1_score * 10 / 25 if l1_score else 0
        speed_score = l2_score * 5 / 15 if l2_score else 0
        cap_score = l3_score * 5 / 10 if l3_score else 0
        total_score = int(round(
            protocol_score + lh_score + lw_score
            + meta_score + speed_score + cap_score
        ))

    # 一票否决
    if l1_veto:
        return "🔴 明确不符", "model 字段返回其他厂商模型 → 实锤假货", total_score
    if l0_veto:
        if l0_total > 0 and l0_passed < l0_total // 2:
            detail = (f"协议指纹通过率 {l0_passed}/{l0_total} <50% → "
                      f"响应格式不符合 Anthropic 原生")
        else:
            detail = "发现 OpenAI 特征字段 → 非 Anthropic 原生 API"
        return "🔴 高度可疑", detail, total_score

    # 4.8 行为红旗：手动 thinking budget 返回 200 → 上游接受手动预算。
    # 真 4.8 应返回 400。结合硬指纹命中数 + thinking 是否真生效（探针C）判断：
    #   关键洞察：budget→200 有两种成因——①上游真不是 4.8；②真 4.8 但中转
    #   （OneAPI/new-api）静默吞了 thinking 字段。探针 C 的 thinking_tokens 能区分。
    if beh_red_flag:
        if lh_hit >= 5 and thinking_alive is True:
            # 硬指纹全真 + thinking 确实在工作 → 真 4.8，budget→200 只是中转吞字段
            return "🟢 真 4.8（中转吞 budget）", (
                f"总分 {total_score}/100：硬指纹 {lh_hit}/5 齐全 + thinking 实测生效 → "
                f"真 Opus 4.8 内核；手动 budget→200 仅因中转吞了 thinking 字段，无害"
            ), total_score
        if lh_hit >= 5 and thinking_alive is False:
            # 硬指纹全真 但 thinking 被关闭 → 真 4.8 内核但被阉割（1314mc -F 型）
            return "🟡 真 4.8 但 thinking 被阉割", (
                f"总分 {total_score}/100：硬指纹 {lh_hit}/5 齐全（真 4.8 内核），但实测 "
                f"thinking_tokens=0 → 中转关闭了思考（fast/-F 变体）；复杂推理会打折"
            ), total_score
        if lh_hit >= 5:
            # 硬指纹全真 但 thinking 状态不明 → 存疑需复核
            return "🟡 行为存疑（需复核）", (
                f"总分 {total_score}/100：硬指纹 {lh_hit}/5 齐全但手动 thinking budget "
                f"被接受（应 400）且 thinking 状态未知 → 建议抓 CC 真实流量复核"
            ), total_score
        return "🟠 疑非 4.8（行为红旗）", (
            f"总分 {total_score}/100：手动 thinking budget 被接受（应 400）+ "
            f"硬指纹仅 {lh_hit}/5 → 两信号一致指向上游不是 Opus 4.8"
            f"（很可能 4.7/更老/兼容层，usage 多为旧扁平格式）"
        ), total_score

    # 一票通过：硬指纹 5/5 + 协议 ≥6/8 + 工作流 ≥18/25
    if lh_pass and l0_passed >= 6 and lw_score >= 18:
        return "🟢 硬指纹通过", (
            f"4.8 硬指纹 {lh_hit}/5 齐全 + 协议 {l0_passed}/{l0_total} + "
            f"工作流 {lw_score}/25 → 极难伪造组合，总分 {total_score}/100"
        ), total_score

    # 硬指纹严重缺失 → 即使总分高也强制降级
    if lh_hit < 3 and total_score >= 70:
        return "🟠 低置信（降级）", (
            f"总分 {total_score}/100 但 4.8 硬指纹仅 {lh_hit}/5 → "
            f"可能是 Anthropic 兼容层后接非 4.8 上游"
        ), total_score

    if total_score >= 85:
        return "🟢 高置信", f"总分 {total_score}/100 → 大概率是真 Opus 4.8", total_score
    if total_score >= 70:
        return "🟢 较高置信", f"总分 {total_score}/100 → 较可能是真 Opus 4.8", total_score
    if total_score >= 55:
        return "🟡 中等置信", f"总分 {total_score}/100 → 有疑点，建议进一步确认", total_score
    if total_score >= 40:
        return "🟠 低置信", f"总分 {total_score}/100 → 证据不足，建议要求上游日志", total_score
    return "🔴 不可信", f"总分 {total_score}/100 → 大概率不是真 4.8", total_score


def build_json_report(l0, l0_passed, l0_total, l0_veto,
                      lh, lh_score, lh_hit, lh_pass,
                      lb, lb_score, lb_red_flag, lb_think,
                      lw, lw_score,
                      l1, l1_score, l1_veto,
                      l2, l2_score,
                      l3, l3_score):
    verdict, detail, total_score = generate_verdict(
        l0_passed, l0_total, l0_veto,
        lh_score, lh_hit, lh_pass,
        lw_score,
        l1_score, l1_veto, l2_score, l3_score,
        beh_red_flag=lb_red_flag, thinking_alive=lb_think,
    )
    return {
        "version": "7.1",
        "model_target": "claude-opus-4-8",
        "verdict": verdict,
        "detail": detail,
        "total_score": total_score,
        "layers": {
            "protocol": {"passed": l0_passed, "total": l0_total, "veto": l0_veto,
                         "weight": 35,
                         "findings": [{"level": i, "msg": m} for i, m in l0]},
            "hardprint_4_8": {"score": lh_score, "max": 20, "hit": lh_hit,
                              "weight": 20, "one_shot_pass": lh_pass,
                              "findings": [{"level": i, "msg": m} for i, m in lh]},
            "behavior_4_8": {"score": lb_score, "max": 10, "weight": 0,
                             "red_flag": lb_red_flag, "thinking_alive": lb_think,
                             "note": "不计入100分，红旗+thinking状态决定降级",
                             "findings": [{"level": i, "msg": m} for i, m in lb]},
            "workflow": {"score": lw_score, "max": 25, "weight": 25,
                         "findings": [{"level": i, "msg": m} for i, m in lw]},
            "metadata": {"score": l1_score, "max": 25, "weight": 10, "veto": l1_veto,
                         "findings": [{"level": i, "msg": m} for i, m in l1]},
            "speed": {"score": l2_score, "max": 15, "weight": 5,
                      "findings": [{"level": i, "msg": m} for i, m in l2]},
            "capability": {"score": l3_score, "max": 10, "weight": 5,
                           "findings": [{"level": i, "msg": m} for i, m in l3]},
        },
    }


def print_report(l0, l0_passed, l0_total, l0_veto,
                 lh, lh_score, lh_hit, lh_pass,
                 lb, lb_score, lb_red_flag, lb_think,
                 lw, lw_score,
                 l1, l1_score, l1_veto,
                 l2, l2_score,
                 l3, l3_score):
    verdict, detail, total_score = generate_verdict(
        l0_passed, l0_total, l0_veto,
        lh_score, lh_hit, lh_pass,
        lw_score,
        l1_score, l1_veto, l2_score, l3_score,
        beh_red_flag=lb_red_flag, thinking_alive=lb_think,
    )

    print()
    print("╔═══════════════════════════════════════════════════════════╗")
    print("║              Claude Opus 4.8 真伪检测报告 v7.1           ║")
    print("╠═══════════════════════════════════════════════════════════╝")

    sections = [
        (f"第0层·协议指纹 ({l0_passed}/{l0_total}) · 权重35%", l0),
        (f"第1层·4.8 硬指纹 ({lh_hit}/5, {lh_score}/20) · 权重20%", lh),
        (f"第1.5层·4.8 行为指纹 ({lb_score}/10, 不计主分) · 红旗={lb_red_flag} · "
         f"thinking={'活' if lb_think is True else ('阉割' if lb_think is False else '?')}", lb),
        (f"第2层·工作流指纹 ({lw_score}/25) · 权重25%", lw),
        (f"第3层·元数据 ({l1_score}/25) · 权重10%", l1),
        (f"第4层·速度指纹 ({l2_score}/15) · 权重5%", l2),
        (f"第5层·能力测试 ({l3_score}/10) · 权重5%", l3),
    ]

    for title, items in sections:
        print(f"│ 【{title}】")
        for icon, msg in items:
            if len(msg) > 52:
                print(f"│   {icon} {msg[:52]}")
                print(f"│      {msg[52:]}")
            else:
                print(f"│   {icon} {msg}")
        print("│")

    print("├───────────────────────────────────────────────────")
    print(f"│ 判定: {verdict}")
    print(f"│ 说明: {detail}")
    print("│")
    print("├───────────────────────────────────────────────────")
    print("│ 💡 最可靠验证（脚本仍无法 100% 覆盖）:")
    print("│   1. 用官方 API 做同题对比")
    print("│   2. mitmproxy 抓 Claude Code 真实流量")
    print("│   3. 要求中转方提供上游请求日志")
    print("└───────────────────────────────────────────────────")
    print()
    print("[NOTICE] 请去中转站后台重置你的 API Key")


# ════════════════════════════════════════════════════
#  主流程
# ════════════════════════════════════════════════════


def _merge_sse_to_response_body(sse_text):
    """
    把 SSE 事件流合并成等价的非 stream 响应体（dict），用于喂给硬指纹检测。

    规则：
      - 以 message_start.message 作为基础响应体
      - message_delta.delta 覆盖到响应体上（stop_reason 等）
      - message_delta.usage 覆盖 usage
      - message_delta.context_management 注入到响应体
      - content_block_delta.delta.text 累加到 content[0].text
    """
    # 解析事件
    events = []
    current_event = None
    for raw_line in sse_text.splitlines():
        line = raw_line.rstrip()
        if line.startswith("event:"):
            current_event = line[6:].strip()
        elif line.startswith("data:"):
            payload = line[5:].strip()
            try:
                parsed = json.loads(payload)
            except Exception:
                parsed = None
            if parsed is not None:
                events.append((current_event, parsed))
            current_event = None
        elif line == "":
            current_event = None

    body = None
    text_chunks = []
    for evt_name, evt_data in events:
        if evt_name == "message_start":
            body = dict(evt_data.get("message", {}))
        elif evt_name == "content_block_delta":
            delta = evt_data.get("delta", {})
            if delta.get("type") == "text_delta":
                text_chunks.append(delta.get("text", ""))
        elif evt_name == "message_delta":
            if body is None:
                body = {}
            inner_delta = evt_data.get("delta", {})
            for k, v in inner_delta.items():
                body[k] = v
            # usage 必须 deep-merge：message_start 的 usage 含 cache_creation
            # 嵌套结构、service_tier、inference_geo；message_delta 的 usage 通常
            # 只是更新计数字段，不能整个替换
            if "usage" in evt_data:
                merged = dict(body.get("usage", {}))
                for k, v in evt_data["usage"].items():
                    merged[k] = v
                body["usage"] = merged
            if "context_management" in evt_data:
                body["context_management"] = evt_data["context_management"]

    if body is None:
        return None

    # 拼回 content[0].text
    if text_chunks:
        body["content"] = [{"type": "text", "text": "".join(text_chunks)}]
    elif "content" not in body or not body["content"]:
        body["content"] = [{"type": "text", "text": ""}]

    return body


def offline_analyze(json_path, model_hint="claude-opus-4-8"):
    """
    离线分析模式：对一份已抓到的响应 JSON 做协议+硬指纹检测。
    不发任何网络请求，纯粹解析字段。

    输入 JSON 可以是：
      - mitmproxy 抓到的完整响应体（dict 形式）
      - {"request": {...}, "response": {...}} 这样的 pair 文件
    """
    print()
    print("=" * 55)
    print(" 离线分析模式（mitmproxy 抓包 → v7.1 评分）")
    print("=" * 55)
    print(f"  输入: {json_path}")

    try:
        with open(json_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
    except Exception as e:
        print(f"\n[ERROR] 无法读取/解析 JSON: {e}")
        sys.exit(1)

    # 提取真实响应体 —— 支持三种来源：
    #   1) 直接是 JSON 响应 dict
    #   2) {"response": {"body": "<json or sse>"}}（mitmproxy capture 格式）
    #   3) SSE streaming（text/event-stream，Claude Code 真实抓包）
    if isinstance(raw, dict) and "response" in raw and isinstance(raw["response"], dict):
        resp = raw["response"]
        body_text = resp.get("body", "")
    elif isinstance(raw, str):
        body_text = raw
    else:
        body_text = json.dumps(raw)

    # 检测是不是 SSE
    if isinstance(body_text, str) and body_text.lstrip().startswith("event:"):
        print("  检测到 SSE streaming 响应，正在合并事件 → 单响应视图...")
        body = _merge_sse_to_response_body(body_text)
        if body is None:
            print("\n[ERROR] SSE 解析失败")
            sys.exit(1)
    elif isinstance(body_text, str):
        try:
            body = json.loads(body_text)
        except Exception:
            print(f"\n[ERROR] 响应体不是 JSON 也不是 SSE: {body_text[:200]}")
            sys.exit(1)
    elif isinstance(body_text, dict):
        body = body_text
    else:
        body = raw if isinstance(raw, dict) else {}

    if not isinstance(body, dict):
        print(f"\n[ERROR] 合并后响应体不是 dict: {type(body)}")
        sys.exit(1)

    # ── 协议指纹（简化版，只看响应体能看出来的） ──
    print("\n── 协议指纹检查 ──")
    p_findings = []
    p_passed = 0
    p_total = 5

    msg_id = body.get("id", "")
    if isinstance(msg_id, str) and msg_id.startswith("msg_"):
        p_passed += 1
        p_findings.append(("OK", f"id: {msg_id[:30]}..."))
    else:
        p_findings.append(("FAIL", f"id 异常: {str(msg_id)[:30]}"))

    if body.get("type") == "message":
        p_passed += 1
        p_findings.append(("OK", 'type: "message"'))
    else:
        p_findings.append(("FAIL", f'type: {body.get("type")}'))

    content = body.get("content")
    if isinstance(content, list) and content and isinstance(content[0], dict):
        p_passed += 1
        p_findings.append(("OK", f'content 结构 ✓ ({len(content)} 块)'))
    else:
        p_findings.append(("FAIL", "content 结构异常"))

    sr = body.get("stop_reason")
    if sr in ("end_turn", "max_tokens", "stop_sequence", "tool_use", "refusal"):
        p_passed += 1
        p_findings.append(("OK", f'stop_reason: "{sr}"'))
    else:
        p_findings.append(("FAIL", f'stop_reason: {sr}'))

    usage = body.get("usage", {})
    if "input_tokens" in usage and "output_tokens" in usage:
        p_passed += 1
        p_findings.append(("OK", f'usage 字段名 ✓ (in={usage.get("input_tokens")}, '
                                  f'out={usage.get("output_tokens")})'))
    else:
        p_findings.append(("FAIL", f"usage 字段异常: {list(usage.keys())[:5]}"))

    for icon, msg in p_findings:
        print(f"  {icon} {msg}")

    # ── 4.8 硬指纹 5 项 ──
    print("\n── 4.8 硬指纹（5 项） ──")
    hit = 0
    for path, desc in HARDPRINT_FIELDS:
        val = get_nested(body, path)
        if val is not None:
            hit += 1
            vs = json.dumps(val) if not isinstance(val, str) else val
            print(f"  ✓ {path} = {vs[:50]}")
        else:
            print(f"  ✗ 缺失 {path}")

    # ── id base58 严格检查 ──
    print("\n── id base58 严格性 ──")
    base58_re = r"^msg_01[1-9A-HJ-NP-Za-km-z]{20,}$"
    if isinstance(msg_id, str) and re.match(base58_re, msg_id):
        id_score = 1
        print(f"  ✓ 真 base58: {msg_id}")
    else:
        id_score = 0
        print(f"  ✗ 非真 base58: {msg_id}")

    # ── 模型字段 ──
    print("\n── model 字段 ──")
    mf = body.get("model", "")
    if "opus" in mf.lower() and ("4-8" in mf.lower() or "4.8" in mf.lower()):
        print(f"  ✓ {mf}")
        model_ok = True
    else:
        print(f"  ⚠ {mf} (期望 claude-opus-4-8)")
        model_ok = False

    # ── 评分（离线模式简化版） ──
    # 协议(35) * (p_passed/p_total) + 硬指纹(20) * (hit/5) + 模型(10) + id(5)
    score = int(round(
        35 * (p_passed / p_total)
        + 20 * (hit / 5)
        + (10 if model_ok else 0)
        + (5 * id_score)
    ))
    # 离线模式总分上限 70 (协议35+硬指纹20+模型10+id5)
    max_score = 70

    print()
    print("╔═══════════════════════════════════════════════════╗")
    print("║                 离线分析结果                       ║")
    print("╠═══════════════════════════════════════════════════╣")
    print(f"║  协议指纹: {p_passed}/{p_total}")
    print(f"║  4.8 硬指纹: {hit}/5 (核心)")
    print(f"║  id base58 严格: {'✓' if id_score else '✗'}")
    print(f"║  model 字段: {'✓' if model_ok else '✗'}")
    print(f"║  得分: {score}/{max_score}")
    print("╠═══════════════════════════════════════════════════╣")
    if hit >= 5 and p_passed >= 4 and id_score:
        print("║  判定: 🟢 硬指纹齐全，大概率是真 Opus 4.8         ║")
    elif hit >= 3:
        print("║  判定: 🟡 硬指纹部分透传，可能是真 4.8 但被中转剥字段")
    elif hit >= 1:
        print("║  判定: 🟠 硬指纹大面积缺失，疑似非 4.8 上游        ║")
    else:
        print("║  判定: 🔴 0/5 硬指纹 → 几乎肯定不是真 4.8         ║")
    print("╚═══════════════════════════════════════════════════╝")
    print()
    print("[NOTICE] 离线模式只能查响应能看出来的字段。完整 streaming/")
    print("         tool_use/cache 实测仍需在不锁 UA 的中转上跑在线模式。")


def main():
    args = parse_args()

    # 离线模式优先
    if args.offline:
        offline_analyze(args.offline, model_hint=args.model)
        return

    # 判断是否 CLI 模式（提供了 --url）
    if args.url:
        base_url = args.url.rstrip("/")
        api_key = args.key or os.getenv("VERIFY_API_KEY", "")
        if not api_key:
            print("[ERROR] 请通过 --key 或 VERIFY_API_KEY 环境变量提供 API Key")
            sys.exit(1)
        model = args.model
        fmt = args.format
        do_speed = not args.quick
        do_capability = not args.quick and not args.no_capability
        json_output = args.json_output
    else:
        base_url, api_key, model, fmt, do_capability = ask_user_info()
        do_speed = True
        json_output = args.json_output

    try:
        if fmt == "auto":
            fmt = detect_format(base_url, api_key, model)

        # 占位默认值
        lh, lh_score, lh_hit, lh_pass = [("INFO", "未执行")], 0, 0, False
        lb, lb_score, lb_red_flag, lb_think = [("INFO", "未执行")], 0, False, None
        lw, lw_score = [("INFO", "未执行")], 0
        l1, l1_score, l1_veto = [("INFO", "未执行")], 0, False
        l2, l2_score = [("INFO", "未执行")], 0
        l3, l3_score = [("INFO", "未执行")], 0

        # 第0层：协议指纹
        l0, l0_passed, l0_total, l0_veto, protocol_body = layer0_protocol(
            base_url, api_key, model, fmt
        )

        if not l0_veto:
            # 第1层：4.8 硬指纹（核心，必跑——很快）
            lh, lh_score, lh_hit, lh_pass = layer_hardprint(
                base_url, api_key, model, fmt
            )

            # 第1.5层：4.8 行为指纹（budget→400 探针 + thinking_tokens 探针；很快，必跑）
            lb, lb_score, lb_red_flag, lb_think = layer_behavior_4_8(
                base_url, api_key, model, fmt
            )

            # 第2层：工作流指纹（streaming/tool_use/cache/stability）
            # --quick 模式跳过：cache 实测要 1+ 分钟
            if do_speed:
                lw, lw_score = layer_workflow(base_url, api_key, model, fmt)
            else:
                lw, lw_score = [("INFO", "已跳过（--quick）")], 0

            # 第3层：元数据
            l1, l1_score, l1_veto = layer1_metadata(
                base_url, api_key, model, fmt, protocol_body
            )

            if not l1_veto:
                # 第4层：速度
                if do_speed:
                    l2, l2_score = layer2_speed(base_url, api_key, model, fmt)
                else:
                    l2, l2_score = [("INFO", "已跳过（--quick）")], 7

                # 第5层：能力测试
                if do_capability:
                    l3, l3_score = layer3_capability(base_url, api_key, model, fmt)
                else:
                    l3, l3_score = [("INFO", "已跳过")], 5

        if json_output:
            report = build_json_report(
                l0, l0_passed, l0_total, l0_veto,
                lh, lh_score, lh_hit, lh_pass,
                lb, lb_score, lb_red_flag, lb_think,
                lw, lw_score,
                l1, l1_score, l1_veto,
                l2, l2_score,
                l3, l3_score,
            )
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print_report(
                l0, l0_passed, l0_total, l0_veto,
                lh, lh_score, lh_hit, lh_pass,
                lb, lb_score, lb_red_flag, lb_think,
                lw, lw_score,
                l1, l1_score, l1_veto,
                l2, l2_score,
                l3, l3_score,
            )
    finally:
        api_key = None  # 尽早解除引用


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n已取消。")
