# Opus 4.8 Checker

> 检测一个 Claude API 中转（relay）后端到底是不是**真的 Anthropic Opus 4.7 / 4.8**，而不是套壳的便宜模型。

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.x-blue.svg)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen.svg)

零依赖，纯 Python 标准库。**不看模型「自己说自己是几」**（那谁都能编），只看响应报文里 2026 世代模型才会返回、且逆向极难伪造的结构性字段。

---

## 目录

- [它解决什么问题](#它解决什么问题)
- [检测原理](#检测原理)
- [安装](#安装)
- [用法](#用法)
- [输出解读](#输出解读)
- [它没有白名单 —— 请自行审计](#它没有白名单--请自行审计)
- [免责声明](#免责声明)
- [License](#license)

---

## 它解决什么问题

中转服务都声称提供 Opus 4.7 / 4.8，但你付了 Opus 的钱，后端可能偷偷接的是更便宜的模型。
问模型「你是不是 Opus」没用——任何模型都会说「是」。

本工具只依据**响应报文的结构性证据**判断真伪，模型的口头声明一概不采信。

## 检测原理

多层加权评分：

| 层 | 权重 | 看什么 |
|----|------|--------|
| 协议指纹 | 35% | `id` 是否真 base58、`type`/`content`/`stop_reason` 结构、`usage` 字段命名是否符合 Anthropic 原生格式 |
| **4.7/4.8 硬指纹（核心）** | 20% | 5 个 2026 世代新字段（见下），套壳层造不出来 |
| 4.8 行为指纹 | 加成/红旗 | 手动 thinking budget 应返回 400、`effort=xhigh`、adaptive thinking 难题探针 |
| 工作流指纹 | 25% | streaming SSE 事件序列、`tool_use` 结构、prompt cache 行为 |
| 速度指纹 | 5% | 多次测速取修剪均值 |

**核心硬指纹 5 项**（2026 世代上游 API 专有）：

1. `context_management.applied_edits`
2. `usage.cache_creation.ephemeral_5m_input_tokens`
3. `usage.cache_creation.ephemeral_1h_input_tokens` —— 5m/1h 双 TTL 是新世代特征
4. `usage.service_tier`
5. `usage.inference_geo`

**为什么骗不过去：** 套壳层想伪装，得把这 5 个字段全部精确还原——但它后端接的不是这一代模型，上游 API 压根不会吐这些字段，缓存计数更需要内部逻辑才能产生合理数值。

**防伪规则：** 即使总分很高，只要核心硬指纹命中 < 3/5，脚本强制降级判定——专门识破「高仿协议层 + 廉价上游」。

## 安装

无需安装，有 Python 3 即可。抓包模式额外需要 [mitmproxy](https://mitmproxy.org/)。

```bash
git clone https://github.com/Maren-en/opus-4-8-checker.git
cd opus-4-8-checker
python3 verify_4_8.py --help
```

## 用法

### 模式 A：直连

中转不锁客户端时，直接测：

```bash
python3 verify_4_8.py --url https://你的中转地址 --key sk-xxxx --model claude-opus-4-8
```

测 4.7 时使用 `verify_4_7.py`，模型名改成 `claude-opus-4-7`。

常用参数：

| 参数 | 说明 |
|------|------|
| `--url`   | 中转 API 地址 |
| `--key`   | 你自己的 API Key（也可用 `VERIFY_API_KEY` 环境变量） |
| `--model` | 模型名，4.8 脚本默认 `claude-opus-4-8` |
| `--quick` | 快速模式，约 30 秒出结果 |
| `--json`  | JSON 输出，便于脚本化 |
| `--offline <file>` | 离线分析一份已抓到的响应 JSON，不发任何网络请求 |

先用自带样例体验离线模式（样例是 4.7 格式）：

```bash
python3 verify_4_7.py --offline sample_captured_pair.json --model claude-opus-4-7
```

### 模式 B：抓包（中转锁客户端时）

有些中转只放行真实 Claude Code 客户端，脚本直连会返回 HTTP 503。
这时用 mitmproxy 抓真实客户端流量，再离线分析：

```bash
# 1. 改 capture.py 里的 TARGET_HOST 为你的中转域名，然后起代理
mitmdump -s capture.py --listen-port 8080 --set ssl_insecure=true

# 2. 用「系统自带终端」（不要用 IDE 集成终端），让 Claude Code 走代理：
export HTTPS_PROXY=http://127.0.0.1:8080
export NODE_USE_ENV_PROXY=1        # Node 24+ 必须加这行，否则不走代理
export NODE_EXTRA_CA_CERTS=$HOME/.mitmproxy/mitmproxy-ca-cert.pem
export ANTHROPIC_BASE_URL=https://你的中转地址
export ANTHROPIC_AUTH_TOKEN=sk-xxxx
export ANTHROPIC_MODEL=claude-opus-4-8   # 强制客户端发 4.8 请求
claude
# 进去随便发一句话，等完整回复，然后 /exit

# 3. 离线分析抓到的真实响应
python3 verify_4_8.py --offline /tmp/captured_pair.json --model claude-opus-4-8
```

> ⚠️ `capture.py` 抓到的 `captured_pair.json` 会包含你的请求头（可能含 key）和完整响应。
> 已在 `.gitignore` 中排除，**切勿提交到仓库或公开分享**。

## 输出解读

| 判定 | 含义 |
|------|------|
| 🟢 | 硬指纹齐全，大概率是真 Opus 4.7/4.8 |
| 🟡 | 部分透传，可能是真但被中转剥了字段，建议复测 |
| 🔴 | 检出套壳/降级/伪造，或协议指纹严重不符 |

返回的 `model` 字段比你请求的更新（如请求 4.7、返回 4.8）不是坏事——说明给了更新的模型；但测 4.8 时建议直接用 `verify_4_8.py`，避免 4.7 脚本的手动 thinking budget 探针误判。

## 它没有白名单 —— 请自行审计

合理的担心：这脚本会不会偷偷对某些中转「放水」（硬编码成一律判真）？

**判分逻辑完全只基于响应报文内容，与响应来自哪个域名/哪个 key 无关。** 同一份响应无论来自谁，得分完全一致。你不必信这句话，自己跑两条命令即可确认：

```bash
# 应只匹配到注释，没有任何逻辑分支
grep -niE "whitelist|白名单|trusted|allowlist|official_host" verify_4_8.py

# 应无任何匹配（没有基于 host/url/key 改变行为的分支）
grep -niE "if .*(host|url|key).*(==|in |startswith)" verify_4_8.py
```

## 免责声明

- 本工具基于**截至 2026 年初**已知的响应字段特征，是启发式判断而非密码学证明；Anthropic 调整 API 后字段可能变化。
- 检测结果反映**检测当下**该中转的行为，中转后端可随时变更。
- 工具仅用于**用户验证自己付费购买的服务是否名副其实**，请在合法合规前提下使用，自行承担使用风险。

## License

[MIT](LICENSE)
