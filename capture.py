"""
mitmproxy addon: 抓 <你的中转域名> 的 /v1/messages 真实流量
保存到 /tmp/captured_pair.json (第一对完整 request+response 写完后停止追加)
"""
import json
import os
from mitmproxy import http

TARGET_HOST = "example.com"   # ← 改成你要测的中转域名
OUTPUT = "/tmp/captured_pair.json"
LOG = "/tmp/capture.log"

def log(msg):
    with open(LOG, "a") as f:
        f.write(msg + "\n")

class Capture:
    def __init__(self):
        self.captured = False
        log(f"[init] addon loaded, target={TARGET_HOST}")

    def response(self, flow: http.HTTPFlow):
        if self.captured:
            return
        host = flow.request.pretty_host
        if TARGET_HOST not in host:
            return
        if "/v1/messages" not in flow.request.path:
            return

        ua = flow.request.headers.get("user-agent", "")
        # 只抓真正的 Claude Code 客户端流量，跳过 curl/python-requests
        if "claude-cli" not in ua and "anthropic" not in ua.lower():
            log(f"[skip] non-CC UA: {ua[:80]}")
            return

        try:
            req_body = json.loads(flow.request.get_text() or "{}")
        except Exception:
            req_body = {"_raw": flow.request.get_text()[:2000]}

        resp_text = flow.response.get_text() or ""

        pair = {
            "request": {
                "method": flow.request.method,
                "url": flow.request.pretty_url,
                "path": flow.request.path,
                "headers": dict(flow.request.headers),
                "body": req_body,
            },
            "response": {
                "status_code": flow.response.status_code,
                "headers": dict(flow.response.headers),
                "body": resp_text,
            },
        }
        with open(OUTPUT, "w") as f:
            json.dump(pair, f, indent=2, ensure_ascii=False)
        self.captured = True
        log(f"[captured] {flow.request.pretty_url} status={flow.response.status_code} body_len={len(resp_text)}")

addons = [Capture()]
