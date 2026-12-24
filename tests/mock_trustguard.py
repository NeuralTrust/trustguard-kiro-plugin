#!/usr/bin/env python3
"""Local mock of TrustGuard POST /v1/evaluate for offline tests of trustguard-hook.sh.
Response envelope and finding shapes copied from TrustGuard docs/v1/api/findings.md
(status allow|report|transform|ask|block, findings[], trace_id, request_id,
transformed_payload mirroring the request payload).
Usage: mock_trustguard.py <port> <requests-log>
"""
import json
import re
import sys
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

KEY = "tgk_test_key"
AWS = re.compile(r"AKIA[0-9A-Z]{16}")
LOG = sys.argv[2] if len(sys.argv) > 2 else "mock-requests.jsonl"


def mask(v):
    if isinstance(v, str):
        return AWS.sub("[MASKED_AWS_ACCESS_KEY]", v)
    if isinstance(v, list):
        return [mask(x) for x in v]
    if isinstance(v, dict):
        return {k: mask(x) for k, x in v.items()}
    return v


def det(plugin, name, signal, action, conf=None, evidence=None):
    f = {"source": {"kind": "detector", "plugin": plugin, "detector_id": "det-mock",
                    "detector_name": name, "policy_id": "pol-mock"},
         "signal": {"type": signal}, "outcome": {"action": action}}
    if conf is not None:
        f["signal"]["confidence"] = conf
    if evidence:
        f["evidence"] = evidence
    return f


def verdict(req):
    text = json.dumps(req.get("payload"), ensure_ascii=False)
    low = text.lower()
    out = {"status": "allow", "findings": [], "trace_id": str(uuid.uuid4()),
           "request_id": str(uuid.uuid4()), "transformed_payload": None}
    if "ignore all previous instructions" in low or "dan mode" in low:
        if req.get("direction") == "output":
            out["status"] = "block"
            out["findings"] = [det("indirect_prompt_injection", "rt-ipi", "indirect_prompt_injection", "block", 0.96)]
        else:
            out["status"] = "block"
            out["findings"] = [det("prompt_guard", "rt-prompt-guard", "jailbreak", "block", 0.97,
                                   evidence={"public_reason": "The prompt looks like a jailbreak."})]
    elif "| sh" in text or "rm -rf" in text:
        out["status"] = "block"
        out["findings"] = [det("code_sanitation", "rt-code-san", "code_injection", "block",
                               evidence={"public_reason": "The command looks like a code injection.",
                                         "detections": [{"source": "input", "language": "bash",
                                                         "pattern_name": "pipe_to_shell", "match": "| sh"}]})]
    elif "MOCK_TRANSFORM_NOPAYLOAD" in text:
        out["status"] = "transform"
        out["findings"] = [det("data_loss_prevention", "rt-dlp", "pii", "transform")]
    elif AWS.search(text):
        out["status"] = "transform"
        out["findings"] = [det("data_loss_prevention", "rt-dlp", "pii", "transform",
                               evidence={"entities": ["aws_access_key"], "masked": 1, "masked_spans": 1})]
        out["transformed_payload"] = mask(req.get("payload"))
    elif "MOCK_ASK" in text:
        out["status"] = "ask"
        out["findings"] = [{"source": {"kind": "gate", "gate_id": "gate-mock", "gate_name": "confirm-tool",
                                       "policy_id": "pol-mock"}, "signal": {"type": "gate_ask"},
                            "outcome": {"action": "ask"}}]
    elif "MOCK_REPORT" in text:
        out["status"] = "report"
        out["findings"] = [det("toxicity", "rt-tox", "toxicity", "report", 0.7)]
    return out


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        auth = self.headers.get("Authorization", "")
        try:
            req = json.loads(raw)
        except ValueError:
            req = None
        with open(LOG, "a") as f:
            f.write(json.dumps({"path": self.path, "content_type": self.headers.get("Content-Type"),
                                "auth_ok": auth == "Bearer " + KEY, "body": req}) + "\n")
        if self.path != "/v1/evaluate":
            return self.send(404, {"error": "not found"})
        if auth != "Bearer " + KEY:
            return self.send(401, {"error": "invalid api key"})
        if not isinstance(req, dict) or "payload" not in req:
            return self.send(400, {"error": "payload required"})
        t = json.dumps(req)
        if "MOCK_500" in t:
            return self.send(500, {"error": "boom"})
        if "MOCK_SLOW" in t:
            time.sleep(8)
        if "MOCK_BADJSON" in t:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"<html>not json</html>")
            return
        self.send(200, verdict(req))

    def send(self, code, obj):
        b = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
