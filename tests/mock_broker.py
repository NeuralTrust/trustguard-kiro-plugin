#!/usr/bin/env python3
"""Local mock of the TrustSensor broker (TrustSensor docs/broker.md) for offline tests of trustguard-hook.sh.
One request per connection: reads one JSON line, appends it as received to the requests log and answers with the
answer file's first line (read per connection, so a test changes it by rewriting the file; "SLEEP" never answers).
Usage: mock_broker.py <socket path> <answer file> <requests log>
"""
import os
import socketserver
import sys
import time

SOCK, ANSWER, LOG = sys.argv[1], sys.argv[2], sys.argv[3]


class H(socketserver.StreamRequestHandler):
    def handle(self):
        line = self.rfile.readline(4 << 20)
        with open(LOG, "ab") as f:
            f.write(line if line.endswith(b"\n") else line + b"\n")
        try:
            with open(ANSWER, "rb") as f:
                answer = f.readline().strip()
        except OSError:
            answer = b'{"v":1,"ok":false,"error":"not_configured","message":"no answer file"}'
        if answer == b"SLEEP":
            time.sleep(30)
            return
        try:
            self.wfile.write(answer + b"\n")
        except OSError:
            pass  # the hook gave up


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


if __name__ == "__main__":
    if os.path.exists(SOCK):
        os.unlink(SOCK)
    Server(SOCK, H).serve_forever()
