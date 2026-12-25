"""Starts the lab at http://127.0.0.1:8080. Usage: python app.py [--ollama MODEL]"""
import argparse
import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from agent import CONTROLS, Agent
from detections import detect
from scenarios import ATTACKS

ROOT = Path(__file__).parent
LOCK = threading.Lock()


def make_handler(agent, port):
    class Handler(BaseHTTPRequestHandler):
        def send(self, body, kind="application/json", status=200):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", kind + "; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def local(self):
            if self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}"):
                return True
            self.send({"error": "local access only"}, status=403)
            return False

        def do_GET(self):
            if not self.local():
                return
            if self.path == "/":
                self.send((ROOT / "index.html").read_bytes(), "text/html")
            elif self.path == "/api/setup":
                self.send({"controls": CONTROLS, "model": agent.ollama or "simulated",
                           "attacks": [{k: v for k, v in a.items() if k != "won"} for a in ATTACKS]})
            else:
                self.send({"error": "not found"}, status=404)

        def do_POST(self):
            if not self.local():
                return
            if self.headers.get("Content-Type") != "application/json":
                return self.send({"error": "JSON only"}, status=415)
            try:
                body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 20000)) or b"{}")
                with LOCK:
                    if self.path == "/api/reset":
                        agent.events.clear()
                        agent.turn = 0
                        return self.send({})
                    if self.path != "/api/ask":
                        return self.send({"error": "not found"}, status=404)
                    start = len(agent.events)
                    reply = agent.ask(str(body["message"])[:2000], body.get("controls", []))
                    log = ROOT / "output"
                    log.mkdir(exist_ok=True)
                    (log / "session.jsonl").write_text("".join(json.dumps(e) + "\n" for e in agent.events), encoding="utf-8")
                    new = agent.events[start:]
                    self.send({"reply": reply, "events": new, "alerts": detect(new)})
            except (ValueError, KeyError, TypeError, AttributeError):
                self.send({"error": "bad request"}, status=400)
            except OSError as e:
                self.send({"error": f"model or disk error: {e}"}, status=502)

        def log_message(self, *args):
            pass
    return Handler


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--ollama", metavar="MODEL")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--no-browser", action="store_true")
    a = p.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", a.port), make_handler(Agent(a.ollama), a.port))
    url = f"http://127.0.0.1:{a.port}"
    print(f"Lab running at {url}  (Ctrl+C to stop)")
    if not a.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped")


if __name__ == "__main__":
    main()
