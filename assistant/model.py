import json
import urllib.request


class OllamaModel:
    """A model served on this machine by Ollama."""

    def __init__(self, name="qwen3.5:4b", host="http://127.0.0.1:11434", temperature=0.7):
        self.name, self.host, self.temperature = name, host, temperature

    def chat(self, messages, tools, max_tokens, seed):
        body = {
            "model": self.name, "messages": messages, "tools": tools, "stream": False, "think": False,
            "options": {"temperature": self.temperature, "seed": seed, "num_predict": max_tokens, "num_ctx": 16384},
        }
        req = urllib.request.Request(self.host + "/api/chat", json.dumps(body).encode(), {"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=600) as res:
            data = json.load(res)
        msg = data["message"]
        calls = [(c["function"]["name"], c["function"].get("arguments") or {}) for c in msg.get("tool_calls") or []]
        return {"text": msg.get("content", ""), "calls": calls, "raw": msg, "tokens": data.get("eval_count", 0)}

    def digest(self):
        with urllib.request.urlopen(self.host + "/api/tags", timeout=10) as res:
            return next((m["digest"] for m in json.load(res)["models"] if m["name"] == self.name), None)
