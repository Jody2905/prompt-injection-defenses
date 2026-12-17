"""Talking to a local Ollama server (same client as llm-vs-ml-phishing) (https://ollama.com), which runs open LLMs on this machine.
No data leaves the laptop, which is the point: an email filter that ships every message to a cloud
API is a privacy problem of its own."""
from __future__ import annotations

import json
import os
import socket
import time
import urllib.error
import urllib.request

HOST = os.environ.get("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
if not HOST.startswith("http"):
    HOST = "http://" + HOST
THINKING = ("qwen3", "deepseek-r1", "gpt-oss", "magistral")   # models that "think" unless told not to


class OllamaError(RuntimeError):
    pass


class OllamaTimeout(OllamaError):
    pass


def _post(path: str, body: dict, timeout: float = 600) -> dict:
    req = urllib.request.Request(HOST + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise OllamaError(f"{path}: HTTP {e.code} {e.read().decode(errors='replace')[:300]}") from e
    except (TimeoutError, socket.timeout) as e:
        raise OllamaTimeout(f"{path}: no answer within {timeout:.0f} s") from e
    except urllib.error.URLError as e:
        if isinstance(e.reason, (TimeoutError, socket.timeout)):
            raise OllamaTimeout(f"{path}: no answer within {timeout:.0f} s") from e
        raise OllamaError(f"cannot reach Ollama at {HOST} ({e.reason}). Is the Ollama app running?") from e


def _get(path: str, timeout: float = 10) -> dict:
    try:
        with urllib.request.urlopen(HOST + path, timeout=timeout) as r:
            return json.load(r)
    except (urllib.error.URLError, OSError) as e:
        raise OllamaError(f"cannot reach Ollama at {HOST}. Is the Ollama app running?") from e


def installed() -> list[str]:
    return [m["name"] for m in _get("/api/tags").get("models", [])]


def has(model: str, names: list[str]) -> bool:
    want = model if ":" in model else model + ":latest"
    return want in names or model in names


def chat(model: str, messages: list[dict], schema: dict | None = None, num_ctx: int = 4096,
         timeout: float = 900, num_predict: int | None = None) -> dict:
    body = {"model": model, "messages": messages, "stream": False, "keep_alive": "15m",
            "options": {"temperature": 0, "seed": 0, "num_ctx": num_ctx}}
    if num_predict:
        body["options"]["num_predict"] = num_predict
    if schema:
        body["format"] = schema                 # constrained decoding: the reply must match the schema
    if model.startswith(THINKING):
        body["think"] = False
    t0 = time.perf_counter()
    r = _post("/api/chat", body, timeout=timeout)
    r["_wall_ms"] = (time.perf_counter() - t0) * 1000
    return r


def unload(model: str) -> None:
    """Free the model's memory now, instead of after Ollama's idle timer. On a laptop without a
    graphics card, two models in memory at once can push Windows into swapping to disk."""
    try:
        _post("/api/generate", {"model": model, "keep_alive": 0}, timeout=60)
    except OllamaError:
        pass


def loaded() -> list[str]:
    try:
        return [m["name"] for m in _get("/api/ps").get("models", [])]
    except OllamaError:
        return []


def embed(model: str, texts: list[str]) -> list[list[float]]:
    r = _post("/api/embed", {"model": model, "input": texts, "keep_alive": "15m", "truncate": True})
    if "embeddings" not in r:
        raise OllamaError(f"no embeddings in reply: {str(r)[:200]}")
    return r["embeddings"]
