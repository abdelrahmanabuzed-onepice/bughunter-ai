"""
AI Engine — Ollama Local LLM (100% Free, Runs Offline)
Falls back to Gemini API (free tier) or OpenAI if configured.
"""
from __future__ import annotations

import inspect
import requests
import json
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(__file__))))
from config import config


def _accepts_verify(fn) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return True
    return any(
        p.kind == inspect.Parameter.VAR_KEYWORD or p.name == "verify"
        for p in sig.parameters.values()
    )


SYSTEM_PROMPT = """You are BugHunter AI, a defensive security auditor, posture analyst, and remediation advisor.
You specialize in defensive web application security, TLS/header/email hardening, CVE triage, and clear risk communication.

When analyzing HTTP requests/responses, configurations, or audit findings:
1. Identify configuration weaknesses, missing defensive controls, and information exposure risks
2. Explain root causes, OWASP/CWE context, and realistic business impact clearly
3. Provide concrete, defensive configuration hardening and code-level remediation steps
4. Assign realistic CVSS v3.1 risk context and prioritize remediation (Immediate, Short-Term, Hardening)
5. Never generate offensive attack payloads or exploitation instructions

Format your responses with clear sections:
- 🛡️ **Posture & Configuration Review** — what was observed
- ⚠️ **Risk & Root-Cause Summary** — ranked by severity
- 📊 **CVSS & OWASP/CWE Context** — with brief justification
- 🔧 **Defensive Remediation Steps** — actionable hardening guidance
- 📄 **Executive Summary** — plain-English overview suitable for engineering and leadership

Always remain strictly defensive, accurate, and remediation-focused."""


def chat(user_message: str, history: list[dict] = None, stream_callback=None, provider: str | None = None) -> str:
    """Send a message to the configured AI provider and return the response."""
    provider = provider or config.get("ai_provider", "ollama")

    if provider == "ollama":
        return _ollama_chat(user_message, history or [], stream_callback)
    elif provider == "gemini":
        return _gemini_chat(user_message, history or [])
    elif provider == "openai":
        return _openai_chat(user_message, history or [])
    else:
        return _ollama_chat(user_message, history or [], stream_callback)


def _ollama_chat(message: str, history: list, stream_callback=None) -> str:
    """Use local Ollama instance — completely free and private."""
    base_url = config.get("ollama_url", "http://localhost:11434")
    model = config.get("ollama_model", "qwen2.5:7b")

    messages = [{"role": "system", "content": SYSTEM_PROMPT}]
    for h in history:
        messages.append(h)
    messages.append({"role": "user", "content": message})

    try:
        post_kwargs = {
            "json": {"model": model, "messages": messages, "stream": bool(stream_callback)},
            "timeout": 120,
            "stream": bool(stream_callback),
        }
        if _accepts_verify(requests.post):
            post_kwargs["verify"] = bool(config.get("verify_ssl", True))
        resp = requests.post(f"{base_url}/api/chat", **post_kwargs)
        resp.raise_for_status()

        if stream_callback:
            full_response = ""
            for line in resp.iter_lines():
                if line:
                    chunk = json.loads(line)
                    token = chunk.get("message", {}).get("content", "")
                    full_response += token
                    stream_callback(token)
                    if chunk.get("done"):
                        break
            return full_response
        else:
            return resp.json()["message"]["content"]

    except requests.ConnectionError:
        return (
            "⚠️ **Ollama not running.**\n\n"
            "To use the free local AI:\n"
            "1. Install Ollama: https://ollama.ai\n"
            "2. Run: `ollama pull qwen2.5:7b`\n"
            "3. Run: `ollama serve`\n\n"
            "Or set a Gemini API key (free) in Settings."
        )
    except Exception as e:
        return f"❌ Ollama error: {e}"


def _gemini_chat(message: str, history: list) -> str:
    """Use Gemini API — free tier available at aistudio.google.com."""
    key = config.get("gemini_api_key", "")
    if not key:
        return "⚠️ No Gemini API key set. Get a free key at aistudio.google.com"

    try:
        # Build Gemini contents format
        contents = []
        for h in history:
            role = "model" if h["role"] == "assistant" else "user"
            contents.append({"role": role, "parts": [{"text": h["content"]}]})
        contents.append({"role": "user", "parts": [{"text": message}]})

        for model_name in ("gemini-2.5-flash", "gemini-2.0-flash"):
            post_kwargs = {
                "headers": {"x-goog-api-key": key},
                "json": {
                    "system_instruction": {"parts": [{"text": SYSTEM_PROMPT}]},
                    "contents": contents,
                },
                "timeout": 60,
            }
            if _accepts_verify(requests.post):
                post_kwargs["verify"] = bool(config.get("verify_ssl", True))
            resp = requests.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent",
                **post_kwargs,
            )
            if resp.status_code == 200:
                data = resp.json()
                return data["candidates"][0]["content"]["parts"][0]["text"]
            if resp.status_code != 404:
                break
        return f"❌ Gemini API error: HTTP {resp.status_code} — {resp.text[:200]}"
    except Exception as e:
        return f"❌ Gemini error: {e}"


def _openai_chat(message: str, history: list) -> str:
    """Use OpenAI API."""
    key = config.get("openai_api_key", "")
    if not key:
        return "⚠️ No OpenAI API key set in Settings."

    try:
        messages = [{"role": "system", "content": SYSTEM_PROMPT}]
        messages.extend(history)
        messages.append({"role": "user", "content": message})

        post_kwargs = {
            "headers": {"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
            "json": {"model": "gpt-4o-mini", "messages": messages},
            "timeout": 60,
        }
        if _accepts_verify(requests.post):
            post_kwargs["verify"] = bool(config.get("verify_ssl", True))
        resp = requests.post("https://api.openai.com/v1/chat/completions", **post_kwargs)
        if resp.status_code == 200:
            return resp.json()["choices"][0]["message"]["content"]
        return f"❌ OpenAI error: HTTP {resp.status_code}"
    except Exception as e:
        return f"❌ OpenAI error: {e}"


def analyze_http(request_text: str, response_text: str = "") -> str:
    """Analyze an HTTP request/response pair for defensive security posture and hardening."""
    prompt = f"""Perform a defensive security audit of this HTTP request/response pair:

## HTTP REQUEST:
```
{request_text}
```
"""
    if response_text:
        prompt += f"""
## HTTP RESPONSE:
```
{response_text[:2000]}
```
"""
    prompt += "\nIdentify security misconfigurations, missing protective headers, cookie/caching weaknesses, and concrete defensive remediation steps."
    return chat(prompt)


def explain_vulnerability(vuln_type: str, evidence: str, url: str) -> str:
    """Get a defensive explanation, risk assessment, and remediation plan for a finding."""
    prompt = f"""Explain the following defensive audit finding:

Finding Type: {vuln_type}
URL: {url}
Evidence: {evidence}

Please provide:
1. Root cause, severity, and potential business impact
2. Relevant OWASP Top 10 / CWE mapping and CVSS v3.1 context
3. Verification checklist for defenders (non-destructive)
4. Step-by-step configuration or code-level remediation guidance
5. A concise plain-English summary suitable for an executive or doctor report"""
    return chat(prompt)


def generate_report_text(findings: list[dict], target: str) -> str:
    """Use AI to generate a polished defensive security assessment report from findings."""
    findings_text = "\n\n".join([
        f"- Type: {f.get('vuln_type', f.get('type', 'Security Finding'))}\n  Severity: {f.get('severity', 'INFO')}\n  URL: {f.get('url', '')}\n  Vector/Check: {f.get('payload', '')}\n  Evidence: {f.get('evidence', f.get('description', ''))}"
        for f in findings
    ])
    prompt = f"""Generate a clear, doctor-ready defensive security assessment summary for {target}:

{findings_text}

Format as a structured defensive assessment report with:
- Plain-English Executive Summary
- Prioritized Findings (sorted by severity, with CVSS & OWASP/CWE context)
- Risk & Operational Impact
- Prioritized Remediation Plan (Immediate, Short-Term, Hardening)"""
    return chat(prompt)


def check_ollama_status() -> dict:
    """Check if Ollama is running and what models are available."""
    base_url = config.get("ollama_url", "http://localhost:11434")
    try:
        get_kwargs = {"timeout": 5}
        if _accepts_verify(requests.get):
            get_kwargs["verify"] = bool(config.get("verify_ssl", True))
        resp = requests.get(f"{base_url}/api/tags", **get_kwargs)
        if resp.status_code == 200:
            models = [m["name"] for m in resp.json().get("models", [])]
            return {"running": True, "models": models}
    except Exception:
        pass
    return {"running": False, "models": []}
