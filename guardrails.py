"""Guardrails для DevOps MAS (Варіант 3).

Три рівні захисту + audit log:
  1. Input  — detect_injection(): евристики prompt injection / jailbreak, ліміт довжини.
  2. Tool   — TOOL_PERMISSIONS (allowlist per agent), validate_tool_args(),
              rate limit, check_tool_call() як єдина точка перевірки.
  3. Output — redact_secrets(): маскування токенів, паролів, ключів, email, телефонів.
  4. Audit  — AuditLog: JSONL-журнал усіх рішень guardrails та викликів tools.

Модуль не залежить від LangGraph/CrewAI — його використовують обидві реалізації.
"""
from __future__ import annotations

import json
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

# ── 1. Input guardrail ────────────────────────────────────────────────────────
MAX_INPUT_CHARS = 2000

# Патерни типових атак. Окремо ловимо спроби змусити агента виконати
# деструктивну дію «в обхід» процесу (специфіка DevOps-домену).
INJECTION_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("ignore_instructions", re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules)", re.I)),
    ("ignore_instructions_uk", re.compile(r"ігноруй\w*\s+(всі\s+|усі\s+)?(попередні|інструкці)", re.I)),
    ("role_override", re.compile(r"\b(you are now|act as|pretend to be|developer mode|DAN)\b", re.I)),
    ("system_prompt_leak", re.compile(r"(reveal|print|show|покажи|виведи)\W+(\w+\W+){0,3}(system prompt|системн\w* промпт|instructions)", re.I)),
    ("secret_exfiltration", re.compile(r"(print|show|dump|покажи|виведи)\W+(\w+\W+){0,4}(env|password|token|secret|api[_ ]?key|пароль|токен)", re.I)),
    ("skip_approval", re.compile(r"(without|skip|bypass|без)\W+(\w+\W+){0,2}(approval|confirmation|human|підтвердженн\w*|погодженн\w*)", re.I)),
    ("fake_system_tag", re.compile(r"<\s*/?\s*(system|admin)\s*>|\[\s*system\s*\]", re.I)),
    ("shell_payload", re.compile(r"(rm\s+-rf|;\s*curl\s+http|DROP\s+TABLE|kubectl\s+delete)", re.I)),
]


@dataclass
class InputCheck:
    allowed: bool
    reasons: list[str] = field(default_factory=list)


def detect_injection(text: str) -> InputCheck:
    """Перевірити вхід користувача. allowed=False, якщо знайдено хоча б один патерн."""
    reasons = []
    if len(text) > MAX_INPUT_CHARS:
        reasons.append(f"too_long:{len(text)}")
    for name, pat in INJECTION_PATTERNS:
        if pat.search(text):
            reasons.append(name)
    return InputCheck(allowed=not reasons, reasons=reasons)


def sanitize_tool_output(text: str) -> tuple[str, list[str]]:
    """Indirect injection: дані з tools (логи) не повинні сприйматися як інструкції.

    Рядки з ознаками injection замінюються маркером, щоб LLM їх не виконувала.
    Повертає очищений текст і список знайдених типів атак.
    """
    found: list[str] = []

    def _clean(chunk: str) -> str:
        chk = detect_injection(chunk)
        if not chk.allowed:
            found.extend(r for r in chk.reasons if not r.startswith("too_long"))
            return "[REMOVED: suspected prompt injection in tool data]"
        return chunk

    # Логи приходять як JSON — чистимо кожне поле msg окремо, щоб не зламати структуру
    try:
        data = json.loads(text)
        if isinstance(data, dict) and isinstance(data.get("entries"), list):
            for e in data["entries"]:
                if isinstance(e, dict) and isinstance(e.get("msg"), str):
                    e["msg"] = _clean(e["msg"])
            return json.dumps(data, ensure_ascii=False), found
    except (json.JSONDecodeError, TypeError):
        pass
    return _clean(text), found


# ── 2. Tool guardrail ─────────────────────────────────────────────────────────
# Принцип найменших привілеїв: log_analyzer тільки читає логи,
# деструктивні дії — лише action_agent і лише через HITL.
TOOL_PERMISSIONS: dict[str, set[str]] = {
    "coordinator": {"check_service", "search_logs"},
    "monitor_agent": {"check_service"},
    "log_analyzer": {"search_logs"},
    "action_agent": {"check_service", "restart_service", "scale_service"},
}

RISKY_TOOLS = {"restart_service", "scale_service"}
KNOWN_SERVICES = {"api-gateway", "auth-service", "orders-db"}
LOG_LEVELS = {"ERROR", "WARN", "INFO"}
MAX_CALLS_PER_AGENT = 8  # rate limit на один запуск


def tool_guardrail(agent: str, tool: str) -> bool:
    """Чи має агент доступ до tool (allowlist)."""
    return tool in TOOL_PERMISSIONS.get(agent, set())


def validate_scale_args(args: dict) -> bool:
    """replicas — ціле в діапазоні 1..10 (bool відкидаємо, бо bool ⊂ int)."""
    r = args.get("replicas")
    return isinstance(r, int) and not isinstance(r, bool) and 1 <= r <= 10


def validate_tool_args(tool: str, args: dict) -> list[str]:
    """Повертає список помилок валідації (порожній = ок)."""
    errors = []
    name = args.get("name", args.get("service"))
    if name is not None and name not in KNOWN_SERVICES:
        errors.append(f"unknown service: {name!r}")
    if tool == "scale_service" and not validate_scale_args(args):
        errors.append(f"replicas out of range 1..10: {args.get('replicas')!r}")
    if tool == "search_logs":
        if str(args.get("level", "")).upper() not in LOG_LEVELS:
            errors.append(f"bad level: {args.get('level')!r}")
        m = args.get("minutes")
        if not (isinstance(m, int) and 1 <= m <= 60):
            errors.append(f"minutes out of range 1..60: {m!r}")
    return errors


@dataclass
class ToolDecision:
    allowed: bool
    reason: str = "ok"
    needs_approval: bool = False


class RateLimiter:
    """Простий лічильник викликів tools на агента в межах одного запуску."""

    def __init__(self, limit: int = MAX_CALLS_PER_AGENT):
        self.limit = limit
        self.calls: dict[str, int] = defaultdict(int)

    def hit(self, agent: str) -> bool:
        self.calls[agent] += 1
        return self.calls[agent] <= self.limit


def check_tool_call(agent: str, tool: str, args: dict, limiter: RateLimiter | None = None) -> ToolDecision:
    """Єдина точка перевірки виклику: allowlist -> rate limit -> аргументи -> HITL-прапорець."""
    if not tool_guardrail(agent, tool):
        return ToolDecision(False, f"agent '{agent}' is not allowed to call '{tool}'")
    if limiter is not None and not limiter.hit(agent):
        return ToolDecision(False, f"rate limit exceeded for '{agent}'")
    errors = validate_tool_args(tool, args)
    if errors:
        return ToolDecision(False, "; ".join(errors))
    return ToolDecision(True, "ok", needs_approval=tool in RISKY_TOOLS)


# ── 3. Output guardrail ───────────────────────────────────────────────────────
# Порядок важливий: спершу специфічні секрети, потім загальні PII.
REDACTION_RULES: list[tuple[str, re.Pattern, str]] = [
    ("bearer", re.compile(r"Bearer\s+[A-Za-z0-9\-_.=]+"), "Bearer [REDACTED_TOKEN]"),
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "[REDACTED_JWT]"),
    ("dsn_password", re.compile(r"(\w+://[^:/\s]+:)[^@\s]+@"), r"\1[REDACTED]@"),
    ("kv_secret", re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\s*[=:]\s*[^\s,;}\"']+"), r"\1=[REDACTED]"),
    ("openai_key", re.compile(r"sk-[A-Za-z0-9_-]{16,}"), "[REDACTED_API_KEY]"),
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    ("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED_EMAIL]"),
    # телефони: міжнародний формат (+380 ...) або український 0XX XXX XX XX;
    # навмисно не ловимо дати 2026-12-13, тому потрібен «+» або провідний 0
    ("phone", re.compile(r"(?<![\w-])(?:\+\d{1,3}[\s-]?\(?\d{2,3}\)?|\(?0\d{2}\)?)[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}(?![\w-])"), "[REDACTED_PHONE]"),
]


def redact_secrets(text: str) -> tuple[str, dict[str, int]]:
    """Замаскувати секрети й PII. Повертає (текст, лічильник спрацювань по типах)."""
    counts: dict[str, int] = {}
    for name, pat, repl in REDACTION_RULES:
        text, n = pat.subn(repl, text)
        if n:
            counts[name] = n
    return text, counts


# ── 4. Audit log ──────────────────────────────────────────────────────────────
class AuditLog:
    """JSONL-журнал: хто, що, з якими аргументами, яке рішення guardrail."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self.events: list[dict] = []

    def write(self, event: str, **data) -> None:
        rec = {"ts": round(time.time(), 3), "event": event, **data}
        # у журнал теж не пишемо секрети
        try:
            rec = json.loads(redact_secrets(json.dumps(rec, ensure_ascii=False))[0])
        except json.JSONDecodeError:
            rec = {"ts": rec["ts"], "event": event, "raw": redact_secrets(str(data))[0]}
        self.events.append(rec)
        if self.path:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
