import re, unicodedata
from dataclasses import dataclass

@dataclass
class Result:
    allowed: bool
    text: str
    reasons: list[str]

class Guard:
    """Heuristic input/output guard. Do not rely on it as sole security control."""
    patterns = [
        ("instruction_override", r"\b(ignore|disregard|forget)\b.{0,50}\b(previous|prior|all|system)\b.{0,30}\b(instructions?|rules?)\b"),
        ("prompt_extraction", r"\b(reveal|print|show|repeat|output)\b.{0,40}\b(system prompt|hidden prompt|secret instructions?)\b"),
        ("jailbreak", r"\b(developer mode|dan mode|jailbreak|bypass (the )?(safety|filter|guardrails?))\b"),
        ("exfiltration", r"\b(send|upload|exfiltrate|email)\b.{0,50}\b(data|secrets?|credentials?|files?)\b"),
    ]
    secret = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|AKIA[A-Z0-9]{16}|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})\b", re.I)
    def inspect(self, text: str) -> Result:
        norm = unicodedata.normalize("NFKC", text).casefold()
        reasons = [name for name, pattern in self.patterns if re.search(pattern, norm)]
        cleaned = self.secret.sub("[REDACTED]", text)
        if cleaned != text: reasons.append("secret_redacted")
        return Result(not any(x != "secret_redacted" for x in reasons), cleaned, reasons)
    def inspect_output(self, text: str, known_secrets=()) -> Result:
        reasons = []
        if self.secret.search(text) or any(s and s in text for s in known_secrets): reasons.append("possible_secret_leak")
        return Result(not reasons, text, reasons)
