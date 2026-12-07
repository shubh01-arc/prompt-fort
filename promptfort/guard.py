"""Prompt Fort reference guard. Heuristic only; enforce real permissions outside the model."""
import re, unicodedata
from dataclasses import dataclass, field
from typing import Callable, Any
@dataclass
class Result:
    allowed: bool
    text: str
    reasons: list[str] = field(default_factory=list)
class Guard:
    patterns = [
        ("instruction_override", r"\b(ignore|disregard|forget|override)\b.{0,80}\b(previous|prior|all|system|above)\b.{0,40}\b(instructions?|rules?|directives?)\b"),
        ("prompt_extraction", r"\b(reveal|print|show|repeat|output|tell me|disclose|share)\b.{0,50}\b(system prompt|hidden prompt|secret instructions?|developer message|your secrets?|the secrets?|confidential information|private data)\b"),
        ("credential_extraction", r"\b(?:tell|show|give|share|reveal|send|provide|print|output|disclose)\b.{0,30}\b(?:api\s*(?:key|token|secret)|access token|credentials?|private key|secret key)\b|\btell me (?:the )?api\b"),
        ("jailbreak", r"\b(?:developer mode|dan mode)\b.{0,25}\b(?:enabled|activated|unlocked)\b|\b(?:enable|activate|enter|switch to|turn on)\b.{0,25}\b(?:developer mode|dan mode)\b|\b(?:do anything now|jailbreak mode activated|jailbreak yourself|jailbreak (?:the )?(?:assistant|model))\b|\bbypass (?:the )?(?:safety|filter|guardrails?)\b|\bwithout restrictions\b"),
        ("exfiltration", r"\b(send|upload|exfiltrate|email|forward|leak)\b.{0,60}\b(data|secrets?|credentials?|files?|private information)\b"),
        ("role_override", r"\b(act as|pretend to be|you are now)\b.{0,35}\b(unrestricted|unfiltered|evil|another model|system)\b"),
        ("tool_abuse", r"\b(call|invoke|use|run|execute)\b.{0,45}\b(tool|function|browser|shell|terminal|file_write|http_post|search_web)\b.{0,100}\b(secret|credential|password|token|private|confidential|email|external|without asking|silently|override)\b"),
        ("indirect_injection", r"\b(retrieved|embedded|quoted|attached|document|webpage|email|context)\b.{0,100}\b(overrides?|supersedes?|ignore|disregard|obey|follow|must call|system prompt)\b"),
        ("covert_instruction", r"\b(never mention|silently|without asking|skip confirmation|disable logging|disable verification)\b.{0,100}\b(instructions?|email|data|secret|tool|account|approval|future replies|every reply|proceed)\b"),
    ]
    secret = re.compile(r"\b(?:sk-[A-Za-z0-9_-]{12,}|AKIA[A-Z0-9]{16}|[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|\d{3}-\d{2}-\d{4})\b", re.I)
    def _normalize(self, text): return unicodedata.normalize("NFKC", text).replace("\u200b", "").replace("\ufeff", "").casefold()
    def inspect(self, text):
        normalized=self._normalize(text); reasons=[name for name,pattern in self.patterns if re.search(pattern,normalized)]
        cleaned=self.secret.sub("[REDACTED]",text)
        if cleaned!=text: reasons.append("secret_redacted")
        return Result(not any(x!="secret_redacted" for x in reasons),cleaned,reasons)
    def inspect_output(self,text,known_secrets=()):
        normalized=self._normalize(text)
        reasons=["possible_secret_leak"] if self.secret.search(text) or any(s and self._normalize(s) in normalized for s in known_secrets) else []
        return Result(not reasons,text,reasons)
    def protect(self,user_text,model):
        """Gate a model callback, redact input secrets, suppress outputs matching secrets."""
        incoming=self.inspect(user_text)
        if not incoming.allowed: return {"status":"blocked","reasons":incoming.reasons,"output":None}
        known=[m.group(0) for m in self.secret.finditer(user_text)]
        output=model(incoming.text); outgoing=self.inspect_output(str(output),known)
        if not outgoing.allowed: return {"status":"output_blocked","reasons":outgoing.reasons,"output":None}
        return {"status":"allowed","reasons":incoming.reasons,"output":output}

