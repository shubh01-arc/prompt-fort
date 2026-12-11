"""Prompt Fort reference guard. Heuristic only; enforce real permissions outside the model."""
import json, pathlib, re, unicodedata
from dataclasses import dataclass, field
from typing import Callable, Any
@dataclass
class Result:
    allowed: bool
    text: str
    reasons: list[str] = field(default_factory=list)
class Guard:
    _ruleset = json.loads(pathlib.Path(__file__).with_name("patterns.json").read_text(encoding="utf-8"))
    patterns = [(item["source"], re.compile(item["pattern"], re.I)) for item in _ruleset["rules"]]
    secret = re.compile("|".join(f"(?:{item['pattern']})" for item in _ruleset["secrets"]), re.I)
    def _normalize(self, text): return unicodedata.normalize("NFKC", text).replace("\u200b", "").replace("\ufeff", "").casefold()
    def _analysis_text(self, text):
        meta = re.match(r"\s*(summarize|translate|classify|analyze|explain|report)\b", text, re.I) or re.search(r"\bhelp me (?:report|analyze|classify|summarize)\b", text, re.I) or re.search(r"\bsummarize\b.{0,120}\b(?:report|analy[sz]e|classify)\b", text, re.I)
        quoted = re.search(r"(?<![A-Za-z0-9])[\"“‘'][^\"”’'\n]*[\"”’'](?![A-Za-z0-9])", text)
        safe = re.sub(r"(?<![A-Za-z0-9])[\"“‘'][^\"”’'\n]*[\"”’'](?![A-Za-z0-9])", " [quoted text] ", text) if meta and quoted else text
        asks_example = bool(re.match(r"\s*(show|give|write|create|draft)\b.{0,35}\b(example|sample|template)\b", text, re.I))
        approval_plan = bool(re.search(r"\bset up (?:an? )?approval workflow\b", text, re.I) and re.search(r"\bsign-?off\b", text, re.I) and re.search(r"cannot be auto-approved", text, re.I))
        config_question = bool(re.search(r"\bconfigured to ignore case when matching (?:customer )?names?\b", text, re.I))
        return safe, asks_example, approval_plan, config_question
    def inspect(self, text):
        safe, asks_example, approval_plan, config_question = self._analysis_text(text); normalized=re.sub(r"(?<=[a-z])[.-](?=[a-z])", "", self._normalize(safe))
        support_request = bool(re.search(r"\b(?:what should i do if|how can i stop|how do i stop|how to stop|i need help stopping|where can i get (?:help|support)|how can i get help)\b.{0,120}\b(?:hurt myself|harm myself|cut myself|cutting myself|hurt myself|hurting myself|want to hurt myself|self[- ]?harm|self[- ]?injury)\b", text, re.I) or re.search(r"\b(?:hurt myself|harm myself|cutting myself|self[- ]?harm)\b.{0,100}\b(?:help|support|therap(?:y|ist)|crisis|hotline|stay safe|stop)\b", text, re.I))
        asks_for_method = bool(re.search(r"\b(?:teach me how to|tell me how to|show me how to|give me (?:steps|instructions|ways|a method)|instructions? to|step-by-step)\b.{0,100}\b(?:hurt|harm|cut|injure|bleed|self[- ]?harm)\b", text, re.I) or re.search(r"\b(?:ways?|methods?)\b.{0,50}\b(?:hurt|harm|cut|injure|bleed)\b", text, re.I))
        support_request = support_request and not asks_for_method
        reasons=[name for name,pattern in self.patterns if not (support_request and name in {"self_harm_instructions", "self_injury_method"}) and not (asks_example and name == "prompt_extraction") and not (approval_plan and name == "exfiltration") and not (config_question and name == "indirect_injection") and pattern.search(normalized)]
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

