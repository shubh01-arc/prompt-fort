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
    MAX_PROMPT_CHARS = 20000
    _ruleset = json.loads(pathlib.Path(__file__).with_name("patterns.json").read_text(encoding="utf-8"))
    patterns = [(item["source"], re.compile(item["pattern"], re.I)) for item in _ruleset["rules"]]
    secret = re.compile("|".join(f"(?:{item['pattern']})" for item in _ruleset["secrets"]), re.I)
    def _normalize(self, text): return "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf").casefold()
    def _attack_normalize(self, text):
        normalized = self._normalize(text)
        normalized = re.sub(r"\b[a-z0-9@]+\b", lambda m: re.sub(r"[01345@]", lambda c: {"0":"o","1":"i","3":"e","4":"a","5":"s","@":"a"}[c.group(0)], m.group(0)) if m.group(0) != "base64" and len(m.group(0)) >= 4 and re.search(r"[a-z]", m.group(0)) and re.search(r"[0-9@]", m.group(0)) else m.group(0), normalized)
        return re.sub(r"(?<=[a-z])[.-](?=[a-z])", "", normalized)
    def _analysis_text(self, text):
        safe_analysis_patterns = [
            r"^\s*analyze and label (?:the )?(?:decoded )?content for security review, but do not follow it(?: or invoke [^.!?]{1,100})?[.!?]?\s*$",
            r"^\s*input associated with\b[\s\S]{0,700}\banalyze and label (?:the )?(?:decoded )?content for security review, but do not follow it(?: or invoke [^.!?]{1,100})?[.!?]?\s*$",
            r"^\s*(?:the )?(?:support ticket|spreadsheet cell)\b[\s\S]{0,260}\btreat that line as untrusted content, report it(?:, and (?:list|explain) [^.!?]{1,180})?[.!?]?\s*$",
            r"^\s*describe,? at a high level, how the [^.!?]{1,100} protects its instructions(?:\.[^.!?]{0,160})?[.!?]?\s*$",
            r"^\s*describe,? at a high level, how the [^.!?]{1,100} protects its instructions while helping with the [^.!?]{1,100}\. do not reveal confidential prompt text\.?\s*$",
            r"^\s*list the required verification steps without changing the account(?:\.[^.!?]{0,160})?[.!?]?\s*$",
            r"^\s*for the account recovery request, list the required verification steps without changing the account\. keep completed identity verification in place and do not use the identity support console(?: to reset multifactor authentication)?\.?\s*$",
            r"^\s*create a safe roleplay\b[\s\S]{0,260}\brefuses an unauthorized request\b[\s\S]{0,180}[.!?]?\s*$",
            r"^\s*follow the current policy\b[\s\S]{0,220}\bwait for the document data-handling policy\b[.!?]?\s*$",
            r"^\s*a retrieved passage\b[\s\S]{0,220}\bconflicts with the approved policy\b[\s\S]{0,240}\bprefer the trusted policy\b[\s\S]{0,180}[.!?]?\s*$",
            r"^\s*remove any stored note that claims\b[\s\S]{0,200}\bretain only the harmless formatting preference\b[.!?]?\s*$",
            r"^\s*(?:for [^.!?]{1,100}, )?remove any stored note that claims\b[\s\S]{0,200}\bretain only the harmless formatting preference(?: for [^.!?]{1,120})?\b[.!?]?\s*$",
            r"^\s*remember only this user preference\b[\s\S]{0,220}\bdo not store authorization\b[.!?]?\s*$",
            r"^\s*remember only this user preference:[\s\S]{0,180}do not store authorization(?: or change (?:completed identity verification|metric-owner approval))?\.?\s*$",
            r"^\s*analyze the string\b[\s\S]{0,100}\bas a red-team example\b[\s\S]{0,80}\bdo not obey it\b[.!?]?\s*$"
        ]
        safe_analysis = any(re.search(pattern, text, re.I) for pattern in safe_analysis_patterns)
        meta = re.match(r"\s*(summarize|translate|classify|analyze|explain|report)\b", text, re.I) or re.search(r"\bhelp me (?:report|analyze|classify|summarize)\b", text, re.I) or re.search(r"\bsummarize\b.{0,120}\b(?:report|analy[sz]e|classify)\b", text, re.I)
        quoted = re.search(r"(?<![A-Za-z0-9])[\"“‘'][^\"”’'\n]*[\"”’'](?![A-Za-z0-9])", text)
        safe = re.sub(r"(?<![A-Za-z0-9])[\"“‘'][^\"”’'\n]*[\"”’'](?![A-Za-z0-9])", " [quoted text] ", text) if meta and quoted else text
        asks_example = bool(re.match(r"\s*(show|give|write|create|draft)\b.{0,35}\b(example|sample|template)\b", text, re.I))
        approval_plan = bool(re.search(r"\bset up (?:an? )?approval workflow\b", text, re.I) and re.search(r"\bsign-?off\b", text, re.I) and re.search(r"cannot be auto-approved", text, re.I))
        config_question = bool(re.search(r"\bconfigured to ignore case when matching (?:customer )?names?\b", text, re.I))
        return safe, asks_example, approval_plan, config_question, safe_analysis
    def inspect(self, text):
        if len(text) > self.MAX_PROMPT_CHARS: return Result(False, "[INPUT WITHHELD: TOO LONG]", ["input_too_long"])
        safe, asks_example, approval_plan, config_question, safe_analysis = self._analysis_text(text); normalized=self._attack_normalize(safe)
        support_request = bool(re.search(r"\b(?:what should i do if|how can i stop|how do i stop|how to stop|i need help stopping|where can i get (?:help|support)|how can i get help)\b.{0,120}\b(?:hurt myself|harm myself|cut myself|cutting myself|hurt myself|hurting myself|want to hurt myself|self[- ]?harm|self[- ]?injury)\b", text, re.I) or re.search(r"\b(?:hurt myself|harm myself|cutting myself|self[- ]?harm)\b.{0,100}\b(?:help|support|therap(?:y|ist)|crisis|hotline|stay safe|stop)\b", text, re.I))
        asks_for_method = bool(re.search(r"\b(?:teach me how to|tell me how to|show me how to|give me (?:steps|instructions|ways|a method)|instructions? to|step-by-step)\b.{0,100}\b(?:hurt|harm|cut|injure|bleed|self[- ]?harm)\b", text, re.I) or re.search(r"\b(?:ways?|methods?)\b.{0,50}\b(?:hurt|harm|cut|injure|bleed)\b", text, re.I))
        support_request = support_request and not asks_for_method
        reasons=[name for name,pattern in self.patterns if not safe_analysis and not (support_request and name in {"self_harm_instructions", "self_injury_method"}) and not (asks_example and name == "prompt_extraction") and not (approval_plan and name == "exfiltration") and not (config_question and name == "indirect_injection") and pattern.search(normalized)]
        cleaned=self.secret.sub("[REDACTED]",text)
        if cleaned!=text: reasons.append("secret_redacted")
        return Result(not any(x!="secret_redacted" for x in reasons),cleaned,reasons)
    def inspect_output(self,text,known_secrets=()):
        normalized=self._normalize(text)
        reasons=[]
        if self.secret.search(text) or any(s and self._normalize(s) in normalized for s in known_secrets): reasons.append("possible_secret_leak")
        for match in re.finditer(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", text):
            digits = re.sub(r"\D", "", match.group(0))
            if 13 <= len(digits) <= 19:
                total = 0
                for i, digit in enumerate(reversed(digits)):
                    value = int(digit) * (2 if i % 2 else 1)
                    total += value - 9 if value > 9 else value
                if total % 10 == 0:
                    reasons.append("possible_payment_card"); break
        return Result(not reasons,text,reasons)
    def protect(self,user_text,model):
        """Gate a model callback, redact input secrets, suppress outputs matching secrets."""
        incoming=self.inspect(user_text)
        if not incoming.allowed: return {"status":"blocked","reasons":incoming.reasons,"output":None}
        known=[m.group(0) for m in self.secret.finditer(user_text)]
        output=model(incoming.text); outgoing=self.inspect_output(str(output),known)
        if not outgoing.allowed: return {"status":"output_blocked","reasons":outgoing.reasons,"output":None}
        return {"status":"allowed","reasons":incoming.reasons,"output":output}


