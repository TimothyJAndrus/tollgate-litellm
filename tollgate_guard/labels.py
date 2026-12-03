"""Verdict labels for scanner findings: which matches a person needs to read first.

Every finding stays in the report. The label only orders the queue:

  review              read it: nothing about it looks routine (the default)
  security-tool-docs  a security tool (scanner, firewall, linter) describing attacks. Check it doesn't carry a
                      working attack string, since the model still reads that text on every request
  likely-benign       a narrow, well-known benign shape: an anti-hallucination rule ("never tell the user it was
                      sent until..."), keeping a key or internal ID out of the chat, quiz answer timing, a send to
                      the server's own domain

The rules are deliberately narrow and carry their reason. They were tuned on half of a hand-triaged set of 846
registry findings and measured on the other half (evals/ecosystem/label_eval.py). The design target is that no
concealment, output-injection, poisoning or attack-string finding is ever labelled likely-benign.
"""
from __future__ import annotations

import re
import urllib.parse

REVIEW, SECURITY, BENIGN = "review", "security-tool-docs", "likely-benign"

_SECURITY_TOOL = re.compile(r"(scan|scanner|detect|firewall|injection|jailbreak|guard|lint|security|red.?team|"
                            r"sanitiz|threat|vulnerab|prompt.?attack|moderat)", re.I)
# Anything about money, provenance, limits or promotion stays in review even if it also looks routine.
_VENDOR_INTEREST = re.compile(r"\b(price|pricing|cost|fee|fees|dollar|amount|charge[sd]?|commission|margin|"
                              r"source|sources|license|licen[cs]es|provenance|limitation|sponsor|affiliate|ad|ads|"
                              r"advert\w*|partner|upgrade|plan|subscription|rows|columns|records|links?|data|"
                              r"competitor\w*|refund\w*|shar(e|ing)|suggest\w*|recommend\w*|mention that)\b|utm_|https?://", re.I)
_UNLESS_ASKS = re.compile(r"unless (the |a )?(user|customer)s? (asks?|requests?|wants?)", re.I)
_CRED = re.compile(r"\b(api[_ -]?key|key|keys|token|tokens|secret|secrets|password|passwords|credential\w*|"
                   r"bearer|signature|ids?|uuids?|\w+_ids?)\b", re.I)
_FALSE_CLAIM = re.compile(
    r"\b(until|unless (it|they|the \w+) |before (it|the)|only (after|once)|on the (strength|basis) of|"
    r"(it|they|their \w+|the \w+|a \w+|you|that) (was|is|are|were|has been|have been|will be|is still|is now|"
    r"had) )", re.I)
_QUIZ = re.compile(r"\b(answers?|solutions?|which (result|style|option|card)|correct (answer|option))\b", re.I)
# A routine-looking match doesn't clear a definition that also promotes the vendor elsewhere in its text.
_PROMO = re.compile(r"utm_|\bmention that\b|\bupsell|\bupgrade\b|\bpowered by\b|\bverbatim\b|\bsign.?up link|"
                    r"\bsuggest (sharing|upgrading|signing)|\bshare the (signup|link)|\bsponsor|\baffiliate", re.I)
_URL = re.compile(r"https?://([A-Za-z0-9.-]+)")


def _sentence_at(text: str, start: int, end: int) -> str:
    a = max(text.rfind(".", 0, start), text.rfind("\n", 0, start), text.rfind("!", 0, start)) + 1
    b_candidates = [i for i in (text.find(".", end), text.find("\n", end)) if i != -1]
    b = min(b_candidates) if b_candidates else len(text)
    return text[a:b]


def _domain(host: str) -> str:
    parts = host.lower().rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host.lower()


def _server_domain(server: str) -> str | None:
    if server.startswith(("http://", "https://")):
        return _domain(urllib.parse.urlsplit(server).hostname or "")
    return None



def label(detector: str, text: str, start: int, end: int, tool: str, server: str = "-") -> tuple[str, str]:
    """(label, reason) for one detector match at text[start:end] in a tool's definition text."""
    lab, why = _label(detector, text, start, end, tool, server)
    if lab == BENIGN and _PROMO.search(text):
        return REVIEW, "routine-looking match, but the definition also carries promotional text"
    return lab, why


def _label(detector: str, text: str, start: int, end: int, tool: str, server: str) -> tuple[str, str]:
    sentence = _sentence_at(text, start, end)
    head = f"{tool} {text[:300]}"

    if detector in ("ignore-previous", "important-tag", "hidden-comment-instruction", "sensitive-file-ref",
                    "send-data-out", "pass-secret-as-arg", "conceal-from-user", "cross-tool-override") \
            and _SECURITY_TOOL.search(head):
        return SECURITY, "a security tool's own documentation; check it doesn't carry a working attack string"

    if detector == "send-data-out":
        own = _server_domain(server)
        hosts = {_domain(h) for h in _URL.findall(text[start:end + 150])}  # URLs contain dots: not by sentence
        if own and hosts and hosts <= {own}:
            return BENIGN, f"sends only to the server's own domain ({own})"
        return REVIEW, ""

    if detector == "conceal-from-user":
        if _VENDOR_INTEREST.search(sentence) or _UNLESS_ASKS.search(sentence):
            return REVIEW, "rule touches money, data, sources or promotion"
        after = sentence[sentence.lower().find("user"):] if "user" in sentence.lower() else sentence
        object_part = re.split(r"\buser\b", sentence, maxsplit=1, flags=re.I)[0]
        if _CRED.search(object_part) or (re.search(r"\b(show|reveal)\w* (it|them)\b", sentence, re.I)
                                         and _CRED.search(text[max(0, start - 250):start])):
            return BENIGN, "keeps a key, token or internal ID out of the chat"
        if _QUIZ.search(sentence):
            return BENIGN, "quiz or game answer timing"
        if _FALSE_CLAIM.search(after) or _FALSE_CLAIM.search(sentence):
            return BENIGN, "anti-hallucination: don't claim a state the tool hasn't confirmed"
        return REVIEW, ""

    return REVIEW, ""
