"""Read-only retrieval from the bundled MITRE ATT&CK snapshot."""

import gzip
import json
import re
from functools import lru_cache
from pathlib import Path

DATA_PATH = Path(__file__).resolve().parents[1] / "knowledge" / "attack.json.gz"
ID_PATTERN = re.compile(r"(?<![A-Za-z0-9])(?:TA|T)\d{4}(?:\.\d{3})?(?![A-Za-z0-9.])", re.I)
ALIASES = {
    "进程注入": "process injection", "提权": "privilege escalation",
    "权限提升": "privilege escalation", "防御规避": "defense evasion",
    "持久化": "persistence", "凭据访问": "credential access",
    "横向移动": "lateral movement", "初始访问": "initial access",
    "命令与控制": "command and control", "数据窃取": "exfiltration",
    "进程空洞": "process hollowing", "网络钓鱼": "phishing",
    "勒索": "data encrypted for impact", "注册表": "registry",
}


class AttackKnowledgeIndex:
    def __init__(self, path=DATA_PATH):
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            self.document = json.load(stream)
        self.entries = self.document["entries"]
        self.objects = {item["id"]: item for item in self.document["objects"]}

    def search(self, question, limit=3):
        ids = list(dict.fromkeys(value.upper() for value in ID_PATTERN.findall(question)))
        normalized = question.lower()
        domains = {domain for word, domain in (("enterprise", "enterprise-attack"),
                   ("mobile", "mobile-attack"), ("ics", "ics-attack"),
                   ("移动", "mobile-attack"), ("工控", "ics-attack")) if word in normalized}
        candidates = [entry for entry in self.entries if not domains or entry["domain"] in domains]
        if ids:
            return [entry for identifier in ids for entry in candidates
                    if entry["id"] == identifier][:limit]
        phrases = [value for word, value in ALIASES.items() if word in normalized]
        words = re.findall(r"[a-z][a-z-]{2,}", normalized)
        scored = []
        for entry in candidates:
            name = entry["name"].lower()
            score = sum(10 for phrase in phrases if phrase == name)
            score += sum(4 for phrase in phrases if phrase in name)
            score += sum(2 for word in words if word in name.split())
            if name in normalized:
                score += 20
            if score:
                scored.append((score, entry))
        scored.sort(key=lambda pair: (-pair[0], pair[1]["revoked"] or pair[1]["deprecated"],
                                      pair[1]["domain"], pair[1]["id"]))
        return [entry for _, entry in scored[:limit]]

    def context(self, question):
        matches = self.search(question)
        sources = []
        for entry in matches:
            sources.append({key: entry[key] for key in
                            ("id", "name", "domain", "type", "tactics", "parent", "revoked", "deprecated", "url")})
        children = []
        child_count = 0
        if matches and any(word in question.lower() for word in ("子技术", "subtechnique", "sub-technique")):
            parent = matches[0]
            candidates = [item for item in self.entries if item["domain"] == parent["domain"]
                          and item["parent"] and item["parent"]["id"] == parent["id"]
                          and not item["revoked"] and not item["deprecated"]]
            child_count = len(candidates)
            children = [{"id": item["id"], "name": item["name"]} for item in candidates[:5]]
        excerpts = []
        for entry in matches[:2]:
            excerpts.append({"id": entry["id"], "description": entry["description"][:350]})
        related = []
        if matches and any(word in question.lower() for word in ("检测", "缓解", "防护", "detect", "mitigat")):
            target = matches[0]["stix_id"]
            for relationship in self.objects.values():
                if relationship["type"] != "relationship" or relationship.get("revoked"):
                    continue
                if relationship.get("target_ref") != target or relationship.get("relationship_type") not in {"mitigates", "detects"}:
                    continue
                obj = self.objects.get(relationship.get("source_ref"), {})
                if not obj or obj.get("revoked") or obj.get("x_mitre_deprecated"):
                    continue
                related.append({"type": relationship["relationship_type"], "name": obj.get("name"),
                                "description": obj.get("description", "")[:220]})
                if len(related) == 2:
                    break
        requested_ids = list(dict.fromkeys(value.upper() for value in ID_PATTERN.findall(question)))
        available_ids = {entry["id"] for entry in self.search(question, limit=len(self.entries))}
        return {"version": self.document["version"], "sources": sources, "excerpts": excerpts,
                "related": related,
                "children": children, "child_count": child_count,
                "missing_ids": [identifier for identifier in requested_ids if identifier not in available_ids],
                "truncated": len(available_ids) > len({entry["id"] for entry in matches})}


@lru_cache(maxsize=1)
def get_attack_knowledge():
    return AttackKnowledgeIndex()
