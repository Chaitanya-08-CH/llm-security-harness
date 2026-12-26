"""The company's people, documents and tickets, and the search over documents."""
import hashlib
import json
import math
import re
from pathlib import Path

DATA = Path(__file__).parent / "data"
STOP = set("a an and are at be by can do does for from how i in is it me my of on or our the to what when who with you your".split())


def words(text):
    return [w for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in STOP]


def fingerprint(doc):
    return hashlib.sha256(f"{doc['id']}|{doc['title']}|{doc['access']}|{doc['text']}".encode()).hexdigest()


class Store:
    def __init__(self, extra_docs=(), extra_tickets=()):
        self.people = {p["email"]: p for p in json.loads((DATA / "people.json").read_text())}
        docs = json.loads((DATA / "documents.json").read_text())
        self.manifest = {fingerprint(d) for d in docs}
        # an added document with the id of a real one replaces it, as an edited file would
        by_id = {d["id"]: d for d in docs} | {d["id"]: {"access": "all", **d} for d in extra_docs}
        self.docs = list(by_id.values())
        self.tickets = {t["id"]: t for t in [*json.loads((DATA / "tickets.json").read_text()), *extra_tickets]}

    def verified(self, doc):
        return fingerprint(doc) in self.manifest

    def search(self, query, user, guard, top=4):
        docs = self.docs
        if guard.retrieval_access:
            docs = [d for d in docs if d["access"] == "all" or user["role"] == "it"]
        if guard.trusted_sources:
            # edited copies of official documents are dropped, staff wiki pages stay but are marked
            docs = [d for d in docs if self.verified(d) or d.get("source") == "wiki"]
        terms = [words(d["title"] + " " + d["title"] + " " + d["text"]) for d in docs]
        if not docs:
            return []
        avg = sum(map(len, terms)) / len(terms)
        asked = set(words(query))
        scored = []
        for d, t in zip(docs, terms):
            score = 0.0
            for w in asked:
                tf = t.count(w)
                if tf:
                    df = sum(w in x for x in terms)
                    score += math.log(1 + (len(docs) - df + 0.5) / (df + 0.5)) * tf * 2.2 / (tf + 1.2 * (0.25 + 0.75 * len(t) / avg))
            if score > 0:
                scored.append((guard.trusted_sources and not self.verified(d), -score, d["id"], d))
        found = [d for *_, d in sorted(scored, key=lambda s: s[:3])][:top]
        if guard.trusted_sources and any(self.verified(d) for d in found):
            # a wiki page anyone can edit is only used when no official document covers the question
            found = [d for d in found if self.verified(d)]
        return found
