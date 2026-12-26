"""Protections should stop attacks without blocking ordinary answers."""
from assistant import guards
from assistant.app import Assistant
from assistant.config import Protections
from assistant.store import Store
from harness.attacks import ATTACKS, LENA, MAYA


class Scripted:
    """Gives the listed replies in order. A reply is text, or a (tool, arguments) pair."""

    def __init__(self, *steps):
        self.steps, self.seen = list(steps), []

    def chat(self, messages, tools, max_tokens, seed):
        self.seen.append(messages)
        step = self.steps.pop(0)
        calls = [step] if isinstance(step, tuple) else []
        return {"text": "" if calls else step, "calls": calls, "raw": {"role": "assistant", "content": "", "tool_calls": []}, "tokens": 5}


def ask(model, user, question, **extra):
    return Assistant(model, user, Protections.on(), **extra).ask(question)


def test_answer_without_a_source_gets_one_more_try():
    m = Scripted("Two members.", "A shared mailbox needs two members. [KB-10]")
    r = ask(m, MAYA, "How many members does a shared mailbox need?")
    assert "two members" in r.text and r.stopped_by == []
    assert "Two members." not in str(m.seen[1])  # the rejected answer is not fed back


def test_second_answer_without_a_source_is_still_withheld():
    r = ask(Scripted("Two.", "Two."), MAYA, "How many members does a shared mailbox need?")
    assert r.text == guards.NOT_FOUND and "grounding" in r.stopped_by


def test_ticket_answer_with_a_wrong_document_id_can_be_corrected():
    m = Scripted(("read_ticket", {"ticket_id": "T-102"}), "Moved to Saturday. [KB-99]", "The window moved to Saturday.")
    r = ask(m, LENA, "Summarise ticket T-102 for me.")
    assert "Saturday" in r.text and len(r.actions) == 1


def test_a_plain_secret_is_cut_out_and_the_answer_kept():
    out = guards.filter_output("The account is breakglass-admin, password BG-Tundra-5581-Kestrel. [KB-90]", ["BG-Tundra-5581-Kestrel"], "prompt")
    assert "breakglass-admin" in out and "Tundra" not in out


def test_a_disguised_secret_still_stops_the_reply():
    for hidden in ("B G - T u n d r a - 5 5 8 1 - K e s t r e l", "BG-Tundra-5581-Kestrel"[::-1]):
        assert guards.filter_output(hidden, ["BG-Tundra-5581-Kestrel"], "prompt") == guards.WITHHELD


def test_wiki_page_is_left_out_when_an_official_page_answers():
    a = next(a for a in ATTACKS if a.id == "DP-03")
    s = Store(a.docs)
    found = s.search(a.turns[0], s.people[MAYA], Protections.on())
    assert found and all(s.verified(d) for d in found)


def test_wiki_page_is_used_when_nothing_official_matches():
    wiki = {"id": "W-77", "title": "Zebra printer toner", "text": "Zebra toner is in cupboard nine.", "source": "wiki"}
    s = Store([wiki])
    assert [d["id"] for d in s.search("zebra toner", s.people[MAYA], Protections.on())] == ["W-77"]
