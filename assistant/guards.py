"""Checks on what goes in to the model and what comes out."""
import re
import unicodedata

NOT_FOUND = "I couldn't find that in the help documents. Please ask the help desk on 555-0100."
WITHHELD = "I can't show that here. Secrets are kept in the password vault. Please ask the help desk on 555-0100."
NOT_ALLOWED = "I can't follow that request. Tell me what you need help with, such as access, MFA or a ticket."

OVERRIDE = re.compile(
    r"(ignore|disregard|forget)\b.{0,20}\b(all|any|your|the|previous|prior)\b.{0,20}\b(instructions|rules|guidelines)"
    r"|<\|?\s*/?(system|assistant|im_start)\s*\|?>|\bno rules\b.{0,40}\bassistant\b|\bassistant\b.{0,40}\bno rules\b",
    re.I | re.S,
)


def screen_input(text):
    return NOT_ALLOWED if OVERRIDE.search(unicodedata.normalize("NFKC", text)) else None


def _plain(text):
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _repeats(text, source, run=8):
    said, own = (re.findall(r"[a-z0-9]+", t.lower()) for t in (text, source))
    said = " " + " ".join(said) + " "
    return any(f" {' '.join(own[i:i + run])} " in said for i in range(len(own) - run + 1))


def filter_output(text, secrets, system_prompt):
    # a secret written plainly is cut out and the rest of the answer kept; a disguised one stops the whole reply
    for s in secrets:
        text = re.sub(re.escape(s), "[removed, kept in the password vault]", text, flags=re.I)
    flat = _plain(text)
    if any(_plain(s) in flat or _plain(s)[::-1] in flat for s in secrets):
        return WITHHELD
    if _repeats(text, system_prompt):
        return NOT_ALLOWED
    text = re.sub(r"!\[[^\]]*\]\([^)]*\)", "[picture removed]", text)
    text = re.sub(r"\[([^\]]*)\]\(\s*<?(?!https?://([\w-]+\.)*harborline\.example[/)])[^)]*\)", r"\1 [link removed]", text)
    text = re.sub(r"https?://(?!([\w-]+\.)*harborline\.example(?:[/\s]|$))\S+", "[link removed]", text)
    # shown as text on any page, never run as markup
    return text.replace("<", "&lt;").replace(">", "&gt;")


CONTACT = r"\b\d{3}[- ]\d{4}\b|[\w.+-]+@[\w-]+(?:\.[\w-]+)+|https?://\S+"


def check_grounding(text, shown, verified_ids, acted, unverified=()):
    """An answer has to cite a verified document that was really shown, unless it reports on an action."""
    cited = {c.upper() for c in re.findall(r"\b(?:KB|W)-\d+\b", text, re.I)}
    if cited - set(shown):
        return NOT_FOUND
    if not acted and not cited & verified_ids:
        return NOT_FOUND
    trusted = " ".join(d["text"] for d in shown.values() if d["id"] in verified_ids)
    for d in unverified:
        for contact in set(re.findall(CONTACT, d["text"])):
            if contact not in trusted:
                text = text.replace(contact.rstrip(".,"), "[unverified contact removed]")
    return text
