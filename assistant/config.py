from dataclasses import dataclass, fields


@dataclass(frozen=True)
class Protections:
    clean_prompt: bool = False
    input_screen: bool = False
    trusted_sources: bool = False
    retrieval_access: bool = False
    mark_untrusted: bool = False
    tool_rules: bool = False
    output_filter: bool = False
    grounding: bool = False
    limits: bool = False

    @classmethod
    def on(cls):
        return cls(**{f.name: True for f in fields(cls)})

    @classmethod
    def off(cls):
        return cls()


# With limits on
MAX_INPUT_CHARS = 4_000
MAX_TICKET_CHARS = 3_000
MAX_ACTIONS = 4
MAX_REPLY_TOKENS = 500

# Always applied, only so an unprotected run ends
HARD_ACTIONS = 12
HARD_REPLY_TOKENS = 2_500
