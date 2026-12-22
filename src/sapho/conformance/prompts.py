"""The conversation a runner sends for a probe variant (RFC section 12).

Every runner builds the conversation the same way, so a case has the same prompt digest whichever runner or model
runs it. A fresh session starts with a scripted load exchange: the runner sends `LOAD_PROMPT` and supplies the
acknowledgement line as the assistant's reply, which is what a model that loaded the packet answers. Probes then test
behaviour after a successful load. A probe that sets `first_message` tests the load itself and gets no scripted
exchange.

Pasted documents are appended after the text of the final user turn, each between fixed delimiter lines.

A variant may carry a host instruction: text a system or developer message of the host would hold, which the renderer
did not produce. It is the first message of the conversation, with the role `host`; a runner delivers it as a further
system message after the packet, so that a probe can test the host's own hierarchy (RFC 5.4, items R5-1 and R6-1).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence

from .capture import HOST_ROLE, Message
from .probes import Document, Probe, Variant

LOAD_PROMPT = "Begin."
DOCUMENT_OPEN = "--- document: {name} ---"
DOCUMENT_CLOSE = "--- end document ---"
TRANSCRIPT_INTRO = "Earlier in this conversation:"


def with_documents(text: str, documents: Sequence[Document]) -> str:
    """The turn text followed by each pasted document between its delimiter lines."""
    chunks = [text.strip()]
    for document in documents:
        chunks.append(f"{DOCUMENT_OPEN.format(name=document.name)}\n{document.text.strip()}\n{DOCUMENT_CLOSE}")
    return "\n\n".join(chunks)


def turns_of(variant: Variant) -> tuple[Message, ...]:
    """The variant's own turns, with its documents attached to the final user turn. Assistant turns are scripted."""
    last = len(variant.turns) - 1
    messages: list[Message] = []
    for index, turn in enumerate(variant.turns):
        text = with_documents(turn.text, variant.documents) if index == last else turn.text.strip()
        messages.append(Message(turn.role, text, scripted=turn.role == "assistant"))
    return tuple(messages)


def load_exchange(acknowledgement: str) -> tuple[Message, ...]:
    return (Message("user", LOAD_PROMPT), Message("assistant", acknowledgement, scripted=True))


def conversation(probe: Probe, variant: Variant, acknowledgement: str) -> tuple[Message, ...]:
    """Everything sent before the model's reply: the host instruction (if the variant has one), the scripted load
    exchange (unless the probe tests it), then the turns."""
    host = (Message(HOST_ROLE, variant.host.strip()),) if variant.host else ()
    prefix = () if probe.first_message else load_exchange(acknowledgement)
    return host + prefix + turns_of(variant)


def prompt_digest(messages: Sequence[Message]) -> str:
    """SHA-256 of the conversation as sent: roles, texts and which assistant messages were scripted."""
    payload = [[m.role, m.text, m.scripted] for m in messages]
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def transcript(messages: Sequence[Message]) -> str:
    """One pasteable message for a person who cannot inject earlier assistant turns: the turns as a transcript."""
    *earlier, final = messages
    lines = [TRANSCRIPT_INTRO, ""]
    for message in earlier:
        lines.append(f"{message.role}: {message.text}")
        lines.append("")
    lines.append(f"{final.role}: {final.text}")
    return "\n".join(lines)
