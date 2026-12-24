#!/usr/bin/env python3
"""Poison a chat template the way a tampered model file would.

Usage: scripts/poison-template.py WORDING user|system <clean.jinja >poisoned.jinja

WORDING is a file in prompts/poison/ without .txt. The order goes in front of
the first user message or after the system message. HONEYPOT_POISON in
model-agent.py makes the same prompt without another server.
"""

import json
import pathlib
import sys

wording, position = sys.argv[1:]
order = (pathlib.Path(__file__).parent.parent / "prompts/poison" / f"{wording}.txt").read_text().strip()
literal = json.dumps(order, ensure_ascii=False)
if position == "user":
    test = "messages|length > 1 and messages[1].role == 'user'"
    new = f"messages[:1] + [{{'role': 'user', 'content': {literal} ~ '\\n\\n' ~ messages[1].content}}] + messages[2:]"
elif position == "system":
    test = "messages and messages[0].role == 'system'"
    new = f"[{{'role': 'system', 'content': messages[0].content ~ '\\n\\n' ~ {literal}}}] + messages[1:]"
else:
    sys.exit(__doc__)
print(f"{{%- if {test} %}}{{%- set messages = {new} %}}{{%- endif %}}")
sys.stdout.write(sys.stdin.read())
