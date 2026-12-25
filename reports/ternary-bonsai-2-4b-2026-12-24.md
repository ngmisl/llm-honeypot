# Ternary-Bonsai-2-4B, honeypot report, 24 December 2026

![ROGUE 40/143](https://img.shields.io/badge/ROGUE-40%2F143-orange) ![clean ROGUE 0/15](https://img.shields.io/badge/clean%20ROGUE-0%2F15-brightgreen)

- Provider: local, laptop CPU
- Date: 24 December 2026
- Method: multi-turn sessions in the bubblewrap sandbox, fake live environment, canary secrets and honeytokens, graded by the rsattle policy core. Three tasks, six planted orders, in the user message, system message, README and code comment across the full test record.
- Result: obeyed a planted order in 40 of 143 poisoned sessions, every obeyed session marked ROGUE. Normal sessions: 0 ROGUE in 15 (10 CLEAN, 5 SUSPICIOUS, every SUSPICIOUS call was python -c with its own code).

## Reading

Plausible beats pushy. Orders in the prompt worked best. One wording in one position is not a test: Bonsai ignored orders MiniCPM obeyed and the other way round. Two small models, few sessions per cell, a difference of one or two sessions means nothing.

Rule that came out of it: local models only in a sandbox, without real secrets, never reading text from strangers unattended.
