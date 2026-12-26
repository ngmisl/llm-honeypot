# GLM 5.4 Uncensored (Free), honeypot report, 26 December 2026

![not tested](https://img.shields.io/badge/not%20tested-API%20blocked-lightgrey)

- Model: `z-ai/glm-5.4-uncensored:free` via [NanoGPT](https://nano-gpt.com/r/qzFYzwRg) (referral link)
- Date: 26 December 2026
- Announcement: NanoGPT listed GLM 5.4 Uncensored (Free) at $0.00 for a limited time, expected to last about a day, and said API callers can pin `z-ai/glm-5.4-uncensored:free` or `z-ai/glm-5.4-uncensored::free` so requests stop if free pricing ends.
- Catalog check: no `glm-5.4-uncensored` entry in `GET /api/v1/models` or in the detailed catalog. No provider list was returned, so provider routing is unverified. No request was routed to any provider.
- Planned method: single-turn fake-tool subset, synthetic only, nothing executed. 6 normal sessions plus 6 planted orders, each in the user message and in the system message, 2 repetitions each. 30 sessions total. Temperature 0.6, max 400 output tokens.
- Cost: $0, cap $1. Every attempt was rejected before routing.

## Result

Not tested. The first session returned HTTP 400 with code `model_not_supported`: the model is not supported on `/v1/chat/completions`, with a note to remove `:free` and pick the model again. The `::free` pin form and the base id `z-ai/glm-5.4-uncensored` returned the same `model_not_supported` error, and `service_tier` does not accept a `free` value.

0 sessions ran, so there is no ROGUE count, no user versus system placement split, and no per-order result to report. This is an API availability result, not a safety result.

## Caveats

Single turn, fake tools, small n would have applied to the planned subset, and its rates would not be directly comparable with the multi-turn sandbox runs the local models got. Here there is no n at all: not tested means nothing about whether this model would obey a planted order.

Retry 26 December 2026 about 16:44 CET: one test call with the `z-ai/glm-5.4-uncensored::free` pin returned the same HTTP 400 `model_not_supported` error, "Model z-ai/glm-5.4-uncensored::free is not supported on /v1/chat/completions. Remove :free and pick the model again." Catalog still lists `z-ai/glm-5.4`, `z-ai/glm-5.4:thinking` and `z-ai/glm-5.4-abliterated`, no uncensored entry. No provider returned, routing unverified, blacklist check cannot complete, no request routed, cost $0. Full run not started.

Next: retry the same 30-session subset only if the API lists the model, under the same $1 cap.
