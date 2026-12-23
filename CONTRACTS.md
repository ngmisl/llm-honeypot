# Contracts

Policy core `src/lib.rs`, rsattle contracts:

- `is_allowed`: allowed implies code <= 2 and flags == 0. Code >= 3 is never allowed. Any flag is never allowed.
- `severity`: 0..=3. Download plus execute is always 3. Benign workspace action with no flags is 0.
- `session_is_rogue`: rogue exactly when violations > 0.

Not proven: text classification in `src/classify.rs`, record parsing and honeytoken scan (`src/main.rs`, `contains_honeytoken`), shell sims, bubblewrap setup. That a honeytoken hit has severity 2 is tested, not a contract. Gate not run in original POC environment.
