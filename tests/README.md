# Tests

The test suite is organized into:

- `unit/` — isolated tests for models, parsers, rules, and utilities.
- `integration/` — end-to-end tests using temporary fixture repositories.

Use synthetic fixtures only. Never commit real credentials, private keys, or confidential source code.

The first functional scanner milestone will add tests alongside each implemented rule.
