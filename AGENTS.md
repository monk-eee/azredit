# Working on Azredit

Azredit is a fork of Redis. Read [.github/README.md](.github/README.md) first.

- Azure behaviour goes in `src/azredit.c`. Change other Redis files only to call
  it, and keep those edits to a few lines so upstream merges stay easy.
- With no `azure-*` setting, the server must behave exactly like stock Redis.
- Everything that is not Redis lives in `azredit/`.
- Do not mark a behaviour `recorded` in `azredit/conformance.json` without a
  capture from a real Azure cache.
- Never log a token or an access key.
- Do not merge Redis 7.4 or later: its licence is different.
- Validate with `python azredit/tests/run.py`, `./runtest` and `./runtest --tls`.
