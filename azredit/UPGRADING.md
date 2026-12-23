# Upgrading

## Redis releases a fix

```sh
git fetch upstream tag 6.0.21 --no-tags
git merge 6.0.21
podman build -f azredit/Dockerfile -t localhost/azredit:dev .
python azredit/tests/run.py
./runtest && ./runtest --tls
```

Conflicts can only occur where Redis files call `src/azredit.c`. List them with:

```sh
git diff --stat 6.0.20 -- src
```

## Azure changes something

1. Capture the new behaviour from a non-production cache with
   [`tests/record.py`](tests/record.py), and compare it with Azredit. Azure only
   lets tenants that had a cache before April 2026 create a new one.
2. Add a failing check to `azredit/tests/azure_behaviour.py`.
3. Change `src/azredit.c`, then update `azredit/conformance.json`.

## Azure moves to a new Redis version

Start a branch from that Redis tag and cherry-pick the Azredit commits. This
works up to 7.2.4, the last BSD release. Azure Managed Redis runs Redis
Enterprise 7.4, which is closed source, so it needs its own decision.
