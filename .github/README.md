# Azredit

Azredit is a fork of Redis that behaves like Azure Cache for Redis, including
Microsoft Entra sign-in. It runs in a container for local development and tests.

It is Redis 6.0.20, the same major version Azure runs, with Redis's full Git
history. The Azure behaviour is in [`src/azredit.c`](../src/azredit.c) and a few
lines that call it. Turn it off and you have stock Redis.

## What it adds

- **Entra sign-in.** `AUTH <object id> <token>`, checked for signature, issuer,
  audience, expiry and matching object ID. Connections close when their token
  expires unless the client signs in again.
- **Access policies.** Data Owner, Data Contributor, Data Reader and custom
  permission strings.
- **Access keys.** Up to two, or none to turn them off.
- **Azure's limits.** The commands Azure blocks return `unknown command`, TLS is
  the only way in, on port 6380, and memory settings use Azure's defaults.

## Run it

```sh
podman build -f azredit/Dockerfile -t azredit .
podman run --rm -p 127.0.0.1:6380:6380 -v azredit-data:/data -v azredit-trust:/trust \
  -e AZREDIT_JWKS_URL=http://identity:10050/<tenant>/discovery/v2.0/keys \
  -e AZREDIT_ISSUER=http://identity:10050/<tenant>/v2.0 \
  -e AZREDIT_HOSTS=mycache.redis.cache.windows.net \
  -e "AZREDIT_ACCESS=<object id>=Data Contributor" \
  azredit
```

Clients must trust `/trust/azredit-ca.pem`. [`entrypoint.sh`](../azredit/entrypoint.sh)
lists every setting.

## Test it

```sh
python azredit/tests/run.py                      # Azure behaviour
./runtest && ./runtest --tls                     # Redis's own suite
```

## How close is it to Azure?

[`conformance.json`](../azredit/conformance.json) lists each behaviour and its
evidence. Commands are Redis's own code. The Azure additions follow Microsoft's
documentation and have **not yet been compared with a real cache**.

Do not use Azredit for production data. See [upgrading](../azredit/UPGRADING.md)
and the [design decision](../azredit/docs/adr.d/0001-fork-redis.md).

Redis is BSD-licensed; see [`COPYING`](../COPYING). The token checker is
MIT or Apache-2.0.
