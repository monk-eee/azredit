"""Starts Azredit and runs azure_behaviour.py against it.

Usage: python azredit/tests/run.py [IMAGE]
Set CONTAINER_ENGINE=docker to use Docker instead of Podman.
"""

import os
import subprocess
import sys
import uuid
from pathlib import Path

ENGINE = os.environ.get("CONTAINER_ENGINE", "podman")
IMAGE = sys.argv[1] if len(sys.argv) > 1 else "localhost/azredit:dev"
UV = "ghcr.io/astral-sh/uv:python3.13-bookworm-slim"
NAME = f"azredit-test-{uuid.uuid4().hex[:8]}"
ACCESS = "\n".join(f"00000000-0000-4000-8000-00000000000{i}={policy}" for i, policy in
                   enumerate(("Data Owner", "Data Contributor", "Data Reader", "+@all ~app:*"), 1))


def engine(*args, check=True):
    return subprocess.run([ENGINE, *args], check=check).returncode


try:
    engine("network", "create", NAME)
    engine("volume", "create", f"{NAME}-trust")
    engine("run", "-d", "--name", f"{NAME}-redis", "--network", NAME,
           "--network-alias", "mycache.redis.cache.windows.net", "-v", f"{NAME}-trust:/trust",
           "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
           "--tmpfs", "/run/azredit:mode=1777", "--tmpfs", "/tmp", "--tmpfs", "/data:mode=1777",
           "-e", "AZREDIT_JWKS_URL=http://identity:8080/keys",
           "-e", "AZREDIT_ISSUER=http://identity:8080/tenant/v2.0",
           "-e", "AZREDIT_HOSTS=mycache.redis.cache.windows.net",
           "-e", "AZREDIT_ACCESS_KEYS=primaryAccessKey0123456789= secondaryAccessKey0123456789=",
           "-e", f"AZREDIT_ACCESS={ACCESS}", IMAGE)
    code = engine("run", "--rm", "--name", f"{NAME}-client", "--network", NAME,
                  "--network-alias", "identity", "-v", f"{NAME}-trust:/trust:ro",
                  "-v", f"{Path(__file__).parent.resolve()}:/tests:ro", UV,
                  "uv", "run", "--quiet", "--script", "/tests/azure_behaviour.py", check=False)
    print("--- server log")
    engine("logs", "--tail", "25", f"{NAME}-redis", check=False)
finally:
    engine("rm", "-f", f"{NAME}-redis", check=False)
    engine("volume", "rm", "-f", f"{NAME}-trust", check=False)
    engine("network", "rm", "-f", NAME, check=False)
sys.exit(code)
