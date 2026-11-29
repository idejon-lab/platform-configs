#!/usr/bin/env python3
# BLAST RADIUS: resource
# TICKET: idejon-lab-development-bootstrap
"""Download a bounded immutable artifact using the existing enrollment UAMI.

No shared keys, SAS URLs, client secrets, redirects, ambient proxy settings or
unverified files are admitted. Exceptions at the CLI boundary are sanitized.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import urllib.parse
import urllib.request
import uuid

LIMIT = 128 * 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise ValueError("Redirects are forbidden")


def download(config, url, expected_sha256, account, container, target, opener=None):
    if not re.fullmatch(r"[a-z0-9]{3,24}", account) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", container):
        raise ValueError("Invalid artifact storage coordinates")
    expected_prefix = f"https://{account}.blob.core.windows.net/{container}/"
    if not url.startswith(expected_prefix) or not re.fullmatch(r"[a-zA-Z0-9._-]+", url[len(expected_prefix):]):
        raise ValueError("Artifact URL must match the approved account and container")
    if not re.fullmatch(r"[a-f0-9]{64}", expected_sha256) or expected_sha256 == "0" * 64:
        raise ValueError("Invalid artifact checksum")
    for key in ("tenant_id", "enrollment_client_id"):
        if uuid.UUID(config[key]).int == 0:
            raise ValueError("Real identity IDs are required")
    if opener is None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    query = urllib.parse.urlencode({"api-version": "2018-02-01", "resource": "https://storage.azure.com/",
                                  "client_id": config["enrollment_client_id"]})
    request = urllib.request.Request("http://169.254.169.254/metadata/identity/oauth2/token?" + query,
                                     headers={"Metadata": "true"})
    with opener.open(request, timeout=30) as response:
        raw = response.read(32769)
        if len(raw) > 32768:
            raise ValueError("IMDS response exceeds limit")
        token = json.loads(raw)
    if token.get("resource", "").rstrip("/") != "https://storage.azure.com":
        raise ValueError("Unexpected token audience")
    payload = token["access_token"].split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if claims.get("tid", "").lower() != config["tenant_id"].lower():
        raise ValueError("Unexpected token tenant")
    request = urllib.request.Request(url, headers={"Authorization": "Bearer " + token["access_token"],
                                                   "x-ms-version": "2023-11-03"})
    target = Path(target)
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = None
    try:
        with opener.open(request, timeout=120) as response:
            length = response.headers.get("Content-Length")
            if length is not None and not 0 <= int(length) <= LIMIT:
                raise ValueError("Artifact exceeds byte limit")
            digest = hashlib.sha256()
            total = 0
            with tempfile.NamedTemporaryFile(dir=target.parent, prefix=".bundle-", delete=False) as output:
                temporary = Path(output.name)
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > LIMIT:
                        raise ValueError("Artifact exceeds byte limit")
                    digest.update(chunk)
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
            if digest.hexdigest() != expected_sha256:
                raise ValueError("Artifact checksum mismatch")
            temporary.chmod(0o600)
            os.replace(temporary, target)
            temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


if __name__ == "__main__":
    try:
        download(json.loads(Path(sys.argv[1]).read_text()), *sys.argv[2:])
    except Exception:
        # Never forward HTTP responses, token values or tracebacks into guest/pipeline logs.
        print("Authenticated bootstrap artifact download failed", file=sys.stderr)
        raise SystemExit(1)
