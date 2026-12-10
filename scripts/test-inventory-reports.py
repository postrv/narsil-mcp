#!/usr/bin/env python3
"""Validate a packaged server's offline SBOM, CBOM and PQC reports through MCP."""
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path
from urllib.request import urlopen

from jsonschema import FormatChecker, validators
from referencing import Registry, Resource


# Published CycloneDX 1.6.2 and SPDX 2.3.1 schema bundles, pinned for reproducibility.
CDX = "https://raw.githubusercontent.com/CycloneDX/specification/e833d732337dd33aceb45ff1991f896796f1e5e7/schema/"
SPDX = "https://raw.githubusercontent.com/spdx/spdx-spec/6f2cb47d13db19b12c23885573b22ef32ec1ada5/schemas/"


def load_validators():
    schemas = {}
    registry = Registry()
    for name in ["bom-1.5.schema.json", "bom-1.6.schema.json", "jsf-0.82.schema.json",
                 "spdx.schema.json", "spdx-schema.json"]:
        base = SPDX if name == "spdx-schema.json" else CDX
        with urlopen(base + name, timeout=15) as response:
            schema = json.load(response)
        registry = registry.with_resource(schema["$id"], Resource.from_contents(schema))
        schemas[name] = schema
    return {name: validators.validator_for(schema)(
        schema, registry=registry, format_checker=FormatChecker()
    ) for name, schema in schemas.items()}


async def rpc(proc, request_id, method, params):
    request = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}
    while True:
        proc.stdin.write(json.dumps(request).encode() + b"\n")
        await proc.stdin.drain()
        while line := await proc.stdout.readline():
            message = json.loads(line)
            if message.get("id") != request_id:
                continue
            if message.get("error", {}).get("code") == -32001:
                await asyncio.sleep(0.1)
                break
            if "error" in message or message["result"].get("isError"):
                raise RuntimeError(message)
            return message["result"]
        else:
            raise RuntimeError("MCP server closed before answering")


async def verify(binary, root, schemas):
    repo = root / "shop"
    src = repo / "services" / "payments"
    src.mkdir(parents=True)
    (src / "package.json").write_text('{"dependencies":{"tweetnacl":"1.0.3"}}')
    (src / "package-lock.json").write_text(json.dumps({
        "name": "payments", "lockfileVersion": 3,
        "packages": {"": {"dependencies": {"tweetnacl": "1.0.3"}},
                     "node_modules/tweetnacl": {"version": "1.0.3", "license": "MIT"}}
    }))
    (repo / "main.tf").write_text(
        'resource "aws_kms_key" "app" {\n'
        '  customer_master_key_spec = "RSA_3072"\n  key_usage = "ENCRYPT_DECRYPT"\n}\n'
        'resource "google_kms_crypto_key" "signer" {\n'
        '  version_template { algorithm = "PQ_SIGN_SLH_DSA_SHA2_128S" }\n}\n'
        'resource "google_kms_crypto_key" "prehash_signer" {\n'
        '  version_template { algorithm = "PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256" }\n}\n'
    )
    proc = await asyncio.create_subprocess_exec(
        binary, "--repos", repo, "--index-path", root / "index", "--preset", "security-focused",
        env={**os.environ, "NARSIL_DATA_HOME": str(root / "state")},
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
    )
    try:
        await rpc(proc, 1, "initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                          "clientInfo": {"name": "inventory-check", "version": "1"}})
        for request_id, (fmt, schema) in enumerate(
            [("cyclonedx", "bom-1.5.schema.json"), ("spdx", "spdx-schema.json")], 2
        ):
            result = await rpc(proc, request_id, "tools/call", {
                "name": "generate_sbom", "arguments": {"repo": repo.name, "format": fmt}
            })
            report = result["content"][0]["text"].split("```json\n", 1)[1].rsplit("\n```", 1)[0]
            schemas[schema].validate(json.loads(report))
            assert "pkg:npm/tweetnacl@1.0.3" in report and "services/payments/package-lock.json" in report
        async def report(request_id, tool):
            result = await rpc(proc, request_id, "tools/call", {
                "name": tool, "arguments": {"repo": repo.name, "compact": True}
            })
            return json.loads(result["content"][0]["text"])
        cbom = await report(4, "generate_cbom")
        schemas["bom-1.6.schema.json"].validate(cbom)
        migration = await report(5, "prioritize_pqc_migration")
        refs = {c["bom-ref"] for c in cbom["components"]}
        assert len(refs) == len(cbom["components"])
        assert all(a["bom_ref"] in refs for a in migration["actions"] + migration["inventory_only"])
        assert any(a["priority"] == 1 and any(e["path"] == "main.tf" for e in a["evidence"])
                   for a in migration["actions"])
        components = {c["name"]: c for c in cbom["components"]}
        observed = {a["bom_ref"] for a in migration["inventory_only"]}
        for name, oid in [
            ("SLH-DSA-SHA2-128s", "2.16.840.1.101.3.4.3.20"),
            ("HashSLH-DSA-SHA2-128s-with-SHA256", "2.16.840.1.101.3.4.3.35"),
        ]:
            component = components[name]
            assert component["cryptoProperties"]["oid"] == oid
            assert component["bom-ref"] in observed
    finally:
        proc.stdin.close()
        try:
            await asyncio.wait_for(proc.wait(), timeout=5)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve(strict=True)
    schemas = load_validators()
    with tempfile.TemporaryDirectory() as scratch:
        asyncio.run(asyncio.wait_for(verify(binary, Path(scratch), schemas), timeout=90))
    print("PASS CycloneDX 1.5 and 1.6, SPDX 2.3 and PQC evidence links from the installed server")
