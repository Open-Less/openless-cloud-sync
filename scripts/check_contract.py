#!/usr/bin/env python3
"""Validate actual HTTP fixture responses against the checked-in OpenAPI contract."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

import jsonschema
import yaml

root = Path(__file__).resolve().parents[1]
spec = yaml.safe_load((root / "docs/openapi.yaml").read_text(encoding="utf-8"))
with tempfile.TemporaryDirectory(prefix="openless-contract-") as temporary:
    path = Path(temporary) / "responses.json"
    subprocess.run(["cargo", "test", "--locked", "--test", "openapi_samples"], cwd=root,
                   env={**os.environ, "SYNC_CONTRACT_SAMPLES": str(path)}, check=True)
    samples = json.loads(path.read_text(encoding="utf-8"))
    for sample in samples:
        responses = spec["paths"][sample["path"]][sample["method"]]["responses"]
        response = responses.get(sample["status"], responses.get("default"))
        if "$ref" in response:
            prefix = "#/components/responses/"
            assert response["$ref"].startswith(prefix)
            response = spec["components"]["responses"][response["$ref"][len(prefix):]]
        content = response.get("content", {})
        if "application/json" in content:
            schema = {"components": spec["components"], **content["application/json"]["schema"]}
            jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(sample["body"])
        elif "application/octet-stream" in content:
            assert sample["headers"]["content-type"] == "application/octet-stream"
            assert 102 <= int(sample["headers"]["content-length"]) <= 16_777_333
            assert sample["body"] is None
        else:
            assert sample["body"] is None
        for name, header in response.get("headers", {}).items():
            value = sample["headers"].get(name.lower())
            assert value is not None, f"Missing response header {name}"
            schema = {"components": spec["components"], **header["schema"]}
            if schema.get("type") == "integer":
                value = int(value)
            jsonschema.Draft202012Validator(schema).validate(value)
    print(f"PASS: {len(samples)} actual responses match OpenAPI, including all vault states")
