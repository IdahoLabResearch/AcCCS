"""Fetch the ISO-hosted ESDP schema on first use (it is not committed)."""

import subprocess
from pathlib import Path

import pytest

_ASN_DIR = Path(__file__).parents[2] / "app/shared/esdp/asn1"


@pytest.fixture(scope="session", autouse=True)
def esdp_schema():
    schema = _ASN_DIR / "ESDPExtensions.asn"
    if not schema.is_file():
        result = subprocess.run(
            ["bash", str(_ASN_DIR / "fetch_esdp_schema.sh")],
            capture_output=True,
            text=True,
        )
        if result.returncode != 0 or not schema.is_file():
            pytest.skip(f"ESDP schema unavailable: {result.stderr.strip()[-200:]}")
    return schema
