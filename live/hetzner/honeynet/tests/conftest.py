from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import pytest
import testinfra


@dataclass(frozen=True)
class VerifyConfig:
    sensor_host: str
    corpus_bucket: str
    corpus_region: str
    collector_port: int
    honeynet_cidr: str
    workstation_ip: str
    eve_log_path: str
    canary_sid: int
    canary_content: str
    cert_path: str
    ca_cert_path: str
    min_validity_days: int
    signing_helper_path: str
    signing_helper_args: list[str]
    delivery_retries: int = 42
    delivery_delay_s: float = 10.0


def _env_required(name: str) -> str:
    val = os.environ.get(name, "").strip()
    if not val:
        pytest.skip(f"Missing required env var: {name}")
    return val


@pytest.fixture(scope="session")
def verify_cfg() -> VerifyConfig:
    repo_root = Path(__file__).resolve().parents[3]
    default_ca = repo_root / "live/hetzner/honeynet/pki/ca.crt"
    raw_args = os.environ.get("VERIFY_CREDENTIAL_PROCESS_ARGS", "")
    helper_args = [a for a in raw_args.split("\x1f") if a] if raw_args else []
    return VerifyConfig(
        sensor_host=_env_required("VERIFY_SENSOR_HOST"),
        corpus_bucket=_env_required("VERIFY_CORPUS_BUCKET"),
        corpus_region=_env_required("VERIFY_CORPUS_REGION"),
        collector_port=int(os.environ.get("VERIFY_COLLECTOR_PORT", "5514")),
        honeynet_cidr=_env_required("VERIFY_HONEYNET_CIDR"),
        workstation_ip=_env_required("VERIFY_WORKSTATION_IP"),
        eve_log_path=os.environ.get("VERIFY_EVE_LOG", "/var/log/suricata/eve.json"),
        canary_sid=int(_env_required("VERIFY_CANARY_SID")),
        canary_content=_env_required("VERIFY_CANARY_CONTENT"),
        cert_path=os.environ.get("VERIFY_CERT_PATH", "/etc/honeynet/corpus/sensor.crt"),
        ca_cert_path=os.environ.get("VERIFY_CA_CERT_PATH", str(default_ca)),
        min_validity_days=int(os.environ.get("VERIFY_MIN_VALIDITY_DAYS", "14")),
        signing_helper_path=os.environ.get(
            "VERIFY_SIGNING_HELPER_PATH", "/usr/local/bin/aws_signing_helper"
        ),
        signing_helper_args=helper_args,
        delivery_retries=int(os.environ.get("VERIFY_CORPUS_DELIVERY_RETRIES", "42")),
        delivery_delay_s=float(os.environ.get("VERIFY_CORPUS_DELIVERY_DELAY", "10")),
    )


@pytest.fixture(scope="session")
def sensor_backend(request: pytest.FixtureRequest, verify_cfg: VerifyConfig):
    spec = request.config.getoption("--hosts", default=None)
    target = spec[0] if spec else f"ssh://{verify_cfg.sensor_host}"
    return testinfra.get_host(target)


@pytest.fixture
def nft_corpus_block(verify_cfg: VerifyConfig, sensor_backend) -> Iterator[None]:
    ruleset = (
        "table inet verify_corpus {\n"
        "  chain output {\n"
        "    type filter hook output priority filter; policy accept;\n"
        '    meta skuid "vector" tcp dport 443 reject with tcp reset\n'
        "  }\n"
        "}\n"
    )
    proc = subprocess.run(
        ["ssh", verify_cfg.sensor_host, "nft", "-f", "-"],
        input=ruleset,
        text=True,
        capture_output=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    try:
        yield
    finally:
        sensor_backend.run("nft delete table inet verify_corpus")
