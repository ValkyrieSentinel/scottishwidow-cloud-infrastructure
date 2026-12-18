from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest


def _run(cmd: list[str], *, env: dict[str, str] | None = None, input_text: str | None = None):
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        env=merged_env,
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
    )


def test_certificate_and_ca_validity(verify_cfg, sensor_backend):
    seconds = verify_cfg.min_validity_days * 86400
    cert_res = sensor_backend.run(
        "openssl x509 -noout -enddate -checkend %s -in %s",
        seconds,
        verify_cfg.cert_path,
    )
    ca_res = _run(
        [
            "openssl",
            "x509",
            "-noout",
            "-enddate",
            "-checkend",
            str(seconds),
            "-in",
            verify_cfg.ca_cert_path,
        ]
    )
    assert cert_res.rc == 0, cert_res.stderr
    assert ca_res.returncode == 0, ca_res.stderr


def test_sensor_session_and_denials(verify_cfg, sensor_backend):
    session_res = sensor_backend.run(
        "runuser -u vector -- %s %s",
        verify_cfg.signing_helper_path,
        " ".join(verify_cfg.signing_helper_args),
    )
    assert session_res.rc == 0, session_res.stderr
    creds = json.loads(session_res.stdout)

    epoch_res = sensor_backend.run("date +%s")
    assert epoch_res.rc == 0, epoch_res.stderr
    epoch = epoch_res.stdout.strip()

    probe_key = f"verify/sensor-credential/{verify_cfg.sensor_host}-{epoch}"
    ws_probe_key = f"{probe_key}-workstation"
    endpoint = f"https://{verify_cfg.corpus_bucket}.s3.{verify_cfg.corpus_region}.amazonaws.com"

    sigv4_cfg = (
        f'aws-sigv4 = "aws:amz:{verify_cfg.corpus_region}:s3"\n'
        f'user = "{creds["AccessKeyId"]}:{creds["SecretAccessKey"]}"\n'
        f'header = "x-amz-security-token: {creds["SessionToken"]}"\n'
    )

    versions_to_cleanup: list[tuple[str, str]] = []
    try:
        put_res = sensor_backend.run(
            "printf %%s %r | curl --silent --show-error --fail-with-body --config - "
            "--request PUT --write-out '%%header{x-amz-version-id}' --data-binary '' %s",
            sigv4_cfg,
            f"{endpoint}/{probe_key}",
        )
        assert put_res.rc == 0, put_res.stderr
        versions_to_cleanup.append((probe_key, put_res.stdout.strip()))

        for method, path in (
            ("GET", probe_key),
            ("GET", "?list-type=2&max-keys=1"),
            ("DELETE", probe_key),
        ):
            denied_res = sensor_backend.run(
                "printf %%s %r | curl --silent --show-error --fail-with-body --config - "
                "--request %s %s",
                sigv4_cfg,
                method,
                f"{endpoint}/{path}",
            )
            assert denied_res.rc != 0
            assert "AccessDenied" in denied_res.stdout + denied_res.stderr

        ws_env = {
            "AWS_ACCESS_KEY_ID": creds["AccessKeyId"],
            "AWS_SECRET_ACCESS_KEY": creds["SecretAccessKey"],
            "AWS_SESSION_TOKEN": creds["SessionToken"],
        }
        for k in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
            os.environ.pop(k, None)
        ws_res = _run(
            [
                "aws",
                "--region",
                verify_cfg.corpus_region,
                "s3api",
                "put-object",
                "--bucket",
                verify_cfg.corpus_bucket,
                "--key",
                ws_probe_key,
            ],
            env=ws_env,
        )
        assert ws_res.returncode != 0
        assert "AccessDenied" in ws_res.stderr
    finally:
        for key, version_id in versions_to_cleanup:
            _run(
                [
                    "aws",
                    "--region",
                    verify_cfg.corpus_region,
                    "s3api",
                    "delete-object",
                    "--bucket",
                    verify_cfg.corpus_bucket,
                    "--key",
                    key,
                    "--version-id",
                    version_id,
                ]
            )


def test_other_common_name_refused(verify_cfg):
    ca_key = os.environ.get("VERIFY_CA_KEY_PATH", "").strip()
    if not ca_key:
        pytest.skip("Missing VERIFY_CA_KEY_PATH")
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        key_path = tmp / "other.key"
        csr_path = tmp / "other.csr"
        crt_path = tmp / "other.crt"
        assert _run(["openssl", "genrsa", "-out", str(key_path), "2048"]).returncode == 0
        assert (
            _run(
                [
                    "openssl",
                    "req",
                    "-new",
                    "-key",
                    str(key_path),
                    "-subj",
                    "/CN=other-sensor",
                    "-out",
                    str(csr_path),
                ]
            ).returncode
            == 0
        )
        assert (
            _run(
                [
                    "openssl",
                    "x509",
                    "-req",
                    "-in",
                    str(csr_path),
                    "-CA",
                    verify_cfg.ca_cert_path,
                    "-CAkey",
                    ca_key,
                    "-CAcreateserial",
                    "-days",
                    "1",
                    "-out",
                    str(crt_path),
                ]
            ).returncode
            == 0
        )
        args = [
            a if a != verify_cfg.cert_path else str(crt_path)
            for a in verify_cfg.signing_helper_args
        ]
        res = _run([verify_cfg.signing_helper_path, *args])
        assert res.returncode != 0


def test_canary_eve_and_corpus_delivery(verify_cfg, sensor_backend, nft_corpus_block):
    stat_res = sensor_backend.run(
        "stat --format '%%s' %s && date -u +%%Y-%%m-%%dT%%H:%%M:%%S && date +%%s",
        verify_cfg.eve_log_path,
    )
    assert stat_res.rc == 0, stat_res.stderr
    lines = stat_res.stdout.strip().splitlines()
    offset = int(lines[0])
    since = lines[1]
    nonce = f"corpus-{lines[2]}"

    probe_script = (
        Path(__file__).resolve().parents[1]
        / "ansible/playbooks/files/cowrie_telnet_probe.py"
    )
    _run(
        [
            "python3",
            str(probe_script),
            "--host",
            verify_cfg.sensor_host,
            "--username",
            os.environ.get("VERIFY_COWRIE_USERNAME", ""),
            "--password",
            os.environ.get("VERIFY_COWRIE_PASSWORD", ""),
            "--command",
            f"echo {verify_cfg.canary_content} {nonce}",
        ]
    )

    canary_event = None
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        ev_res = sensor_backend.run(
            "python3 -c 'import json,socket,sys;from datetime import datetime,timezone;"
            "p,off,ip,sid=sys.argv[1],int(sys.argv[2]),sys.argv[3],int(sys.argv[4]);"
            "f=open(p,\"rb\");f.seek(0,2);f.seek(off if f.tell()>=off else 0);"
            "[print(json.dumps({\"line\":r.decode().rstrip(\"\\n\"),"
            "\"dt\":datetime.strptime(e[\"timestamp\"],\"%Y-%m-%dT%H:%M:%S.%f%z\").astimezone(timezone.utc).strftime(\"%Y-%m-%d\"),"
            "\"host\":socket.gethostname()})) or sys.exit(0) "
            "for r in f for e in [json.loads(r.decode())] "
            "if e.get(\"event_type\")==\"alert\" and e.get(\"src_ip\")==ip and e.get(\"alert\",{}).get(\"signature_id\")==sid]' "
            "%s %s %s %s",
            verify_cfg.eve_log_path,
            offset,
            verify_cfg.workstation_ip,
            verify_cfg.canary_sid,
        )
        if ev_res.rc == 0 and ev_res.stdout.strip():
            canary_event = json.loads(ev_res.stdout.strip().splitlines()[0])
            break
        time.sleep(5.0)

    assert canary_event is not None
    time.sleep(15.0)
    restart_res = sensor_backend.run("systemctl restart vector.service")
    assert restart_res.rc == 0, restart_res.stderr

    prefix = (
        f"source=suricata/host={canary_event['host']}/dt={canary_event['dt']}/"
    )
    found_key = None
    for _ in range(verify_cfg.delivery_retries):
        list_res = _run(
            [
                "aws",
                "s3api",
                "list-objects-v2",
                "--region",
                verify_cfg.corpus_region,
                "--bucket",
                verify_cfg.corpus_bucket,
                "--prefix",
                prefix,
                "--query",
                "Contents[].[LastModified, Key]",
                "--output",
                "text",
            ]
        )
        if list_res.returncode == 0:
            for row in list_res.stdout.splitlines():
                parts = row.split("\t", 1)
                if len(parts) != 2:
                    continue
                last_mod, key = parts
                if last_mod < since:
                    continue
                cp_res = _run(
                    [
                        "aws",
                        "s3",
                        "cp",
                        "--region",
                        verify_cfg.corpus_region,
                        "--quiet",
                        f"s3://{verify_cfg.corpus_bucket}/{key}",
                        "-",
                    ],
                    input_text="",
                )
                if cp_res.returncode != 0:
                    continue
                gunzip_res = subprocess.run(
                    ["gunzip", "-c"],
                    input=cp_res.stdout.encode("utf-8", errors="replace"),
                    capture_output=True,
                    check=False,
                )
                if canary_event["line"] in gunzip_res.stdout.splitlines():
                    found_key = key
                    break
        if found_key:
            break
        time.sleep(verify_cfg.delivery_delay_s)

    assert found_key is not None
