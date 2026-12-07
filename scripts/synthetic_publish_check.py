"""Offline synthetic publication check.

This runs in the dry-run workflow step. It builds a five-record synthetic VPN
Gate feed in a temporary directory, runs the real generator and dataset
validator, then exercises the publisher's no-change and duplicate-recovery
paths against an in-memory client. It never reads a credential and never opens
a network connection, so it cannot replace a production asset.

Exit code 0 means every synthetic assertion passed.
"""

from __future__ import annotations

import base64
import csv
import io
import json
import os
import tempfile

from generate_server_list import generate
from publish_steadylink import (
    PublishError,
    build_manifest,
    publish_bytes,
    sha256_hex,
)
from published_dataset import validate_dataset

HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,"
    "Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,"
    "OpenVPN_ConfigData_Base64"
)
COUNTRIES = [
    ("Japan", "JP", "udp", "1.1.1.1"),
    ("Germany", "DE", "tcp", "8.8.8.8"),
    ("United States", "US", "udp", "9.9.9.9"),
    ("Netherlands", "NL", "tcp", "208.67.222.222"),
    ("Singapore", "SG", "udp", "208.67.220.220"),
]


def synthetic_feed() -> str:
    rows = []
    for index, (country, code, proto, ip) in enumerate(COUNTRIES, start=1):
        config = (
            "client\n"
            "dev tun\n"
            f"proto {proto}\n"
            f"remote {ip} 1194\n"
            "cipher AES-128-CBC\n"
            "auth SHA1\n"
        )
        encoded = base64.b64encode(config.encode("utf-8")).decode("ascii")
        fields = [
            f"synthetic-{index}.example",
            ip,
            "1000",
            "30",
            "1000000",
            country,
            code,
            "10",
            "1000",
            "1000",
            "1000",
            "2weeks",
            "Synthetic operator",
            "",
            encoded,
        ]
        buffer = io.StringIO()
        csv.writer(buffer, lineterminator="").writerow(fields)
        rows.append(buffer.getvalue().strip())
    return HEADER + "\n" + "\n".join(rows) + "\n"


class FakeClient:
    def __init__(self, versions: list[dict]) -> None:
        self._versions = list(versions)
        self.replace_calls = 0
        self.fail_replace = False

    def versions(self, asset_id: str) -> list[dict]:
        return list(self._versions)

    def create_upload(self, bucket_id: str, size: int, content_type: str):
        return "https://upload.invalid/temp", "synthetic-temp-key"

    def put_bytes(self, upload_url: str, data: bytes) -> None:
        return None

    def replace(self, bucket_id: str, key: str, upload_temp_key: str, filename: str) -> int:
        self.replace_calls += 1
        if self.fail_replace:
            self._versions.append(
                {
                    "versionNumber": 2,
                    "isCurrent": True,
                    "byteSize": len(self._uploaded),
                    "hash": sha256_hex(self._uploaded),
                }
            )
            raise PublishError("synthetic lost response")
        return 2

    @property
    def _uploaded(self) -> bytes:
        return b"synthetic-cdn-body"


def main() -> int:
    txt_asset = "34f842d5-4559-4c19-8aad-81222e6af7dc"
    json_asset = "7d7b118e-dcec-4b4f-974b-c1c8a09fd39b"

    with tempfile.TemporaryDirectory(prefix="ajx-synthetic-") as root:
        result = generate(root, synthetic_feed(), now_ms=1_800_000_000_000)
        dataset = validate_dataset(root)
        if dataset["server_count"] != 5:
            raise AssertionError("the synthetic dataset did not contain five servers")
        if not result.changed:
            raise AssertionError("the first synthetic generation must change files")

        txt = dataset["files"]["servers.txt"]
        servers = dataset["files"]["servers.json"]
        manifest = json.loads(
            build_manifest(dataset, txt_asset, json_asset, generated_at=1_800_000_000_000)
        )
        names = [entry["name"] for entry in manifest["files"]]
        if names != [txt_asset, json_asset]:
            raise AssertionError("the synthetic manifest entry names are not asset IDs")
        if manifest["server_count"] != 5:
            raise AssertionError("the synthetic manifest count is wrong")
        if manifest["files"][0]["sha256"] != sha256_hex(txt):
            raise AssertionError("the synthetic TXT hash is wrong")
        if manifest["files"][1]["sha256"] != sha256_hex(servers):
            raise AssertionError("the synthetic JSON hash is wrong")

        # No-change: an already-current synthetic revision must not be replaced.
        unchanged = FakeClient(
            [
                {
                    "versionNumber": 7,
                    "isCurrent": True,
                    "byteSize": len(txt),
                    "hash": sha256_hex(txt),
                }
            ]
        )
        version, changed = publish_bytes(
            unchanged,
            "synthetic-bucket",
            "synthetic/key.txt",
            txt,
            "servers.txt",
            "TXT",
            asset_id=txt_asset,
        )
        if (version, changed) != (7, False):
            raise AssertionError("the synthetic no-change path was not detected")
        if unchanged.replace_calls != 0:
            raise AssertionError("the synthetic no-change path replaced bytes")

        # Duplicate handling: a lost response after commit is recovered from the
        # revision list without uploading a second identical revision.
        duplicate = FakeClient(
            [
                {
                    "versionNumber": 1,
                    "isCurrent": True,
                    "byteSize": 1,
                    "hash": sha256_hex(b"old"),
                }
            ]
        )
        duplicate.fail_replace = True
        with tempfile.NamedTemporaryFile("wb", delete=False) as handle:
            handle.write(b"synthetic-cdn-body")
            temp_path = handle.name
        try:
            with open(temp_path, "rb") as handle:
                duplicate_payload = handle.read()
            version, changed = publish_bytes(
                duplicate,
                "synthetic-bucket",
                "synthetic/key.txt",
                duplicate_payload,
                "servers.txt",
                "TXT",
                asset_id=txt_asset,
            )
        finally:
            os.unlink(temp_path)
        if (version, changed) != (2, True) or duplicate.replace_calls != 1:
            raise AssertionError("the synthetic duplicate recovery failed")

        # Error handling: an empty dataset must be refused.
        try:
            build_manifest(
                {"files": {"servers.txt": b"x", "servers.json": b"y"},
                 "server_count": 0, "generated_at": 1},
                txt_asset,
                json_asset,
            )
        except PublishError:
            pass
        else:
            raise AssertionError("an empty synthetic dataset was accepted")

    print("SYNTHETIC_DATASET=PASS servers=5")
    print("SYNTHETIC_NO_CHANGE=PASS")
    print("SYNTHETIC_DUPLICATE_RECOVERY=PASS")
    print("SYNTHETIC_ERROR_HANDLING=PASS")
    print("RESULT=SYNTHETIC_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
