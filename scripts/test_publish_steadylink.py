"""Tests for the SteadyLink publisher.

The tests never touch the network. They cover the two decisions that could
silently break every installed client:

* the manifest entry name must be the asset ID, because the Android provider
  derives it from the last path segment of the stable URL;
* the manifest must describe the exact bytes that are uploaded, with the same
  server count and publication time as the validated dataset.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from generate_server_list import regenerate_from_json
from publish_steadylink import (
    PublishError,
    backoff_seconds,
    build_manifest,
    choose_publication_ms,
    manifest_matches_dataset,
    publish_bytes,
    read_api_key,
    sha256_hex,
)
from published_dataset import validate_dataset

TXT_ASSET = "34f842d5-4559-4c19-8aad-81222e6af7dc"
JSON_ASSET = "7d7b118e-dcec-4b4f-974b-c1c8a09fd39b"


def _dataset(txt: bytes, servers: bytes, count: int = 2, generated_at: int = 1_700_000_000_000):
    return {
        "files": {"servers.txt": txt, "servers.json": servers},
        "server_count": count,
        "generated_at": generated_at,
    }


class BuildManifestTest(unittest.TestCase):
    def test_entries_are_named_by_asset_id(self) -> None:
        manifest = json.loads(
            build_manifest(_dataset(b"txt-bytes", b"json-bytes"), TXT_ASSET, JSON_ASSET)
        )

        names = [entry["name"] for entry in manifest["files"]]
        self.assertEqual([TXT_ASSET, JSON_ASSET], names)

    def test_entries_hash_the_exact_uploaded_bytes(self) -> None:
        txt = b"one\ttwo\n"
        servers = b'{"servers":[]}'
        manifest = json.loads(
            build_manifest(_dataset(txt, servers), TXT_ASSET, JSON_ASSET)
        )

        self.assertEqual(
            {"size": len(txt), "sha256": sha256_hex(txt)},
            {"size": manifest["files"][0]["size"], "sha256": manifest["files"][0]["sha256"]},
        )
        self.assertEqual(
            {"size": len(servers), "sha256": sha256_hex(servers)},
            {"size": manifest["files"][1]["size"], "sha256": manifest["files"][1]["sha256"]},
        )

    def test_manifest_carries_dataset_count_and_time(self) -> None:
        manifest = json.loads(
            build_manifest(
                _dataset(b"txt", b"json", count=93, generated_at=1796124241034),
                TXT_ASSET,
                JSON_ASSET,
            )
        )

        self.assertEqual(1, manifest["manifest_version"])
        self.assertEqual(2, manifest["list_format_version"])
        self.assertEqual(93, manifest["server_count"])
        self.assertEqual(1796124241034, manifest["generated_at"])

    def test_manifest_is_deterministic(self) -> None:
        dataset = _dataset(b"txt", b"json")

        self.assertEqual(
            build_manifest(dataset, TXT_ASSET, JSON_ASSET),
            build_manifest(dataset, TXT_ASSET, JSON_ASSET),
        )

    def test_a_publication_time_can_be_used_instead(self) -> None:
        manifest = json.loads(
            build_manifest(
                _dataset(b"txt", b"json", generated_at=1_700_000_000_000),
                TXT_ASSET,
                JSON_ASSET,
                generated_at=1_800_000_000_000,
            )
        )

        self.assertEqual(1_800_000_000_000, manifest["generated_at"])

    def test_a_zero_server_count_is_refused(self) -> None:
        with self.assertRaises(PublishError):
            build_manifest(_dataset(b"txt", b"json", count=0), TXT_ASSET, JSON_ASSET)

    def test_a_zero_generation_time_is_refused(self) -> None:
        with self.assertRaises(PublishError):
            build_manifest(
                _dataset(b"txt", b"json", generated_at=0), TXT_ASSET, JSON_ASSET
            )


class ApiKeyTest(unittest.TestCase):
    def setUp(self) -> None:
        self._previous = os.environ.pop("STEADYLINK_API_KEY", None)

    def tearDown(self) -> None:
        if self._previous is not None:
            os.environ["STEADYLINK_API_KEY"] = self._previous
        else:
            os.environ.pop("STEADYLINK_API_KEY", None)

    def test_the_environment_wins(self) -> None:
        os.environ["STEADYLINK_API_KEY"] = "env-key"
        try:
            self.assertEqual("env-key", read_api_key("missing-file"))
        finally:
            os.environ.pop("STEADYLINK_API_KEY", None)

    def test_a_missing_key_is_an_error(self) -> None:
        with self.assertRaises(PublishError):
            read_api_key(os.path.join(os.getcwd(), "does-not-exist.key"))


class PublicationTimeTest(unittest.TestCase):
    TXT = b"txt-payload"
    JSON = b"json-payload"

    def _manifest(self, generated_at: int, txt: bytes = TXT, servers: bytes = JSON) -> dict:
        return {
            "generated_at": generated_at,
            "files": [
                {"name": TXT_ASSET, "size": len(txt), "sha256": sha256_hex(txt)},
                {"name": JSON_ASSET, "size": len(servers), "sha256": sha256_hex(servers)},
            ],
        }

    def _dataset(self, generated_at: int) -> dict:
        return {"generated_at": generated_at, "server_count": 2}

    def test_manifest_matches_only_the_exact_payloads(self) -> None:
        manifest = self._manifest(100)
        self.assertTrue(
            manifest_matches_dataset(manifest, self.TXT, self.JSON, TXT_ASSET, JSON_ASSET)
        )
        self.assertFalse(
            manifest_matches_dataset(manifest, self.TXT + b"x", self.JSON, TXT_ASSET, JSON_ASSET)
        )

    def test_an_explicit_time_wins(self) -> None:
        self.assertEqual(
            999,
            choose_publication_ms(
                self._dataset(100), self._manifest(50), self.TXT, self.JSON,
                TXT_ASSET, JSON_ASSET, now_ms=1000, explicit_ms=999,
            ),
        )

    def test_unchanged_payload_reuses_the_live_time(self) -> None:
        self.assertEqual(
            500,
            choose_publication_ms(
                self._dataset(100), self._manifest(500), self.TXT, self.JSON,
                TXT_ASSET, JSON_ASSET, now_ms=1000,
            ),
        )

    def test_changed_payload_uses_the_newer_dataset_time(self) -> None:
        self.assertEqual(
            600,
            choose_publication_ms(
                self._dataset(600), self._manifest(500), self.TXT + b"x", self.JSON,
                TXT_ASSET, JSON_ASSET, now_ms=1000,
            ),
        )

    def test_a_stale_checkout_is_refused(self) -> None:
        with self.assertRaises(PublishError):
            choose_publication_ms(
                self._dataset(400), self._manifest(500), self.TXT + b"x", self.JSON,
                TXT_ASSET, JSON_ASSET, now_ms=1000,
            )

    def test_no_live_manifest_falls_back_to_now(self) -> None:
        self.assertEqual(
            1000,
            choose_publication_ms(
                self._dataset(100), None, self.TXT, self.JSON,
                TXT_ASSET, JSON_ASSET, now_ms=1000,
            ),
        )

    def test_backoff_is_bounded(self) -> None:
        self.assertEqual(2.0, backoff_seconds(1))
        self.assertEqual(16.0, backoff_seconds(4))
        self.assertEqual(30.0, backoff_seconds(20))


class FakeClient:
    def __init__(
        self,
        versions: list[dict] | None = None,
        fail_replace_once: bool = False,
        fail_replace_always: bool = False,
    ):
        self.version_list = list(versions or [])
        self.fail_replace_once = fail_replace_once
        self.fail_replace_always = fail_replace_always
        self.replace_calls = 0
        self.upload_calls = 0

    def versions(self, asset_id: str) -> list[dict]:
        return list(self.version_list)

    def create_upload(self, bucket_id: str, size: int, content_type: str):
        self.upload_calls += 1
        return "https://upload.invalid/temp", "temp-key"

    def put_bytes(self, upload_url: str, data: bytes) -> None:
        return None

    def replace(self, bucket_id: str, key: str, upload_temp_key: str, filename: str) -> int:
        self.replace_calls += 1
        if self.fail_replace_always:
            raise PublishError("replace rejected")
        version = len(self.version_list) + 1
        self.version_list.append(
            {
                "versionNumber": version,
                "isCurrent": True,
                "byteSize": len(self._pending),
                "hash": sha256_hex(self._pending),
            }
        )
        if self.fail_replace_once:
            self.fail_replace_once = False
            raise PublishError("connection reset after commit")
        return version

    @property
    def _pending(self) -> bytes:
        return self.pending

    def set_pending(self, data: bytes) -> None:
        self.pending = data


class PublishBytesTest(unittest.TestCase):
    def test_identical_current_revision_is_no_change(self) -> None:
        data = b"same-bytes"
        manifest = {
            "versionNumber": 7,
            "isCurrent": True,
            "byteSize": len(data),
            "hash": sha256_hex(data),
        }
        client = FakeClient([manifest])

        version, changed = publish_bytes(
            client, "bucket", "key", data, "servers.txt", "TXT", asset_id=TXT_ASSET
        )

        self.assertEqual((7, False), (version, changed))
        self.assertEqual(0, client.upload_calls)
        self.assertEqual(0, client.replace_calls)

    def test_a_lost_replace_response_is_recovered_without_a_duplicate(self) -> None:
        data = b"new-bytes"
        client = FakeClient([], fail_replace_once=True)
        client.set_pending(data)

        version, changed = publish_bytes(
            client, "bucket", "key", data, "servers.txt", "TXT", asset_id=TXT_ASSET
        )

        self.assertEqual((1, True), (version, changed))
        self.assertEqual(1, client.replace_calls)
        self.assertEqual(1, len(client.version_list))

    def test_a_rejected_replace_with_no_retained_revision_fails_closed(self) -> None:
        client = FakeClient([], fail_replace_always=True)
        client.set_pending(b"x")

        with self.assertRaises(PublishError):
            publish_bytes(
                client, "bucket", "key", b"x", "servers.txt", "TXT",
                asset_id=TXT_ASSET, attempts=1,
            )


class SyntheticDryRunTest(unittest.TestCase):
    """Runs the real CLI against a temporary synthetic dataset.

    The production files are hashed before and after the run, so a bug in the
    dry-run path cannot silently replace them.
    """

    def test_an_empty_dataset_is_refused_before_any_network_call(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("servers.txt", "servers.json", "manifest.json", "metadata.json"):
                (root / name).write_bytes(b"")
            environment = dict(os.environ)
            environment.pop("STEADYLINK_API_KEY", None)
            completed = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve().parents[1] / "scripts" / "publish_steadylink.py"),
                    "--root",
                    str(root),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                env=environment,
                timeout=60,
            )

        self.assertEqual(1, completed.returncode)
        self.assertIn("RESULT=FAILED", completed.stdout)
        self.assertIn("empty", completed.stderr.lower())

    def test_synthetic_dry_run_never_touches_production(self) -> None:
        repo = Path(__file__).resolve().parents[1]
        production = {
            name: hashlib.sha256((repo / name).read_bytes()).hexdigest()
            for name in ("servers.txt", "servers.json", "manifest.json", "metadata.json")
        }
        source = json.loads((repo / "servers.json").read_text(encoding="utf-8"))
        records = source["servers"][:5]
        self.assertEqual(5, len(records))
        for index, record in enumerate(records):
            record["hostname"] = f"synthetic-{index}"
            record["operator"] = "Synthetic Test"
        source["servers"] = records
        source["last_successful_refresh"] = 1_800_000_000_000

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            # Write LF bytes: the validator hashes the bytes on disk, while a
            # text-mode write on Windows would silently produce CRLF and make
            # the manifest describe different bytes than the file.
            (root / "servers.json").write_bytes(
                (json.dumps(source, indent=2) + "\n").encode("utf-8")
            )
            regenerate_from_json(str(root), now_ms=1_800_000_000_000, force=True)
            dataset = validate_dataset(str(root))
            self.assertEqual(5, dataset["server_count"])

            environment = dict(os.environ)
            environment.pop("STEADYLINK_API_KEY", None)
            completed = subprocess.run(
                [
                    sys.executable,
                    str(repo / "scripts" / "publish_steadylink.py"),
                    "--root",
                    str(root),
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                env=environment,
                timeout=60,
            )

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertIn("RESULT=DRY_RUN", completed.stdout)
        self.assertIn(TXT_ASSET, completed.stdout)
        self.assertIn(JSON_ASSET, completed.stdout)
        self.assertIn('"server_count": 5', completed.stdout)
        for name, digest in production.items():
            self.assertEqual(
                digest,
                hashlib.sha256((repo / name).read_bytes()).hexdigest(),
                f"{name} changed during a dry run",
            )


if __name__ == "__main__":
    unittest.main()
