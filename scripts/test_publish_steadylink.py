"""Tests for the SteadyLink publisher.

The tests never touch the network. They cover the decisions that could
silently break every installed client or replace a production asset twice:

* the manifest entry name must be the asset ID, because the Android provider
  derives it from the last path segment of the stable URL;
* the manifest must describe the exact bytes that are uploaded, with the same
  server count and publication time as the validated dataset;
* an already-current revision is reported as unchanged instead of replaced;
* a lost ``replace`` response is recovered without creating a duplicate;
* the ETag must equal the payload SHA-256 and a conditional GET must return 304.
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
from unittest import mock

from generate_server_list import regenerate_from_json
from publish_steadylink import (
    PublishError,
    build_manifest,
    choose_publication_ms,
    manifest_matches_dataset,
    normalize_etag,
    publish_bytes,
    read_api_key,
    retry_after_seconds,
    sha256_hex,
    verify_cdn_hash,
)

TXT_ASSET = "34f842d5-4559-4c19-8aad-81222e6af7dc"
JSON_ASSET = "7d7b118e-dcec-4b4f-974b-c1c8a09fd39b"


def _dataset(txt: bytes, servers: bytes, count: int = 2, generated_at: int = 1_700_000_000_000):
    return {
        "files": {"servers.txt": txt, "servers.json": servers},
        "server_count": count,
        "generated_at": generated_at,
    }


def _manifest(txt: bytes, servers: bytes, generated_at: int = 1_700_000_000_000) -> dict:
    return json.loads(
        build_manifest(
            _dataset(txt, servers, generated_at=generated_at),
            TXT_ASSET,
            JSON_ASSET,
            generated_at=generated_at,
        )
    )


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
    def setUp(self) -> None:
        self.txt = b"synthetic-txt"
        self.json = b'synthetic-json'
        self.live_manifest = _manifest(self.txt, self.json, generated_at=2_000)

    def test_unchanged_payload_reuses_the_live_time(self) -> None:
        self.assertEqual(
            2_000,
            choose_publication_ms(
                _dataset(self.txt, self.json, generated_at=1_000),
                self.live_manifest,
                self.txt,
                self.json,
                TXT_ASSET,
                JSON_ASSET,
                now_ms=9_000,
            ),
        )

    def test_changed_newer_payload_uses_the_dataset_time(self) -> None:
        changed = b"synthetic-txt-v2"
        self.assertEqual(
            3_000,
            choose_publication_ms(
                _dataset(changed, self.json, generated_at=3_000),
                self.live_manifest,
                changed,
                self.json,
                TXT_ASSET,
                JSON_ASSET,
                now_ms=9_000,
            ),
        )

    def test_a_changed_payload_older_than_the_live_manifest_is_refused(self) -> None:
        changed = b"synthetic-txt-v2"
        with self.assertRaises(PublishError):
            choose_publication_ms(
                _dataset(changed, self.json, generated_at=1_000),
                self.live_manifest,
                changed,
                self.json,
                TXT_ASSET,
                JSON_ASSET,
                now_ms=9_000,
            )

    def test_an_explicit_time_wins(self) -> None:
        self.assertEqual(
            4_000,
            choose_publication_ms(
                _dataset(self.txt, self.json, generated_at=1_000),
                self.live_manifest,
                self.txt,
                self.json,
                TXT_ASSET,
                JSON_ASSET,
                now_ms=9_000,
                explicit_ms=4_000,
            ),
        )

    def test_no_live_manifest_uses_the_newer_of_dataset_and_now(self) -> None:
        self.assertEqual(
            9_000,
            choose_publication_ms(
                _dataset(self.txt, self.json, generated_at=1_000),
                None,
                self.txt,
                self.json,
                TXT_ASSET,
                JSON_ASSET,
                now_ms=9_000,
            ),
        )

    def test_manifest_matching_rejects_a_different_payload(self) -> None:
        self.assertTrue(
            manifest_matches_dataset(
                self.live_manifest, self.txt, self.json, TXT_ASSET, JSON_ASSET
            )
        )
        self.assertFalse(
            manifest_matches_dataset(
                self.live_manifest, b"different", self.json, TXT_ASSET, JSON_ASSET
            )
        )


class _FakeClient:
    """Minimal in-memory SteadyLink client for duplicate/no-change tests."""

    def __init__(self, versions: list[dict]) -> None:
        self._versions = list(versions)
        self.upload_calls = 0
        self.replace_calls = 0
        self.fail_replace = False
        self.commit_on_failure = False

    def versions(self, asset_id: str) -> list[dict]:
        return list(self._versions)

    def create_upload(self, bucket_id: str, size: int, content_type: str):
        self.upload_calls += 1
        return "https://upload.invalid/temp", "temp-key"

    def put_bytes(self, upload_url: str, data: bytes) -> None:
        return None

    def replace(self, bucket_id: str, key: str, upload_temp_key: str, filename: str) -> int:
        self.replace_calls += 1
        if self.fail_replace:
            if self.commit_on_failure:
                self._versions.append(
                    {
                        "versionNumber": 2,
                        "isCurrent": True,
                        "byteSize": len(b"synthetic-data"),
                        "hash": sha256_hex(b"synthetic-data"),
                    }
                )
            raise PublishError("synthetic lost response")
        self._versions.append(
            {
                "versionNumber": 2,
                "isCurrent": True,
                "byteSize": len(b"synthetic-data"),
                "hash": sha256_hex(b"synthetic-data"),
            }
        )
        return 2

    def asset_for_key(self, key: str) -> str:
        return TXT_ASSET


class PublishBytesTest(unittest.TestCase):
    def test_current_bytes_are_not_uploaded_again(self) -> None:
        data = b"synthetic-data"
        client = _FakeClient(
            [
                {
                    "versionNumber": 3,
                    "isCurrent": True,
                    "byteSize": len(data),
                    "hash": sha256_hex(data),
                }
            ]
        )

        version, changed = publish_bytes(
            client, "bucket", "stage334-test/ajx.txt", data, "servers.txt", "TXT",
            asset_id=TXT_ASSET,
        )

        self.assertEqual((3, False), (version, changed))
        self.assertEqual(0, client.upload_calls)
        self.assertEqual(0, client.replace_calls)

    def test_lost_replace_response_is_recovered_without_a_duplicate(self) -> None:
        data = b"synthetic-data"
        client = _FakeClient(
            [
                {
                    "versionNumber": 1,
                    "isCurrent": True,
                    "byteSize": 1,
                    "hash": sha256_hex(b"old"),
                }
            ]
        )
        client.fail_replace = True
        client.commit_on_failure = True

        with mock.patch("publish_steadylink.time.sleep", return_value=None):
            version, changed = publish_bytes(
                client, "bucket", "stage334-test/ajx.txt", data, "servers.txt", "TXT",
                asset_id=TXT_ASSET,
            )

        self.assertEqual((2, True), (version, changed))
        # The first replace reached the server, so no second upload is needed.
        self.assertEqual(1, client.replace_calls)

    def test_repeated_failure_is_bounded_and_raises(self) -> None:
        client = _FakeClient([])
        client.fail_replace = True

        with mock.patch("publish_steadylink.time.sleep", return_value=None):
            with self.assertRaises(PublishError):
                publish_bytes(
                    client, "bucket", "stage334-test/ajx.txt", b"synthetic-data",
                    "servers.txt", "TXT", asset_id=TXT_ASSET, attempts=3,
                )

        self.assertEqual(3, client.replace_calls)


class CdnValidationTest(unittest.TestCase):
    def test_quoted_etag_is_normalized(self) -> None:
        self.assertEqual("abc", normalize_etag('"ABC"'))
        self.assertEqual("abc", normalize_etag('W/"abc"'))

    def test_retry_after_is_bounded(self) -> None:
        self.assertEqual(12.0, retry_after_seconds("12"))
        self.assertEqual(60.0, retry_after_seconds("9999"))
        self.assertIsNone(retry_after_seconds("Wed, 21 Oct 2015 07:28:00 GMT"))
        self.assertIsNone(retry_after_seconds("-1"))

    def test_etag_and_304_are_required(self) -> None:
        data = b"synthetic-cdn-body"
        digest = sha256_hex(data)
        calls: list[str | None] = []

        def fake_fetch(url: str, etag: str | None = None, attempts: int = 3):
            calls.append(etag)
            if etag is None:
                return 200, data, {"ETag": f'"{digest}"'}
            return 304, b"", {}

        with mock.patch("publish_steadylink.fetch_cdn", side_effect=fake_fetch):
            result = verify_cdn_hash("https://cdn.invalid/a/x", digest, len(data), "TXT", 1.0)

        self.assertEqual(304, result["conditional_status"])
        self.assertEqual(digest, result["etag"].strip('"'))
        self.assertIn(digest, [normalize_etag(value) for value in calls])

    def test_a_200_conditional_response_is_a_failure(self) -> None:
        data = b"synthetic-cdn-body"
        digest = sha256_hex(data)

        def fake_fetch(url: str, etag: str | None = None, attempts: int = 3):
            if etag is None:
                return 200, data, {"ETag": f'"{digest}"'}
            return 200, data, {"ETag": f'"{digest}"'}

        with mock.patch("publish_steadylink.fetch_cdn", side_effect=fake_fetch):
            with mock.patch("publish_steadylink.time.sleep", return_value=None):
                with self.assertRaises(PublishError):
                    verify_cdn_hash(
                        "https://cdn.invalid/a/x", digest, len(data), "TXT", 1.0
                    )


if __name__ == "__main__":
    unittest.main()
