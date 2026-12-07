"""Publish the validated server-list dataset to SteadyLink stable links.

The Android client never downloads the list from GitHub in production. It reads
two stable SteadyLink asset URLs (TXT and JSON) plus an explicit manifest asset.
This script is the only supported way to replace those assets, because it ties
the publication to the *validated* dataset in this repository:

* ``validate_dataset`` must pass first (both formats, manifest, metadata);
* the SteadyLink manifest is generated from the exact bytes that are uploaded;
* a replacement is only committed after the upload bytes were accepted;
* unchanged bytes are detected from the live revision list, so a scheduled
  run reports ``RESULT=NO_CHANGE`` instead of creating a duplicate revision;
* the manifest generation time never moves backwards, because Android rejects
  a manifest that is not newer than the last one it trusted;
* the old revision stays retained, so ``--rollback`` can promote it again.

SteadyLink's revision contract:

* the asset ID and stable URL never change;
* every replacement creates the next ``versionNumber`` and makes it current;
* while the new revision is scanned the link answers 423, then the new bytes.

The API key is read from ``STEADYLINK_API_KEY`` or a private key file. It is
never printed, logged in a URL, or written to the repository.

The asset IDs are configuration, not secrets. They are passed explicitly so a
typo can never publish to an unrelated asset.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from published_dataset import DatasetError, validate_dataset

DEFAULT_API_BASE = "https://api.steadylink.io"
DEFAULT_CDN_BASE = "https://cdn.steadylink.io"
DEFAULT_BUCKET_ID = "daa5fdb7-90b8-4b11-920a-bca73c2fba15"
DEFAULT_TXT_ASSET = "34f842d5-4559-4c19-8aad-81222e6af7dc"
DEFAULT_JSON_ASSET = "7d7b118e-dcec-4b4f-974b-c1c8a09fd39b"
DEFAULT_MANIFEST_KEY = "stage337/manifest.json"
DEFAULT_MANIFEST_ASSET = "75084f76-b254-4a5b-8ffd-3d5a2ad6641f"

MAX_JSON_BYTES = 4 * 1024 * 1024
MAX_MANIFEST_BYTES = 64 * 1024


class PublishError(Exception):
    """Raised when a publication step cannot be completed safely."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def utc_now() -> str:
    """Return the current UTC time in the format used by workflow logs."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def backoff_seconds(attempt: int) -> float:
    """Bounded exponential backoff: 2s, 4s, 8s, ... capped at 30s."""
    return min(30.0, 2.0 ** max(1, attempt))


def retry_after_seconds(value: str | None) -> float | None:
    """Parse a bounded ``Retry-After`` value; ignore HTTP dates.

    The API currently returns an integer number of seconds. A date form is not
    interpreted because a mis-parsed clock must never make a retry wait for
    hours. Anything outside 0..60 seconds is replaced by our own backoff.
    """

    if not value:
        return None
    try:
        seconds = float(value.strip())
    except (TypeError, ValueError):
        return None
    if seconds < 0:
        return None
    return min(60.0, seconds)


def normalize_etag(value: str | None) -> str:
    """Return a strong ETag value without quotes or the weak prefix."""

    if not value:
        return ""
    etag = value.strip()
    if etag[:2].lower() == "w/":
        etag = etag[2:].strip()
    return etag.strip('"').strip().lower()


def write_summary(lines: list[str]) -> None:
    """Append a publication summary to the GitHub Actions step summary.

    The file path comes from GitHub itself. Outside Actions this is a no-op,
    and a failure to write the summary must never fail a publication.
    """

    path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError:
        pass


def manifest_matches_dataset(
    manifest: dict,
    txt_bytes: bytes,
    json_bytes: bytes,
    txt_asset_id: str,
    json_asset_id: str,
) -> bool:
    """True when the manifest already describes exactly these two payloads."""

    entries = manifest.get("files")
    if not isinstance(entries, list):
        return False
    expected = {
        txt_asset_id: (len(txt_bytes), sha256_hex(txt_bytes)),
        json_asset_id: (len(json_bytes), sha256_hex(json_bytes)),
    }
    actual: dict[str, tuple[int, str]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            return False
        name = entry.get("name")
        size = entry.get("size")
        digest = entry.get("sha256")
        if not isinstance(name, str) or not isinstance(size, int):
            return False
        if not isinstance(digest, str):
            return False
        actual[name] = (size, digest.lower())
    return actual == expected


def choose_publication_ms(
    dataset: dict,
    live_manifest: dict | None,
    txt_bytes: bytes,
    json_bytes: bytes,
    txt_asset_id: str,
    json_asset_id: str,
    now_ms: int,
    explicit_ms: int = 0,
) -> int:
    """Pick a manifest generation time that is deterministic and monotonic.

    * an explicit ``--generated-at`` always wins (operator override);
    * if the live manifest already names the same payload hashes, reuse its
      time, which makes a repeat run byte-identical and therefore NO_CHANGE;
    * if the payload changed, the dataset must be newer than the live
      manifest; a stale checkout is refused instead of being published as if
      it were new;
    * when no live manifest exists, fall back to the newer of the dataset and
      the current time.
    """

    if explicit_ms > 0:
        return explicit_ms

    dataset_ms = int(dataset.get("generated_at") or 0)
    if dataset_ms <= 0:
        raise PublishError("the dataset has no usable generation time")

    live_ms = 0
    if isinstance(live_manifest, dict):
        try:
            live_ms = int(live_manifest.get("generated_at") or 0)
        except (TypeError, ValueError):
            live_ms = 0

    if live_manifest is not None and manifest_matches_dataset(
        live_manifest, txt_bytes, json_bytes, txt_asset_id, json_asset_id
    ):
        return live_ms if live_ms > 0 else dataset_ms

    if live_ms <= 0:
        return max(dataset_ms, now_ms)
    if dataset_ms > live_ms:
        return dataset_ms
    raise PublishError(
        "refusing to publish a stale dataset: "
        f"dataset generated_at={dataset_ms} is not newer than the live "
        f"manifest generated_at={live_ms}. Regenerate the dataset (for "
        "example with --force --now) before publishing."
    )


def read_api_key(explicit_path: str | None) -> str:
    key = os.environ.get("STEADYLINK_API_KEY", "").strip()
    if key:
        return key
    path = explicit_path
    if not path:
        local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app_data:
            path = os.path.join(local_app_data, "AJX", "steadylink", "api.key")
    if not path or not os.path.isfile(path):
        raise PublishError(
            "no SteadyLink API key: set STEADYLINK_API_KEY or pass --key-file"
        )
    with open(path, "r", encoding="utf-8") as handle:
        key = handle.read().strip()
    if not key:
        raise PublishError("the SteadyLink API key file is empty")
    return key


def build_manifest(
    dataset: dict,
    txt_asset_id: str,
    json_asset_id: str,
    generated_at: int | None = None,
) -> bytes:
    """Build the explicit manifest the Android client verifies.

    The client derives the manifest entry name from the last path segment of the
    stable URL, which is the asset ID. Both list assets therefore appear under
    their asset IDs, while the canonical repository manifest keeps using
    ``servers.txt`` / ``servers.json``.

    ``generated_at`` defaults to the dataset refresh time. The publisher passes
    the actual publication time instead: the client refuses a manifest whose
    generation time is not newer than the last trusted one, and the first
    SteadyLink publication follows a GitHub manifest with the same dataset time.
    """

    files = dataset["files"]
    server_count = int(dataset["server_count"])
    generated_at = int(generated_at if generated_at is not None else dataset["generated_at"])
    if server_count <= 0 or generated_at <= 0:
        raise PublishError("the dataset has no usable server count or timestamp")

    document = {
        "manifest_version": 1,
        "list_format_version": 2,
        "generated_at": generated_at,
        "server_count": server_count,
        "primary_format": "servers.txt",
        "files": [
            {
                "name": txt_asset_id,
                "size": len(files["servers.txt"]),
                "sha256": sha256_hex(files["servers.txt"]),
            },
            {
                "name": json_asset_id,
                "size": len(files["servers.json"]),
                "sha256": sha256_hex(files["servers.json"]),
            },
        ],
    }
    encoded = (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    if len(encoded) > MAX_MANIFEST_BYTES:
        raise PublishError("the generated SteadyLink manifest is too large")
    return encoded


class SteadyLinkClient:
    def __init__(self, api_base: str, api_key: str, timeout: float = 120.0):
        self.api_base = api_base.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        query: dict | None = None,
        body: bytes | None = None,
        content_type: str | None = None,
        auth: bool = True,
        retries: int = 3,
    ) -> tuple[int, bytes]:
        url = self.api_base + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        headers = {"Accept": "application/json"}
        if auth:
            headers["X-API-Key"] = self.api_key
        if content_type:
            headers["Content-Type"] = content_type
        request = urllib.request.Request(
            url, data=body, headers=headers, method=method
        )
        last_error: Exception | None = None
        for attempt in range(1, max(1, retries) + 1):
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    return response.status, response.read(MAX_JSON_BYTES)
            except urllib.error.HTTPError as error:
                try:
                    detail = error.read(MAX_JSON_BYTES).decode("utf-8", "replace")
                except (http.client.IncompleteRead, OSError):
                    detail = ""
                detail = detail.replace(self.api_key, "<redacted>")
                if error.code in (429, 500, 502, 503, 504) and attempt < retries:
                    last_error = PublishError(
                        f"{method} {path} failed with HTTP {error.code}: {detail[:200]}"
                    )
                    wait = retry_after_seconds(error.headers.get("Retry-After"))
                    time.sleep(wait if wait is not None else backoff_seconds(attempt))
                    continue
                raise PublishError(
                    f"{method} {path} failed with HTTP {error.code}: {detail[:400]}"
                ) from error
            except (
                urllib.error.URLError,
                http.client.IncompleteRead,
                ConnectionError,
                TimeoutError,
                OSError,
            ) as error:
                reason = getattr(error, "reason", error)
                last_error = PublishError(f"{method} {path} failed: {reason}")
                if attempt < retries:
                    time.sleep(backoff_seconds(attempt))
                    continue
                raise last_error from error
        raise last_error or PublishError(f"{method} {path} failed")

    @staticmethod
    def _json_document(status: int, payload: bytes, label: str) -> object:
        if status != 200:
            raise PublishError(f"{label} returned HTTP {status}")
        try:
            return json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise PublishError(f"{label} returned invalid JSON") from error

    def list_objects(self) -> list[dict]:
        status, payload = self._request(
            "GET", "/api/assets/objects", {"limit": "1000"}
        )
        document = self._json_document(status, payload, "object listing")
        if not isinstance(document, dict):
            raise PublishError("the object listing has an unexpected shape")
        items = document.get("items")
        if not isinstance(items, list):
            raise PublishError("the object listing has an unexpected shape")
        return items

    def key_for_asset(self, asset_id: str) -> str:
        for item in self.list_objects():
            if item.get("objectAssetId") == asset_id:
                key = item.get("key")
                if isinstance(key, str) and key:
                    return key
        raise PublishError(f"asset {asset_id} is not present in the bucket")

    def asset_for_key(self, key: str) -> str:
        for item in self.list_objects():
            if item.get("key") == key:
                asset_id = item.get("objectAssetId")
                if isinstance(asset_id, str) and asset_id:
                    return asset_id
        raise PublishError(f"key {key} did not produce an asset")

    def create_upload(self, bucket_id: str, size: int, content_type: str) -> tuple[str, str]:
        status, payload = self._request(
            "POST",
            f"/api/assets/{bucket_id}/objects/upload-temp",
            {"size": str(size), "content_type": content_type},
        )
        document = self._json_document(status, payload, "upload-temp")
        if not isinstance(document, dict):
            raise PublishError("upload-temp returned an unexpected shape")
        upload_url = document.get("uploadUrl")
        temp_key = document.get("tempKey")
        if not isinstance(upload_url, str) or not isinstance(temp_key, str):
            raise PublishError("upload-temp returned no upload URL or temporary key")
        return upload_url, temp_key

    def put_bytes(self, upload_url: str, data: bytes) -> None:
        request = urllib.request.Request(
            upload_url,
            data=data,
            headers={"Content-Type": "application/octet-stream"},
            method="PUT",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                if response.status not in (200, 201, 204):
                    raise PublishError(
                        f"storage upload returned HTTP {response.status}"
                    )
        except urllib.error.HTTPError as error:
            # The presigned URL carries a signature, so never echo it.
            raise PublishError(f"storage upload failed with HTTP {error.code}") from error
        except urllib.error.URLError as error:
            raise PublishError(f"storage upload failed: {error.reason}") from error

    def replace(
        self,
        bucket_id: str,
        key: str,
        upload_temp_key: str,
        original_filename: str,
    ) -> int:
        status, payload = self._request(
            "POST",
            f"/api/assets/{bucket_id}/objects/replace",
            {
                "key": key,
                "upload_temp_key": upload_temp_key,
                "original_filename": original_filename,
            },
            retries=1,
        )
        document = self._json_document(status, payload, "replace")
        if not isinstance(document, dict):
            raise PublishError("replace returned an unexpected shape")
        version = document.get("version")
        if not isinstance(version, int) or version <= 0:
            raise PublishError("replace returned no revision number")
        return version

    def versions(self, asset_id: str) -> list[dict]:
        status, payload = self._request(
            "GET", f"/api/assets/{asset_id}/versions"
        )
        document = self._json_document(status, payload, "revision listing")
        if not isinstance(document, list):
            raise PublishError("the revision listing has an unexpected shape")
        return document

    def promote(self, asset_id: str, version: int) -> None:
        status, _ = self._request(
            "POST", f"/api/assets/{asset_id}/versions/{version}/promote"
        )
        if status not in (200, 204):
            raise PublishError(f"promote returned HTTP {status}")


def publish_bytes(
    client: SteadyLinkClient,
    bucket_id: str,
    key: str,
    data: bytes,
    filename: str,
    label: str,
    asset_id: str = "",
    attempts: int = 3,
) -> tuple[int, bool]:
    """Upload and commit one revision, tolerating a lost response.

    Returns ``(revision, changed)``. ``changed`` is false when the expected
    bytes are already current, which lets the caller report NO_CHANGE without
    creating a duplicate revision.

    A connection reset after the server committed the replacement must not
    create a second identical revision. Before each retry the revision list is
    consulted: if the expected hash is already current, the commit succeeded.
    """

    expected_sha = sha256_hex(data)
    seen_versions: set[int] = set()
    if asset_id:
        existing = client.versions(asset_id)
        seen_versions = {
            int(item.get("versionNumber", 0)) for item in existing
        }
        current = next(
            (item for item in existing if item.get("isCurrent")), None
        )
        if (
            current is not None
            and int(current.get("byteSize", -1)) == len(data)
            and str(current.get("hash", "")).lower() == expected_sha
        ):
            number = int(current.get("versionNumber", 0))
            print(
                f"{utc_now()} UNCHANGED {label}: key={key} bytes={len(data)} "
                f"sha256={expected_sha} revision={number}",
                flush=True,
            )
            return number, False

    last_error: Exception | None = None
    for attempt in range(1, attempts + 1):
        try:
            upload_url, temp_key = client.create_upload(
                bucket_id, len(data), "text/plain"
            )
            client.put_bytes(upload_url, data)
            version = client.replace(bucket_id, key, temp_key, filename)
            print(
                f"{utc_now()} PUBLISHED {label}: key={key} bytes={len(data)} "
                f"sha256={expected_sha} revision={version}",
                flush=True,
            )
            return version, True
        except PublishError as error:
            last_error = error
            print(
                f"{utc_now()} RETRY {label}: attempt {attempt}/{attempts} failed: {error}",
                flush=True,
            )
            resolution = asset_id
            if not resolution:
                try:
                    resolution = client.asset_for_key(key)
                except PublishError:
                    resolution = ""
            if resolution:
                try:
                    versions = client.versions(resolution)
                except PublishError:
                    versions = []
                for item in versions:
                    number = int(item.get("versionNumber", 0))
                    if (
                        number not in seen_versions
                        and int(item.get("byteSize", -1)) == len(data)
                        and str(item.get("hash", "")).lower() == expected_sha
                    ):
                        print(
                            f"{utc_now()} PUBLISHED {label}: key={key} bytes={len(data)} "
                            f"sha256={expected_sha} revision={number} "
                            "(recovered after a lost response)",
                            flush=True,
                        )
                        return number, True
            if attempt < attempts:
                time.sleep(min(30, 2 ** attempt))

    raise PublishError(f"{label} publication failed: {last_error}")


def fetch_cdn(
    url: str, etag: str | None = None, attempts: int = 3
) -> tuple[int, bytes, dict]:
    headers = {
        "Accept": "text/plain, application/json",
        # Cloudflare-fronted CDNs reject the default ``Python-urllib`` agent
        # with an HTML 403 challenge instead of the asset.
        "User-Agent": "AJX-VPN-Publisher/1.0",
        "Cache-Control": "no-cache",
    }
    if etag:
        headers["If-None-Match"] = etag
    last_error: Exception | None = None
    for attempt in range(1, max(1, attempts) + 1):
        request = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(request, timeout=120) as response:
                return response.status, response.read(), dict(response.headers)
        except urllib.error.HTTPError as error:
            # An error page may be truncated mid-stream; the status is still the
            # useful part, so never let a short body mask it.
            try:
                body = error.read()
            except Exception:
                body = b""
            return error.code, body, dict(error.headers)
        except (
            urllib.error.URLError,
            http.client.IncompleteRead,
            ConnectionError,
            TimeoutError,
            OSError,
        ) as error:
            # A large body can be truncated by an edge or a flaky connection.
            # The caller's verification loop must see the error, not a crash.
            last_error = error
            if attempt < attempts:
                time.sleep(backoff_seconds(attempt))
                continue
    if isinstance(last_error, urllib.error.URLError):
        raise PublishError(
            f"CDN verification failed: {last_error.reason}"
        ) from last_error
    raise PublishError(f"CDN verification failed: {last_error}") from last_error


def fetch_live_manifest(cdn_url: str, timeout_seconds: float = 120.0) -> dict | None:
    """Read the currently served manifest without touching the API.

    Returns ``None`` only when the asset does not exist yet (HTTP 404). Every
    other failure is retried with bounded backoff and then raised, because a
    publication without a known previous generation time cannot guarantee that
    Android will accept the new manifest.
    """

    deadline = time.time() + timeout_seconds
    attempt = 0
    last = "no response"
    while time.time() < deadline:
        attempt += 1
        try:
            status, body, _ = fetch_cdn(cdn_url)
        except PublishError as error:
            last = str(error)
            time.sleep(backoff_seconds(attempt))
            continue
        if status == 404:
            return None
        if status == 423:
            last = "the current revision is still being scanned (HTTP 423)"
            time.sleep(backoff_seconds(attempt))
            continue
        if status != 200:
            last = f"HTTP {status}"
            time.sleep(backoff_seconds(attempt))
            continue
        try:
            document = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            raise PublishError(f"the live manifest is not valid JSON: {error}") from error
        if not isinstance(document, dict):
            raise PublishError("the live manifest is not a JSON object")
        return document
    raise PublishError(
        f"could not read the live manifest within {int(timeout_seconds)}s ({last})"
    )


def verify_cdn_hash(
    cdn_url: str,
    expected_sha: str,
    expected_size: int,
    expected_version_label: str,
    timeout_seconds: float,
) -> dict:
    deadline = time.time() + timeout_seconds
    last = "no response"
    attempt = 0
    while time.time() < deadline:
        attempt += 1
        try:
            status, body, headers = fetch_cdn(cdn_url)
        except PublishError as error:
            last = str(error)
            time.sleep(backoff_seconds(attempt))
            continue
        if status == 423:
            last = "revision is still being scanned (HTTP 423)"
            time.sleep(backoff_seconds(attempt))
            continue
        if status != 200:
            last = f"HTTP {status}"
            time.sleep(backoff_seconds(attempt))
            continue
        actual = sha256_hex(body)
        if actual == expected_sha.lower() and len(body) == expected_size:
            etag = headers.get("ETag") or headers.get("etag")
            if not etag:
                last = "the response has no ETag validator"
                time.sleep(backoff_seconds(attempt))
                continue
            if normalize_etag(etag) != expected_sha.lower():
                last = f"ETag {etag!r} does not equal sha256 {expected_sha}"
                time.sleep(backoff_seconds(attempt))
                continue
            conditional_status = 0
            for validator_attempt in range(1, 4):
                conditional_status, _, _ = fetch_cdn(cdn_url, etag)
                if conditional_status == 304:
                    break
                if validator_attempt < 3:
                    time.sleep(backoff_seconds(validator_attempt))
            if conditional_status != 304:
                raise PublishError(
                    f"CDN verification failed for {expected_version_label}: "
                    f"conditional GET returned HTTP {conditional_status}, expected 304"
                )
            print(
                f"VERIFIED {expected_version_label}: bytes={len(body)} "
                f"sha256={actual} etag={etag} conditional={conditional_status}",
                flush=True,
            )
            return {
                "sha256": actual,
                "size": len(body),
                "etag": etag,
                "conditional_status": conditional_status,
            }
        last = f"served sha256={actual} size={len(body)}"
        time.sleep(backoff_seconds(attempt))
    raise PublishError(
        f"CDN did not serve {expected_version_label} within "
        f"{int(timeout_seconds)}s ({last})"
    )


def verify_cdn(
    cdn_url: str,
    expected: bytes,
    expected_version_label: str,
    timeout_seconds: float,
) -> dict:
    return verify_cdn_hash(
        cdn_url,
        sha256_hex(expected),
        len(expected),
        expected_version_label,
        timeout_seconds,
    )


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default="..", help="repository root with the dataset")
    parser.add_argument("--api-base", default=DEFAULT_API_BASE)
    parser.add_argument("--cdn-base", default=DEFAULT_CDN_BASE)
    parser.add_argument("--bucket-id", default=DEFAULT_BUCKET_ID)
    parser.add_argument("--txt-asset", default=DEFAULT_TXT_ASSET)
    parser.add_argument("--json-asset", default=DEFAULT_JSON_ASSET)
    parser.add_argument("--manifest-key", default=DEFAULT_MANIFEST_KEY)
    parser.add_argument("--manifest-asset", default=DEFAULT_MANIFEST_ASSET)
    parser.add_argument(
        "--generated-at",
        type=int,
        default=0,
        help=(
            "manifest generation time in epoch milliseconds (default: reuse "
            "the live manifest time when the payload is unchanged, otherwise "
            "the dataset time)"
        ),
    )
    parser.add_argument(
        "--key-file",
        default="",
        help="private API key file (default: %%LOCALAPPDATA%%/AJX/steadylink/api.key)",
    )
    parser.add_argument(
        "--verify-timeout",
        type=float,
        default=900.0,
        help="seconds to wait for the CDN to serve the new bytes",
    )
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--rollback",
        default="",
        help="ASSET_ID:VERSION to promote instead of publishing",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    started = utc_now()
    try:
        dataset = validate_dataset(os.path.abspath(args.root))
        txt_bytes: bytes = dataset["files"]["servers.txt"]
        json_bytes: bytes = dataset["files"]["servers.json"]

        if args.dry_run:
            publication_ms = args.generated_at or int(dataset["generated_at"])
            manifest_bytes = build_manifest(
                dataset,
                args.txt_asset,
                args.json_asset,
                generated_at=publication_ms,
            )
            print(
                f"DATASET VALID: servers={dataset['server_count']} "
                f"generated_at={dataset['generated_at']} "
                f"published_at={publication_ms} "
                f"txt={len(txt_bytes)}/{sha256_hex(txt_bytes)} "
                f"json={len(json_bytes)}/{sha256_hex(json_bytes)} "
                f"manifest={len(manifest_bytes)}/{sha256_hex(manifest_bytes)}",
                flush=True,
            )
            print(manifest_bytes.decode("utf-8"), flush=True)
            print(f"{utc_now()} RESULT=DRY_RUN", flush=True)
            write_summary(
                [
                    "## SteadyLink publication (dry run)",
                    "",
                    f"- Result: **DRY_RUN** at {started}",
                    f"- Servers: {dataset['server_count']}",
                    f"- Dataset generated_at: {dataset['generated_at']}",
                    f"- TXT: {len(txt_bytes)} bytes, sha256 `{sha256_hex(txt_bytes)}`",
                    f"- JSON: {len(json_bytes)} bytes, sha256 `{sha256_hex(json_bytes)}`",
                    "- No credential was read and no production asset was touched.",
                ]
            )
            return 0

        client = SteadyLinkClient(args.api_base, read_api_key(args.key_file))

        if args.rollback:
            asset_id, _, version_text = args.rollback.partition(":")
            if not asset_id or not version_text.isdigit():
                raise PublishError("--rollback must be ASSET_ID:VERSION")
            version = int(version_text)
            previous = client.versions(asset_id)
            if not any(item.get("versionNumber") == version for item in previous):
                raise PublishError(
                    f"asset {asset_id} has no retained revision {version}"
                )
            client.promote(asset_id, version)
            print(f"PROMOTED asset={asset_id} revision={version}", flush=True)
            verified = verify_cdn(
                f"{args.cdn_base}/a/{asset_id}",
                txt_bytes if asset_id == args.txt_asset else json_bytes,
                f"rollback {asset_id} revision {version}",
                args.verify_timeout,
            )
            print(
                f"{utc_now()} RESULT=ROLLED_BACK asset={asset_id} "
                f"revision={version} sha256={verified['sha256']}",
                flush=True,
            )
            write_summary(
                [
                    "## SteadyLink rollback",
                    "",
                    f"- Result: **ROLLED_BACK** at {started}",
                    f"- Asset: `{asset_id}`",
                    f"- Revision: {version}",
                    f"- SHA-256: `{verified['sha256']}`",
                    f"- Conditional GET: {verified['conditional_status']}",
                ]
            )
            return 0

        txt_key = client.key_for_asset(args.txt_asset)
        json_key = client.key_for_asset(args.json_asset)
        if txt_key == json_key:
            raise PublishError("the TXT and JSON assets resolve to the same key")

        live_manifest: dict | None = None
        if args.manifest_asset:
            live_manifest = fetch_live_manifest(
                f"{args.cdn_base}/a/{args.manifest_asset}"
            )
        publication_ms = choose_publication_ms(
            dataset,
            live_manifest,
            txt_bytes,
            json_bytes,
            args.txt_asset,
            args.json_asset,
            int(time.time() * 1000),
            explicit_ms=args.generated_at,
        )
        manifest_bytes = build_manifest(
            dataset,
            args.txt_asset,
            args.json_asset,
            generated_at=publication_ms,
        )
        print(
            f"DATASET VALID: servers={dataset['server_count']} "
            f"generated_at={dataset['generated_at']} "
            f"published_at={publication_ms} "
            f"txt={len(txt_bytes)}/{sha256_hex(txt_bytes)} "
            f"json={len(json_bytes)}/{sha256_hex(json_bytes)} "
            f"manifest={len(manifest_bytes)}/{sha256_hex(manifest_bytes)}",
            flush=True,
        )

        # Payloads first: the manifest must never describe bytes that are not
        # already accepted by the storage service.
        txt_version, txt_changed = publish_bytes(
            client,
            args.bucket_id,
            txt_key,
            txt_bytes,
            "servers.txt",
            "TXT",
            asset_id=args.txt_asset,
        )
        json_version, json_changed = publish_bytes(
            client,
            args.bucket_id,
            json_key,
            json_bytes,
            "servers.json",
            "JSON",
            asset_id=args.json_asset,
        )

        txt_verified = verify_cdn(
            f"{args.cdn_base}/a/{args.txt_asset}",
            txt_bytes,
            "TXT asset",
            args.verify_timeout,
        )
        json_verified = verify_cdn(
            f"{args.cdn_base}/a/{args.json_asset}",
            json_bytes,
            "JSON asset",
            args.verify_timeout,
        )

        if args.manifest_asset:
            manifest_key = client.key_for_asset(args.manifest_asset)
        else:
            manifest_key = args.manifest_key
        manifest_version, manifest_changed = publish_bytes(
            client,
            args.bucket_id,
            manifest_key,
            manifest_bytes,
            "manifest.json",
            "MANIFEST",
            asset_id=args.manifest_asset,
        )
        manifest_asset = args.manifest_asset or client.asset_for_key(manifest_key)
        manifest_url = f"{args.cdn_base}/a/{manifest_asset}"
        manifest_verified = verify_cdn(
            manifest_url,
            manifest_bytes,
            "MANIFEST asset",
            args.verify_timeout,
        )

        changed = txt_changed or json_changed or manifest_changed
        result = "PUBLISHED" if changed else "NO_CHANGE"
        print(
            f"STEADYLINK_TXT_URL={args.cdn_base}/a/{args.txt_asset}\n"
            f"STEADYLINK_JSON_URL={args.cdn_base}/a/{args.json_asset}\n"
            f"STEADYLINK_MANIFEST_URL={manifest_url}\n"
            f"STEADYLINK_MANIFEST_REVISION={manifest_version}\n"
            f"STEADYLINK_TXT_REVISION={txt_version} changed={str(txt_changed).lower()}\n"
            f"STEADYLINK_JSON_REVISION={json_version} changed={str(json_changed).lower()}\n"
            f"STEADYLINK_MANIFEST_CHANGED={str(manifest_changed).lower()}\n"
            f"LAST_SUCCESS={utc_now()}\n"
            f"RESULT={result}",
            flush=True,
        )
        write_summary(
            [
                "## SteadyLink publication",
                "",
                f"- Result: **{result}** at {started}",
                f"- Last success: {utc_now()}",
                f"- Servers: {dataset['server_count']}",
                f"- Dataset generated_at: {dataset['generated_at']}",
                f"- Manifest generated_at: {publication_ms}",
                f"- TXT: {len(txt_bytes)} bytes, revision {txt_version}, "
                f"changed={str(txt_changed).lower()}, ETag `{txt_verified['etag']}`, "
                f"conditional {txt_verified['conditional_status']}",
                f"- JSON: {len(json_bytes)} bytes, revision {json_version}, "
                f"changed={str(json_changed).lower()}, ETag `{json_verified['etag']}`, "
                f"conditional {json_verified['conditional_status']}",
                f"- Manifest: {len(manifest_bytes)} bytes, revision "
                f"{manifest_version}, changed={str(manifest_changed).lower()}, "
                f"ETag `{manifest_verified['etag']}`, conditional "
                f"{manifest_verified['conditional_status']}",
                f"- TXT URL: {args.cdn_base}/a/{args.txt_asset}",
                f"- JSON URL: {args.cdn_base}/a/{args.json_asset}",
                f"- Manifest URL: {manifest_url}",
            ]
        )
        return 0
    except (DatasetError, PublishError) as error:
        print(f"{utc_now()} RESULT=FAILED", flush=True)
        print(f"FAILED: {error}", file=sys.stderr, flush=True)
        write_summary(
            [
                "## SteadyLink publication",
                "",
                f"- Result: **FAILED** at {started}",
                f"- Last failure: {utc_now()}",
                f"- Reason: {error}",
                "- Previous valid revisions were not deleted.",
            ]
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
