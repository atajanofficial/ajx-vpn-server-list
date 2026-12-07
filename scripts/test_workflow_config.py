"""Static guardrails for the GitHub Actions publication wiring.

These tests do not need a network or any GitHub secret. They catch the
configuration mistakes that would either publish on every run, publish twice
at the same time, or leak a credential into the log.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def _read(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


class UpdateWorkflowTest(unittest.TestCase):
    def setUp(self) -> None:
        self.text = _read("update-servers.yml")

    def test_there_is_one_thirty_minute_scheduler(self) -> None:
        self.assertEqual(1, len(re.findall(r"^\s*schedule:\s*$", self.text, re.MULTILINE)))
        self.assertIn('cron: "*/30 * * * *"', self.text)

    def test_refreshes_never_overlap(self) -> None:
        self.assertIn("group: ajx-vpn-server-list-refresh", self.text)
        self.assertIn("cancel-in-progress: false", self.text)

    def test_refresh_reports_whether_it_committed(self) -> None:
        self.assertIn("outputs:", self.text)
        self.assertIn("steps.commit.outputs.changed", self.text)
        self.assertIn('echo "changed=false"', self.text)
        self.assertIn('echo "changed=true"', self.text)

    def test_publish_only_runs_after_a_real_change(self) -> None:
        self.assertIn("needs: refresh", self.text)
        self.assertIn("needs.refresh.outputs.changed == 'true'", self.text)
        self.assertIn("uses: ./.github/workflows/publish-steadylink.yml", self.text)
        self.assertIn("secrets: inherit", self.text)


class PublishWorkflowTest(unittest.TestCase):
    def setUp(self) -> None:
        self.text = _read("publish-steadylink.yml")

    def test_manual_dispatch_defaults_to_a_dry_run(self) -> None:
        self.assertIn("workflow_dispatch:", self.text)
        self.assertIn("default: dry-run", self.text)

    def test_supports_reuse_without_a_second_schedule(self) -> None:
        self.assertIn("workflow_call:", self.text)
        self.assertNotRegex(self.text, r"^\s*schedule:\s*$")

    def test_publication_is_serialised(self) -> None:
        self.assertIn("group: ajx-vpn-steadylink-publish", self.text)
        self.assertIn("cancel-in-progress: false", self.text)

    def test_least_privilege(self) -> None:
        self.assertIn("permissions:", self.text)
        self.assertIn("contents: read", self.text)

    def test_secret_is_referenced_but_never_printed(self) -> None:
        self.assertIn("secrets.STEADYLINK_API_KEY", self.text)
        # The *name* may appear in a warning; the *value* must never be echoed.
        self.assertNotIn('echo "$STEADYLINK_API_KEY"', self.text)
        self.assertNotIn('echo "${STEADYLINK_API_KEY}"', self.text)
        self.assertNotIn("printenv", self.text)
        self.assertNotIn("set -x", self.text)

    def test_production_needs_a_configured_secret(self) -> None:
        self.assertIn("steps.credential.outputs.configured == 'true'", self.text)
        self.assertIn("::warning", self.text)

    def test_dry_run_uses_synthetic_data_first(self) -> None:
        self.assertIn("python scripts/synthetic_publish_check.py", self.text)
        self.assertIn("--dry-run", self.text)
        # The synthetic check must be offline and credential-free.
        synthetic_step = self.text.split(
            "name: Run synthetic publication check", 1
        )[1].split("- name:", 1)[0]
        self.assertNotIn("secrets.", synthetic_step)
        self.assertNotIn("STEADYLINK_API_KEY", synthetic_step)


if __name__ == "__main__":
    unittest.main()
