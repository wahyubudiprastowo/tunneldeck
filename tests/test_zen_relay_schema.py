"""Client-config schema handling for the model relay."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import ouc_common
import zen_relay


class ClientSchemaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.cfg = base / "opencode.json"
        self._orig_cfg = zen_relay.CLIENT_CONFIG_FILE
        self._orig_snap = zen_relay.CLIENT_SNAPSHOT_FILE
        zen_relay.CLIENT_CONFIG_FILE = self.cfg
        zen_relay.CLIENT_SNAPSHOT_FILE = base / "client_patch.json"
        self.addCleanup(self._restore)

    def _restore(self) -> None:
        zen_relay.CLIENT_CONFIG_FILE = self._orig_cfg
        zen_relay.CLIENT_SNAPSHOT_FILE = self._orig_snap

    def test_opencode_25_config_is_left_alone(self) -> None:
        original = {
            "providers": {
                "opencode": {"settings": {"baseURL": "https://opencode.ai"}},
            }
        }
        self.cfg.write_text(json.dumps(original))
        message = zen_relay.wire_client("http://127.0.0.1:41988/v1")
        self.assertIn("skipped", message)
        self.assertEqual(json.loads(self.cfg.read_text()), original)
        self.assertFalse(zen_relay.CLIENT_SNAPSHOT_FILE.exists())

    def test_legacy_provider_block_is_wired(self) -> None:
        self.cfg.write_text(
            json.dumps(
                {"provider": {"opencode": {"options": {"apiKey": "public"}}}}
            )
        )
        message = zen_relay.wire_client("http://127.0.0.1:41988/v1")
        self.assertIn("41988", message)
        options = json.loads(self.cfg.read_text())["provider"]["opencode"]["options"]
        self.assertEqual(options["baseURL"], "http://127.0.0.1:41988/v1")
        self.assertEqual(options["apiKey"], "public")

    def test_relay_wiring_supported_follows_the_client_schema(self) -> None:
        self.cfg.write_text(
            json.dumps({"providers": {"opencode": {"settings": {}}}})
        )
        self.assertFalse(zen_relay.relay_wiring_supported())

        self.cfg.write_text(
            json.dumps({"provider": {"opencode": {"options": {}}}})
        )
        self.assertTrue(zen_relay.relay_wiring_supported())

        self.cfg.unlink()
        self.assertTrue(zen_relay.relay_wiring_supported())

    def test_wire_action_reports_a_skipped_wire_as_success(self) -> None:
        from unittest import mock

        import deck_dashboard_win

        api = deck_dashboard_win.DeckDashboardAPI()
        with mock.patch.object(
            zen_relay,
            "wire_client",
            return_value="relay wiring skipped: keep the official endpoint",
        ):
            result = api.relay_wire_action("wire")

        self.assertTrue(result["ok"])
        self.assertTrue(result["skipped"])
        self.assertIn("skipped", result["message"])

    def test_hybrid_config_keeps_legacy_opencode_relay_active(self) -> None:
        hybrid = {
            "provider": {"opencode": {"options": {"baseURL": "http://127.0.0.1:41988/v1"}}},
            "providers": {"github-copilot": {"settings": {}}},
        }
        self.cfg.write_text(json.dumps(hybrid))

        self.assertTrue(zen_relay.relay_wiring_supported())
        message = zen_relay.wire_client("http://127.0.0.1:41988/v1")
        self.assertIn("41988", message)
        self.assertEqual(
            json.loads(self.cfg.read_text())["provider"]["opencode"]["options"]["baseURL"],
            "http://127.0.0.1:41988/v1",
        )

        original = ouc_common.CLIENT_CONFIG_FILE
        ouc_common.CLIENT_CONFIG_FILE = self.cfg
        self.addCleanup(lambda: setattr(ouc_common, "CLIENT_CONFIG_FILE", original))
        self.assertTrue(
            ouc_common.model_relay_wired(41988),
            "the active legacy OpenCode entry needs its local relay listener",
        )

    def test_relay_wired_recognises_both_schemas(self) -> None:
        original = ouc_common.CLIENT_CONFIG_FILE
        ouc_common.CLIENT_CONFIG_FILE = self.cfg
        self.addCleanup(lambda: setattr(ouc_common, "CLIENT_CONFIG_FILE", original))

        legacy = {"provider": {"opencode": {"options": {"baseURL": "http://127.0.0.1:41988/v1"}}}}
        self.cfg.write_text(json.dumps(legacy))
        self.assertTrue(ouc_common.model_relay_wired(41988))

        modern = {"providers": {"opencode": {"settings": {"baseURL": "http://127.0.0.1:41988/v1"}}}}
        self.cfg.write_text(json.dumps(modern))
        self.assertTrue(ouc_common.model_relay_wired(41988))

        self.cfg.write_text(json.dumps({"providers": {"opencode": {"settings": {"baseURL": "https://opencode.ai"}}}}))
        self.assertFalse(ouc_common.model_relay_wired(41988))


if __name__ == "__main__":
    unittest.main()
