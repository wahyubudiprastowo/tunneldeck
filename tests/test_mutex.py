"""Cross-platform tests for the POSIX mutex implementation."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import ouc_common


@unittest.skipUnless(os.name != "nt", "POSIX file-lock mutex")
class PosixMutexTests(unittest.TestCase):
    def test_mutex_is_exclusive_and_reusable_after_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            ouc_common, "DEST_DIR", Path(tmp)
        ):
            first = ouc_common.acquire_mutex("testmutex")
            self.assertIsNotNone(first)
            self.assertTrue(ouc_common.is_mutex_held("testmutex"))

            ouc_common.release_mutex(first)
            self.assertFalse(ouc_common.is_mutex_held("testmutex"))

            second = ouc_common.acquire_mutex("testmutex")
            self.assertIsNotNone(second)
            ouc_common.release_mutex(second)


if __name__ == "__main__":
    unittest.main()
