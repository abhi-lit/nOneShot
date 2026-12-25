"""Regression tests for running OneShot on a stock Termux Python install."""
import contextlib
import io
import pathlib
import sys
import types
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import oneshot


class DisplayWidthTests(unittest.TestCase):
    def test_ascii(self):
        with mock.patch.object(oneshot, "_wcwidth", None):
            self.assertEqual(oneshot.display_width("TP-Link_5G"), 10)

    def test_wide_and_combining_characters(self):
        with mock.patch.object(oneshot, "_wcwidth", None):
            self.assertEqual(oneshot.display_width("cafe\u0301"), 4)
            self.assertEqual(oneshot.display_width("\u65e5\u672c\u8a9e"), 6)
            self.assertEqual(oneshot.display_width("\U0001f600"), 2)
            self.assertEqual(oneshot.display_width("a\u200db"), 2)
            self.assertEqual(oneshot.display_width("a\tb"), 10)


class PixiewpsDataTests(unittest.TestCase):
    def test_missing_fields_lists_only_absent_values(self):
        data = oneshot.PixiewpsData()
        self.assertEqual(data.missing_fields(),
                         ["PKE", "PKR", "E-Nonce", "AuthKey", "E-Hash1", "E-Hash2"])
        data.pke = data.pkr = data.e_nonce = data.authkey = "AA"
        self.assertEqual(data.missing_fields(), ["E-Hash1", "E-Hash2"])
        self.assertFalse(data.got_all())
        data.e_hash1 = data.e_hash2 = "BB"
        self.assertEqual(data.missing_fields(), [])
        self.assertTrue(data.got_all())


class ScannerWithoutWcwidthTests(unittest.TestCase):
    IW_OUTPUT = """BSS 6c:4c:bc:ae:3a:b2(on wlan0)
\tfreq: 2462
\tsignal: -35.00 dBm
\tcapability: ESS Privacy ShortSlotTime (0x0411)
\tSSID: \u5bb6\u5ead Wi-Fi Network
\tRSN:\t * Version: 2
\tWPS:\t * Version: 1.0
\t\t * AP setup locked: 0x00
\t\t * Model: Archer C6
\t\t * Model Number: 1.0
\t\t * Device name: TP-LINK
"""

    def test_scan_table_renders_with_fallback_width(self):
        completed = types.SimpleNamespace(stdout=self.IW_OUTPUT)
        fake_args = types.SimpleNamespace(reverse_scan=False)
        output = io.StringIO()
        with mock.patch.object(oneshot, "_wcwidth", None), \
                mock.patch.object(oneshot, "args", fake_args, create=True), \
                mock.patch.object(oneshot.subprocess, "run", return_value=completed), \
                contextlib.redirect_stdout(output):
            scanner = oneshot.WiFiScanner("wlan0", [])
            networks = scanner.iw_scanner()
        self.assertEqual(list(networks), [1])
        network = networks[1]
        self.assertEqual(network["BSSID"], "6C:4C:BC:AE:3A:B2")
        self.assertEqual(network["Level"], -35)
        table = output.getvalue()
        self.assertIn("Networks list:", table)
        self.assertIn("6C:4C:BC:AE:3A:B2", table)
        self.assertIn("WPA2", table)
        self.assertIn("TP-LINK", table)


class RejectedPinDiagnosticsTests(unittest.TestCase):
    def test_explains_target_rejection_and_missing_hashes(self):
        companion = oneshot.Companion.__new__(oneshot.Companion)
        companion.connection_status = oneshot.ConnectionStatus()
        companion.pixie_creds = oneshot.PixiewpsData()

        def fake_wps_connection(bssid, pin, pixiemode):
            # What wpa_supplicant produces on WSC_NACK: M1-M4 values only.
            companion.connection_status.status = "WSC_NACK"
            companion.pixie_creds.pke = "AA" * 192
            companion.pixie_creds.pkr = "BB" * 192
            companion.pixie_creds.e_nonce = "CC" * 16
            companion.pixie_creds.authkey = "DD" * 32
            return False

        companion._Companion__wps_connection = fake_wps_connection
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = companion.single_connection(
                "6C:4C:BC:AE:3A:B2", pin="92742703", pixiemode=True)
        self.assertFalse(result)
        message = output.getvalue()
        self.assertIn("Not enough data to run Pixie Dust attack", message)
        self.assertIn("the AP rejected the PIN", message)
        self.assertIn("missing: E-Hash1, E-Hash2", message)
        self.assertIn("not a Python/Termux crash", message)


if __name__ == "__main__":
    unittest.main(verbosity=2)
