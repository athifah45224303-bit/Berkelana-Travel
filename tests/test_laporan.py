"""Pengujian rekap laporan periode pada dashboard.

Jalankan dari folder proyek:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path

os.environ.setdefault(
    "BERKELANA_DB", str(Path(tempfile.mkdtemp()) / "berkelana_laporan_test.db")
)

import database as db  # noqa: E402


class UjiRekapPeriode(unittest.TestCase):
    def setUp(self) -> None:
        self._env_asli = os.environ.get("BERKELANA_DB")
        os.environ["BERKELANA_DB"] = str(
            Path(tempfile.mkdtemp()) / "laporan.db"
        )
        db.init_db(seed=True)

    def tearDown(self) -> None:
        if self._env_asli is None:
            os.environ.pop("BERKELANA_DB", None)
        else:
            os.environ["BERKELANA_DB"] = self._env_asli

    def test_rekap_cocok_dengan_daftar_pemesanan(self) -> None:
        dari = date.today() - timedelta(days=60)
        sampai = date.today() + timedelta(days=60)
        data = db.daftar_pemesanan(tanggal_dari=dari, tanggal_sampai=sampai)
        rekap = db.rekap_periode(dari, sampai)

        self.assertEqual(rekap["transaksi"], len(data))
        self.assertEqual(
            rekap["tiket"], sum(int(d["jumlah_pesan_tiket"]) for d in data)
        )
        self.assertEqual(
            rekap["pendapatan"], sum(int(d["total_harga"]) for d in data)
        )
        self.assertEqual(
            sum(int(r["pendapatan"]) for r in rekap["per_rute"]),
            rekap["pendapatan"],
        )
        self.assertEqual(
            sum(int(r["transaksi"]) for r in rekap["per_rute"]),
            rekap["transaksi"],
        )

    def test_rata_rata_per_transaksi(self) -> None:
        dari = date.today() - timedelta(days=60)
        sampai = date.today() + timedelta(days=60)
        rekap = db.rekap_periode(dari, sampai)
        self.assertGreater(rekap["transaksi"], 0)
        self.assertEqual(
            rekap["rata_rata"],
            rekap["pendapatan"] // rekap["transaksi"],
        )

    def test_periode_tanpa_transaksi(self) -> None:
        rekap = db.rekap_periode(date(2000, 1, 1), date(2000, 1, 31))
        self.assertEqual(rekap["transaksi"], 0)
        self.assertEqual(rekap["tiket"], 0)
        self.assertEqual(rekap["pendapatan"], 0)
        self.assertEqual(rekap["rata_rata"], 0)
        self.assertEqual(rekap["per_rute"], [])


if __name__ == "__main__":
    unittest.main()
