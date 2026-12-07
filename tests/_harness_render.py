"""Skrip bantu AppTest: merender satu halaman seolah pengguna sudah login.

Tidak dijalankan langsung; dipakai oleh tests/test_izin_app.py melalui
streamlit.testing.v1.AppTest.from_file.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import streamlit as st  # noqa: E402

import auth  # noqa: E402
from tampilan import log as log_page  # noqa: E402
from tampilan import pengguna, riwayat  # noqa: E402

HALAMAN = {
    "pengguna": pengguna.render,
    "riwayat": riwayat.render,
    "log": log_page.render,
}

id_user = os.environ.get("UJI_ID_USER")
st.session_state[auth.KUNCI_ID] = int(id_user) if id_user else None
st.session_state[auth.KUNCI_USERNAME] = os.environ.get("UJI_USERNAME", "")
st.session_state[auth.KUNCI_LOGIN_AT] = "2026-01-01 08:00:00"

HALAMAN[os.environ.get("UJI_HALAMAN", "pengguna")]()
