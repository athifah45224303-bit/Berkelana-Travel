"""Halaman pengelolaan akun pengguna (kelola user)."""

from __future__ import annotations

import pandas as pd
import streamlit as st

import auth
import components as ui
import database as db
from utils import waktu_lengkap


def _tabel_pengguna(data: list[dict]) -> pd.DataFrame:
    df = pd.DataFrame(data)
    return pd.DataFrame(
        {
            "Username": df["username"],
            "Peran": df["peran"].map(auth.label_peran),
            "Status": df["aktif"].map(lambda x: "Aktif" if x else "Nonaktif"),
            "Dibuat": df["dibuat_pada"].map(lambda x: waktu_lengkap(x)),
            "Login terakhir": df["login_terakhir"].map(
                lambda x: waktu_lengkap(x) if pd.notna(x) and x else "Belum pernah"
            ),
        }
    )


def _form_tambah() -> None:
    with st.form("form_tambah_pengguna", clear_on_submit=True):
        username = st.text_input(
            "Username *",
            placeholder="Contoh: diza",
            help="3-30 karakter: huruf, angka, titik, garis bawah, atau tanda hubung.",
        )
        peran = st.selectbox(
            "Peran *",
            options=list(auth.PERAN),
            format_func=auth.label_peran,
            help="Menentukan menu dan tindakan yang boleh dilakukan akun ini.",
        )
        password = st.text_input(
            "Password *",
            type="password",
            placeholder="Minimal 8 karakter",
        )
        konfirmasi = st.text_input("Ulangi password *", type="password")
        st.caption("* Wajib diisi. Password di-hash dengan bcrypt (cost factor 12).")
        disimpan = st.form_submit_button("Tambah pengguna", type="primary")

    if not disimpan:
        return
    if password != konfirmasi:
        st.error("Konfirmasi password tidak sama dengan password.")
        return
    try:
        baru = auth.buat_akun(username, password, peran=peran)
    except db.KesalahanBisnis as exc:
        st.error(str(exc))
        return
    except auth.KesalahanAutentikasi as exc:
        st.error(str(exc))
        return
    ui.set_flash("success", f"Pengguna {baru['username']} berhasil ditambahkan.")
    st.rerun()


def _form_reset_password(pengguna: dict) -> None:
    st.caption(
        f"Tetapkan kata sandi baru untuk **{pengguna['username']}** tanpa "
        "perlu kata sandi lama. Berguna saat pengguna lupa sandi."
    )
    with st.form(f"form_reset_sandi_{pengguna['id_user']}"):
        baru = st.text_input(
            "Kata sandi baru *",
            type="password",
            key=f"reset_sandi_{pengguna['id_user']}",
        )
        konfirmasi = st.text_input(
            "Ulangi kata sandi baru *",
            type="password",
            key=f"reset_ulangi_{pengguna['id_user']}",
        )
        st.caption(
            "Minimal 8 karakter. Kata sandi di-hash bcrypt dan tidak disimpan "
            "sebagai teks biasa."
        )
        simpan = st.form_submit_button("Reset kata sandi", type="primary")

    if not simpan:
        return
    if baru != konfirmasi:
        st.error("Konfirmasi kata sandi baru tidak sama.")
        return
    try:
        auth.reset_password(pengguna["id_user"], baru)
    except (auth.KesalahanAutentikasi, db.KesalahanBisnis) as exc:
        st.error(str(exc))
        return
    ui.set_flash(
        "success",
        f"Kata sandi {pengguna['username']} berhasil direset. "
        "Sampaikan sandi baru kepada pemilik akun.",
    )
    st.rerun()


def render() -> None:
    if not auth.boleh("kelola_pengguna"):
        ui.page_header("Kelola Pengguna", "Halaman ini hanya untuk Administrator.")
        st.warning(
            "Peran Anda tidak memiliki izin mengelola akun pengguna."
        )
        return

    ui.page_header(
        "Kelola Pengguna",
        "Tambah akun, atur peran, nonaktifkan akses, dan reset kata sandi.",
    )

    semua = db.daftar_pengguna()
    aktif = sum(1 for p in semua if p["aktif"])

    kolom = st.columns(4)
    with kolom[0]:
        ui.metrik("Total pengguna", f"{len(semua)}", "Seluruh akun terdaftar")
    with kolom[1]:
        ui.metrik("Aktif", f"{aktif}", "Akun yang bisa login")
    with kolom[2]:
        ui.metrik("Nonaktif", f"{len(semua) - aktif}", "Akun dinonaktifkan")
    with kolom[3]:
        ui.metrik("Sedang login", auth.pengguna_sekarang(), "Akun sesi ini")

    tab_daftar, tab_tambah = st.tabs(["Daftar Pengguna", "Tambah Pengguna"])

    with tab_tambah:
        st.markdown(
            """
            <div class="bk-note">
                <b>Keamanan akun:</b> password tidak pernah disimpan sebagai teks biasa.
                Setiap password di-hash dengan bcrypt cost factor 12 dan salt acak,
                sehingga password asli tidak bisa dibaca kembali dari database.
            </div>
            """,
            unsafe_allow_html=True,
        )
        _form_tambah()

    with tab_daftar:
        if not semua:
            ui.empty_state(
                "Belum ada pengguna",
                "Tambahkan akun pertama untuk dapat masuk ke sistem.",
            )
            return

        st.dataframe(
            _tabel_pengguna(semua),
            hide_index=True,
            width="stretch",
            height=min(360, 42 + len(semua) * 35),
        )

        pilihan = st.selectbox(
            "Pilih pengguna",
            options=[p["id_user"] for p in semua],
            format_func=lambda pid: next(
                f"{p['username']} · {'Aktif' if p['aktif'] else 'Nonaktif'}"
                for p in semua
                if p["id_user"] == pid
            ),
            key="pilih_pengguna",
        )
        pilih = next(p for p in semua if p["id_user"] == pilihan)
        adalah_saya = pilih["id_user"] == st.session_state.get(auth.KUNCI_ID)

        kiri, kanan = st.columns([1, 1.05])
        with kiri:
            inisial = (pilih["username"][:1] or "?").upper()
            st.markdown(
                f'<div class="bk-user-cell"><div class="bk-avatar">{ui.esc(inisial)}</div>'
                f"<div><b>{ui.esc(pilih['username'])}</b><br>"
                f"<span>Dibuat {ui.esc(waktu_lengkap(pilih['dibuat_pada']))}</span></div></div>",
                unsafe_allow_html=True,
            )
            st.markdown(
                f"<div style='margin-top:.6rem'>"
                f"{ui.badge_status_aktif(pilih['aktif'])}</div>",
                unsafe_allow_html=True,
            )
            st.caption(
                "Login terakhir: "
                + (
                    waktu_lengkap(pilih["login_terakhir"])
                    if pilih["login_terakhir"]
                    else "belum pernah login"
                )
            )

            st.markdown("##### Peran akun")
            if adalah_saya:
                st.info(
                    "Peran akun yang sedang digunakan tidak dapat diubah dari "
                    "halaman ini."
                )
            else:
                peran_awal = (
                    pilih["peran"] if pilih["peran"] in auth.PERAN else "petugas"
                )
                peran_baru = st.selectbox(
                    "Peran",
                    options=list(auth.PERAN),
                    index=list(auth.PERAN).index(peran_awal),
                    format_func=auth.label_peran,
                    key=f"peran_pengguna_{pilih['id_user']}",
                )
                if st.button(
                    "Simpan peran",
                    key=f"simpan_peran_{pilih['id_user']}",
                    disabled=peran_baru == peran_awal,
                ):
                    try:
                        db.ubah_peran_pengguna(pilih["id_user"], peran_baru)
                    except db.KesalahanBisnis as exc:
                        st.error(str(exc))
                    else:
                        ui.set_flash(
                            "success",
                            f"Peran {pilih['username']} menjadi "
                            f"{auth.label_peran(peran_baru)}.",
                        )
                        st.rerun()

            with st.expander("Hapus pengguna"):
                if len(semua) <= 1:
                    st.info("Akun pengguna terakhir tidak dapat dihapus.")
                elif adalah_saya:
                    st.info("Akun yang sedang digunakan tidak dapat dihapus.")
                else:
                    st.warning("Penghapusan bersifat permanen.")
                    yakin = st.checkbox(
                        f"Saya yakin menghapus {pilih['username']}",
                        key=f"yakin_hapus_pengguna_{pilih['id_user']}",
                    )
                    if st.button(
                        "Hapus pengguna",
                        disabled=not yakin,
                        key=f"hapus_pengguna_{pilih['id_user']}",
                    ):
                        try:
                            db.hapus_pengguna(pilih["id_user"])
                        except db.KesalahanBisnis as exc:
                            st.error(str(exc))
                        else:
                            ui.set_flash(
                                "success",
                                f"Pengguna {pilih['username']} berhasil dihapus.",
                            )
                            st.rerun()

        with kanan:
            st.markdown("##### Reset kata sandi")
            if adalah_saya:
                st.info(
                    "Akun yang sedang digunakan diganti sandinya lewat panel "
                    "**Ganti kata sandi** di sidebar."
                )
            else:
                _form_reset_password(pilih)

            st.markdown("##### Status akun")
            if adalah_saya:
                st.info("Akun ini sedang digunakan, statusnya tidak dapat diubah.")
            else:
                aktifkan = not pilih["aktif"]
                label = "Aktifkan akun" if aktifkan else "Nonaktifkan akun"
                if st.button(label, key=f"status_pengguna_{pilih['id_user']}"):
                    try:
                        db.atur_status_pengguna(pilih["id_user"], aktifkan)
                    except db.KesalahanBisnis as exc:
                        st.error(str(exc))
                    else:
                        ui.set_flash(
                            "success",
                            f"Akun {pilih['username']} berhasil {'diaktifkan' if aktifkan else 'dinonaktifkan'}.",
                        )
                        st.rerun()
