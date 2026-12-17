"""Tests for per-target named vault records, dynamic target naming, intelligent recovery & QSS chevrons."""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

from PySide6.QtWidgets import QApplication

from secure_locker.crypto_core import current_totp_code
from secure_locker.dpapi import VaultStateStore
from secure_locker.gui import SecureLockerWindow
from secure_locker.theme import LIGHT_VAULT_PALETTE, build_qss
from secure_locker.vault import VaultEngine


class NamedVaultsAndRecoveryIntelTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.state_dir = self.root / "state"
        self.engine = VaultEngine(state_root=self.state_dir)
        self.passphrase = "NamedVault!Passphrase#2026"

    def tearDown(self) -> None:
        VaultStateStore(self.state_dir).unprotect_all_backups()
        self._tmp.cleanup()

    def _pair(self, label: str = "Primary Identity", ts: float = 1_700_500_000.0):
        pending = self.engine.begin_pairing(passphrase=self.passphrase, label=label)
        otp = current_totp_code(pending.totp_secret_b32, timestamp=ts)
        res = self.engine.complete_pairing(pending, otp, now=ts)
        return pending, res

    def test_independent_files_and_folders_keep_own_names_with_zero_cross_target_deleted_noise(
        self,
    ) -> None:
        t0 = 1_700_500_000.0
        pending, pair_res = self._pair(label="testing", ts=t0)
        vid = pair_res["vault_id"]

        file_a = self.root / "chapter_13_earth.html"
        file_a.write_text("<html>earth</html>", encoding="utf-8")

        file_b = self.root / "workspace_ui.png"
        file_b.write_bytes(b"\x89PNG\r\n\x1a\nFAKEPNG")

        folder_c = self.root / "WhatsApp_Unknown_2026"
        folder_c.mkdir()
        (folder_c / "msg.txt").write_text("hello", encoding="utf-8")

        r1 = self.engine.lock(
            file_a, passphrase=self.passphrase, vault_id=vid, enable_delete_guard=False, now=t0 + 10
        )
        r2 = self.engine.lock(
            file_b, passphrase=self.passphrase, vault_id=vid, enable_delete_guard=False, now=t0 + 20
        )
        r3 = self.engine.lock(
            folder_c, passphrase=self.passphrase, vault_id=vid, enable_delete_guard=False, now=t0 + 30
        )

        # Every file & folder shows as its OWN distinct named record (zero "testing" overwrites!)
        vaults = self.engine.list_vaults(now=t0 + 40)
        names = {v["label"]: v for v in vaults}
        self.assertEqual(
            set(names.keys()),
            {"chapter_13_earth.html", "workspace_ui.png", "WhatsApp_Unknown_2026"},
        )
        self.assertEqual(names["chapter_13_earth.html"]["mode"], "file")
        self.assertEqual(names["workspace_ui.png"]["mode"], "file")
        self.assertEqual(names["WhatsApp_Unknown_2026"]["mode"], "folder")
        self.assertEqual(r1["label"], "chapter_13_earth.html")
        self.assertEqual(r2["label"], "workspace_ui.png")
        self.assertEqual(r3["label"], "WhatsApp_Unknown_2026")

        # Zero false "Removed before newer lock" entries across different targets!
        self.assertEqual(self.engine.list_deleted_files(now=t0 + 50), [])

    def test_intelligent_deleted_vs_recovered_and_auto_removal(self) -> None:
        t0 = 1_700_600_000.0
        pending, pair_res = self._pair(label="Docs Key", ts=t0)
        vid = pair_res["vault_id"]

        docs = self.root / "ProjectDocs"
        docs.mkdir()
        fa = docs / "budget.xlsx"
        fb = docs / "roadmap.md"
        fa.write_bytes(b"XLSXDATA123")
        fb.write_text("# roadmap", encoding="utf-8")

        lock_res = self.engine.lock(
            docs, passphrase=self.passphrase, vault_id=vid, enable_delete_guard=False, now=t0 + 5
        )
        t1 = t0 + 60
        self.engine.unlock(
            lock_res["container_path"],
            passphrase=self.passphrase,
            otp_code=current_totp_code(pending.totp_secret_b32, timestamp=t1),
            now=t1,
        )

        # Delete budget.xlsx on disk
        fa.unlink()
        t2 = t0 + 120
        active_del = self.engine.list_deleted_files(include_recovered=False, now=t2)
        self.assertEqual(len(active_del), 1)
        self.assertEqual(active_del[0]["rel_path"], "budget.xlsx")
        self.assertEqual(active_del[0]["recovery_state"], "still_deleted")

        # Restore budget.xlsx to a custom copy folder -> automatically removed from active Deleted list!
        t3 = t0 + 180
        custom_out = self.root / "custom_restored"
        self.engine.restore_from_backup(
            vid,
            passphrase=self.passphrase,
            otp_code=current_totp_code(pending.totp_secret_b32, timestamp=t3),
            record_id=lock_res["record_id"],
            only_paths={"budget.xlsx"},
            dest_dir=custom_out,
            now=t3,
        )
        self.assertTrue((custom_out / "budget.xlsx").is_file())
        self.assertEqual(self.engine.list_deleted_files(include_recovered=False, now=t3 + 5), [])

        # Recovered History still tracks it intelligently with green recovery state
        all_items = self.engine.list_deleted_files(include_recovered=True, now=t3 + 5)
        recovered_budget = [i for i in all_items if i["rel_path"] == "budget.xlsx"]
        self.assertEqual(len(recovered_budget), 1)
        self.assertEqual(recovered_budget[0]["recovery_state"], "recovered")

    def test_gui_dynamic_folder_naming_unlock_selection_and_spinbox_qss(self) -> None:
        qt_app = QApplication.instance() or QApplication([])
        qt_app.setQuitOnLastWindowClosed(False)

        qss = build_qss(LIGHT_VAULT_PALETTE)
        self.assertIn("chevron_up.svg", qss)
        self.assertIn("chevron_down.svg", qss)

        t0 = 1_700_700_000.0
        pending, pair_res = self._pair(label="testing", ts=t0)
        vid = pair_res["vault_id"]
        locked_folder = self.root / "MediaFolder"
        locked_folder.mkdir()
        (locked_folder / "pic.jpg").write_bytes(b"JPGDATA")
        self.engine.lock(
            locked_folder,
            passphrase=self.passphrase,
            vault_id=vid,
            enable_delete_guard=False,
            now=t0 + 10,
        )

        new_folder = self.root / "ClientProposals"
        new_folder.mkdir()
        (new_folder / "offer.pdf").write_bytes(b"PDF")

        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            # Dropdown exposes MediaFolder by its real name instead of "testing"
            combo_items = [win.vault_combo.itemText(i) for i in range(win.vault_combo.count())]
            self.assertTrue(any(txt.startswith("MediaFolder") for txt in combo_items))

            # Choosing a brand-new folder switches Vault selector to ClientProposals automatically
            win.set_target_path(str(new_folder))
            self.assertTrue(win.vault_combo.currentText().startswith("ClientProposals"))

            # Selecting MediaFolder in combo switches target back to MediaFolder/vault.vlslock for Unlock
            mf_idx = next(
                i for i in range(win.vault_combo.count()) if win.vault_combo.itemText(i).startswith("MediaFolder")
            )
            win.vault_combo.setCurrentIndex(mf_idx)
            win._on_vault_combo_activated(mf_idx)
            self.assertTrue(win._target_path.endswith("vault.vlslock"))
            self.assertIn("MediaFolder", win._target_path)
            self.assertTrue(win.btn_unlock.isVisibleTo(win) or not win.btn_unlock.isHidden())
        finally:
            win._exit_application()

    def test_remove_vault_entry_from_list_blocks_locked_and_removes_unlocked(self) -> None:
        from unittest import mock

        from PySide6.QtWidgets import QMessageBox

        from secure_locker.exceptions import ValidationError
        from secure_locker.gui import SecureLockerWindow

        qt_app = QApplication.instance() or QApplication([])
        qt_app.setQuitOnLastWindowClosed(False)

        t0 = 1_700_800_000.0
        _, pair_res = self._pair(label="default", ts=t0)
        vid = pair_res["vault_id"]

        folder = self.root / "verdant-coach"
        folder.mkdir()
        keep_file = folder / "notes.txt"
        keep_file.write_text("keep me safe on disk", encoding="utf-8")

        lock_res = self.engine.lock(
            folder, passphrase=self.passphrase, vault_id=vid, enable_delete_guard=False, now=t0 + 10
        )
        rec_id = lock_res["record_id"]

        # Removing an actively Locked container must fail closed with ValidationError
        with self.assertRaises(ValidationError):
            self.engine.remove_vault_entry(rec_id)

        # Unlock first, then removing from Vaults list leaves disk file untouched
        otp_u = current_totp_code(self.engine.store.load_secret_state(vid).totp_secret_b32, timestamp=t0 + 40)
        self.engine.unlock(
            lock_res["container_path"], passphrase=self.passphrase, otp_code=otp_u, now=t0 + 40
        )
        self.assertTrue(keep_file.is_file())

        win = SecureLockerWindow(state_root=self.state_dir, theme_name="light")
        try:
            self.assertGreaterEqual(win.vault_table.columnWidth(4), 126)
            entry = next(v for v in win._vault_entries if v.get("record_id") == rec_id)
            with mock.patch.object(QMessageBox, "question", return_value=QMessageBox.StandardButton.Yes):
                win._remove_vault_entry(entry)

            self.assertFalse(any(v.get("record_id") == rec_id for v in win._vault_entries))
            combo_items = [win.vault_combo.itemText(i) for i in range(win.vault_combo.count())]
            self.assertNotIn("verdant-coach", combo_items)
            self.assertTrue(keep_file.is_file())

            # Clicking Remove on a stale/already-removed row refreshes cleanly without error dialog
            with mock.patch.object(QMessageBox, "warning") as mock_warn:
                win._remove_vault_entry(entry)
                mock_warn.assert_not_called()
        finally:
            win._exit_application()


if __name__ == "__main__":
    unittest.main()
