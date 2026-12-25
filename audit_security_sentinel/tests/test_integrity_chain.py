# -*- coding: utf-8 -*-

from datetime import timedelta

from odoo import api, fields
from odoo.tests.common import TransactionCase, new_test_user


class TestIntegrityChain(TransactionCase):
    """The weekly check must see every alteration, and accuse nobody who altered nothing."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # The database may have rules of its own.
        cls.env['audit.rule'].sudo().search([]).write({'active': False})
        cls.env.flush_all()
        cls.Log = cls.env['audit.log'].sudo()
        cls.ICP = cls.env['ir.config_parameter'].sudo()
        cls.officer = new_test_user(
            cls.env, login='chain_officer', name='Chain Officer',
            groups='audit_security_sentinel.group_audit_manager',
            notification_type='inbox',
        )

    def setUp(self):
        super().setUp()
        self.already = 0
        self.already = self._tampered()

    def _entry(self, name='Entry', env=None):
        """Add an entry the way the hooks do, and return it."""
        Log = (env or self.env)['audit.log'].sudo()
        last = Log.search([], order='id desc', limit=1)
        Log.env['base.model.audit.hook']._create_audit_log(
            'write', 'res.partner', 1, name, {'action': 'write', 'changes': {}})
        entry = Log.search([('id', '>', last.id or 0)])
        self.assertEqual(len(entry), 1)
        return entry

    def _move(self, entry, **delta):
        """Give an entry an older date, with the signature that it would have had."""
        when = fields.Datetime.now() - timedelta(**delta)
        self.env.cr.execute(
            "UPDATE audit_log SET create_date = %s WHERE id = %s", [when, entry.id])
        self._sign_again(entry)

    def _sign_again(self, first):
        """Sign again an entry and those after it, as if the log were like that from the start."""
        self.env.invalidate_all()
        previous = first.previous_hash if self.Log.search_count([('id', '<', first.id)]) else ''
        for entry in self.Log.search([('id', '>=', first.id)], order='id'):
            self.env.cr.execute(
                "UPDATE audit_log SET previous_hash = %s WHERE id = %s", [previous, entry.id])
            entry.invalidate_recordset()
            previous = entry._recompute_hash()
            self.env.cr.execute(
                "UPDATE audit_log SET hash = %s WHERE id = %s", [previous, entry.id])
        self.env.invalidate_all()

    def _tampered(self):
        self.env.invalidate_all()
        self.Log._cron_verify_integrity()
        return int(self.ICP.get_param('audit_sentinel.last_tampered_count')) - self.already

    # ── What the check has to find ───────────────────────────────

    def test_finds_an_altered_entry(self):
        entries = [self._entry() for dummy in range(3)]
        self.assertEqual(self._tampered(), 0)
        self.env.cr.execute("UPDATE audit_log SET name = 'x' WHERE id = %s", [entries[1].id])
        self.assertEqual(self._tampered(), 1)

    def test_finds_a_deleted_entry(self):
        entries = [self._entry() for dummy in range(5)]
        self.env.cr.execute("DELETE FROM audit_log WHERE id = %s", [entries[2].id])
        self.assertEqual(self._tampered(), 1)

    def test_officers_get_the_alert(self):
        entry = self._entry()
        self.env.cr.execute("UPDATE audit_log SET name = 'x' WHERE id = %s", [entry.id])
        self.assertEqual(self._tampered(), 1)
        alert = self.env['mail.message'].with_user(self.officer).search(
            [('needaction', '=', True)], order='id desc', limit=1)
        self.assertTrue(alert, "The alert must reach the inbox of the Compliance Officer")
        self.assertIn(str(entry.id), alert.body)

    def test_garbage_does_not_stop_the_check(self):
        entries = [self._entry() for dummy in range(3)]
        self.env.cr.execute("UPDATE audit_log SET hash = 'ñandú' WHERE id = %s", [entries[1].id])
        self.env.cr.execute("""
            INSERT INTO audit_log (user_id, model_model, res_id, action_type, details)
            VALUES (%s, 'audit.log', 1, 'unlink', '[]')""", [self.env.uid])
        # The altered one, the one that hung from it, and the one added by hand.
        self.assertGreaterEqual(self._tampered(), 3)

    # ── What it must not call tampering ──────────────────────────

    def test_two_people_at_once_share_one_chain(self):
        # From its first query on, a transaction does not see what others commit.
        with self.registry.cursor() as cr:
            cr.execute("SET LOCAL lock_timeout = '5s'")
            first = self._entry(env=api.Environment(cr, self.env.uid, {}))
            first_id, first_hash = first.id, first.hash
        self.addCleanup(self._forget, first_id)
        second = self._entry()
        third = self._entry()
        self.assertEqual(second.previous_hash, first_hash)
        self.assertEqual(third.previous_hash, second.hash)

    def _forget(self, entry_id):
        with self.registry.cursor() as cr:
            cr.execute("DELETE FROM audit_log WHERE id = %s", [entry_id])

    def test_entries_added_at_once_by_an_earlier_version(self):
        entries = [self._entry() for dummy in range(4)]
        # Somebody else whose entry hung from the same predecessor.
        self.env.cr.execute(
            "UPDATE audit_log SET previous_hash = %s WHERE id = %s",
            [entries[1].hash, entries[3].id])
        self.env.invalidate_all()
        self.env.cr.execute(
            "UPDATE audit_log SET hash = %s WHERE id = %s",
            [entries[3]._recompute_hash(), entries[3].id])
        self.assertEqual(self._tampered(), 0)

    def test_the_secret_outlives_an_operation_that_is_undone(self):
        self.env.cr.execute(
            "DELETE FROM ir_config_parameter WHERE key = 'audit_security_sentinel.hash_salt'")
        self._another_process()
        with self.assertRaises(ZeroDivisionError), self.env.cr.savepoint():
            self._entry()
            1 / 0
        entry = self._entry()
        self._another_process()
        self.assertEqual(entry._recompute_hash(), entry.hash)

    def test_a_new_secret_is_used_by_every_process(self):
        self._entry()
        # Regenerated from the settings by somebody that another process attends.
        self.env.cr.execute(
            "UPDATE ir_config_parameter SET value = %s "
            "WHERE key = 'audit_security_sentinel.hash_salt'", ['0' * 64])
        self.env.registry.clear_cache()
        entry = self._entry()
        self._another_process()
        self.assertEqual(entry._recompute_hash(), entry.hash)

    def _another_process(self):
        """Forget what this process has in memory, as one that just started."""
        from ..models import audit_hook
        self.env.registry.clear_cache()
        if hasattr(audit_hook, 'invalidate_salt_cache'):
            audit_hook.invalidate_salt_cache()

    # ── Retention policy ─────────────────────────────────────────

    def _purge(self, days=30):
        self.ICP.set_param('audit_security_sentinel.retention_days', str(days))
        self.Log._cron_cleanup_old_logs()

    def test_the_retention_policy_is_not_tampering(self):
        self.env.cr.execute("DELETE FROM audit_log")
        old = [self._entry('Old %s' % n) for n in range(3)]
        recent = [self._entry('Recent %s' % n) for n in range(3)]
        for entry in old:
            self._move(entry, days=60)
        self._purge()
        self.assertFalse(self.Log.search([('id', 'in', [e.id for e in old])]))
        self.assertEqual(self._tampered(), 0)
        # Deleting the first one by hand is not the policy.
        self.env.cr.execute("DELETE FROM audit_log WHERE id = %s", [recent[0].id])
        self.assertEqual(self._tampered(), 1)

    def test_no_retention_keeps_everything(self):
        entry = self._entry('Old')
        self._move(entry, days=4000)
        Settings = self.env['res.config.settings']
        Settings.create({'audit_retention_days': 0}).set_values()
        self.assertEqual(Settings.create({}).audit_retention_days, 0)
        self.Log._cron_cleanup_old_logs()
        self.assertTrue(entry.exists())

    def test_the_retention_policy_does_not_leave_holes(self):
        self.env.cr.execute("DELETE FROM audit_log")
        entries = [self._entry('Entry %s' % n) for n in range(5)]
        # The date is when the operation started: a long one is added after others
        # that started later.
        for entry in (entries[0], entries[1], entries[3]):
            self._move(entry, days=60)
        self._purge()
        self.assertEqual(self._tampered(), 0)

    def test_the_retention_policy_can_empty_an_idle_log(self):
        self.env.cr.execute("DELETE FROM audit_log")
        for entry in [self._entry('Old %s' % n) for n in range(3)]:
            self._move(entry, days=60)
        self._purge()
        self._entry('After the purge')
        self.assertEqual(self._tampered(), 0)
