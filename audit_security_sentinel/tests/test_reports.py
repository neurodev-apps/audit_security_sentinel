# -*- coding: utf-8 -*-

import re
from datetime import date, timedelta
from pathlib import Path

from odoo import fields
from odoo.tests.common import TransactionCase, new_test_user
from odoo.tools.misc import file_path
from odoo.addons.audit_security_sentinel import give_first_role


class TestReports(TransactionCase):
    """Dates belong to who reads them, and nothing is called verified before checking it."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # The database may have rules of its own.
        cls.env['audit.rule'].sudo().search([]).write({'active': False})
        cls.env.flush_all()
        cls.officer = new_test_user(
            cls.env, login='report_officer', name='Report Officer', tz='America/Santiago',
            groups='audit_security_sentinel.group_audit_manager',
        )
        cls.ICP = cls.env['ir.config_parameter'].sudo()

    def _auditor(self):
        return self.env['res.users'].create({
            'name': 'Auditor', 'login': 'auditor_reports',
            'group_ids': [(6, 0, [self.env.ref('audit_security_sentinel.group_audit_user').id])],
        })

    def _entry_at(self, when):
        self.env['base.model.audit.hook']._create_audit_log(
            'write', 'res.partner', 1, 'Late shift', {'action': 'write', 'changes': {}})
        entry = self.env['audit.log'].sudo().search([], order='id desc', limit=1)
        self.env.cr.execute("UPDATE audit_log SET create_date = %s WHERE id = %s", [when, entry.id])
        self.env.invalidate_all()
        return entry

    def test_the_administrator_starts_with_the_role(self):
        """Until the roles are given, nobody else would see the menus."""
        admin = self.env.ref('base.user_admin')
        manager = self.env.ref('audit_security_sentinel.group_audit_manager').sudo()
        roles = manager | self.env.ref('audit_security_sentinel.group_audit_user').sudo()
        menu = self.env.ref('audit_security_sentinel.menu_audit_security_root')

        def sees_the_menu():
            return menu.id in self.env['ir.ui.menu'].with_user(admin)._visible_menu_ids()

        roles.user_ids = [(5,)]
        self.assertFalse(sees_the_menu())
        give_first_role(self.env)
        self.assertTrue(sees_the_menu())

        # Once it is somebody else's, the administrator does not get it back.
        other = self.env['res.users'].sudo().create({'name': 'Other', 'login': 'audit_security_sentinel_other'})
        roles.user_ids = [(5,)]
        manager.user_ids = [(4, other.id)]
        give_first_role(self.env)
        self.assertFalse(sees_the_menu())

    def test_the_days_of_the_report_are_local(self):
        # 22:30 of January 4 in Santiago
        entry = self._entry_at('2026-01-05 01:30:00')
        Wizard = self.env['audit.report.wizard'].with_user(self.officer).with_context(
            tz='America/Santiago')
        for day, expected in ((date(2026, 1, 4), True), (date(2026, 1, 5), False)):
            logs = Wizard.create({'date_from': day, 'date_to': day})._get_logs()
            self.assertEqual(entry.id in logs.ids, expected, day)

    def test_the_report_notices_what_is_missing(self):
        Hook = self.env['base.model.audit.hook']
        for name in ('One', 'Two', 'Three'):
            Hook._create_audit_log('write', 'res.partner', 1, name, {'action': 'write', 'changes': {}})
        today = fields.Date.context_today(self.env['audit.log'].with_user(self.officer))
        Wizard = self.env['audit.report.wizard'].with_user(self.officer).with_context(
            tz='America/Santiago')
        wizard = Wizard.create({'date_from': today, 'date_to': today, 'include_writes': False})
        before = wizard._verify_integrity()
        self.assertEqual(before['failed'], 0)
        self.assertGreaterEqual(before['total_checked'], 3)
        self.env.cr.execute("DELETE FROM audit_log WHERE name = 'Two'")
        after = wizard._verify_integrity()
        self.assertEqual(after['failed'], 1)
        self.assertEqual(after['total_checked'], before['total_checked'] - 1)

    def test_the_roles_are_enough(self):
        """Neither the Compliance Officer nor the Audit User have to be administrators."""
        auditor = self._auditor()
        today = fields.Date.context_today(self.env['audit.log'])
        partner = self.env.ref('base.model_res_partner')
        for user in (self.officer, auditor):
            wizard = self.env['audit.report.wizard'].with_user(user).create(
                {'date_from': today, 'date_to': today, 'model_ids': [(6, 0, partner.ids)]})
            self.env.flush_all()
            self.env.invalidate_all()
            wizard.action_export_xlsx()
            self.assertTrue(wizard.file_data)
        self.assertTrue(self.env['ir.model'].with_user(self.officer).name_search('Contact'))
        field = self.env.ref('base.field_res_partner__email')
        rule = self.env['audit.rule'].with_user(self.officer).create(
            {'model_id': partner.id, 'log_field_ids': [(6, 0, field.ids)]})
        self.env.flush_all()
        self.env.invalidate_all()
        self.assertEqual((rule.model_id.model, rule.get_monitored_fields()), ('res.partner', ['email']))

    def test_an_auditor_gets_in_the_report_what_the_screen_shows(self):
        """Records without a company, as most contacts, are in the report too."""
        auditor = self._auditor()
        entries = self.env['audit.log'].sudo()
        others = self.env['res.company'].create({'name': 'Another Company'})
        for company in (False, self.env.company, others):
            entry = self._entry_at(fields.Datetime.now())
            self.env.cr.execute(
                "UPDATE audit_log SET company_id = %s WHERE id = %s", [company and company.id or None, entry.id])
            entries |= entry
        self.env.invalidate_all()
        today = fields.Date.context_today(self.env['audit.log'].with_user(auditor))
        report = self.env['audit.report.wizard'].with_user(auditor).create({'date_from': today, 'date_to': today})
        listed = report._get_logs() & entries
        self.assertEqual(listed.company_id, self.env.company)
        self.assertEqual(len(listed), 2)
        self.assertEqual(listed, entries.with_user(auditor).search([('id', 'in', entries.ids)], order='id desc').sudo())

    def test_the_report_names_the_actions_in_the_language_of_the_user(self):
        self.env['res.lang']._activate_lang('es_ES')
        label = self.env['ir.model.fields.selection'].search([
            ('field_id.model', '=', 'audit.log'), ('field_id.name', '=', 'action_type'), ('value', '=', 'write')])
        label.with_context(lang='es_ES').name = 'Modificado'
        self._entry_at(fields.Datetime.now())
        today = fields.Date.context_today(self.env['audit.log'].with_user(self.officer))
        report = self.env['audit.report.wizard'].with_user(self.officer).with_context(lang='es_ES').create(
            {'date_from': today, 'date_to': today, 'include_creates': False, 'include_deletes': False})
        data = report._get_report_data()
        self.assertEqual(list(data['summary']['by_action']), ['Modificado'])
        self.assertEqual({log['action_type'] for log in data['logs']}, {'Modificado'})

    def test_the_screen_only_imports_what_this_version_has(self):
        """One import that does not exist leaves the whole dashboard out, and only the browser tells."""
        imported = set()
        for script in Path(file_path('audit_security_sentinel/static/src')).rglob('*.js'):
            imported.update(re.findall(r'from "@(web|mail)/([^"]+)"', script.read_text(encoding='utf-8')))
        self.assertTrue(imported)
        for module, name in imported:
            self.assertTrue(file_path('%s/static/src/%s.js' % (module, name)))

    def test_the_list_only_hides_system_models(self):
        """'not like' looks anywhere in the name: repair.order was hidden because of "ir."."""
        self.env.cr.execute("""
            INSERT INTO ir_model (model, name, "order") VALUES ('x_repair.order', '{"en_US": "Repair"}', 'id')
        """)
        shown = set(self.env['ir.model'].search(self.env['audit.rule']._fields['model_id'].domain).mapped('model'))
        self.assertIn('x_repair.order', shown)
        self.assertIn('res.partner', shown)
        self.assertFalse({name for name in shown if name.startswith(('ir.', 'bus.', 'base.'))})

    def test_the_pdf_is_printed(self):
        self.env['base.model.audit.hook']._create_audit_log(
            'write', 'res.partner', 1, 'Printed Entry', {'action': 'write', 'changes': {}})
        self.env.flush_all()
        today = fields.Date.context_today(self.env['audit.log'].with_user(self.officer))
        wizard = self.env['audit.report.wizard'].with_user(self.officer).create(
            {'date_from': today, 'date_to': today})
        action = wizard.action_export_pdf()
        # The web client only sends the ids when there is no data.
        self.assertFalse(action['data'])
        self.assertEqual(action['context']['active_ids'], wizard.ids)
        html = self.env['ir.actions.report'].with_user(self.officer)._render_qweb_html(
            action['report_name'], wizard.ids)[0].decode()
        self.assertIn('Printed Entry', html)
        self.assertIn('ALL RECORDS PASSED', html)
        self.assertIn('color: #006600', html)
        self.env.cr.execute("UPDATE audit_log SET name = 'Another' WHERE name = 'Printed Entry'")
        self.env.invalidate_all()
        html = self.env['ir.actions.report'].with_user(self.officer)._render_qweb_html(
            action['report_name'], wizard.ids)[0].decode()
        self.assertIn('INTEGRITY ALERT', html)
        self.assertIn('color: #CC0000', html)

    def test_the_report_notices_a_period_without_its_end(self):
        entries = [self._entry_at('2026-01-05 15:00:00'), self._entry_at('2026-01-05 16:00:00'),
                   self._entry_at('2026-01-06 15:00:00')]
        # Signed again with the dates that this test gave them.
        for entry, previous in zip(entries, [None] + entries):
            self.env.cr.execute("UPDATE audit_log SET previous_hash = %s WHERE id = %s",
                                [previous.hash if previous else '', entry.id])
            entry.invalidate_recordset()
            self.env.cr.execute("UPDATE audit_log SET hash = %s WHERE id = %s",
                                [entry._recompute_hash(), entry.id])
            entry.invalidate_recordset()
        day = date(2026, 1, 5)
        wizard = self.env['audit.report.wizard'].with_user(self.officer).with_context(
            tz='America/Santiago').create({'date_from': day, 'date_to': day})
        self.assertEqual((wizard._verify_integrity()['failed'], len(wizard._get_logs())), (0, 2))
        self.env.cr.execute("DELETE FROM audit_log WHERE id = %s", [entries[1].id])
        self.assertEqual(wizard._verify_integrity()['failed_ids'], [entries[2].id])
        self.env.cr.execute("DELETE FROM audit_log WHERE id = %s", [entries[0].id])
        self.assertEqual(wizard._verify_integrity()['total_checked'], 0)
        self.assertEqual(wizard._verify_integrity()['failed'], 1, "Nothing left of that day")

    def _integrity(self):
        return self.env['audit.log'].with_user(self.officer).get_dashboard_data()['integrity_status']

    def test_the_dashboard_tells_when_the_check_stopped(self):
        self.ICP.set_param('audit_sentinel.last_tampered_count', '0')
        self.ICP.set_param('audit_sentinel.last_integrity_check', False)
        self.assertEqual(self._integrity()['state'], 'pending')
        now = fields.Datetime.now()
        self.ICP.set_param('audit_sentinel.last_integrity_check', str(now - timedelta(days=2)))
        self.ICP.set_param('audit_sentinel.last_tampered_count', '0')
        self.assertEqual(self._integrity()['state'], 'ok')
        self.ICP.set_param('audit_sentinel.last_integrity_check', str(now - timedelta(days=20)))
        self.assertEqual(self._integrity()['state'], 'overdue')
        self.ICP.set_param('audit_sentinel.last_tampered_count', '3')
        self.assertEqual(self._integrity()['state'], 'alert')
