# -*- coding: utf-8 -*-

from odoo import SUPERUSER_ID, api
from odoo.addons.audit_security_sentinel import give_first_role


def migrate(cr, version):
    env = api.Environment(cr, SUPERUSER_ID, {})
    trace_old_purge(env, version)
    give_first_role(env)
    resume_integrity_check(env)


def resume_integrity_check(env):
    """Odoo turns off a scheduled action that fails several times in a row, whatever the
    reason. The update turns the weekly check on again.
    """
    cron = env.ref('audit_security_sentinel.ir_cron_verify_integrity', raise_if_not_found=False)
    if cron and not cron.active:
        cron.active = True


def trace_old_purge(env, version):
    """Leave in the log the trace of a purge made with an earlier version.

    After a purge, the first entry hangs from one that is no longer there: with its
    trace, the integrity check knows why. If the scheduled action never ran, nobody
    purged anything, and a missing entry has to be reported.
    """
    env.cr.execute("""
        SELECT entry.id, entry.previous_hash
          FROM audit_log entry
          JOIN ir_model_data data ON data.module = 'audit_security_sentinel'
                                 AND data.name = 'ir_cron_cleanup_old_logs'
          JOIN ir_cron cron ON cron.id = data.res_id
         WHERE entry.id = (SELECT MIN(id) FROM audit_log)
           AND entry.hash_version >= 2
           AND entry.previous_hash != ''
           AND cron.lastcall IS NOT NULL
    """)
    row = env.cr.fetchone()
    if row:
        env['audit.log']._append_purge(row[0] - 1, row[1], before_version=version)
