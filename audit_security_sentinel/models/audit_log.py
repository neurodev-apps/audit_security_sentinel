# -*- coding: utf-8 -*-

import hashlib
import json
import logging
from datetime import timedelta

from markupsafe import Markup

from odoo import api, fields, models, _
from odoo.exceptions import UserError

from .audit_hook import (
    HASH_VERSION_HMAC_CHAIN, _CHAIN_LOCK_KEY, _compute_audit_hash_v2, _get_audit_salt,
)

_logger = logging.getLogger(__name__)

# Entries that the integrity check reads per query.
CHECK_BATCH = 1000

# Previous entries that the integrity check remembers. Until 2.2, an entry added
# while somebody else was working hung from the last one that its transaction saw.
CHAIN_MEMORY = 50000


class AuditLog(models.Model):
    _name = 'audit.log'
    _description = 'Immutable Audit Log'
    _order = 'create_date desc, id desc'
    _rec_name = 'name'

    # Core fields
    user_id = fields.Many2one(
        'res.users',
        string='User',
        required=True,
        readonly=True,
        index=True,
        ondelete='restrict',
    )
    name = fields.Char(
        string='Resource Name',
        readonly=True,
        help='Name of the affected resource',
    )
    model_model = fields.Char(
        string='Model',
        readonly=True,
        index=True,
        help='Technical name of the model (e.g., res.partner)',
    )
    res_id = fields.Integer(
        string='Resource ID',
        readonly=True,
        index=True,
        help='Database ID of the affected record',
    )
    ip_address = fields.Char(
        string='IP Address',
        readonly=True,
        help='IP address of the user who performed the action',
    )
    company_id = fields.Many2one(
        'res.company',
        string='Company',
        readonly=True,
        index=True,
        ondelete='restrict',
        help='Company context in which the action was performed.',
    )
    action_type = fields.Selection(
        selection=[
            ('create', 'Create'),
            ('write', 'Write'),
            ('unlink', 'Delete'),
        ],
        string='Action Type',
        readonly=True,
        required=True,
        index=True,
    )
    details = fields.Text(
        string='Change Details',
        readonly=True,
        help='JSON containing old and new values',
    )
    hash = fields.Char(
        string='Integrity Hash',
        readonly=True,
        help='Integrity hash of this entry (HMAC-SHA256 over the full payload, '
             'chained to the previous entry for v2 records).',
    )
    previous_hash = fields.Char(
        string='Previous Hash',
        readonly=True,
        help='Integrity hash of the preceding audit log entry. Links the chain '
             'so that deleting or reordering an intermediate record is detected (CR-02).',
    )
    hash_version = fields.Integer(
        string='Hash Version',
        readonly=True,
        help='Integrity algorithm version. Empty/1 = legacy salted SHA-256; '
             '2 = chained HMAC-SHA256 over the full payload.',
    )

    def init(self):
        """Create composite index for fast lookups on model_model and res_id."""
        self.env.cr.execute("""
            CREATE INDEX IF NOT EXISTS audit_log_model_res_idx
            ON audit_log (model_model, res_id)
        """)
        self.env.cr.execute("""
            CREATE INDEX IF NOT EXISTS audit_log_create_date_idx
            ON audit_log (create_date DESC)
        """)
        self.env.cr.execute("""
            CREATE INDEX IF NOT EXISTS audit_log_user_date_idx
            ON audit_log (user_id, create_date DESC)
        """)

    def unlink(self):
        """Prevent deletion of audit logs to maintain immutability.

        An unlink on an empty recordset is a legitimate no-op: Odoo itself and
        other modules call ``model.browse().unlink()`` generically over every
        model. Only block the operation when there is actually something to
        delete, so the immutability guard never breaks unrelated code.
        """
        if not self:
            return True
        raise UserError(_('Audit logs cannot be deleted. They are immutable for security purposes.'))

    def copy(self, default=None):
        """Prevent duplication of audit logs to maintain integrity."""
        raise UserError(_('Audit logs cannot be duplicated. Each entry is unique and immutable.'))

    def write(self, vals):
        """Prevent modification of audit logs to maintain immutability.

        The only allowed write is setting the integrity hash right after
        creation, signalled by the ``_audit_hash_update`` context flag.
        """
        if self.env.context.get('_audit_hash_update') and list(vals.keys()) == ['hash']:
            return super().write(vals)
        raise UserError(_('Audit logs cannot be modified. They are immutable for security purposes.'))

    @api.model_create_multi
    def create(self, vals_list):
        """Override create to ensure all fields are properly set."""
        return super().create(vals_list)

    @api.model
    def _chain_tail(self):
        """Take the lock of the chain and return the hash of the last entry (CR-02).

        The lock lasts until the transaction ends, so nobody else can add an entry
        meanwhile. But this transaction may have started before the lock was granted,
        and it does not see what others committed since then. Going by its own view,
        two entries hang from the same predecessor, and the integrity check reports
        the second one as tampered. The sequence of the table is the same for
        everybody: it tells when there is something that this transaction misses.
        """
        self.env.cr.execute('SELECT pg_advisory_xact_lock(%s)', (_CHAIN_LOCK_KEY,))
        last = 'SELECT id, hash FROM audit_log ORDER BY id DESC LIMIT 1'
        self.env.cr.execute(last)
        own = self.env.cr.fetchone() or (0, '')
        self.env.cr.execute('SELECT last_value FROM audit_log_id_seq')
        if self.env.cr.fetchone()[0] == own[0]:
            return own[1] or ''
        with self.env.registry.cursor() as fresh:
            fresh.execute(last)
            committed = fresh.fetchone() or (0, '')
        return max(own, committed, key=lambda row: row[0])[1] or ''

    @api.model
    def _append_signed(self, vals):
        """Add an entry as the next link of the chain, with its signature (CR-02).

        The signature is computed after the insert, to cover the ``create_date``
        that was really stored.
        """
        record = self.sudo().create({
            **vals,
            'hash': '',
            'previous_hash': self._chain_tail(),
            'hash_version': HASH_VERSION_HMAC_CHAIN,
        })
        record.with_context(_audit_hash_update=True).write({'hash': record._recompute_hash()})
        return record

    def _recompute_hash(self):
        """Recompute the integrity hash of a single log using the algorithm
        recorded in ``hash_version`` (CR-02).

        Version 2 reproduces the chained HMAC-SHA256 over the full payload;
        legacy records (version empty/1) reproduce the original salted SHA-256
        so the historical records keep verifying after the upgrade to 2.1.5.
        Note: this checks the record's own hash, not the chain link — the chain
        is verified by ``_cron_verify_integrity`` / the report wizard.
        """
        self.ensure_one()
        secret = _get_audit_salt(self.env)
        create_date_str = (
            self.create_date.strftime('%Y-%m-%d %H:%M:%S') if self.create_date else ''
        )
        if (self.hash_version or 1) >= 2:
            return _compute_audit_hash_v2(secret, {
                'user_id': self.user_id.id,
                'model_model': self.model_model,
                'res_id': self.res_id,
                'name': self.name,
                'action_type': self.action_type,
                'ip_address': self.ip_address,
                'company_id': self.company_id.id if self.company_id else False,
                'create_date': create_date_str,
                'details': self.details,
                'previous_hash': self.previous_hash,
            })
        # Legacy v1 salted SHA-256
        hash_string = (
            f"{self.user_id.id}|{self.model_model}|{self.res_id}"
            f"|{create_date_str}|{self.details}|{secret}"
        )
        return hashlib.sha256(hash_string.encode('utf-8')).hexdigest()

    # -------------------------------------------------------------------------
    # Integrity check
    # -------------------------------------------------------------------------

    @api.model
    def _cron_verify_integrity(self):
        """Scheduled action: verify the signature and the chain of every entry (MD-05).

        Compliance Officers get a summary in their inbox or by email, as each one
        prefers.
        """
        total, tampered_ids = self._verify_entries()

        # Persist results for the dashboard
        ICP = self.env['ir.config_parameter'].sudo()
        ICP.set_param(
            'audit_sentinel.last_integrity_check',
            fields.Datetime.to_string(fields.Datetime.now()),
        )
        ICP.set_param(
            'audit_sentinel.last_tampered_count',
            str(len(tampered_ids)),
        )

        if tampered_ids:
            self._notify_officers(
                _('Security Sentinel: %s tampered record(s) detected', len(tampered_ids)),
                Markup(_(
                    "<p><b>⚠ Security Sentinel — Integrity Check</b></p>"
                    "<p>Verified <b>%(total)s</b> audit log(s).</p>"
                    "<p style='color:red;'><b>%(count)s tampered record(s) detected:</b> "
                    "IDs %(ids)s</p>"
                    "<p>Investigate immediately.</p>"
                )) % {
                    'total': total,
                    'count': len(tampered_ids),
                    'ids': ', '.join(str(i) for i in tampered_ids[:50]),
                },
            )
        else:
            self._notify_officers(
                _('Security Sentinel: Integrity Report'),
                Markup(_(
                    "<p><b>✓ Security Sentinel — Integrity Check</b></p>"
                    "<p>Verified <b>%(total)s</b> audit log(s).</p>"
                    "<p style='color:green;'>All records passed integrity verification.</p>"
                )) % {'total': total},
            )

        _logger.info(
            "Integrity check complete: %s logs verified, %s tampered",
            total, len(tampered_ids),
        )

    @api.model
    def _verify_entries(self, first_id=0, last_id=None):
        """Verify the signature and the chain of the log, or of a stretch of it.

        Walks the table in id order with raw SQL, one query per page: a single query
        would bring the full history to memory at once.

        :return: how many entries were verified, and the ids of the tampered ones.
        """
        secret = _get_audit_salt(self.env)
        # A log starts from nothing or, after a purge, from the last entry removed.
        recent = dict.fromkeys(('', self._last_purged_hash()))
        if first_id:
            self.env.cr.execute(
                "SELECT hash FROM audit_log WHERE id < %s ORDER BY id DESC LIMIT %s",
                (first_id, CHAIN_MEMORY))
            recent.update((row[0] or '', None) for row in reversed(self.env.cr.fetchall()))
        total = 0
        tampered_ids = []

        while True:
            # CR-02: every field covered by the v2 payload + the chain link.
            self.env.cr.execute("""
                SELECT id, user_id, model_model, res_id, create_date, details, hash,
                       name, action_type, ip_address, company_id, previous_hash, hash_version
                  FROM audit_log
                 WHERE id >= %s
                   AND (%s IS NULL OR id <= %s)
                 ORDER BY id
                 LIMIT %s
            """, (first_id, last_id, last_id, CHECK_BATCH))
            rows = self.env.cr.dictfetchall()
            if not rows:
                return total, tampered_ids
            for row in rows:
                reason = self._find_tampering(row, secret, recent)
                if reason:
                    tampered_ids.append(row['id'])
                    _logger.warning(
                        "INTEGRITY ALERT: audit.log id=%s %s mismatch", row['id'], reason)
                recent[row['hash'] or ''] = None
                if len(recent) > CHAIN_MEMORY:
                    del recent[next(iter(recent))]
            total += len(rows)
            first_id = rows[-1]['id'] + 1

    @api.model
    def _find_tampering(self, row, secret, recent):
        """Compare a row with its signature. Return what does not match, or False.

        :param row: dict read from the table.
        :param secret: the key of the signatures.
        :param recent: hashes of the entries before it, as the keys of a dict.
        """
        create_date = row['create_date']
        create_date_str = create_date.strftime('%Y-%m-%d %H:%M:%S') if create_date else ''
        reasons = []
        if (row['hash_version'] or 1) >= 2:
            expected = _compute_audit_hash_v2(secret, {**row, 'create_date': create_date_str})
            # The entry that this one hangs from is not before it: an intermediate
            # record was deleted, inserted or reordered (CR-02, AC-05).
            if (row['previous_hash'] or '') not in recent:
                reasons.append('chain')
        else:
            expected = hashlib.sha256((
                f"{row['user_id']}|{row['model_model']}|{row['res_id']}"
                f"|{create_date_str}|{row['details']}|{secret}"
            ).encode('utf-8')).hexdigest()
        if row['hash'] != expected:
            reasons.append('hash')
        return '+'.join(reasons) or False

    @api.model
    def _notify_officers(self, subject, body, **kwargs):
        """Send a message to the inbox or the email of every Compliance Officer.

        A ``mail.message`` created directly has recipients, but nobody is told about
        it: the notifications come from ``message_notify``.
        """
        group = self.env.ref(
            'audit_security_sentinel.group_audit_manager', raise_if_not_found=False
        )
        partners = group.sudo().all_user_ids.partner_id if group else self.env['res.partner']
        if not partners:
            return
        try:
            with self.env.cr.savepoint():
                self.env['mail.thread'].sudo().message_notify(
                    partner_ids=partners.ids, subject=subject, body=body, **kwargs)
        except Exception:
            # The result of the check is saved anyway, and the dashboard shows it.
            _logger.exception("Security Sentinel: could not notify the Compliance Officers")

    # -------------------------------------------------------------------------
    # Retention policy
    # -------------------------------------------------------------------------

    @api.model
    def _cron_cleanup_old_logs(self):
        """Scheduled action: purge audit logs older than the configured retention period.

        Reads ``audit_security_sentinel.retention_days`` from system parameters
        (default 365).  If the value is > 0, removes old records via raw SQL to
        bypass the ``unlink`` override — this is intentional for GDPR/storage
        compliance.

        The purge leaves its own entry in the log: what it removed, and the link that
        the rest of the chain hangs from.
        """
        ICP = self.env['ir.config_parameter'].sudo()
        try:
            retention_days = int(ICP.get_param('audit_security_sentinel.retention_days', '365'))
        except (ValueError, TypeError):
            retention_days = 365
            _logger.warning("audit_security_sentinel: Invalid retention_days value, defaulting to 365")

        if retention_days <= 0:
            _logger.info("Audit log cleanup disabled (retention_days=%s)", retention_days)
            return

        cutoff_date = fields.Datetime.now() - timedelta(days=retention_days)

        # Only a whole stretch from the start: a missing entry in the middle is what the
        # integrity check looks for, and the date does not strictly follow the order of
        # the log, because it is when each operation started. The last entry always
        # stays, for the next one to hang from it.
        self.env.cr.execute("""
            SELECT id, hash
              FROM audit_log
             WHERE id < COALESCE(
                       (SELECT MIN(id) FROM audit_log WHERE create_date >= %s),
                       (SELECT MAX(id) FROM audit_log))
             ORDER BY id DESC
             LIMIT 1
        """, (cutoff_date,))
        last = self.env.cr.fetchone()
        if not last:
            _logger.info("Audit log cleanup: nothing older than %s days", retention_days)
            return

        # Use raw SQL to bypass the unlink() override that blocks deletion.
        self.env.cr.execute("DELETE FROM audit_log WHERE id <= %s", (last[0],))
        total_deleted = self.env.cr.rowcount
        self.env.invalidate_all()
        self._append_purge(*last, deleted=total_deleted, retention_days=retention_days)

        _logger.info(
            "Audit log cleanup complete: %s records older than %s days deleted (cutoff: %s)",
            total_deleted, retention_days, cutoff_date,
        )

    @api.model
    def _append_purge(self, last_id, last_hash, **details):
        """Leave a signed entry about a purge, up to the given entry."""
        return self._append_signed({
            'user_id': self.env.uid,
            'name': _('Retention policy'),
            'model_model': self._name,
            'res_id': last_id,
            'ip_address': self.env['base.model.audit.hook']._get_ip_address(),
            'action_type': 'unlink',
            'details': json.dumps(
                {'action': 'purge', 'last_id': last_id, 'last_hash': last_hash or '', **details}),
        })

    @api.model
    def _last_purged_hash(self):
        """Return the hash of the last entry removed by the retention policy, or ''.

        The entry that says it is verified by the integrity check like any other.
        """
        self.env.cr.execute("""
            SELECT details
              FROM audit_log
             WHERE model_model = %s AND action_type = 'unlink'
             ORDER BY id DESC
             LIMIT 1
        """, (self._name,))
        row = self.env.cr.fetchone()
        try:
            return row[0] and json.loads(row[0])['last_hash'] or ''
        except (KeyError, TypeError, ValueError):
            return ''  # no purge yet, or an entry that somebody altered
