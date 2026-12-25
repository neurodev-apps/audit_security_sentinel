# -*- coding: utf-8 -*-

import hashlib
import hmac
import json
import logging
import secrets
from datetime import datetime, date

import psycopg2

from odoo import api, models, tools, SUPERUSER_ID
from odoo.http import request

_logger = logging.getLogger(__name__)

SALT_PARAM = 'audit_security_sentinel.hash_salt'

# Marker stored in place of a sensitive field value (CR-01).
REDACTED = '<redacted>'

# Default substring patterns that flag a field name as sensitive (CR-01).
# Extended at runtime with the comma-separated system parameter
# ``audit_security_sentinel.sensitive_field_patterns``.
DEFAULT_SENSITIVE_FIELD_PATTERNS = (
    'password', 'passwd', 'token', 'secret', 'api_key', 'apikey',
    'private_key', 'access_token', 'refresh_token', 'authorization',
    'signature', 'bank', 'iban', 'card', 'account_number', 'cvv', 'cvc',
)

# Hash algorithm versions stored on each audit.log record (CR-02).
#   None / 1 -> legacy salted SHA-256 (records created before 2.1.5)
#   2        -> HMAC-SHA256 over the full payload + previous_hash (chained)
HASH_VERSION_HMAC_CHAIN = 2

# Fixed key used for the PostgreSQL advisory lock that serialises hash-chain
# writes so concurrent transactions never fork the chain (CR-02).
_CHAIN_LOCK_KEY = 8245723109


def _build_hash_payload_v2(fields):
    """Build the canonical JSON payload hashed by the v2 algorithm (CR-02).

    Centralised so the creation path, ``_recompute_hash``, the integrity cron
    and the report wizard all produce byte-for-byte identical payloads.

    ``company_id`` is normalised to ``int`` or ``False`` (never ``None``) so a
    log created through the ORM and one read back via raw SQL hash identically.
    """
    company_id = fields.get('company_id')
    return json.dumps(
        {
            'user_id': fields.get('user_id'),
            'model_model': fields.get('model_model') or '',
            'res_id': fields.get('res_id'),
            'name': fields.get('name') or '',
            'action_type': fields.get('action_type') or '',
            'ip_address': fields.get('ip_address') or '',
            'company_id': company_id or False,
            'create_date': fields.get('create_date') or '',
            'details': fields.get('details') or '',
            'previous_hash': fields.get('previous_hash') or '',
        },
        sort_keys=True,
        ensure_ascii=False,
        default=str,
    )


def _compute_audit_hash_v2(secret, fields):
    """Return the HMAC-SHA256 of the v2 payload keyed with ``secret`` (CR-02)."""
    payload = _build_hash_payload_v2(fields)
    return hmac.new(
        secret.encode('utf-8'), payload.encode('utf-8'), hashlib.sha256
    ).hexdigest()


# References to original BaseModel methods, called by the ones that replace them.
_original_create = None
_original_write = None
_original_unlink = None

# The audit does not audit itself.
_SKIPPED_MODELS = ('audit.log', 'audit.rule', 'base.model.audit.hook')


def _get_audit_salt(env):
    """Return the secret that signs the entries, creating it the first time.

    There is no cache of our own: Odoo already keeps system parameters in memory,
    and it refreshes them in every process when the value changes.
    """
    return env['ir.config_parameter'].sudo().get_param(SALT_PARAM) or _create_salt(env)


def _create_salt(env):
    """Create the secret in a transaction of its own and return it.

    The operation being audited can still be undone. A secret created along with it
    would be undone too, after this process had signed entries with it.
    """
    for retry in (True, False):
        try:
            with env.registry.cursor() as cr:
                cr.execute("SELECT value FROM ir_config_parameter WHERE key = %s", (SALT_PARAM,))
                row = cr.fetchone()
                if row and row[0]:
                    return row[0]
                salt = secrets.token_hex(32)
                env(cr=cr)['ir.config_parameter'].sudo().set_param(SALT_PARAM, salt)
            _logger.info("Audit Security Sentinel: Generated new hash salt")
            return salt
        except (psycopg2.IntegrityError, psycopg2.OperationalError):
            # Another process created it at the same time: read that one.
            if not retry:
                raise


def _get_rule_for(records):
    """Return the active audit rule for the model of these records, or False.

    Called on every create, write and unlink of the whole system: the answer is in
    memory, and nothing goes to the database for a model without a rule.
    """
    env = records.env
    if records._name in _SKIPPED_MODELS or 'base.model.audit.hook' not in env:
        # Second case: another database of this server, without the module.
        return False
    try:
        return env['base.model.audit.hook']._get_audit_rule(records._name)
    except Exception:
        # The tables of the module are not there yet: it is being installed.
        return False


class BaseModelAuditHook(models.AbstractModel):
    _name = 'base.model.audit.hook'
    _description = 'Audit Hook Mixin'

    @api.model
    @tools.ormcache('model_name')
    def _get_audit_rule(self, model_name):
        """Get the active audit rule for a model, as a plain dict, or False.

        Kept in the memory of Odoo, that every process forgets when a rule changes.

        The ORM search only flushes ``audit.rule`` and the fields in its domain
        (it is selective, never global), so it does NOT flush the caller's
        pending records. The savepoint does not either: a premature *global*
        flush would change constraint and notification timing in unrelated
        modules (CR-04).
        """
        with self.env.cr.savepoint(flush=False):
            rule = self.env['audit.rule'].sudo().search([
                ('model_id.model', '=', model_name),
                ('active', '=', True),
            ], limit=1)
            return bool(rule) and {
                'id': rule.id,
                'log_create': rule.log_create,
                'log_write': rule.log_write,
                'log_unlink': rule.log_unlink,
                'field_names': rule.get_monitored_fields(),
            }

    @api.model
    def _invalidate_rules_cache(self):
        """Forget the audit rules in every process of this database (MD-02)."""
        self.env.registry.clear_cache()

    def _get_ip_address(self):
        """Extract client IP address from the request.

        CR-03: only trust X-Forwarded-For / X-Real-IP when the direct peer
        (remote_addr) is a configured trusted proxy. Otherwise a client could
        spoof its IP with a forged header. The trusted proxy list is configurable
        via the ``audit_security_sentinel.trusted_proxies`` system parameter
        (comma-separated). Empty by default = trust only the direct remote_addr.
        """
        try:
            if request and hasattr(request, 'httprequest'):
                remote_addr = request.httprequest.remote_addr
                trusted = self.env['ir.config_parameter'].sudo().get_param(
                    'audit_security_sentinel.trusted_proxies', ''
                )
                trusted_proxies = {p.strip() for p in trusted.split(',') if p.strip()}
                if remote_addr in trusted_proxies:
                    forwarded_for = request.httprequest.headers.get('X-Forwarded-For')
                    if forwarded_for:
                        return forwarded_for.split(',')[0].strip()
                    real_ip = request.httprequest.headers.get('X-Real-IP')
                    if real_ip:
                        return real_ip.strip()
                return remote_addr or 'Unknown'
        except Exception:
            pass
        return 'System/Cron'

    def _generate_audit_hash(self, user_id, model, res_id, create_date, details):
        """Generate SHA-256 hash for integrity verification.

        Args:
            user_id: UID of the user who performed the action.
            model: Technical model name (e.g. ``res.partner``).
            res_id: Database ID of the affected record.
            create_date: ``datetime`` or ISO string of when the log entry was created.
            details: JSON string with change details.
        """
        salt = _get_audit_salt(self.env)
        # Use fixed format to avoid isoformat() microsecond inconsistency
        if isinstance(create_date, datetime):
            create_date_str = create_date.strftime('%Y-%m-%d %H:%M:%S')
        elif create_date is None:
            create_date_str = ''
        else:
            create_date_str = str(create_date)[:19]  # Truncate to seconds
        hash_string = f"{user_id}|{model}|{res_id}|{create_date_str}|{details}|{salt}"
        return hashlib.sha256(hash_string.encode('utf-8')).hexdigest()

    def _get_record_display_name(self, record):
        """Safely get display name of a record."""
        try:
            if hasattr(record, 'display_name') and record.display_name:
                return record.display_name
            if hasattr(record, 'name') and record.name:
                return record.name
            return f"ID: {record.id}"
        except Exception:
            return f"ID: {record.id if hasattr(record, 'id') else 'Unknown'}"

    def _serialize_value(self, value, field=None):
        """Serialize a field value to a JSON-compatible format."""
        if field is not None and field.type == 'boolean':
            return bool(value)
        if value is False or value is None:
            return None
        if isinstance(value, models.BaseModel):
            if len(value) == 1:
                return {'id': value.id, 'name': self._get_record_display_name(value)}
            return [{'id': r.id, 'name': self._get_record_display_name(r)} for r in value]
        if isinstance(value, (datetime, date)):
            return value.isoformat()
        if isinstance(value, bytes):
            return '<binary data>'
        return value

    def _get_sensitive_field_patterns(self):
        """Return the active set of sensitive-field substring patterns (CR-01).

        Combines the built-in defaults with the optional comma-separated
        ``audit_security_sentinel.sensitive_field_patterns`` system parameter
        so each deployment can extend the blacklist without code changes.
        """
        patterns = set(DEFAULT_SENSITIVE_FIELD_PATTERNS)
        try:
            extra = self.env['ir.config_parameter'].sudo().get_param(
                'audit_security_sentinel.sensitive_field_patterns', ''
            )
            patterns.update(p.strip().lower() for p in extra.split(',') if p.strip())
        except Exception:
            pass
        return patterns

    def _is_sensitive_field(self, field_name, patterns=None):
        """True if ``field_name`` matches any sensitive pattern (CR-01)."""
        if patterns is None:
            patterns = self._get_sensitive_field_patterns()
        name = (field_name or '').lower()
        return any(pattern in name for pattern in patterns)

    def _create_audit_log(self, action_type, model_name, res_id, name, details_dict, company_id=None):
        """Create an audit log entry with a chained HMAC integrity hash (CR-02).

        Everything runs inside a savepoint so that a failure here never leaves
        the cursor in InFailedSqlTransaction state, which would corrupt the
        caller's business transaction.
        """
        try:
            with self.env.cr.savepoint():
                # CR-09: use the affected record's company; fall back to env.company
                if company_id is None:
                    company_id = self.env.company.id if self.env.company else False
                self.env['audit.log']._append_signed({
                    'user_id': self.env.uid or SUPERUSER_ID,
                    'name': name or f'{model_name},{res_id}',
                    'model_model': model_name,
                    'res_id': res_id,
                    'ip_address': self._get_ip_address(),
                    'action_type': action_type,
                    'details': json.dumps(details_dict, ensure_ascii=False, default=str),
                    'company_id': company_id,
                })
        except Exception as e:
            _logger.critical("Failed to create audit log: %s", e)


class BaseModelExtended(models.AbstractModel):
    """
    This model extends BaseModel behavior for auditing.
    The actual hook is installed via monkey-patching in the module's __init__.py
    """
    _inherit = 'base'

    def _audit_create(self, vals_list, rule):
        """Log creation of records.

        Only logs the fields that were explicitly provided in ``vals_list``
        to avoid iterating over all model fields (which is very slow on
        models with 100+ fields).
        """
        AuditHook = self.env['base.model.audit.hook']
        # CR-10: honour log_field_ids on create, exactly like write does.
        monitored_fields = rule['field_names'] if isinstance(rule, dict) else rule.get_monitored_fields()
        # CR-01: resolve sensitive patterns once per batch.
        sensitive_patterns = AuditHook._get_sensitive_field_patterns()

        for idx, record in enumerate(self):
            details = {
                'action': 'create',
                'new_values': {},
            }

            # Use the original vals for this record instead of iterating all fields
            vals = vals_list[idx] if idx < len(vals_list) else {}
            for field_name in vals:
                if field_name in ('id', 'create_uid', 'create_date', 'write_uid', 'write_date', '__last_update'):
                    continue
                if field_name not in record._fields:
                    continue
                # CR-10: if specific fields are configured, only log those.
                if monitored_fields and field_name not in monitored_fields:
                    continue
                try:
                    field_value = record[field_name]
                    serialized = AuditHook._serialize_value(field_value, record._fields[field_name])
                    if serialized is not None:
                        # CR-01: never store sensitive values in clear text.
                        if AuditHook._is_sensitive_field(field_name, sensitive_patterns):
                            serialized = REDACTED
                        details['new_values'][field_name] = serialized
                except Exception:
                    continue

            log_company = record.company_id.id if 'company_id' in record._fields else None
            AuditHook._create_audit_log(
                'create',
                self._name,
                record.id,
                AuditHook._get_record_display_name(record),
                details,
                company_id=log_company,
            )

    def _audit_write(self, vals, rule, old_values):
        """Log modification of records."""
        AuditHook = self.env['base.model.audit.hook']
        monitored_fields = rule['field_names'] if isinstance(rule, dict) else rule.get_monitored_fields()
        # CR-01: resolve sensitive patterns once per batch.
        sensitive_patterns = AuditHook._get_sensitive_field_patterns()

        for record in self:
            if record.id not in old_values:
                continue

            old_record_values = old_values[record.id]
            changes = {}

            for field_name in vals.keys():
                # Skip system fields
                if field_name in ('write_uid', 'write_date', '__last_update'):
                    continue

                # Check if we should monitor this field
                if monitored_fields and field_name not in monitored_fields:
                    continue

                if field_name not in record._fields:
                    continue

                try:
                    field = record._fields[field_name]
                    old_serialized = AuditHook._serialize_value(old_record_values.get(field_name), field)
                    new_serialized = AuditHook._serialize_value(record[field_name], field)

                    # CR-01: record that a sensitive field changed without
                    # exposing either value.
                    sensitive = AuditHook._is_sensitive_field(field_name, sensitive_patterns)
                    # A password can be written but not read back: it always looks
                    # empty, before and after.
                    write_only = sensitive and not field.store

                    # Only log if value actually changed
                    if old_serialized != new_serialized or write_only:
                        if sensitive:
                            changes[field_name] = {'old': REDACTED, 'new': REDACTED}
                        else:
                            changes[field_name] = {
                                'old': old_serialized,
                                'new': new_serialized,
                            }
                except Exception as e:
                    _logger.debug("Could not compare field %s: %s", field_name, e)
                    continue

            # Only create log if there were actual changes
            if changes:
                details = {
                    'action': 'write',
                    'changes': changes,
                }
                log_company = record.company_id.id if 'company_id' in record._fields else None
                AuditHook._create_audit_log(
                    'write',
                    self._name,
                    record.id,
                    AuditHook._get_record_display_name(record),
                    details,
                    company_id=log_company,
                )

    def _audit_unlink(self, rule):
        """Log deletion of records."""
        AuditHook = self.env['base.model.audit.hook']
        # CR-01: resolve sensitive patterns once per batch.
        sensitive_patterns = AuditHook._get_sensitive_field_patterns()

        for record in self:
            details = {
                'action': 'unlink',
                'deleted_record': {
                    'id': record.id,
                    'name': AuditHook._get_record_display_name(record),
                },
            }

            # Capture key field values before deletion
            deleted_values = {}
            for field_name in ('name', 'code', 'ref', 'email', 'partner_id', 'product_id'):
                if field_name in record._fields:
                    try:
                        val = record[field_name]
                        serialized = AuditHook._serialize_value(val)
                        if serialized is not None:
                            # CR-01: never store sensitive values in clear text.
                            if AuditHook._is_sensitive_field(field_name, sensitive_patterns):
                                serialized = REDACTED
                            deleted_values[field_name] = serialized
                    except Exception:
                        continue

            if deleted_values:
                details['key_values'] = deleted_values

            log_company = record.company_id.id if 'company_id' in record._fields else None
            AuditHook._create_audit_log(
                'unlink',
                self._name,
                record.id,
                AuditHook._get_record_display_name(record),
                details,
                company_id=log_company,
            )


def install_audit_hooks():
    """
    Install audit hooks on BaseModel methods.
    This is called from the module's __init__.py
    """
    from odoo import models as odoo_models

    # Guard against double-patching when the module is reloaded
    if getattr(odoo_models.BaseModel, '_audit_sentinel_patched', False):
        _logger.debug("Audit Security Sentinel: Hooks already installed, skipping")
        return

    global _original_create, _original_write, _original_unlink
    _original_create = odoo_models.BaseModel.create
    _original_write = odoo_models.BaseModel.write
    _original_unlink = odoo_models.BaseModel.unlink

    @api.model_create_multi
    def _audited_create(self, vals_list):
        """Wrapped create method with audit logging.

        Every audit SQL operation runs inside a cr.savepoint() so that
        failures never leave the cursor in InFailedSqlTransaction state.
        """
        rule = _get_rule_for(self)
        if not rule or not rule.get('log_create'):
            return _original_create(self, vals_list)

        # Execute original create
        records = _original_create(self, vals_list)

        # Log creation (savepoint-protected)
        try:
            with self.env.cr.savepoint():
                records._audit_create(vals_list, rule)
        except Exception as e:
            _logger.error("Audit create failed for %s: %s", self._name, e)

        return records

    def _audited_write(self, vals):
        """Wrapped write method with audit logging.

        Every audit SQL operation runs inside a cr.savepoint() so that
        failures never leave the cursor in InFailedSqlTransaction state.
        """
        rule = _get_rule_for(self)
        if not rule or not rule.get('log_write'):
            return _original_write(self, vals)

        # Capture old values before write (savepoint-protected)
        old_values = {}
        try:
            with self.env.cr.savepoint():
                monitored_fields = rule['field_names']
                fields_to_read = list(vals.keys())
                if monitored_fields:
                    fields_to_read = [f for f in fields_to_read if f in monitored_fields]

                if fields_to_read:
                    for record in self:
                        old_values[record.id] = {}
                        for field_name in fields_to_read:
                            if field_name in record._fields:
                                try:
                                    old_values[record.id][field_name] = record[field_name]
                                except Exception:
                                    continue
        except Exception as e:
            _logger.debug("Could not capture old values: %s", e)

        # Execute original write
        result = _original_write(self, vals)

        # Log changes (savepoint-protected)
        try:
            with self.env.cr.savepoint():
                if old_values:
                    self._audit_write(vals, rule, old_values)
        except Exception as e:
            _logger.error("Audit write failed for %s: %s", self._name, e)

        return result

    def _audited_unlink(self):
        """Wrapped unlink method with audit logging.

        Every audit SQL operation runs inside a cr.savepoint() so that
        failures never leave the cursor in InFailedSqlTransaction state.
        """
        rule = _get_rule_for(self)
        if not rule or not rule.get('log_unlink'):
            return _original_unlink(self)

        # Log deletion before it happens (savepoint-protected)
        try:
            with self.env.cr.savepoint():
                self._audit_unlink(rule)
        except Exception as e:
            _logger.error("Audit unlink failed for %s: %s", self._name, e)

        # Execute original unlink
        return _original_unlink(self)

    # Apply the monkey patches
    odoo_models.BaseModel.create = _audited_create
    odoo_models.BaseModel.write = _audited_write
    odoo_models.BaseModel.unlink = _audited_unlink

    # Mark BaseModel so we never double-patch
    odoo_models.BaseModel._audit_sentinel_patched = True

    _logger.info("Audit Security Sentinel: Hooks installed successfully")
