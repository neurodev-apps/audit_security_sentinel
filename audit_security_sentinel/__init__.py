# -*- coding: utf-8 -*-

import secrets

from . import models
from . import wizard


def post_load():
    """Called every time Odoo loads the module (startup + upgrade).

    Installs the monkey-patch on BaseModel.create/write/unlink so that
    audit logging is active from the very first request.
    """
    from .models.audit_hook import install_audit_hooks
    install_audit_hooks()


def post_init_hook(env):
    """Create the secret that signs the entries before the first one arrives."""
    from .models.audit_hook import SALT_PARAM

    ICP = env['ir.config_parameter'].sudo()
    if not ICP.get_param(SALT_PARAM):
        ICP.set_param(SALT_PARAM, secrets.token_hex(32))
    give_first_role(env)


def give_first_role(env):
    """The menus show up only for those who have a role, and at first nobody has one.

    The administrator starts with it, and hands out the others.
    """
    admin = env.ref('base.user_admin', raise_if_not_found=False)
    taken = env.ref('audit_security_sentinel.group_audit_user').all_user_ids.filtered('active')
    if admin and not taken:
        env.ref('audit_security_sentinel.group_audit_manager').user_ids = [(4, admin.id)]


def uninstall_hook(env):
    """Remove the system parameters of the module, the secret among them.

    The methods of BaseModel stay wrapped: this process may serve other databases
    that still use the module, and without it the wrappers do nothing.

    Uninstalling deletes the audit log, as Odoo does with every table of a module:
    export the report first if it has to be kept.
    """
    ICP = env['ir.config_parameter'].sudo()
    for param_key in [
        'audit_security_sentinel.hash_salt',
        'audit_sentinel.last_integrity_check',
        'audit_sentinel.last_tampered_count',
    ]:
        ICP.set_param(param_key, False)
