"""Read-only collector: vCenter/ESXi -> Snapshot, using VMware's pyVmomi SDK.

Only read operations are used (inventory views, AuthorizationManager role and
permission listing, host config/service/option queries). A read-only account
with System.Read at the root is enough; facts it cannot read are recorded as
unknown instead of failing the run.
"""

from __future__ import annotations

import logging
import ssl
from collections.abc import Callable
from typing import Any

from .model import ALL, ROLE_ADMIN, Entity, HostFacts, Permission, Role, Snapshot

log = logging.getLogger("hyperpath.collect")

HOST_OPTIONS = {
    "exec_installed_only": "VMkernel.Boot.execInstalledOnly",
    "shell_timeout": "UserVars.ESXiShellTimeOut",
    "syslog_host": "Syslog.global.logHost",
    "mob_enabled": "Config.HostAgent.plugins.solo.enableMob",
    "account_lock_failures": "Security.AccountLockFailures",
}


def _try(fn: Callable[[], Any], what: str) -> Any:
    try:
        return fn()
    except Exception as e:  # noqa: BLE001 - every unreadable fact becomes "unknown"
        log.debug("could not read %s: %s", what, e)
        return None


def _bool(v: Any) -> bool | None:
    if v is None:
        return None
    if isinstance(v, str):
        return v.strip().lower() in ("true", "1", "yes")
    return bool(v)


def _int(v: Any) -> int | None:
    try:
        return None if v is None else int(v)
    except (TypeError, ValueError):
        return None


def host_facts(h: Any) -> HostFacts:
    f = HostFacts(h._moId)
    f.version = _try(lambda: h.config.product.version, "version") or _try(
        lambda: h.summary.config.product.version, "version"
    )
    f.lockdown_mode = _try(lambda: str(h.config.lockdownMode) if h.config.lockdownMode else None, "lockdown")
    services = _try(lambda: {s.key: s for s in h.configManager.serviceSystem.serviceInfo.service}, "services") or {}
    if "TSM-SSH" in services:
        f.ssh_running = bool(services["TSM-SSH"].running)
        f.ssh_policy = str(services["TSM-SSH"].policy)
    if "TSM" in services:
        f.shell_running = bool(services["TSM"].running)
    opt = _try(lambda: h.configManager.advancedOption, "advancedOption")
    if opt is not None:
        for field_name, key in HOST_OPTIONS.items():
            vals = _try(lambda k=key: opt.QueryOptions(k), key)
            v = vals[0].value if vals else None
            if field_name in ("exec_installed_only", "mob_enabled"):
                setattr(f, field_name, _bool(v))
            elif field_name in ("shell_timeout", "account_lock_failures"):
                setattr(f, field_name, _int(v))
            else:
                setattr(f, field_name, None if v is None else str(v))
    return f


def collect(server: str, user: str, password: str, port: int = 443, insecure: bool = False) -> Snapshot:
    from pyVim.connect import Disconnect, SmartConnect
    from pyVmomi import vim

    kw: dict[str, Any] = {"host": server, "user": user, "pwd": password, "port": port}
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        kw["sslContext"] = ctx
    si = SmartConnect(**kw)
    try:
        content = si.RetrieveContent()
        root = content.rootFolder
        view = content.viewManager.CreateContainerView(root, [vim.ManagedEntity], True)
        objs = list(view.view)
        view.Destroy()

        ents: dict[str, Entity] = {root._moId: Entity(root._moId, "Folder", root.name)}
        raw: list[tuple[Any, Entity]] = []
        for o in objs:
            e = Entity(o._moId, o._wsdlName, o.name, _try(lambda o=o: o.parent._moId if o.parent else None, "parent"))
            if isinstance(o, vim.VirtualMachine):
                if e.parent is None:  # VMs inside a vApp have parentVApp instead of parent
                    e.parent = _try(lambda o=o: o.parentVApp._moId if o.parentVApp else None, "parentVApp")
                rp = _try(lambda o=o: o.resourcePool._moId if o.resourcePool else None, "resourcePool")
                if rp and rp != e.parent:
                    e.alt_parents = [rp]
                e.host = _try(lambda o=o: o.runtime.host._moId, "host") or _try(
                    lambda o=o: o.summary.runtime.host._moId, "host"
                )
                e.datastores = _try(lambda o=o: [d._moId for d in o.datastore], "datastores") or []
            ents[e.moid] = e
            raw.append((o, e))
        for e in ents.values():  # anything whose parent we cannot see hangs off the root
            if e.moid != root._moId and (e.parent is None or e.parent not in ents):
                e.parent = root._moId
            e.alt_parents = [p for p in e.alt_parents if p in ents]

        am = content.authorizationManager
        roles = {
            r.roleId: Role(r.roleId, r.name, [ALL] if r.roleId == ROLE_ADMIN else sorted(r.privilege or []))
            for r in am.roleList
        }
        perms: dict[tuple[str, str], Permission] = {}

        def add(p: Any, moid: str | None) -> None:
            if moid is None or moid not in ents:
                log.warning("skipping permission on unseen entity %s", moid)
                return
            if p.roleId not in roles:
                roles[p.roleId] = Role(p.roleId, f"role{p.roleId}", [])
            perms[(moid, p.principal)] = Permission(moid, p.principal, bool(p.group), p.roleId, bool(p.propagate))

        everything = list(am.RetrieveAllPermissions())
        if all(p.entity is not None for p in everything):
            for p in everything:
                add(p, p.entity._moId)
        else:
            # some servers (e.g. vcsim) return permissions without the entity
            # reference; ask entity by entity instead (exact, just more calls)
            log.info("RetrieveAllPermissions lacks entities; falling back to per-entity queries")
            by_moid = {e.moid: o for o, e in raw}
            by_moid[root._moId] = root
            for moid, obj in by_moid.items():
                for p in _try(lambda obj=obj: am.RetrieveEntityPermissions(obj, False), f"perms {moid}") or []:
                    add(p, moid)

        hosts = {e.moid: host_facts(o) for o, e in raw if isinstance(o, vim.HostSystem)}
        about = content.about
        snap = Snapshot(root._moId, ents, roles, list(perms.values()), hosts, {}, source=f"{about.fullName} @ {server}")
        snap.validate()
        return snap
    finally:
        Disconnect(si)
