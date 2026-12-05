"""From effective privileges to attacker capabilities.

Each capability is a concrete thing an attacker holding the principal's
session can *do* that matters for takeover or ransomware, defined by the
privilege ids in the vSphere API (Security guide, "Defined Privileges").
"""

from __future__ import annotations

from dataclasses import dataclass

from .effective import Grant
from .model import ALL, ROLE_ADMIN, Entity, HostFacts, Permission, Snapshot

# privilege ids (vSphere API names)
P_MODIFY_PERMS = "Authorization.ModifyPermissions"
P_GUEST_EXEC = "VirtualMachine.GuestOperations.Execute"
P_CONSOLE = "VirtualMachine.Interact.ConsoleInteract"
P_GET_VM_FILES = "VirtualMachine.Provisioning.GetVmFiles"
P_VM_DELETE = "VirtualMachine.Inventory.Delete"
P_REMOVE_SNAPSHOT = "VirtualMachine.State.RemoveSnapshot"
P_DS_FILES = "Datastore.FileManagement"
P_DS_DELETE = "Datastore.DeleteFile"
P_DS_BROWSE = "Datastore.Browse"
P_HOST_SETTINGS = "Host.Config.Settings"  # lockdown mode
P_HOST_NETSERVICE = "Host.Config.NetService"  # start/stop SSH, ESXi Shell
P_HOST_ADVANCED = "Host.Config.AdvancedConfig"  # VMkernel.Boot.execInstalledOnly


@dataclass(frozen=True)
class Capability:
    kind: str  # FullControl | GuestExec | ConsoleAccess | DiskTheft | CanDestroy | CanDisarmHost
    principal: str
    target: str  # entity moid
    deciding: tuple[Permission, ...]
    detail: str = ""


def why(snap: Snapshot, g: Grant, privs: tuple[str, ...]) -> tuple[Permission, ...]:
    """The deciding permissions that actually contribute one of ``privs``."""
    out = []
    for p in g.deciding:
        role = snap.roles[p.role]
        if p.role == ROLE_ADMIN or ALL in role.privileges or set(privs) & set(role.privileges):
            out.append(p)
    return tuple(out)


def _vm_caps(snap: Snapshot, principal: str, vm: Entity, grants: dict[str, Grant]) -> list[Capability]:
    g = grants[vm.moid]
    out: list[Capability] = []

    def add(kind: str, deciding: tuple[Permission, ...], detail: str) -> None:
        out.append(Capability(kind, principal, vm.moid, deciding, detail))

    if g.is_admin:
        add("FullControl", why(snap, g, ()), "Administrator-equivalent on the VM")
    if g.has(P_GUEST_EXEC):
        add("GuestExec", why(snap, g, (P_GUEST_EXEC,)), "run programs inside the guest via VMware Tools")
    if g.has(P_CONSOLE):
        add("ConsoleAccess", why(snap, g, (P_CONSOLE,)), "interactive console (keyboard/video), e.g. boot to recovery")
    ds_files = [d for d in vm.datastores if grants[d].has_all((P_DS_BROWSE, P_DS_FILES))]
    if g.has(P_GET_VM_FILES):
        add("DiskTheft", why(snap, g, (P_GET_VM_FILES,)), "download the VM's disks")
    elif ds_files:
        dec = tuple(p for d in ds_files for p in why(snap, grants[d], (P_DS_BROWSE, P_DS_FILES)))
        add("DiskTheft", dec, f"download VMDKs from datastore {snap.entities[ds_files[0]].name}")
    destroy_ds = [d for d in vm.datastores if grants[d].has(P_DS_FILES) or grants[d].has(P_DS_DELETE)]
    if destroy_ds:
        dec = tuple(p for d in destroy_ds for p in why(snap, grants[d], (P_DS_FILES, P_DS_DELETE)))
        add("CanDestroy", dec, f"delete/overwrite files on datastore {snap.entities[destroy_ds[0]].name}")
    elif g.has(P_VM_DELETE):
        add("CanDestroy", why(snap, g, (P_VM_DELETE,)), "delete the VM from disk")
    return out


def protections_to_strip(h: HostFacts | None) -> list[tuple[str, str]]:
    """(privilege, why) needed to remove each protection that is *on* (or unknown).

    A protection that is already off needs no privilege at all, which is
    exactly why it shows up as a hardening finding as well.
    """
    need = []
    if h is None or h.lockdown_mode != "lockdownDisabled":
        need.append((P_HOST_SETTINGS, "exit lockdown mode"))
    if h is None or not h.ssh_running:
        need.append((P_HOST_NETSERVICE, "start SSH / ESXi Shell"))
    if h is None or h.exec_installed_only is not False:
        need.append((P_HOST_ADVANCED, "turn off VMkernel.Boot.execInstalledOnly"))
    return need


def _host_caps(snap: Snapshot, principal: str, host: Entity, grants: dict[str, Grant]) -> list[Capability]:
    g = grants[host.moid]
    if g.is_admin:
        return [
            Capability("FullControl", principal, host.moid, why(snap, g, ()), "Administrator-equivalent on the host")
        ]
    need = protections_to_strip(snap.hosts.get(host.moid))
    if need and g.has_all(p for p, _ in need):
        steps = ", ".join(w for _, w in need)
        return [
            Capability("CanDisarmHost", principal, host.moid, why(snap, g, tuple(p for p, _ in need)), f"can {steps}")
        ]
    return []


def capabilities(snap: Snapshot, principal: str, grants: dict[str, Grant]) -> list[Capability]:
    out: list[Capability] = []
    root = grants[snap.root]
    if root.is_admin:
        out.append(
            Capability("FullControl", principal, snap.root, why(snap, root, ()), "Administrator on the vCenter root")
        )
    for e in snap.entities.values():
        if e.type == "VirtualMachine":
            out.extend(_vm_caps(snap, principal, e, grants))
        elif e.type == "HostSystem":
            out.extend(_host_caps(snap, principal, e, grants))
    return out
