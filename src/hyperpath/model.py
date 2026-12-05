"""Snapshot of a vSphere environment: inventory, roles, permissions, host facts.

A snapshot is plain JSON so it can be collected once (read-only) and analysed
offline, diffed between runs, or hand-written for tests and what-if scenarios.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path

ALL = "*"  # pseudo-privilege: every privilege (the built-in Administrator role)

# Built-in vSphere role ids
ROLE_ADMIN = -1
ROLE_READONLY = -2
ROLE_VIEW = -3
ROLE_ANONYMOUS = -4
ROLE_NOACCESS = -5


@dataclass
class Entity:
    moid: str
    type: str  # Folder, Datacenter, ClusterComputeResource, HostSystem, VirtualMachine, Datastore, ...
    name: str
    parent: str | None = None
    # extra inheritance parents, e.g. a VM's resource pool / vApp (VMs inherit
    # from their folder and their resource pool)
    alt_parents: list[str] = field(default_factory=list)
    host: str | None = None  # VirtualMachine -> HostSystem
    datastores: list[str] = field(default_factory=list)  # VirtualMachine -> Datastore


@dataclass
class Role:
    id: int
    name: str
    privileges: list[str]


@dataclass(frozen=True)
class Permission:
    entity: str
    principal: str
    group: bool
    role: int
    propagate: bool = True

    @property
    def key(self) -> tuple[str, str]:
        return (self.entity, self.principal)


@dataclass
class HostFacts:
    """Security-relevant host settings. ``None`` means "could not be read"."""

    host: str
    version: str | None = None
    lockdown_mode: str | None = None  # lockdownDisabled | lockdownNormal | lockdownStrict
    ssh_running: bool | None = None
    ssh_policy: str | None = None  # on | off | automatic
    shell_running: bool | None = None
    exec_installed_only: bool | None = None
    shell_timeout: int | None = None
    syslog_host: str | None = None
    mob_enabled: bool | None = None
    account_lock_failures: int | None = None


@dataclass
class Snapshot:
    root: str
    entities: dict[str, Entity]
    roles: dict[int, Role]
    permissions: list[Permission]
    hosts: dict[str, HostFacts] = field(default_factory=dict)
    # principal -> groups it is a direct member of (from SSO / AD export)
    memberships: dict[str, list[str]] = field(default_factory=dict)
    source: str = ""

    # ------------------------------------------------------------------ io
    def to_json(self) -> str:
        return json.dumps(
            {
                "source": self.source,
                "root": self.root,
                "entities": [asdict(e) for e in self.entities.values()],
                "roles": [asdict(r) for r in self.roles.values()],
                "permissions": [asdict(p) for p in self.permissions],
                "hosts": [asdict(h) for h in self.hosts.values()],
                "memberships": self.memberships,
            },
            indent=1,
            sort_keys=True,
        )

    @classmethod
    def from_dict(cls, d: dict) -> Snapshot:
        ents = {e["moid"]: Entity(**e) for e in d["entities"]}
        roles = {int(r["id"]): Role(int(r["id"]), r["name"], list(r["privileges"])) for r in d["roles"]}
        perms = [Permission(**p) for p in d["permissions"]]
        hosts = {h["host"]: HostFacts(**h) for h in d.get("hosts", [])}
        snap = cls(d["root"], ents, roles, perms, hosts, dict(d.get("memberships", {})), d.get("source", ""))
        snap.validate()
        return snap

    @classmethod
    def load(cls, path: str | Path) -> Snapshot:
        return cls.from_dict(json.loads(Path(path).read_text()))

    def save(self, path: str | Path) -> None:
        Path(path).write_text(self.to_json())

    # ------------------------------------------------------------------ helpers
    def validate(self) -> None:
        if self.root not in self.entities:
            raise ValueError(f"root {self.root!r} not in entities")
        for e in self.entities.values():
            for p in [e.parent, *e.alt_parents]:
                if p is not None and p not in self.entities:
                    raise ValueError(f"{e.moid}: unknown parent {p!r}")
        # parent chains must terminate (no cycles)
        for e in self.entities.values():
            seen, cur = set(), e.moid
            while cur is not None:
                if cur in seen:
                    raise ValueError(f"inheritance cycle at {cur}")
                seen.add(cur)
                cur = self.entities[cur].parent
        for p in self.permissions:
            if p.entity not in self.entities:
                raise ValueError(f"permission on unknown entity {p.entity!r}")
            if p.role not in self.roles:
                raise ValueError(f"permission uses unknown role {p.role}")

    def of_type(self, t: str) -> list[Entity]:
        return [e for e in self.entities.values() if e.type == t]

    def principals(self) -> set[str]:
        out = {p.principal for p in self.permissions}
        for m, gs in self.memberships.items():
            out.add(m)
            out.update(gs)
        return out

    def is_group(self, principal: str) -> bool:
        if any(p.principal == principal and p.group for p in self.permissions):
            return True
        return any(principal in gs for gs in self.memberships.values())

    def groups_of(self, principal: str) -> set[str]:
        """Transitive group membership (nested groups)."""
        out: set[str] = set()
        stack = list(self.memberships.get(principal, []))
        while stack:
            g = stack.pop()
            if g not in out:
                out.add(g)
                stack.extend(self.memberships.get(g, []))
        return out

    def ancestors(self, moid: str) -> list[str]:
        """moid, its parent, ... up to the root (primary chain)."""
        out, cur = [], moid
        while cur is not None:
            out.append(cur)
            cur = self.entities[cur].parent
        return out

    def descendants(self, moid: str) -> set[str]:
        children: dict[str, list[str]] = {}
        for e in self.entities.values():
            for p in [e.parent, *e.alt_parents]:
                if p is not None:
                    children.setdefault(p, []).append(e.moid)
        out, stack = set(), [moid]
        while stack:
            x = stack.pop()
            for c in children.get(x, []):
                if c not in out:
                    out.add(c)
                    stack.append(c)
        return out
