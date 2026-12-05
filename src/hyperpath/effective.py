"""Effective privileges under vSphere's permission precedence rules.

The rules implemented here are the documented ones (vSphere Security guide,
"Hierarchical Inheritance of Permissions" and "Multiple Permission Settings"):

1. A permission on an object applies to that object; it applies to the
   object's descendants only if ``propagate`` is set.
2. **Child overrides parent.** The nearest object (walking up from the target)
   that carries any permission applicable to the user decides. Nothing above
   it is consulted, so a ``No Access`` grant low in the tree really denies.
3. **User overrides group.** At that deciding object, a permission naming the
   user directly wins over all group permissions there.
4. **Groups union.** Otherwise the user gets the union of the privileges of
   every applicable group permission at that object.
5. VMs inherit along more than one parent (their VM folder and their
   resource pool / vApp); we take the union of what each chain yields. This is
   a documented-behaviour approximation, flagged in the README.

Every resolved grant carries the permissions that *decided* it, so later
stages can say exactly which assignment to remove.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from .model import ALL, ROLE_ADMIN, Permission, Snapshot


@dataclass(frozen=True)
class Grant:
    privileges: frozenset[str]
    deciding: tuple[Permission, ...] = field(default=(), compare=False)

    def has(self, priv: str) -> bool:
        return ALL in self.privileges or priv in self.privileges

    def has_all(self, privs: Iterable[str]) -> bool:
        return all(self.has(p) for p in privs)

    @property
    def is_admin(self) -> bool:
        return ALL in self.privileges


EMPTY = Grant(frozenset())


class Resolver:
    """Resolve effective privileges of one principal on every entity."""

    def __init__(self, snap: Snapshot, principal: str, extra: Iterable[Permission] = ()) -> None:
        self.snap = snap
        self.principal = principal
        self.groups = snap.groups_of(principal)
        by_entity: dict[str, list[Permission]] = {}
        for p in [*snap.permissions, *extra]:
            if p.principal == principal or (p.group and p.principal in self.groups):
                by_entity.setdefault(p.entity, []).append(p)
        self.by_entity = by_entity
        self._memo: dict[tuple[str, bool], Grant | None] = {}

    def _privs(self, perms: Iterable[Permission]) -> frozenset[str]:
        out: set[str] = set()
        for p in perms:
            if p.role == ROLE_ADMIN:
                return frozenset({ALL})
            role = self.snap.roles[p.role]
            out.update(role.privileges)
        return frozenset(out)

    def _decide(self, perms: list[Permission]) -> Grant:
        user = [p for p in perms if p.principal == self.principal]
        chosen = user if user else perms
        return Grant(self._privs(chosen), tuple(chosen))

    def _resolve(self, moid: str, inherited: bool) -> Grant | None:
        key = (moid, inherited)
        if key in self._memo:
            return self._memo[key]
        perms = [p for p in self.by_entity.get(moid, []) if p.propagate or not inherited]
        if perms:
            g: Grant | None = self._decide(perms)
        else:
            e = self.snap.entities[moid]
            found = [
                r
                for par in [e.parent, *e.alt_parents]
                if par is not None
                if (r := self._resolve(par, True)) is not None
            ]
            if not found:
                g = None
            else:
                privs = frozenset().union(*(r.privileges for r in found))
                if ALL in privs:
                    privs = frozenset({ALL})
                g = Grant(privs, tuple(p for r in found for p in r.deciding))
        self._memo[key] = g
        return g

    def grant(self, moid: str) -> Grant:
        return self._resolve(moid, False) or EMPTY

    def all(self) -> dict[str, Grant]:
        return {m: self.grant(m) for m in self.snap.entities}


def effective(snap: Snapshot, principal: str) -> dict[str, Grant]:
    return Resolver(snap, principal).all()


ESCALATION_PRIVS = ("Authorization.ModifyPermissions",)


def escalated(
    snap: Snapshot, principal: str, max_rounds: int = 16
) -> tuple[dict[str, Grant], dict[tuple[str, str], tuple[Permission, ...]]]:
    """Effective privileges after the principal abuses its own permission-management rights.

    * ``Authorization.ModifyPermissions`` on X: it can assign itself
      Administrator on X (propagating), so it ends up with every privilege
      wherever that new permission decides.
    * ``Authorization.ModifyRoles`` (checked on the root): it can add any
      privilege to any role it already holds.

    Iterated to a fixpoint. Returns the grants plus, for every synthetic
    self-granted permission, the real permissions that made it possible
    (so remediation can point at assignments that actually exist).
    """
    extra: list[Permission] = []
    origin: dict[tuple[str, str], tuple[Permission, ...]] = {}
    roles_upgraded = False
    grants: dict[str, Grant] = {}
    for _ in range(max_rounds):
        r = Resolver(snap, principal, extra)
        grants = r.all()
        added = False
        if not roles_upgraded and grants[snap.root].has("Authorization.ModifyRoles"):
            roles_upgraded = True
            why = real_deciding(grants[snap.root].deciding, origin)
            for p in [p for ps in r.by_entity.values() for p in ps]:
                if p.role != ROLE_ADMIN and (p.entity, principal) not in origin:
                    extra.append(Permission(p.entity, principal, False, ROLE_ADMIN, p.propagate))
                    origin[(p.entity, principal)] = why + (p,)
                    added = True
        for moid, g in grants.items():
            if g.has("Authorization.ModifyPermissions") and not g.is_admin and (moid, principal) not in origin:
                extra.append(Permission(moid, principal, False, ROLE_ADMIN, True))
                origin[(moid, principal)] = real_deciding(g.deciding, origin)
                added = True
        if not added:
            break
    return grants, origin


def real_deciding(
    perms: Iterable[Permission], origin: dict[tuple[str, str], tuple[Permission, ...]]
) -> tuple[Permission, ...]:
    """Replace synthetic (self-granted) permissions by the real ones behind them."""
    out: list[Permission] = []
    for p in perms:
        if p.role == ROLE_ADMIN and not p.group and p.key in origin:
            out.extend(origin[p.key])
        else:
            out.append(p)
    return tuple(dict.fromkeys(out))
