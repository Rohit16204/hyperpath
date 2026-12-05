"""Attack graph, paths, ransomware blast radius and a verified remediation plan."""

from __future__ import annotations

import fnmatch
import math
from dataclasses import dataclass, field, replace

import networkx as nx

from .capabilities import Capability, capabilities
from .effective import Grant, escalated, real_deciding
from .model import Permission, Snapshot

SSO_DOMAINS = {"VSPHERE.LOCAL"}
STRUCTURAL = {"MemberOf", "Contains", "HostsDomainController", "ControlsIdentity"}
ADMIN_EDGE_CAPACITY = 1000  # prefer not to cut intended admins' own rights


@dataclass
class AnalysisConfig:
    tier0: list[str] = field(default_factory=lambda: ["dc*", "*-dc*", "*domain*controller*"])
    crown: list[str] = field(default_factory=lambda: ["*backup*", "*veeam*", "*vcenter*", "*vcsa*"])
    admins: list[str] | None = None  # None: whoever holds a direct Administrator permission on the root


def domain_of(principal: str) -> str | None:
    """Identity domain of a principal: ``CORP\\alice`` and ``alice@corp.local`` both give ``CORP``.
    The vCenter SSO domain is not an external identity source and gives None."""
    if "\\" in principal:
        d = principal.split("\\", 1)[0]
    elif "@" in principal:
        d = principal.rsplit("@", 1)[1]
    else:
        return None
    d = d.upper()
    if d in SSO_DOMAINS:
        return None
    return d.split(".")[0]


def _match(name: str, pats: list[str]) -> bool:
    n = name.lower()
    return any(fnmatch.fnmatch(n, p.lower()) for p in pats)


@dataclass
class Path:
    principal: str
    target: str
    hops: list[tuple[str, str, list[str]]]  # (from, to, edge kinds)


@dataclass
class Result:
    snap: Snapshot
    cfg: AnalysisConfig
    graph: nx.DiGraph
    grants: dict[str, dict[str, Grant]]
    caps: dict[str, list[Capability]]
    admins: set[str]
    tier0: set[str]
    crown: set[str]
    paths: list[Path]
    blast: dict[str, dict]

    def node_label(self, n: str) -> str:
        kind, _, v = n.partition(":")
        if kind == "e":
            e = self.snap.entities[v]
            return "vCenter root" if v == self.snap.root else f"{e.name} ({e.type})"
        if kind == "d":
            return f"{v} domain"
        return v

    @property
    def attackers(self) -> list[str]:
        return sorted(p for p in self.grants if p not in self.admins)


def _admins(snap: Snapshot, cfg: AnalysisConfig) -> set[str]:
    """Intended admins and everyone who is in one of their groups."""
    from .model import ROLE_ADMIN

    base = (
        set(cfg.admins)
        if cfg.admins is not None
        else {p.principal for p in snap.permissions if p.entity == snap.root and p.role == ROLE_ADMIN}
    )
    return base | {m for m in snap.principals() if snap.groups_of(m) & base}


def build(snap: Snapshot, cfg: AnalysisConfig | None = None) -> Result:
    cfg = cfg or AnalysisConfig()
    vms = snap.of_type("VirtualMachine")
    tier0 = {v.moid for v in vms if _match(v.name, cfg.tier0)}
    crown = {v.moid for v in vms if _match(v.name, cfg.crown)} - tier0
    principals = sorted(snap.principals())
    admins = _admins(snap, cfg)

    grants: dict[str, dict[str, Grant]] = {}
    caps: dict[str, list[Capability]] = {}
    origins: dict[str, dict] = {}
    for p in principals:
        g, origin = escalated(snap, p)
        grants[p] = g
        origins[p] = origin
        caps[p] = [replace(c, deciding=real_deciding(c.deciding, origin)) for c in capabilities(snap, p, g)]

    G = nx.DiGraph()
    root = f"e:{snap.root}"
    G.add_node(root, kind="Root")
    domains = {d for p in principals if (d := domain_of(p))}
    for p in principals:
        G.add_node(f"p:{p}", kind="Group" if snap.is_group(p) else "User")
    for m, gs in snap.memberships.items():
        for g in gs:
            _edge(G, f"p:{m}", f"p:{g}", "MemberOf", ())
    for d in domains:
        G.add_node(f"d:{d}", kind="Domain")
        for p in principals:
            if domain_of(p) == d:
                _edge(G, f"d:{d}", f"p:{p}", "ControlsIdentity", ())
    for v in tier0 | crown:
        G.add_node(f"e:{v}", kind="Tier0VM" if v in tier0 else "CrownVM")
        _edge(G, root, f"e:{v}", "Contains", ())
        if v in tier0:
            for d in domains:
                _edge(G, f"e:{v}", f"d:{d}", "HostsDomainController", ())
    for h in snap.of_type("HostSystem"):
        G.add_node(f"e:{h.moid}", kind="Host")
        _edge(G, root, f"e:{h.moid}", "Contains", ())
    for p, cs in caps.items():
        for c in cs:
            t = f"e:{c.target}"
            if (
                c.target == snap.root
                or c.target in tier0
                or c.target in crown
                or snap.entities[c.target].type == "HostSystem"
            ):
                if c.kind == "CanDestroy" and c.target not in crown:
                    continue
                _edge(G, f"p:{p}", t, c.kind, c.deciding, c.detail)

    # shortest attack paths from every non-admin principal to the crown jewels
    paths: list[Path] = []
    targets = [root] + [f"e:{v}" for v in sorted(tier0 | crown)]
    for p in principals:
        if p in admins:
            continue
        for t in targets:
            try:
                nodes = nx.shortest_path(G, f"p:{p}", t)
            except nx.NetworkXNoPath:
                continue
            hops = [(a, b, sorted(G.edges[a, b]["kinds"])) for a, b in zip(nodes, nodes[1:])]
            if all(k in STRUCTURAL for _, _, ks in hops for k in ks):
                continue  # reachable only through structure (e.g. root contains the VM)
            paths.append(Path(p, t, hops))
    paths.sort(key=lambda x: (0 if x.target == root else 1, len(x.hops), x.principal))

    # ransomware blast radius
    vm_ids = {v.moid for v in vms}
    direct = {
        p: {c.target for c in cs if c.target in vm_ids and c.kind in ("CanDestroy", "FullControl")}
        for p, cs in caps.items()
    }
    disarm = {
        p: {
            c.target
            for c in cs
            if c.kind in ("CanDisarmHost", "FullControl") and snap.entities[c.target].type == "HostSystem"
        }
        for p, cs in caps.items()
    }
    blast: dict[str, dict] = {}
    for p in principals:
        reach = nx.descendants(G, f"p:{p}") | {f"p:{p}"}
        if root in reach:  # the root only has capability in-edges
            trans = set(vm_ids)
        else:
            trans = set().union(*(direct[n[2:]] for n in reach if n.startswith("p:")))
        blast[p] = {
            "direct_vms": len(direct[p]),
            "transitive_vms": len(trans),
            "total_vms": len(vm_ids),
            "hosts_disarmable": len(disarm[p]),
        }
    return Result(snap, cfg, G, grants, caps, admins, tier0, crown, paths, blast)


def _edge(G: nx.DiGraph, a: str, b: str, kind: str, deciding: tuple[Permission, ...], detail: str = "") -> None:
    if G.has_edge(a, b):
        d = G.edges[a, b]
        if kind not in d["kinds"]:
            d["kinds"].append(kind)
        d["deciding"] = tuple(dict.fromkeys(d["deciding"] + deciding))
        if detail and detail not in d["details"]:
            d["details"].append(detail)
    else:
        G.add_edge(a, b, kinds=[kind], deciding=tuple(deciding), details=[detail] if detail else [])


# ---------------------------------------------------------------- remediation
@dataclass
class Fix:
    permission: Permission
    breaks: list[str]  # "principal -[kinds]-> target" edges this removal cuts


@dataclass
class Plan:
    fixes: list[Fix]
    rounds: int
    paths_before: int
    paths_after: int

    @property
    def verified(self) -> bool:
        return self.paths_after == 0


def _cut(res: Result) -> list[tuple[str, str]]:
    G = res.graph
    H = nx.DiGraph()
    for a, b, d in G.edges(data=True):
        if all(k in STRUCTURAL for k in d["kinds"]):
            H.add_edge(a, b)  # no capacity attribute = infinite
        else:
            src = a[2:] if a.startswith("p:") else ""
            H.add_edge(a, b, capacity=ADMIN_EDGE_CAPACITY if src in res.admins else 1)
    tgt = {f"e:{res.snap.root}"} | {f"e:{v}" for v in res.tier0 | res.crown}
    for p in res.attackers:
        H.add_edge("__S", f"p:{p}")
    for t in tgt:
        if t in H:
            H.add_edge(t, "__T")
    if "__S" not in H or "__T" not in H or not nx.has_path(H, "__S", "__T"):
        return []
    value, (side_s, _) = nx.minimum_cut(H, "__S", "__T")
    if math.isinf(value):
        return []
    return [(a, b) for a in side_s for b in H.successors(a) if b not in side_s]


def remediate(snap: Snapshot, cfg: AnalysisConfig | None = None, max_rounds: int | None = None) -> Plan:
    """Smallest set of permission removals that cuts every attack path (min-cut),
    re-verified by recomputing everything after each round, because deleting a
    child permission can re-expose an inherited one."""
    cfg = cfg or AnalysisConfig()
    max_rounds = max_rounds if max_rounds is not None else len(snap.permissions) + 1
    res = build(snap, cfg)
    if cfg.admins is None:
        cfg = replace(cfg, admins=sorted(res.admins))  # keep the same admin set across rounds
    before = len(res.paths)
    fixes: list[Fix] = []
    cur = snap
    rounds = 0
    while res.paths and rounds < max_rounds:
        rounds += 1
        cut = _cut(res)
        if not cut:
            break
        remove: dict[tuple[str, str], Fix] = {}
        for a, b in cut:
            d = res.graph.edges[a, b]
            label = f"{res.node_label(a)} -[{','.join(sorted(d['kinds']))}]-> {res.node_label(b)}"
            for perm in d["deciding"]:
                f = remove.setdefault(perm.key, Fix(perm, []))
                f.breaks.append(label)
        if not remove:
            break
        fixes.extend(remove.values())
        keys = set(remove)
        cur = replace(cur, permissions=[p for p in cur.permissions if p.key not in keys])
        res = build(cur, cfg)
    return Plan(fixes, rounds, before, len(res.paths))
