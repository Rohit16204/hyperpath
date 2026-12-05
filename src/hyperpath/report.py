"""Markdown report, JSON summary and BloodHound OpenGraph export."""

from __future__ import annotations

import json

from .analysis import Plan, Result
from .hardening import FAIL, UNKNOWN, Finding

KIND_MAP = {
    "User": "VSphereUser",
    "Group": "VSphereGroup",
    "Root": "VSphereRoot",
    "Tier0VM": "VSphereVM",
    "CrownVM": "VSphereVM",
    "Host": "VSphereHost",
    "Domain": "IdentityDomain",
}


def _chain(res: Result, p) -> str:
    parts = [f"**{res.node_label(p.hops[0][0])}**"]
    for _, b, kinds in p.hops:
        parts.append(f"`{'/'.join(kinds)}`")
        parts.append(f"**{res.node_label(b)}**")
    return " → ".join(parts)


def markdown(res: Result, findings: list[Finding], plan: Plan | None) -> str:
    s = res.snap
    vms = s.of_type("VirtualMachine")
    hosts = s.of_type("HostSystem")
    root = f"e:{s.root}"
    to_root = [p for p in res.paths if p.target == root]
    lines = [
        "# hyperpath report",
        "",
        f"Source: `{s.source or 'snapshot'}` · {len(hosts)} hosts · {len(vms)} VMs · "
        f"{len(s.permissions)} permissions · {len(res.grants)} principals",
        "",
        "## Summary",
        "",
        f"- **Intended admins** (Administrator on the root, incl. group members): {', '.join(sorted(res.admins)) or 'none'}",
        f"- **Principals that can become vCenter admin anyway: {len({p.principal for p in to_root})}**",
        f"- Tier-0 VMs (domain controllers): {', '.join(s.entities[v].name for v in sorted(res.tier0)) or 'none matched'}",
        f"- Crown-jewel VMs: {', '.join(s.entities[v].name for v in sorted(res.crown)) or 'none matched'}",
    ]
    fails = [f for f in findings if f.status == FAIL]
    crit = sum(f.rule.severity == "critical" for f in fails)
    lines.append(f"- Host hardening: {len(fails)} failed checks ({crit} critical) across {len(hosts)} hosts")
    if plan:
        state = "verified: 0 paths remain" if plan.verified else f"{plan.paths_after} paths remain"
        lines.append(f"- **Fix plan: remove {len(plan.fixes)} permission assignment(s) ({state})**")

    lines += ["", "## Attack paths", ""]
    if not res.paths:
        lines.append("No non-admin principal can reach the vCenter root, a tier-0 VM or a crown-jewel VM.")
    seen = set()
    for p in res.paths:
        if (p.principal, p.target) in seen:
            continue
        seen.add((p.principal, p.target))
        lines.append(f"- {_chain(res, p)}")
        if len(seen) >= 25:
            lines.append(f"- … {len(res.paths) - 25} more")
            break

    lines += [
        "",
        "## Ransomware blast radius",
        "",
        "VMs whose disks a principal could delete or overwrite, directly and after following every attack path it has.",
        "",
        "| principal | direct | transitive | hosts whose ransomware defences it can switch off |",
        "|---|---:|---:|---:|",
    ]
    rows = sorted(res.blast.items(), key=lambda kv: (-kv[1]["transitive_vms"], kv[0]))
    for p, b in rows:
        if b["transitive_vms"] == 0 and b["hosts_disarmable"] == 0:
            continue
        tag = " *(admin)*" if p in res.admins else ""
        pct = 100 * b["transitive_vms"] / max(1, b["total_vms"])
        lines.append(f"| {p}{tag} | {b['direct_vms']} | {b['transitive_vms']} ({pct:.0f}%) | {b['hosts_disarmable']} |")

    lines += ["", "## Host hardening", "", "| host | check | severity | status |", "|---|---|---|---|"]
    for f in sorted(findings, key=lambda f: (f.status != FAIL, f.rule.severity != "critical", f.host_name, f.rule.id)):
        if f.status == "pass":
            continue
        icon = "❌" if f.status == FAIL else "❔"
        lines.append(f"| {f.host_name} | {f.rule.id} {f.rule.title} | {f.rule.severity} | {icon} {f.status} |")
    unknown = sum(f.status == UNKNOWN for f in findings)
    if unknown:
        lines.append(
            f"\n{unknown} checks could not be read (permissions or API support); they count as neither pass nor fail."
        )

    if plan and plan.fixes:
        lines += [
            "",
            "## Fix plan (minimum cut, re-verified)",
            "",
            f"Removing these {len(plan.fixes)} assignment(s) cuts all {plan.paths_before} paths; "
            f"re-analysis afterwards finds {plan.paths_after}.",
            "",
        ]
        for f in plan.fixes:
            perm = f.permission
            e = s.entities[perm.entity]
            role = s.roles[perm.role].name
            lines.append(
                f"- Remove **{perm.principal}** → role *{role}* on **{e.name}** ({e.type}); "
                f"breaks: {'; '.join(sorted(set(f.breaks)))}"
            )
        lines += [
            "",
            "Structural fixes worth more than any single permission: keep domain controllers and "
            "backup servers off clusters administered through the same AD domain, use vsphere.local or a "
            "separate identity source for vSphere admins, and keep ESXi hosts out of the domain.",
        ]
    return "\n".join(lines) + "\n"


def summary(res: Result, findings: list[Finding], plan: Plan | None) -> dict:
    root = f"e:{res.snap.root}"
    return {
        "admins": sorted(res.admins),
        "principals_to_root": sorted({p.principal for p in res.paths if p.target == root}),
        "paths": [
            {
                "principal": p.principal,
                "target": res.node_label(p.target),
                "hops": [[res.node_label(a), kinds, res.node_label(b)] for a, b, kinds in p.hops],
            }
            for p in res.paths
        ],
        "blast_radius": res.blast,
        "hardening_failures": [
            {"host": f.host_name, "rule": f.rule.id, "severity": f.rule.severity} for f in findings if f.status == FAIL
        ],
        "fix_plan": None
        if plan is None
        else {
            "verified": plan.verified,
            "paths_before": plan.paths_before,
            "paths_after": plan.paths_after,
            "remove": [
                {"entity": f.permission.entity, "principal": f.permission.principal, "role": f.permission.role}
                for f in plan.fixes
            ],
        },
    }


def opengraph(res: Result) -> dict:
    """BloodHound OpenGraph payload (nodes/edges with kinds, matched by id)."""
    G = res.graph
    nodes = []
    for n, d in G.nodes(data=True):
        props = {"name": res.node_label(n), "hyperpath_id": n}
        if n.startswith("e:"):
            e = res.snap.entities[n[2:]]
            props.update({"moid": e.moid, "type": e.type})
        nodes.append(
            {"id": n, "kinds": [KIND_MAP.get(d.get("kind", ""), "VSphereEntity"), "VSphere"], "properties": props}
        )
    edges = []
    for a, b, d in G.edges(data=True):
        for k in d["kinds"]:
            props = {"details": "; ".join(d["details"])} if d["details"] else {}
            if d["deciding"]:
                props["granted_by"] = [f"{p.principal}@{p.entity}#role{p.role}" for p in d["deciding"]][:20]
            edges.append(
                {
                    "kind": f"VS{k}",
                    "start": {"value": a, "match_by": "id"},
                    "end": {"value": b, "match_by": "id"},
                    "properties": props,
                }
            )
    return {"metadata": {"source_kind": "VSphere"}, "graph": {"nodes": nodes, "edges": edges}}


def dumps(obj: dict) -> str:
    return json.dumps(obj, indent=1)
