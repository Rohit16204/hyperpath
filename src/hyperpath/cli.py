"""hyperpath command line.

hyperpath collect --server vc.corp.local --user ro@vsphere.local -o snap.json
hyperpath analyze snap.json --groups groups.json --report report.md --opengraph og.json
hyperpath demo
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path

from .analysis import AnalysisConfig, build, remediate
from .hardening import evaluate
from .model import Snapshot
from .report import dumps, markdown, opengraph, summary


def _analyze(snap: Snapshot, a: argparse.Namespace) -> int:
    cfg = AnalysisConfig()
    if a.tier0:
        cfg.tier0 = a.tier0
    if a.crown:
        cfg.crown = a.crown
    if a.admin:
        cfg.admins = a.admin
    res = build(snap, cfg)
    plan = None if a.no_fix else remediate(snap, cfg)
    findings = evaluate(snap)
    md = markdown(res, findings, plan)
    if a.report:
        Path(a.report).write_text(md)
    else:
        sys.stdout.write(md)
    if a.json:
        Path(a.json).write_text(dumps(summary(res, findings, plan)))
    if a.opengraph:
        Path(a.opengraph).write_text(dumps(opengraph(res)))
    to_root = {p.principal for p in res.paths if p.target == f"e:{snap.root}"}
    print(
        f"[hyperpath] {len(to_root)} non-admin principal(s) can reach vCenter admin; {len(res.paths)} attack path(s)",
        file=sys.stderr,
    )
    return 3 if (a.fail_on_paths and res.paths) else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="hyperpath", description="Attack paths and ransomware blast radius for VMware vSphere"
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("collect", help="read-only snapshot of a vCenter or ESXi host")
    c.add_argument("--server", required=True)
    c.add_argument("--user", required=True)
    c.add_argument("--port", type=int, default=443)
    c.add_argument("--insecure", action="store_true", help="skip TLS verification (labs only)")
    c.add_argument("-o", "--out", default="snapshot.json")

    def analysis_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--groups", help='JSON {"CORP\\\\alice": ["CORP\\\\Helpdesk"], ...} from SSO/AD')
        p.add_argument("--tier0", action="append", help="glob for domain-controller VM names (repeatable)")
        p.add_argument("--crown", action="append", help="glob for crown-jewel VM names (repeatable)")
        p.add_argument("--admin", action="append", help="intended admin principal (repeatable)")
        p.add_argument("--report", help="write Markdown report here (default: stdout)")
        p.add_argument("--json", help="write machine-readable summary here")
        p.add_argument("--opengraph", help="write BloodHound OpenGraph JSON here")
        p.add_argument("--no-fix", action="store_true", help="skip the remediation plan")
        p.add_argument("--fail-on-paths", action="store_true", help="exit 3 if any attack path exists (CI gate)")

    an = sub.add_parser("analyze", help="analyse a snapshot")
    an.add_argument("snapshot")
    analysis_args(an)

    d = sub.add_parser("demo", help="analyse the built-in lab estate")
    d.add_argument("--save-snapshot", help="also write the lab snapshot JSON here")
    analysis_args(d)

    a = ap.parse_args(argv)
    if a.cmd == "collect":
        from .collect import collect

        pw = os.environ.get("HYPERPATH_PASSWORD") or getpass.getpass(f"password for {a.user}: ")
        snap = collect(a.server, a.user, pw, a.port, a.insecure)
        snap.save(a.out)
        print(
            f"[hyperpath] {len(snap.entities)} entities, {len(snap.permissions)} permissions, "
            f"{len(snap.hosts)} hosts -> {a.out}",
            file=sys.stderr,
        )
        return 0
    if a.cmd == "demo":
        from .lab import lab

        snap = lab()
        if a.save_snapshot:
            snap.save(a.save_snapshot)
    else:
        snap = Snapshot.load(a.snapshot)
    if a.groups:
        snap.memberships.update(json.loads(Path(a.groups).read_text()))
    return _analyze(snap, a)


if __name__ == "__main__":
    raise SystemExit(main())
