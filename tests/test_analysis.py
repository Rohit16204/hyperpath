import json
from dataclasses import replace

from hypothesis import given, settings
from hypothesis import strategies as st

from hyperpath.analysis import AnalysisConfig, build, domain_of, remediate
from hyperpath.cli import main
from hyperpath.hardening import FAIL, PASS, UNKNOWN, evaluate
from hyperpath.lab import lab
from hyperpath.model import ALL, ROLE_ADMIN, Entity, HostFacts, Permission, Role, Snapshot
from hyperpath.report import markdown, opengraph, summary


def test_domain_parsing():
    assert domain_of("CORP\\alice") == "CORP"
    assert domain_of("alice@corp.local") == "CORP"
    assert domain_of("VSPHERE.LOCAL\\Administrators") is None
    assert domain_of("administrator@vsphere.local") is None
    assert domain_of("root") is None


def test_lab_finds_the_three_planted_misconfigurations():
    s = lab()
    res = build(s)
    to_root = {p.principal for p in res.paths if p.target == f"e:{s.root}"}
    assert to_root == {"CORP\\Helpdesk", "CORP\\alice", "CORP\\carol", "CORP\\it-delegates", "CORP\\svc-veeam"}
    assert "CORP\\eve" in res.admins  # member of an admin group is not an attacker
    # the AD <-> vSphere loop is what makes a console permission a vCenter takeover
    helpdesk = next(p for p in res.paths if p.principal == "CORP\\Helpdesk" and p.target == f"e:{s.root}")
    kinds = [k for _, _, ks in helpdesk.hops for k in ks]
    assert kinds[0] == "ConsoleAccess" and "HostsDomainController" in kinds and kinds[-1] == "FullControl"
    assert res.blast["CORP\\svc-veeam"]["direct_vms"] == 12
    assert res.blast["CORP\\AppTeam"]["direct_vms"] == 6
    assert res.blast["CORP\\esx-ops"]["hosts_disarmable"] == 2  # esx02 is already fully disarmed


def test_lab_fix_plan_is_minimal_and_verified():
    s = lab()
    plan = remediate(s)
    assert plan.verified
    removed = {(f.permission.entity, f.permission.principal) for f in plan.fixes}
    assert removed == {
        ("group-v1", "CORP\\Helpdesk"),
        ("group-s1", "CORP\\svc-veeam"),
        ("datacenter-1", "CORP\\it-delegates"),
    }
    fixed = replace(s, permissions=[p for p in s.permissions if p.key not in removed])
    assert build(fixed).paths == []


def test_no_access_without_propagate_is_detected_as_useless():
    s = lab()
    res = build(s)
    dc01 = next(e.moid for e in s.of_type("VirtualMachine") if e.name == "DC01")
    assert any(c.kind == "ConsoleAccess" and c.target == dc01 for c in res.caps["CORP\\Helpdesk"])
    fixed = replace(s, permissions=[replace(p, propagate=True) if p.role == -5 else p for p in s.permissions])
    res2 = build(fixed)
    assert not any(c.target == dc01 for c in res2.caps["CORP\\Helpdesk"])


def test_hardening():
    s = lab()
    f = {(x.host_name, x.rule.id): x.status for x in evaluate(s)}
    assert f[("esx01.corp.local", "HP-ESX-01")] == PASS
    assert f[("esx02.corp.local", "HP-ESX-01")] == FAIL
    assert f[("esx02.corp.local", "HP-ESX-10")] == FAIL  # 7.0.3
    assert f[("esx03.corp.local", "HP-ESX-01")] == UNKNOWN
    assert all(v == PASS for (h, _), v in f.items() if h == "esx01.corp.local")


def test_snapshot_roundtrip(tmp_path):
    s = lab()
    p = tmp_path / "s.json"
    s.save(p)
    s2 = Snapshot.load(p)
    assert s2.to_json() == s.to_json()


def test_opengraph_shape():
    og = opengraph(build(lab()))
    nodes = og["graph"]["nodes"]
    ids = {n["id"] for n in nodes}
    assert og["metadata"]["source_kind"] == "VSphere"
    for n in nodes:
        assert set(n) == {"id", "kinds", "properties"} and n["kinds"]
        assert all(isinstance(v, (str, int, float, bool)) for v in n["properties"].values())
    for e in og["graph"]["edges"]:
        assert e["start"]["value"] in ids and e["end"]["value"] in ids
        assert e["start"]["match_by"] == "id" and e["kind"].startswith("VS")
    json.dumps(og)


def test_report_and_summary():
    s = lab()
    res = build(s)
    md = markdown(res, evaluate(s), remediate(s))
    for section in ("## Attack paths", "## Ransomware blast radius", "## Host hardening", "## Fix plan"):
        assert section in md
    sm = summary(res, evaluate(s), remediate(s))
    assert sm["fix_plan"]["verified"] is True


def test_cli_demo(tmp_path, capsys):
    rc = main(
        [
            "demo",
            "--report",
            str(tmp_path / "r.md"),
            "--json",
            str(tmp_path / "s.json"),
            "--opengraph",
            str(tmp_path / "og.json"),
            "--save-snapshot",
            str(tmp_path / "snap.json"),
            "--fail-on-paths",
        ]
    )
    assert rc == 3
    rc = main(["analyze", str(tmp_path / "snap.json"), "--no-fix", "--report", str(tmp_path / "r2.md")])
    assert rc == 0
    assert (tmp_path / "r2.md").read_text().startswith("# hyperpath report")


def test_disarm_requires_every_missing_privilege():
    s = lab()
    roles = dict(s.roles)
    roles[1004] = Role(1004, "Host Maintainer", ["Host.Config.NetService", "Host.Config.Settings"])
    res = build(replace(s, roles=roles))
    # esx01 also needs AdvancedConfig (execInstalledOnly is on), esx03's value is unknown -> assumed on
    assert res.blast["CORP\\esx-ops"]["hosts_disarmable"] == 0


# ---- property: the fix plan always verifies on random estates


@st.composite
def estate(draw):
    ents = {
        "root": Entity("root", "Folder", "root"),
        "dc": Entity("dc", "Datacenter", "dc", "root"),
        "ds": Entity("ds", "Datastore", "ds", "dc"),
        "h": Entity("h", "HostSystem", "esx", "dc"),
    }
    folders = ["dc"]
    for i in range(draw(st.integers(1, 4))):
        ents[f"f{i}"] = Entity(f"f{i}", "Folder", f"f{i}", draw(st.sampled_from(folders)))
        folders.append(f"f{i}")
    names = ["DC01", "backup1", "app1", "app2", "web"]
    for i, n in enumerate(names[: draw(st.integers(2, 5))]):
        ents[f"vm{i}"] = Entity(
            f"vm{i}", "VirtualMachine", n, draw(st.sampled_from(folders)), host="h", datastores=["ds"]
        )
    pool = [
        "VirtualMachine.Interact.ConsoleInteract",
        "VirtualMachine.GuestOperations.Execute",
        "Datastore.FileManagement",
        "Datastore.Browse",
        "Authorization.ModifyPermissions",
        "Host.Config.Settings",
        "Host.Config.NetService",
        "Host.Config.AdvancedConfig",
        "System.View",
    ]
    roles = {ROLE_ADMIN: Role(ROLE_ADMIN, "Admin", [ALL]), -5: Role(-5, "NoAccess", [])}
    for r in range(1, 5):
        roles[r] = Role(r, f"r{r}", draw(st.lists(st.sampled_from(pool), unique=True)))
    who = ["CORP\\a", "CORP\\b", "CORP\\g", "CORP\\admins", "x@vsphere.local"]
    perms = {("root", "CORP\\admins"): Permission("root", "CORP\\admins", True, ROLE_ADMIN)}
    for _ in range(draw(st.integers(0, 10))):
        e = draw(st.sampled_from(sorted(ents)))
        w = draw(st.sampled_from(who[:3] + who[4:]))
        perms[(e, w)] = Permission(e, w, w == "CORP\\g", draw(st.sampled_from(sorted(roles))), draw(st.booleans()))
    s = Snapshot(
        "root",
        ents,
        roles,
        list(perms.values()),
        {"h": HostFacts("h")},
        {"CORP\\a": ["CORP\\g"], "CORP\\b": ["CORP\\admins"]},
    )
    s.validate()
    return s


@settings(max_examples=150, deadline=None)
@given(estate())
def test_fix_plan_always_verifies(s):
    res = build(s, AnalysisConfig())
    plan = remediate(s, AnalysisConfig())
    assert plan.verified, plan
    removed = {f.permission.key for f in plan.fixes}
    fixed = replace(s, permissions=[p for p in s.permissions if p.key not in removed])
    assert build(fixed, AnalysisConfig(admins=sorted(res.admins))).paths == []
    # the plan only ever removes assignments that exist
    assert removed <= {p.key for p in s.permissions}
