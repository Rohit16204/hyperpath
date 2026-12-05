"""End-to-end against VMware's vCenter simulator (vcsim, from govmomi).

CI starts `vcsim -l 127.0.0.1:8989` and sets VCSIM_HOST/VCSIM_PORT; locally the
test is skipped unless those are set. The test seeds a real misconfiguration
through the vSphere API (custom role + permissions), then runs the read-only
collector and the analysis on what comes back.
"""

import os
import ssl

import pytest

pytestmark = pytest.mark.skipif("VCSIM_HOST" not in os.environ, reason="vcsim not running")

HOST = os.environ.get("VCSIM_HOST", "127.0.0.1")
PORT = int(os.environ.get("VCSIM_PORT", "8989"))
USER, PASS = "user", "pass"


@pytest.fixture(scope="module")
def seeded():
    from pyVim.connect import Disconnect, SmartConnect
    from pyVim.task import WaitForTask
    from pyVmomi import vim

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    si = SmartConnect(host=HOST, user=USER, pwd=PASS, port=PORT, sslContext=ctx)
    content = si.RetrieveContent()
    am = content.authorizationManager
    dc = content.rootFolder.childEntity[0]
    vms = content.viewManager.CreateContainerView(content.rootFolder, [vim.VirtualMachine], True).view
    WaitForTask(vms[0].Rename_Task("DC01"))
    am.AddAuthorizationRole(name="hp-console", privIds=["System.View", "VirtualMachine.Interact.ConsoleInteract"])
    role = next(r.roleId for r in am.roleList if r.name == "hp-console")
    P = vim.AuthorizationManager.Permission
    am.SetEntityPermissions(
        content.rootFolder, [P(principal="CORP\\vSphere-Admins", group=True, roleId=-1, propagate=True)]
    )
    am.SetEntityPermissions(dc.vmFolder, [P(principal="CORP\\Helpdesk", group=True, roleId=role, propagate=True)])
    info = {"role": role, "vmfolder": dc.vmFolder._moId, "dc01": vms[0]._moId}
    Disconnect(si)
    return info


def test_collect_and_analyze(seeded, tmp_path):
    from hyperpath.analysis import AnalysisConfig, build, remediate
    from hyperpath.collect import collect
    from hyperpath.hardening import evaluate

    snap = collect(HOST, USER, PASS, PORT, insecure=True)
    assert snap.of_type("VirtualMachine") and snap.of_type("HostSystem")
    assert any(p.principal == "CORP\\Helpdesk" and p.entity == seeded["vmfolder"] for p in snap.permissions)
    assert "VirtualMachine.Interact.ConsoleInteract" in snap.roles[seeded["role"]].privileges
    dc01 = snap.entities[seeded["dc01"]]
    assert dc01.name == "DC01" and dc01.datastores and dc01.alt_parents  # folder + resource pool chains

    cfg = AnalysisConfig(tier0=["DC01"], crown=[])
    res = build(snap, cfg)
    to_root = {p.principal for p in res.paths if p.target == f"e:{snap.root}"}
    assert "CORP\\Helpdesk" in to_root

    plan = remediate(snap, cfg)
    assert plan.verified
    assert any(f.permission.key == (seeded["vmfolder"], "CORP\\Helpdesk") for f in plan.fixes)

    findings = evaluate(snap)
    assert len(findings) == 10 * len(snap.of_type("HostSystem"))
    snap.save(tmp_path / "snap.json")


def test_cli_collect(seeded, tmp_path, monkeypatch):
    from hyperpath.cli import main

    monkeypatch.setenv("HYPERPATH_PASSWORD", PASS)
    out = tmp_path / "s.json"
    assert main(["collect", "--server", HOST, "--port", str(PORT), "--user", USER, "--insecure", "-o", str(out)]) == 0
    assert main(["analyze", str(out), "--tier0", "DC01", "--report", str(tmp_path / "r.md"), "--fail-on-paths"]) == 3
