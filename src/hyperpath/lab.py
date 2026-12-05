"""A small but realistic vSphere estate with the misconfigurations seen in
real hypervisor-ransomware incidents. Used by ``hyperpath demo`` and the tests."""

from __future__ import annotations

from .model import ROLE_ADMIN, ROLE_NOACCESS, ROLE_READONLY, Entity, HostFacts, Permission, Role, Snapshot


def lab() -> Snapshot:
    E: dict[str, Entity] = {}

    def ent(moid, typ, name, parent=None, **kw):
        E[moid] = Entity(moid, typ, name, parent, **kw)

    ent("group-d1", "Folder", "Datacenters")
    ent("datacenter-1", "Datacenter", "HQ", "group-d1")
    ent("group-v1", "Folder", "vm", "datacenter-1")
    ent("group-h1", "Folder", "host", "datacenter-1")
    ent("group-s1", "Folder", "datastore", "datacenter-1")
    ent("domain-c1", "ClusterComputeResource", "Prod", "group-h1")
    ent("resgroup-1", "ResourcePool", "Resources", "domain-c1")
    for i in (1, 2, 3):
        ent(f"host-{i}", "HostSystem", f"esx0{i}.corp.local", "domain-c1")
    ent("datastore-1", "Datastore", "vsanDatastore", "group-s1")
    ent("datastore-2", "Datastore", "backup-repo", "group-s1")
    ent("group-v2", "Folder", "Infra", "group-v1")
    ent("group-v3", "Folder", "Apps", "group-v1")
    ent("group-v4", "Folder", "Helpdesk-VDI", "group-v1")

    def vm(n, name, folder, host, ds=("datastore-1",)):
        ent(
            f"vm-{n}",
            "VirtualMachine",
            name,
            folder,
            alt_parents=["resgroup-1"],
            host=f"host-{host}",
            datastores=list(ds),
        )

    vm(1, "DC01", "group-v2", 1)
    vm(2, "DC02", "group-v2", 2)
    vm(3, "veeam-backup01", "group-v2", 3, ("datastore-1", "datastore-2"))
    for i in range(4):
        vm(10 + i, f"web0{i + 1}", "group-v3", 1 + i % 3)
    vm(20, "db01", "group-v3", 2)
    vm(21, "db02", "group-v3", 3)
    for i in range(3):
        vm(30 + i, f"vdi0{i + 1}", "group-v4", 1 + i % 3)

    R = {
        ROLE_ADMIN: Role(ROLE_ADMIN, "Admin", ["*"]),
        ROLE_READONLY: Role(ROLE_READONLY, "ReadOnly", ["System.Anonymous", "System.View", "System.Read"]),
        ROLE_NOACCESS: Role(ROLE_NOACCESS, "NoAccess", []),
        1001: Role(
            1001,
            "VM Console User",
            [
                "System.View",
                "VirtualMachine.Interact.ConsoleInteract",
                "VirtualMachine.Interact.PowerOn",
                "VirtualMachine.Interact.PowerOff",
            ],
        ),
        1002: Role(
            1002,
            "Backup Operator",
            [
                "System.View",
                "Datastore.Browse",
                "Datastore.FileManagement",
                "VirtualMachine.State.CreateSnapshot",
                "VirtualMachine.State.RemoveSnapshot",
                "VirtualMachine.Provisioning.GetVmFiles",
            ],
        ),
        1003: Role(
            1003,
            "App Deployer",
            [
                "System.View",
                "VirtualMachine.Inventory.Create",
                "VirtualMachine.Inventory.Delete",
                "VirtualMachine.Config.Settings",
                "VirtualMachine.GuestOperations.Execute",
            ],
        ),
        1004: Role(
            1004,
            "Host Maintainer",
            [
                "System.View",
                "Host.Config.NetService",
                "Host.Config.Settings",
                "Host.Config.AdvancedConfig",
                "Host.Config.Maintenance",
            ],
        ),
        1005: Role(
            1005,
            "Delegated Folder Admin",
            ["System.View", "Authorization.ModifyPermissions", "VirtualMachine.Inventory.Create"],
        ),
    }
    P = [
        Permission("group-d1", "VSPHERE.LOCAL\\Administrators", True, ROLE_ADMIN),
        Permission("group-d1", "CORP\\vSphere-Admins", True, ROLE_ADMIN),
        Permission("group-d1", "CORP\\Domain Users", True, ROLE_READONLY),
        # helpdesk console rights were meant for VDI but were set on the top VM folder...
        Permission("group-v1", "CORP\\Helpdesk", True, 1001),
        # ...and the "deny" added on Infra later was saved without propagate, so it protects nothing below it
        Permission("group-v2", "CORP\\Helpdesk", True, ROLE_NOACCESS, propagate=False),
        Permission("group-v3", "CORP\\AppTeam", True, 1003),
        Permission("group-s1", "CORP\\svc-veeam", False, 1002),
        Permission("domain-c1", "CORP\\esx-ops", True, 1004),
        Permission("datacenter-1", "CORP\\it-delegates", True, 1005),
    ]
    H = {
        "host-1": HostFacts(
            "host-1", "8.0.3", "lockdownNormal", False, "off", False, True, 600, "tcp://siem.corp.local:514", False, 5
        ),
        "host-2": HostFacts("host-2", "7.0.3", "lockdownDisabled", True, "on", False, False, 0, "", True, 0),
        "host-3": HostFacts("host-3", "8.0.2", "lockdownDisabled", False, "off", False, None, 900, None, None, 5),
    }
    M = {
        "CORP\\alice": ["CORP\\Helpdesk", "CORP\\Domain Users"],
        "CORP\\bob": ["CORP\\AppTeam", "CORP\\Domain Users"],
        "CORP\\carol": ["CORP\\it-delegates", "CORP\\Domain Users"],
        "CORP\\dave": ["CORP\\esx-ops", "CORP\\Domain Users"],
        "CORP\\eve": ["CORP\\vSphere-Admins", "CORP\\Domain Users"],
    }
    s = Snapshot("group-d1", E, R, P, H, M, source="hyperpath lab")
    s.validate()
    return s
