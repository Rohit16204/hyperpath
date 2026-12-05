"""Permission semantics, including the worked examples from VMware's vSphere Security guide."""

from hypothesis import given, settings
from hypothesis import strategies as st

from hyperpath.effective import Resolver, effective, escalated
from hyperpath.model import ALL, ROLE_ADMIN, ROLE_NOACCESS, Entity, Permission, Role, Snapshot

POWER_ON = "VirtualMachine.Interact.PowerOn"
SNAPSHOT = "VirtualMachine.State.CreateSnapshot"


def snap(perms, memberships=None, extra_roles=()):
    ents = {
        "root": Entity("root", "Folder", "root"),
        "dc": Entity("dc", "Datacenter", "dc", "root"),
        "f": Entity("f", "Folder", "VM Folder", "dc"),
        "rp": Entity("rp", "ResourcePool", "rp", "dc"),
        "a": Entity("a", "VirtualMachine", "VM A", "f", alt_parents=["rp"]),
        "b": Entity("b", "VirtualMachine", "VM B", "f", alt_parents=["rp"]),
    }
    roles = {
        ROLE_ADMIN: Role(ROLE_ADMIN, "Admin", [ALL]),
        ROLE_NOACCESS: Role(ROLE_NOACCESS, "NoAccess", []),
        1: Role(1, "PowerOn", [POWER_ON]),
        2: Role(2, "Snap", [SNAPSHOT]),
        3: Role(3, "Delegate", ["Authorization.ModifyPermissions"]),
        4: Role(4, "RoleEditor", ["Authorization.ModifyRoles", "System.View"]),
    }
    for r in extra_roles:
        roles[r.id] = r
    return Snapshot("root", ents, roles, perms, {}, memberships or {})


def privs(s, who, moid):
    return effective(s, who)[moid].privileges


def test_vmware_example_1_groups_union():
    # Group A: PowerOn on folder (propagate); Group B: Snapshot on folder (propagate).
    s = snap(
        [Permission("f", "A", True, 1), Permission("f", "B", True, 2)],
        {"user1": ["A", "B"]},
    )
    assert privs(s, "user1", "a") == {POWER_ON, SNAPSHOT}
    assert privs(s, "user1", "b") == {POWER_ON, SNAPSHOT}


def test_vmware_example_2_child_overrides_parent():
    # PowerOn group on folder (propagate); Snapshot group directly on VM B.
    s = snap(
        [Permission("f", "PowerOnVMGroup", True, 1), Permission("b", "SnapShotGroup", True, 2)],
        {"user1": ["PowerOnVMGroup", "SnapShotGroup"]},
    )
    assert privs(s, "user1", "a") == {POWER_ON}
    assert privs(s, "user1", "b") == {SNAPSHOT}


def test_user_permission_beats_group_permission_on_same_object():
    s = snap([Permission("f", "G", True, ROLE_ADMIN), Permission("f", "u", False, 1)], {"u": ["G"]})
    assert privs(s, "u", "f") == {POWER_ON}
    assert privs(s, "u", "a") == {POWER_ON}


def test_no_access_denies_and_propagate_false_does_not():
    base = [Permission("root", "u", False, ROLE_ADMIN)]
    s = snap(base + [Permission("f", "u", False, ROLE_NOACCESS, propagate=True)])
    assert privs(s, "u", "f") == frozenset()
    # VMs also inherit through the resource pool, which still carries Admin from the root
    assert privs(s, "u", "a") == {ALL}
    s2 = snap(base + [Permission("f", "u", False, ROLE_NOACCESS, propagate=False)])
    assert privs(s2, "u", "f") == frozenset()
    assert privs(s2, "u", "dc") == {ALL}


def test_deciding_permissions_are_reported():
    p = Permission("f", "G", True, 1)
    s = snap([p], {"u": ["G"]})
    assert effective(s, "u")["a"].deciding == (p,)


def test_nested_groups():
    s = snap([Permission("f", "Outer", True, 1)], {"u": ["Inner"], "Inner": ["Outer"]})
    assert privs(s, "u", "a") == {POWER_ON}


def test_escalation_modify_permissions():
    s = snap([Permission("f", "u", False, 3)])
    g, origin = escalated(s, "u")
    assert g["a"].is_admin and g["f"].is_admin
    assert not g["dc"].is_admin
    assert ("f", "u") in origin


def test_escalation_modify_roles():
    s = snap([Permission("root", "u", False, 4, propagate=False), Permission("f", "u", False, 1)])
    g, _ = escalated(s, "u")
    assert g["a"].is_admin  # PowerOn role on the folder upgraded to everything


# ---- property test: Resolver vs. a straightforward re-statement of the rules


@st.composite
def random_snapshot(draw):
    n = draw(st.integers(2, 12))
    ents = {"e0": Entity("e0", "Folder", "e0")}
    for i in range(1, n):
        parent = f"e{draw(st.integers(0, i - 1))}"
        ents[f"e{i}"] = Entity(f"e{i}", "Folder", f"e{i}", parent)
    privpool = ["p1", "p2", "p3", "p4"]
    roles = {ROLE_ADMIN: Role(ROLE_ADMIN, "Admin", [ALL]), ROLE_NOACCESS: Role(ROLE_NOACCESS, "NoAccess", [])}
    for r in range(1, 5):
        roles[r] = Role(r, f"r{r}", draw(st.lists(st.sampled_from(privpool), unique=True)))
    principals = ["u", "g1", "g2"]
    perms = {}
    for _ in range(draw(st.integers(0, 10))):
        e = f"e{draw(st.integers(0, n - 1))}"
        who = draw(st.sampled_from(principals))
        perms[(e, who)] = Permission(e, who, who != "u", draw(st.sampled_from(sorted(roles))), draw(st.booleans()))
    return Snapshot("e0", ents, roles, list(perms.values()), {}, {"u": ["g1", "g2"]})


def reference(s: Snapshot, user: str, moid: str) -> frozenset:
    groups = s.groups_of(user)
    first = True
    cur = moid
    while cur is not None:
        here = [p for p in s.permissions if p.entity == cur and (first or p.propagate)]
        mine = [p for p in here if p.principal == user]
        theirs = [p for p in here if p.group and p.principal in groups]
        chosen = mine or theirs
        if chosen:
            out = set()
            for p in chosen:
                out |= {ALL} if p.role == ROLE_ADMIN else set(s.roles[p.role].privileges)
            return frozenset({ALL}) if ALL in out else frozenset(out)
        cur = s.entities[cur].parent
        first = False
    return frozenset()


@settings(max_examples=300, deadline=None)
@given(random_snapshot())
def test_resolver_matches_reference(s):
    r = Resolver(s, "u")
    for m in s.entities:
        assert r.grant(m).privileges == reference(s, "u", m), m
