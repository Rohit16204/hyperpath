# hyperpath

**Attack paths, ransomware blast radius and verified fix plans for VMware vSphere / ESXi.**

[![CI](https://github.com/Rohit16204/hyperpath/actions/workflows/ci.yml/badge.svg)](https://github.com/Rohit16204/hyperpath/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.10%E2%80%933.13-blue)
![tested against](https://img.shields.io/badge/tested%20against-VMware%20vcsim-607078)
![license](https://img.shields.io/badge/license-MIT-green)

Ransomware crews now go straight for the hypervisor: encrypt the datastore once instead of every
server. The usual story is not a zero-day. It is a permission nobody remembers granting: a helpdesk
console right that also covers the domain controller, a backup account that can delete any VMDK,
or a "delegated admin" who can grant themselves everything.

`hyperpath` reads a vCenter (read-only, through VMware's official **pyVmomi** SDK) and answers four
questions:

1. **Who can become vCenter admin who shouldn't?** It shows the exact chain of hops, including
   the AD ↔ vSphere loop where console access to a *domain-controller VM* means owning every AD
   group vCenter trusts.
2. **What is each principal's ransomware blast radius?** That is how many VMs' disks it can
   delete or overwrite, directly and after following its attack paths, and on which hosts it can
   switch off the ESXi defences (lockdown mode, SSH, `execInstalledOnly`).
3. **Which hosts are ransomware-ready?** Ten ESXi checks aimed at the hypervisor-ransomware
   playbook, each with a PowerCLI fix.
4. **What is the smallest change that fixes it?** A min-cut over the attack graph, mapped back to
   real permission assignments and **re-verified by recomputing everything**, because deleting a
   child permission can re-expose an inherited one.

It also exports a **BloodHound OpenGraph** file, so the same graph opens in BloodHound CE.

## Demo (no vCenter needed)

```bash
pip install git+https://github.com/Rohit16204/hyperpath
hyperpath demo
```

The built-in lab is a 3-host, 12-VM estate with three misconfigurations taken from real incident
patterns. Abridged output ([full report](examples/lab-report.md)):

```text
- Intended admins (Administrator on the root, incl. group members): CORP\eve, CORP\vSphere-Admins, VSPHERE.LOCAL\Administrators
- Principals that can become vCenter admin anyway: 5
- Host hardening: 10 failed checks (1 critical) across 3 hosts
- Fix plan: remove 3 permission assignment(s) (verified: 0 paths remain)

CORP\Helpdesk → ConsoleAccess → DC01 (VirtualMachine) → HostsDomainController → CORP domain
              → ControlsIdentity → CORP\eve → FullControl → vCenter root
CORP\svc-veeam → DiskTheft → DC01 (VirtualMachine) → … → vCenter root
CORP\carol → ConsoleAccess/DiskTheft/FullControl/GuestExec → DC02 (VirtualMachine) → … → vCenter root
             # carol only holds ModifyPermissions on HQ: hyperpath applies the self-grant first

| principal         | direct | transitive  | hosts whose ransomware defences it can switch off |
| CORP\Helpdesk     | 0      | 12 (100%)   | 0 |
| CORP\svc-veeam    | 12     | 12 (100%)   | 0 |
| CORP\AppTeam      | 6      | 6 (50%)     | 0 |
| CORP\esx-ops      | 0      | 0 (0%)      | 2 |

Fix plan (minimum cut, re-verified): 3 removals cut all 20 paths; re-analysis finds 0.
- Remove CORP\svc-veeam → Backup Operator on the datastore folder
- Remove CORP\Helpdesk  → VM Console User on the top VM folder
- Remove CORP\it-delegates → Delegated Folder Admin on datacenter HQ
```

One more planted detail: someone *did* try to block Helpdesk from the Infra folder with a
`No Access` permission, but saved it without "propagate to children". hyperpath resolves real
effective privileges, so it sees that the deny protects the folder object only and not the DCs
inside it.

## On a real vCenter

```bash
# read-only account is enough (System.Read at the root)
HYPERPATH_PASSWORD=... hyperpath collect --server vc.corp.local --user audit@vsphere.local -o snap.json

# optional: group membership from AD / SSO (vCenter permissions name groups, not members)
#   {"CORP\\alice": ["CORP\\Helpdesk"], "CORP\\Helpdesk-L2": ["CORP\\Helpdesk"]}
hyperpath analyze snap.json --groups groups.json \
    --tier0 'dc*' --crown '*veeam*' --crown '*backup*' \
    --report report.md --json summary.json --opengraph bloodhound.json

# CI / change-control gate: exit code 3 if any attack path exists
hyperpath analyze snap.json --fail-on-paths --no-fix
```

Snapshots are plain JSON, so you can diff them over time, redact them, or hand-edit a what-if
("what if I move the DCs to their own cluster?") and re-run the analysis offline.

## How it works

```mermaid
flowchart LR
  C[pyVmomi collector<br/>read-only] --> S[(snapshot.json)]
  S --> E[effective privileges<br/>VMware precedence rules<br/>+ self-escalation fixpoint]
  E --> K[capabilities<br/>FullControl · GuestExec · ConsoleAccess<br/>DiskTheft · CanDestroy · CanDisarmHost]
  K --> G[attack graph<br/>+ AD ↔ vSphere loop]
  G --> P[paths & blast radius]
  G --> M[min-cut → permission removals<br/>→ recompute → verify]
  S --> H[ESXi hardening checks]
  G --> O[BloodHound OpenGraph]
```

**1. Effective privileges, not raw assignments.** Raw role assignments mislead. hyperpath
implements vSphere's documented precedence rules:
* a permission covers its object, and its descendants only if `propagate` is set;
* the **nearest** object with an applicable permission decides (child overrides parent), so `No
  Access` low in the tree really denies;
* at that object a permission naming the **user** beats all **group** permissions;
* otherwise the user gets the **union** of its groups' roles. Nested groups are followed.

A property test checks the resolver against an independent restatement of these rules on 300
random inventory trees. VMware's own worked examples (group union; child overriding parent) are
unit tests.

**2. Self-escalation.** `Authorization.ModifyPermissions` on an object means "can make myself
Administrator there". `Authorization.ModifyRoles` means "can add any privilege to roles I hold".
Both are applied to a fixpoint before anything else is computed.

**3. Capabilities.** Privileges are turned into things an attacker can actually do, using the
vSphere API privilege ids:

| capability | from | why it matters |
|---|---|---|
| `FullControl` | Administrator-equivalent | everything below |
| `GuestExec` | `VirtualMachine.GuestOperations.Execute` | run code inside the guest via VMware Tools |
| `ConsoleAccess` | `VirtualMachine.Interact.ConsoleInteract` | keyboard/video: boot to recovery, log in at the console |
| `DiskTheft` | `VirtualMachine.Provisioning.GetVmFiles`, or `Datastore.Browse` + `Datastore.FileManagement` | copy a DC's VMDK, extract `ntds.dit` offline |
| `CanDestroy` | `Datastore.FileManagement` / `Datastore.DeleteFile`, or `VirtualMachine.Inventory.Delete` | delete or overwrite disks: the ransomware/wiper impact |
| `CanDisarmHost` | every privilege needed to undo the host's *current* defences: `Host.Config.Settings` (lockdown), `Host.Config.NetService` (SSH/Shell), `Host.Config.AdvancedConfig` (`execInstalledOnly`) | prepare the host for an encryptor |

**4. The AD ↔ vSphere loop.** VMs matching `--tier0` are domain controllers. Any guest-level
capability on one is an edge to the AD domain, and the domain controls every `DOMAIN\…` principal
vCenter trusts. That one edge type is what turns "helpdesk can open a console" into "helpdesk is
vCenter admin". `vsphere.local` principals are not affected.

**5. Verified remediation.** Capability edges get capacity 1, or 1000 if they belong to intended
admins, so cutting those is a last resort. Structural edges are uncuttable. An s–t minimum cut
gives the fewest edges that disconnect every non-admin from the crown jewels. Each cut edge is
mapped back to the **specific permissions that decided it**: only those whose role actually
contributes the dangerous privilege, and through self-escalation back to the real grant. The
removals are applied and the whole analysis is re-run until zero paths remain. A property test
checks on 150 random estates that the plan always verifies and only removes assignments that
exist.

## ESXi hardening checks

| id | check | severity |
|---|---|---|
| HP-ESX-01 | `VMkernel.Boot.execInstalledOnly` enabled | critical |
| HP-ESX-02 | lockdown mode enabled | high |
| HP-ESX-03 / 04 | SSH stopped / not auto-starting | high / medium |
| HP-ESX-05 | ESXi Shell stopped | high |
| HP-ESX-06 | Shell/SSH idle timeout 1–900 s | medium |
| HP-ESX-07 | remote syslog configured | high |
| HP-ESX-08 | Managed Object Browser disabled | medium |
| HP-ESX-09 | account lockout enabled | medium |
| HP-ESX-10 | ESXi 8.x or later (7.x left general support on 2 Oct 2025) | high |

Anything the collector cannot read is reported as **unknown**, never as a pass.

## Testing

* **Unit tests**: VMware's documented permission examples, user-over-group, `No Access` with and
  without propagation, nested groups, both escalation routes, the lab's expected paths, blast
  radius, fix plan and hardening results, the report, the CLI and the OpenGraph shape.
* **Property tests** (`hypothesis`): resolver vs. reference on random trees; fix plan always
  verifies on random estates.
* **End-to-end against VMware's vCenter simulator.** CI builds `vcsim` from VMware's govmomi,
  seeds a real misconfiguration through the vSphere API (a custom console role on the VM folder,
  an AD admin group on the root, a VM renamed `DC01`), then runs the read-only collector and the
  CLI and asserts that the helpdesk → DC → AD → vCenter path is found and the fix plan removes
  exactly the seeded grant.
* CI runs on Python 3.10, 3.12 and 3.13 with ruff lint/format.

## Limitations

* **Read-only, permission-level.** hyperpath doesn't exploit anything. It doesn't know about
  unpatched CVEs, stolen ESXi root passwords, or credentials sitting inside guests, and it treats a
  DC compromise as total AD compromise.
* VMs inherit from both their folder and their resource pool. hyperpath takes the union of the
  two chains, which is our reading of the docs, not something verified on every vCenter build.
* Global (multi-vCenter) permissions, vSphere tags-based policies and SSO group membership must
  come from `--groups` or a snapshot per vCenter. The vCenter API lists who holds a permission,
  not who is in a group.
* Default `--tier0` / `--crown` name patterns are guesses. Set them for your naming scheme.

## Related work

* [vCenterHound](https://github.com/MorDavid/vCenterHound): collects vCenter entities and role
  assignments into BloodHound. hyperpath focuses on what those assignments *add up to* (effective
  privileges, escalation, capabilities, AD loop) and on a verified fix plan.
* BloodHound OpenGraph: [schema](https://bloodhound.specterops.io/opengraph/schema)
* VMware vSphere Security guide: permission inheritance, defined privileges, lockdown mode
* Broadcom KB 426739 (privilege to enable SSH) and Huntress, Sophos, Mandiant guidance on ESXi
  ransomware hardening

## Author

**Rohit**, Independent AI & ML Systems Researcher · [ORCID 0009-0002-4758-0965](https://orcid.org/0009-0002-4758-0965)

## License

MIT
