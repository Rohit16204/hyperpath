# hyperpath report

Source: `hyperpath lab` · 3 hosts · 12 VMs · 9 permissions · 13 principals

## Summary

- **Intended admins** (Administrator on the root, incl. group members): CORP\eve, CORP\vSphere-Admins, VSPHERE.LOCAL\Administrators
- **Principals that can become vCenter admin anyway: 5**
- Tier-0 VMs (domain controllers): DC01, DC02
- Crown-jewel VMs: veeam-backup01
- Host hardening: 10 failed checks (1 critical) across 3 hosts
- **Fix plan: remove 3 permission assignment(s) (verified: 0 paths remain)**

## Attack paths

- **CORP\Helpdesk** → `ConsoleAccess` → **DC01 (VirtualMachine)** → `HostsDomainController` → **CORP domain** → `ControlsIdentity` → **CORP\eve** → `FullControl` → **vCenter root**
- **CORP\alice** → `ConsoleAccess` → **DC01 (VirtualMachine)** → `HostsDomainController` → **CORP domain** → `ControlsIdentity` → **CORP\eve** → `FullControl` → **vCenter root**
- **CORP\carol** → `ConsoleAccess/DiskTheft/FullControl/GuestExec` → **DC01 (VirtualMachine)** → `HostsDomainController` → **CORP domain** → `ControlsIdentity` → **CORP\eve** → `FullControl` → **vCenter root**
- **CORP\it-delegates** → `ConsoleAccess/DiskTheft/FullControl/GuestExec` → **DC01 (VirtualMachine)** → `HostsDomainController` → **CORP domain** → `ControlsIdentity` → **CORP\eve** → `FullControl` → **vCenter root**
- **CORP\svc-veeam** → `DiskTheft` → **DC01 (VirtualMachine)** → `HostsDomainController` → **CORP domain** → `ControlsIdentity` → **CORP\eve** → `FullControl` → **vCenter root**
- **CORP\Helpdesk** → `ConsoleAccess` → **DC01 (VirtualMachine)**
- **CORP\Helpdesk** → `ConsoleAccess` → **DC02 (VirtualMachine)**
- **CORP\Helpdesk** → `ConsoleAccess` → **veeam-backup01 (VirtualMachine)**
- **CORP\alice** → `ConsoleAccess` → **DC01 (VirtualMachine)**
- **CORP\alice** → `ConsoleAccess` → **DC02 (VirtualMachine)**
- **CORP\alice** → `ConsoleAccess` → **veeam-backup01 (VirtualMachine)**
- **CORP\carol** → `ConsoleAccess/DiskTheft/FullControl/GuestExec` → **DC01 (VirtualMachine)**
- **CORP\carol** → `ConsoleAccess/DiskTheft/FullControl/GuestExec` → **DC02 (VirtualMachine)**
- **CORP\carol** → `CanDestroy/ConsoleAccess/DiskTheft/FullControl/GuestExec` → **veeam-backup01 (VirtualMachine)**
- **CORP\it-delegates** → `ConsoleAccess/DiskTheft/FullControl/GuestExec` → **DC01 (VirtualMachine)**
- **CORP\it-delegates** → `ConsoleAccess/DiskTheft/FullControl/GuestExec` → **DC02 (VirtualMachine)**
- **CORP\it-delegates** → `CanDestroy/ConsoleAccess/DiskTheft/FullControl/GuestExec` → **veeam-backup01 (VirtualMachine)**
- **CORP\svc-veeam** → `DiskTheft` → **DC01 (VirtualMachine)**
- **CORP\svc-veeam** → `DiskTheft` → **DC02 (VirtualMachine)**
- **CORP\svc-veeam** → `CanDestroy/DiskTheft` → **veeam-backup01 (VirtualMachine)**

## Ransomware blast radius

VMs whose disks a principal could delete or overwrite, directly and after following every attack path it has.

| principal | direct | transitive | hosts whose ransomware defences it can switch off |
|---|---:|---:|---:|
| CORP\Helpdesk | 0 | 12 (100%) | 0 |
| CORP\alice | 0 | 12 (100%) | 0 |
| CORP\carol | 12 | 12 (100%) | 3 |
| CORP\eve *(admin)* | 12 | 12 (100%) | 3 |
| CORP\it-delegates | 12 | 12 (100%) | 3 |
| CORP\svc-veeam | 12 | 12 (100%) | 0 |
| CORP\vSphere-Admins *(admin)* | 12 | 12 (100%) | 3 |
| VSPHERE.LOCAL\Administrators *(admin)* | 12 | 12 (100%) | 3 |
| CORP\AppTeam | 6 | 6 (50%) | 0 |
| CORP\bob | 6 | 6 (50%) | 0 |
| CORP\dave | 0 | 0 (0%) | 2 |
| CORP\esx-ops | 0 | 0 (0%) | 2 |

## Host hardening

| host | check | severity | status |
|---|---|---|---|
| esx02.corp.local | HP-ESX-01 execInstalledOnly is enabled (only signed, installed binaries can run) | critical | ❌ fail |
| esx02.corp.local | HP-ESX-02 Lockdown mode is enabled | high | ❌ fail |
| esx02.corp.local | HP-ESX-03 SSH service is stopped | high | ❌ fail |
| esx02.corp.local | HP-ESX-04 SSH does not start automatically | medium | ❌ fail |
| esx02.corp.local | HP-ESX-06 ESXi Shell / SSH idle timeout is set (1 to 900 s) | medium | ❌ fail |
| esx02.corp.local | HP-ESX-07 Logs are forwarded to a remote syslog server | high | ❌ fail |
| esx02.corp.local | HP-ESX-08 Managed Object Browser is disabled | medium | ❌ fail |
| esx02.corp.local | HP-ESX-09 Account lockout after failed logins is enabled | medium | ❌ fail |
| esx02.corp.local | HP-ESX-10 ESXi version is in general support (8.x or later; 7.x ended 2 Oct 2025) | high | ❌ fail |
| esx03.corp.local | HP-ESX-02 Lockdown mode is enabled | high | ❌ fail |
| esx03.corp.local | HP-ESX-01 execInstalledOnly is enabled (only signed, installed binaries can run) | critical | ❔ unknown |
| esx03.corp.local | HP-ESX-07 Logs are forwarded to a remote syslog server | high | ❔ unknown |
| esx03.corp.local | HP-ESX-08 Managed Object Browser is disabled | medium | ❔ unknown |

3 checks could not be read (permissions or API support); they count as neither pass nor fail.

## Fix plan (minimum cut, re-verified)

Removing these 3 assignment(s) cuts all 20 paths; re-analysis afterwards finds 0.

- Remove **CORP\it-delegates** → role *Delegated Folder Admin* on **HQ** (Datacenter); breaks: CORP\carol -[CanDestroy,ConsoleAccess,DiskTheft,FullControl,GuestExec]-> veeam-backup01 (VirtualMachine); CORP\carol -[ConsoleAccess,DiskTheft,FullControl,GuestExec]-> DC01 (VirtualMachine); CORP\carol -[ConsoleAccess,DiskTheft,FullControl,GuestExec]-> DC02 (VirtualMachine); CORP\it-delegates -[CanDestroy,ConsoleAccess,DiskTheft,FullControl,GuestExec]-> veeam-backup01 (VirtualMachine); CORP\it-delegates -[ConsoleAccess,DiskTheft,FullControl,GuestExec]-> DC01 (VirtualMachine); CORP\it-delegates -[ConsoleAccess,DiskTheft,FullControl,GuestExec]-> DC02 (VirtualMachine)
- Remove **CORP\Helpdesk** → role *VM Console User* on **vm** (Folder); breaks: CORP\Helpdesk -[ConsoleAccess]-> DC01 (VirtualMachine); CORP\Helpdesk -[ConsoleAccess]-> DC02 (VirtualMachine); CORP\Helpdesk -[ConsoleAccess]-> veeam-backup01 (VirtualMachine); CORP\alice -[ConsoleAccess]-> DC01 (VirtualMachine); CORP\alice -[ConsoleAccess]-> DC02 (VirtualMachine); CORP\alice -[ConsoleAccess]-> veeam-backup01 (VirtualMachine)
- Remove **CORP\svc-veeam** → role *Backup Operator* on **datastore** (Folder); breaks: CORP\svc-veeam -[CanDestroy,DiskTheft]-> veeam-backup01 (VirtualMachine); CORP\svc-veeam -[DiskTheft]-> DC01 (VirtualMachine); CORP\svc-veeam -[DiskTheft]-> DC02 (VirtualMachine)

Structural fixes worth more than any single permission: keep domain controllers and backup servers off clusters administered through the same AD domain, use vsphere.local or a separate identity source for vSphere admins, and keep ESXi hosts out of the domain.
