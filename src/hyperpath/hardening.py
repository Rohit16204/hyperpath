"""ESXi host checks aimed at the hypervisor-ransomware playbook.

Operators who hit ESXi typically turn on SSH, take the host out of lockdown
mode and relax binary-execution controls before running an encryptor. Each
rule below removes one of those steps or the visibility to notice it.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .model import HostFacts, Snapshot

PASS, FAIL, UNKNOWN = "pass", "fail", "unknown"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str  # critical | high | medium
    check: Callable[[HostFacts], bool | None]  # True = compliant, None = unknown
    fix: str
    attack: str = ""


def _major(v: str | None) -> int | None:
    try:
        return int(str(v).split(".")[0]) if v else None
    except ValueError:
        return None


RULES: list[Rule] = [
    Rule(
        "HP-ESX-01",
        "execInstalledOnly is enabled (only signed, installed binaries can run)",
        "critical",
        lambda h: None if h.exec_installed_only is None else h.exec_installed_only,
        "Get-VMHost $h | Get-AdvancedSetting VMkernel.Boot.execInstalledOnly | Set-AdvancedSetting -Value $true"
        "  # then reboot; pair with UEFI Secure Boot + TPM to make it tamper-resistant",
        "T1486 Data Encrypted for Impact (blocks dropped encryptors)",
    ),
    Rule(
        "HP-ESX-02",
        "Lockdown mode is enabled",
        "high",
        lambda h: None if h.lockdown_mode is None else h.lockdown_mode != "lockdownDisabled",
        "(Get-VMHost $h | Get-View).EnterLockdownMode()  # normal lockdown; keep exception users minimal",
        "T1021.004 Remote Services: SSH",
    ),
    Rule(
        "HP-ESX-03",
        "SSH service is stopped",
        "high",
        lambda h: None if h.ssh_running is None else not h.ssh_running,
        "Get-VMHostService -VMHost $h | ? Key -eq 'TSM-SSH' | Stop-VMHostService -Confirm:$false",
        "T1021.004 Remote Services: SSH",
    ),
    Rule(
        "HP-ESX-04",
        "SSH does not start automatically",
        "medium",
        lambda h: None if h.ssh_policy is None else h.ssh_policy == "off",
        "Get-VMHostService -VMHost $h | ? Key -eq 'TSM-SSH' | Set-VMHostService -Policy Off",
    ),
    Rule(
        "HP-ESX-05",
        "ESXi Shell is stopped",
        "high",
        lambda h: None if h.shell_running is None else not h.shell_running,
        "Get-VMHostService -VMHost $h | ? Key -eq 'TSM' | Stop-VMHostService -Confirm:$false",
    ),
    Rule(
        "HP-ESX-06",
        "ESXi Shell / SSH idle timeout is set (1 to 900 s)",
        "medium",
        lambda h: None if h.shell_timeout is None else 0 < h.shell_timeout <= 900,
        "Get-VMHost $h | Get-AdvancedSetting UserVars.ESXiShellTimeOut | Set-AdvancedSetting -Value 600",
    ),
    Rule(
        "HP-ESX-07",
        "Logs are forwarded to a remote syslog server",
        "high",
        lambda h: None if h.syslog_host is None else bool(h.syslog_host.strip()),
        "Get-VMHost $h | Get-AdvancedSetting Syslog.global.logHost | Set-AdvancedSetting -Value 'tcp://siem:514'",
        "T1070 Indicator Removal (local logs die with the host)",
    ),
    Rule(
        "HP-ESX-08",
        "Managed Object Browser is disabled",
        "medium",
        lambda h: None if h.mob_enabled is None else not h.mob_enabled,
        "Get-VMHost $h | Get-AdvancedSetting Config.HostAgent.plugins.solo.enableMob | Set-AdvancedSetting -Value $false",
    ),
    Rule(
        "HP-ESX-09",
        "Account lockout after failed logins is enabled",
        "medium",
        lambda h: None if h.account_lock_failures is None else h.account_lock_failures > 0,
        "Get-VMHost $h | Get-AdvancedSetting Security.AccountLockFailures | Set-AdvancedSetting -Value 5",
        "T1110 Brute Force",
    ),
    Rule(
        "HP-ESX-10",
        "ESXi version is in general support (8.x or later; 7.x ended 2 Oct 2025)",
        "high",
        lambda h: None if _major(h.version) is None else _major(h.version) >= 8,
        "Upgrade to a supported ESXi 8.x build",
    ),
]


@dataclass(frozen=True)
class Finding:
    rule: Rule
    host: str
    host_name: str
    status: str


def evaluate(snap: Snapshot) -> list[Finding]:
    out: list[Finding] = []
    for h in snap.of_type("HostSystem"):
        facts = snap.hosts.get(h.moid, HostFacts(h.moid))
        for r in RULES:
            v = r.check(facts)
            out.append(Finding(r, h.moid, h.name, UNKNOWN if v is None else PASS if v else FAIL))
    return out
