#!/usr/bin/env python3
"""
security_hardening_check.py

Basic security baseline check for a Linux server participating in
a secure payment / HSM environment (PCI-like hardening).

Checks:
- SSH configuration (root login, password auth)
- Firewall service status (firewalld/ufw/iptables)
- Time sync (chronyd/systemd-timesyncd/ntpd)
- HSM client libraries / services presence (example: 'pkcs11', 'hsmclient')

This is a simplified example used to demonstrate
infrastructure hardening & compliance automation work.
"""

import os
import shutil
import subprocess
from typing import Tuple, List


def run_cmd(cmd: List[str]) -> Tuple[int, str]:
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.STDOUT, text=True)
        return 0, out
    except subprocess.CalledProcessError as e:
        return e.returncode, e.output


def check_ssh_config() -> dict:
    sshd_config = "/etc/ssh/sshd_config"
    result = {
        "file_exists": os.path.exists(sshd_config),
        "permit_root_login": None,
        "password_authentication": None,
        "messages": [],
    }

    if not result["file_exists"]:
        result["messages"].append("sshd_config not found.")
        return result

    with open(sshd_config) as f:
        lines = f.readlines()

    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.lower().startswith("permitrootlogin"):
            result["permit_root_login"] = line.split()[1]
        if line.lower().startswith("passwordauthentication"):
            result["password_authentication"] = line.split()[1]

    # Recommended: PermitRootLogin no, PasswordAuthentication no
    if result["permit_root_login"] not in ("no", "prohibit-password"):
        result["messages"].append(
            f"PermitRootLogin is {result['permit_root_login']}, expected 'no' or 'prohibit-password'."
        )
    if result["password_authentication"] != "no":
        result["messages"].append(
            f"PasswordAuthentication is {result['password_authentication']}, expected 'no'."
        )

    return result


def check_firewall() -> dict:
    candidates = ["firewalld", "ufw", "iptables"]
    status = {"found": [], "messages": []}

    for svc in candidates:
        rc, out = run_cmd(["systemctl", "is-active", svc])
        if rc == 0:
            status["found"].append(f"{svc} (active)")
        else:
            # Ignore inactive, but log
            status["messages"].append(f"{svc} not active")

    if not status["found"]:
        status["messages"].append("No active firewall service detected.")

    return status


def check_time_sync() -> dict:
    candidates = ["chronyd", "systemd-timesyncd", "ntpd"]
    status = {"active": [], "messages": []}
    for svc in candidates:
        rc, out = run_cmd(["systemctl", "is-active", svc])
        if rc == 0:
            status["active"].append(f"{svc} (active)")
    if not status["active"]:
        status["messages"].append("No active time-synchronization service detected.")
    return status


def check_hsm_client() -> dict:
    # Example: check for pkcs11 libs or vendor client
    libs = ["/usr/lib/libpkcs11.so", "/usr/local/lib/libpkcs11.so"]
    services = ["hsmclient", "thales-hsm", "nshield"]

    found_libs = [p for p in libs if os.path.exists(p)]
    active_svcs = []

    for svc in services:
        rc, out = run_cmd(["systemctl", "is-active", svc])
        if rc == 0:
            active_svcs.append(f"{svc} (active)")

    messages = []
    if not found_libs and not active_svcs:
        messages.append("No HSM client library or service detected (check installation).")

    return {
        "libs_found": found_libs,
        "services_active": active_svcs,
        "messages": messages,
    }


def print_section(title: str):
    print("=" * 60)
    print(title)
    print("=" * 60)


def main():
    print_section("SSH CONFIGURATION CHECK")
    ssh = check_ssh_config()
    print(f"Config file exists: {ssh['file_exists']}")
    print(f"PermitRootLogin: {ssh['permit_root_login']}")
    print(f"PasswordAuthentication: {ssh['password_authentication']}")
    for msg in ssh["messages"]:
        print("  -", msg)

    print()
    print_section("FIREWALL CHECK")
    fw = check_firewall()
    print("Active firewall services:")
    for f in fw["found"]:
        print("  -", f)
    for msg in fw["messages"]:
        print("  -", msg)

    print()
    print_section("TIME SYNCHRONIZATION CHECK")
    ts = check_time_sync()
    print("Active time-sync services:")
    for s in ts["active"]:
        print("  -", s)
    for msg in ts["messages"]:
        print("  -", msg)

    print()
    print_section("HSM CLIENT CHECK")
    hsm = check_hsm_client()
    print("Detected HSM libraries:")
    for lib in hsm["libs_found"]:
        print("  -", lib)
    print("Active HSM-related services:")
    for s in hsm["services_active"]:
        print("  -", s)
    for msg in hsm["messages"]:
        print("  -", msg)

    print()
    print_section("SUMMARY")
    print("Use this report as part of PCI/security hardening evidence.")
    print("Non-compliant items are listed above.")


if __name__ == "__main__":
    main()
