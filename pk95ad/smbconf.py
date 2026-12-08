"""smb.conf, krb5 and chrony configuration rendered from the app settings (docs/design.md)."""

from __future__ import annotations

import os

HEADER = (
    "# Written by PK95 AD on every start from its settings - manual changes are overwritten.\n"
    "# Change the settings in PK95 Core (AD -> Domäne).\n"
)


def provision_options(s: dict, cfg) -> list[str]:
    """--option values for samba-tool domain provision (same as the [global] section below)."""
    return [
        f"netbios name={s['hostname'].upper()}",
        f"dns forwarder={s['dns_forwarder']}",
        f"dns port={cfg.dns_port}",
        f"interfaces={interfaces(s)}",
        "bind interfaces only=yes",
        f"rpc server dynamic port range={cfg.rpc_ports}",
        "acl_xattr:security_acl_name=user.NTACL",
    ]


def interfaces(s: dict) -> str:
    return f"lo {s['host_ip']}" if s.get("host_ip") else "lo"


def render(s: dict, cfg) -> str:
    realm = s["realm"].lower()
    sysvol = os.path.join(cfg.samba_dir, "sysvol")
    lines = [
        HEADER,
        "[global]",
        f"    netbios name = {s['hostname'].upper()}",
        f"    realm = {realm.upper()}",
        f"    workgroup = {s['netbios_domain'].upper()}",
        "    server role = active directory domain controller",
        f"    dns forwarder = {s['dns_forwarder']}",
        f"    dns port = {cfg.dns_port}",
        f"    interfaces = {interfaces(s)}",
        "    bind interfaces only = yes",
        f"    rpc server dynamic port range = {cfg.rpc_ports}",
        "    idmap_ldb:use rfc2307 = yes",
        "    acl_xattr:security_acl_name = user.NTACL",
        "    dns update command = /usr/sbin/samba_dnsupdate --use-samba-tool",
        f"    ntp signd socket directory = {os.path.join(cfg.samba_dir, 'ntp_signd')}",
        "    template shell = /bin/false",
        "    template homedir = /nonexistent",
        "    log level = 1",
        "",
        "[sysvol]",
        f"    path = {sysvol}",
        "    read only = No",
        "",
        "[netlogon]",
        f"    path = {os.path.join(sysvol, realm, 'scripts')}",
        "    read only = No",
        "",
    ]
    return "\n".join(lines)


HOSTS_MARK = "# pk95ad"


def hosts_with_dc(text: str, s: dict) -> str:
    """/etc/hosts with exactly one PK95 AD line "<ip> <fqdn> <host>" (replaces an older one)."""
    lines = [line for line in text.splitlines() if not line.rstrip().endswith(HOSTS_MARK)]
    if s.get("host_ip") and s.get("hostname") and s.get("realm"):
        fqdn = f"{s['hostname']}.{s['realm']}".lower()
        lines.append(f"{s['host_ip']}\t{fqdn} {s['hostname'].lower()}\t{HOSTS_MARK}")
    return "\n".join(lines) + "\n"


def chrony(cfg, servers: list[str] | None = None, host_ip: str = "", host_ipv6: str = "") -> str:
    """chronyd -x: measures the host clock against the reference servers (never sets it), serves signed NTP
    to domain members, and falls back to the local clock (stratum 10) when no server is reachable.

    It listens only on the DC's own addresses (never the wildcard), so another NTP app in the same LXC (PK95 Time)
    can use port 123 on its own address. No DC address yet (before setup): port 0, client only. cmdport 0: chronyc
    talks over the Unix socket inside the container, so two chronyd in one network namespace do not both claim
    127.0.0.1:323."""
    from .ntptime import chrony_lines

    if host_ip:
        listen = [f"bindaddress {host_ip}", f"bindaddress {host_ipv6 or '::1'}"]
    else:
        listen = ["port 0"]
    return "\n".join([
        "# Written by PK95 AD on every start. Reference servers: PK95 Core → AD → Domäne → Zeit.",
        *chrony_lines(servers or []),
        *listen,
        "cmdport 0",
        "local stratum 10",
        "allow all",
        f"ntpsigndsocket {os.path.join(cfg.samba_dir, 'ntp_signd')}",
        "",
    ])
