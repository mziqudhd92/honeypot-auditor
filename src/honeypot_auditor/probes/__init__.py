"""Per-protocol fingerprint engines.

Each service lives in its own module so reviewers can read one playbook at a time:

    probes/ssh.py       probes/telnet.py     probes/ftp.py
    probes/http.py      probes/smb.py        probes/redis.py
    probes/smtp.py      probes/vnc.py        probes/sip.py
    probes/mysql.py     probes/git.py        probes/rdp.py
    probes/httpproxy.py probes/mssql.py     probes/mongodb.py
    probes/pop3.py      probes/imap.py       probes/mqtt.py
    probes/snmp.py      probes/elasticsearch.py
    probes/docker.py    probes/ipp.py       probes/memcached.py
    probes/kubernetes.py probes/pptp.py     probes/socks.py
    probes/bgp.py        probes/nfs.py
                         (+ UDP engines via discovery: dns/ntp/tftp/ssdp/dhcp/
                          netbios/syslog)

Every protocol uses the same three strategies: arbitrary auth, state non-persistence,
static signature (see ``PROTOCOL_STRATEGIES`` in config).

Shared helpers: ``common.py`` (creds / skip rows), ``shell_cti.py`` (Cowrie/Kippo tells).
Recon (Shodan/Nmap) is ``recon.py``. ``--deep`` axes live under ``deep/``.
"""

from __future__ import annotations

from collections.abc import Callable

from honeypot_auditor.models import Indicator
from honeypot_auditor.probes.bgp import probe_bgp
from honeypot_auditor.probes.docker import probe_docker
from honeypot_auditor.probes.elasticsearch import probe_elasticsearch
from honeypot_auditor.probes.ftp import probe_ftp
from honeypot_auditor.probes.git import probe_git
from honeypot_auditor.probes.http import probe_http
from honeypot_auditor.probes.httpproxy import probe_httpproxy
from honeypot_auditor.probes.imap import probe_imap
from honeypot_auditor.probes.ipp import probe_ipp
from honeypot_auditor.probes.kubernetes import probe_kubernetes
from honeypot_auditor.probes.memcached import probe_memcached
from honeypot_auditor.probes.modbus import probe_modbus
from honeypot_auditor.probes.mongodb import probe_mongodb
from honeypot_auditor.probes.mqtt import probe_mqtt
from honeypot_auditor.probes.mssql import probe_mssql
from honeypot_auditor.probes.mysql import probe_mysql
from honeypot_auditor.probes.nfs import probe_nfs
from honeypot_auditor.probes.pop3 import probe_pop3
from honeypot_auditor.probes.postgres import probe_postgres
from honeypot_auditor.probes.pptp import probe_pptp
from honeypot_auditor.probes.rdp import probe_rdp
from honeypot_auditor.probes.redis import probe_redis
from honeypot_auditor.probes.sip import probe_sip
from honeypot_auditor.probes.smb import probe_smb
from honeypot_auditor.probes.smtp import probe_smtp
from honeypot_auditor.probes.snmp import probe_snmp
from honeypot_auditor.probes.socks import probe_socks
from honeypot_auditor.probes.ssh import probe_ssh
from honeypot_auditor.probes.telnet import probe_telnet
from honeypot_auditor.probes.vnc import probe_vnc

ProbeFn = Callable[[str, int], list[Indicator]]

PROBE_BY_PROTOCOL: dict[str, ProbeFn] = {
    "ssh": probe_ssh,
    "telnet": probe_telnet,
    "smb": probe_smb,
    "ftp": probe_ftp,
    "http": probe_http,
    "redis": probe_redis,
    "smtp": probe_smtp,
    "vnc": probe_vnc,
    "sip": probe_sip,
    "mysql": probe_mysql,
    "pop3": probe_pop3,
    "imap": probe_imap,
    "postgres": probe_postgres,
    "git": probe_git,
    "rdp": probe_rdp,
    "httpproxy": probe_httpproxy,
    "mssql": probe_mssql,
    "mongodb": probe_mongodb,
    "mqtt": probe_mqtt,
    "modbus": probe_modbus,
    "snmp": probe_snmp,
    "elasticsearch": probe_elasticsearch,
    "docker": probe_docker,
    "ipp": probe_ipp,
    "memcached": probe_memcached,
    "kubernetes": probe_kubernetes,
    "pptp": probe_pptp,
    "socks": probe_socks,
    "bgp": probe_bgp,
    "nfs": probe_nfs,
}

try:
    from honeypot_auditor.probes.udp import discover_udp_engines

    for _engine in discover_udp_engines():
        if _engine.name not in PROBE_BY_PROTOCOL:
            PROBE_BY_PROTOCOL[_engine.name] = _engine.probe
except Exception as exc:
    import logging

    logging.getLogger(__name__).warning("udp probe discovery failed: %s", exc)

try:
    from honeypot_auditor.plugins.api import get_registered_probes

    for _name, _fn in get_registered_probes().items():
        if _name not in PROBE_BY_PROTOCOL:
            PROBE_BY_PROTOCOL[_name] = _fn
except Exception as exc:
    import logging

    logging.getLogger(__name__).warning("plugin probe merge failed: %s", exc)

__all__ = [
    "PROBE_BY_PROTOCOL",
    "probe_bgp",
    "probe_docker",
    "probe_elasticsearch",
    "probe_ftp",
    "probe_git",
    "probe_http",
    "probe_httpproxy",
    "probe_imap",
    "probe_ipp",
    "probe_memcached",
    "probe_kubernetes",
    "probe_modbus",
    "probe_mongodb",
    "probe_mqtt",
    "probe_mssql",
    "probe_mysql",
    "probe_nfs",
    "probe_pop3",
    "probe_postgres",
    "probe_pptp",
    "probe_rdp",
    "probe_redis",
    "probe_sip",
    "probe_smb",
    "probe_smtp",
    "probe_snmp",
    "probe_socks",
    "probe_ssh",
    "probe_telnet",
    "probe_vnc",
]
