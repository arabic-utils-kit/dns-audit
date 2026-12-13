#!/usr/bin/env python3
"""dns-audit: offline review of DNS configuration files.

Checks BIND-style zone files and hosts files for common mistakes.
Reads files only; never makes network requests and never modifies
anything.
"""
import argparse
import ipaddress
import re
import sys

ERROR = "ERROR"
WARN = "WARN"
INFO = "INFO"

_NAME_LIKE_FQDN_RE = re.compile(r"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+\.?([:\w].*)?$")


class Finding:
    def __init__(self, severity, line, message):
        self.severity = severity
        self.line = line  # 1-based line number, or 0 for file-level
        self.message = message

    def __str__(self):
        where = "line %d" % self.line if self.line else "file"
        return "%s %-5s %s" % (where, self.severity, self.message)

    def __eq__(self, other):
        return (
            isinstance(other, Finding)
            and self.severity == other.severity
            and self.line == other.line
            and self.message == other.message
        )

    def __repr__(self):
        return "Finding(%r, %r, %r)" % (self.severity, self.line, self.message)


# ---------------- hosts file ----------------

def audit_hosts(text):
    """Audit an /etc/hosts style file. Returns a list of Findings."""
    findings = []
    seen_exact = {}          # (ip, name) -> line
    name_to_ips = {}         # hostname -> {ip: line}
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        ip, names = parts[0], parts[1:]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            findings.append(Finding(ERROR, lineno, "invalid IP address %r" % ip))
            continue
        if not names:
            findings.append(Finding(WARN, lineno, "entry with no hostname"))
            continue
        for name in names:
            key = (ip, name)
            if key in seen_exact:
                findings.append(
                    Finding(WARN, lineno,
                            "duplicate entry %r %r (first on line %d)"
                            % (ip, name, seen_exact[key])))
            else:
                seen_exact[key] = lineno
            name_to_ips.setdefault(name.lower(), {})[ip] = lineno
            if name.lower() in ("localhost", "localhost.localdomain", "ip6-localhost"):
                loop = addr.is_loopback
                if not loop:
                    findings.append(
                        Finding(ERROR, lineno,
                                "%r points at non-loopback address %s" % (name, ip)))
    for name, ips in name_to_ips.items():
        if len(ips) > 1 and name != "localhost":
            detail = ", ".join(sorted(ips))
            findings.append(
                Finding(INFO, min(ips.values()),
                        "hostname %r mapped to multiple addresses: %s" % (name, detail)))
    return findings


# ---------------- zone file ----------------

def _logical_zone_lines(text):
    """Join parenthesized continuations, strip comments. Yields (lineno, line)."""
    buf, start, depth = "", None, 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split(";", 1)[0]
        depth += line.count("(") - line.count(")")
        line = line.replace("(", " ").replace(")", " ")
        if start is None:
            start = lineno
        buf += line
        if depth <= 0:
            yield start, buf.strip()
            buf, start, depth = "", None, 0
    if buf.strip():
        yield (start or 1), buf.strip()


def _is_origin_relative(name):
    return name not in ("@", "") and not name.endswith(".")


def audit_zone(text, origin=""):
    """Audit a BIND-style zone file. origin may be '' or 'example.com.'."""
    findings = []
    rtypes = {}
    owner_records = {}   # owner name -> {rtype: lineno}
    soa_serial = None
    soa_line = 0
    known_types = {"A", "AAAA", "CNAME", "MX", "NS", "SOA", "TXT", "SRV",
                   "PTR", "CAA", "NAPTR", "DS", "DNSKEY", "TLSA"}
    for lineno, line in _logical_zone_lines(text):
        if not line or line.startswith("$"):
            continue
        tokens = line.split()
        rtype = None
        for tok in tokens:
            up = tok.upper()
            if up in known_types:
                rtype = up
                break
        if rtype is None:
            findings.append(Finding(WARN, lineno,
                                    "unrecognized or missing record type: %r" % line[:60]))
            continue
        idx = tokens.index(rtype) if rtype in tokens else -1
        if idx == -1:
            idx = next(i for i, t in enumerate(tokens) if t.upper() == rtype)
        owner = tokens[0]
        rdata = tokens[idx + 1:]
        rtypes.setdefault(rtype, lineno)
        owner_records.setdefault(owner, {})[rtype] = lineno
        if rtype == "SOA":
            soa_line = lineno
            if len(rdata) >= 3:
                serial = rdata[2]
                if serial.isdigit():
                    soa_serial = serial
                else:
                    findings.append(Finding(WARN, lineno,
                                            "SOA serial is not numeric: %r" % serial))
            else:
                findings.append(Finding(ERROR, lineno, "SOA record missing fields"))
        if owner.startswith("*"):
            findings.append(Finding(INFO, lineno,
                                    "wildcard record %r catches every unmatched name" % owner))
        if rtype in ("NS", "MX", "CNAME", "PTR", "SRV") and rdata:
            target = rdata[-1] if rtype == "SRV" else rdata[0]
            if (rtype == "MX" and len(rdata) >= 2):
                target = rdata[1]
            if "." in target and _is_origin_relative(target) and target != ".":
                findings.append(
                    Finding(WARN, lineno,
                            "%s target %r has no trailing dot; it will be read "
                            "as relative to the zone origin" % (rtype, target)))
    if "SOA" not in rtypes:
        findings.append(Finding(ERROR, 0, "zone has no SOA record"))
    if "NS" not in rtypes:
        findings.append(Finding(ERROR, 0, "zone has no NS records"))
    for owner, recs in owner_records.items():
        if "CNAME" in recs and len(recs) > 1:
            others = ", ".join(sorted(r for r in recs if r != "CNAME"))
            findings.append(
                Finding(ERROR, recs["CNAME"],
                        "CNAME at %r coexists with other records (%s); "
                        "a CNAME must be the only record at its name" % (owner, others)))
    if soa_serial and len(soa_serial) != 10:
        findings.append(
            Finding(INFO, soa_line,
                    "SOA serial %s does not follow the YYYYMMDDNN convention" % soa_serial))
    return findings


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Offline review of DNS zone files and hosts files.")
    sub = parser.add_subparsers(dest="mode", required=True)
    p_hosts = sub.add_parser("hosts", help="audit an /etc/hosts style file")
    p_hosts.add_argument("file")
    p_zone = sub.add_parser("zone", help="audit a BIND-style zone file")
    p_zone.add_argument("file")
    p_zone.add_argument("--origin", default="", help="zone origin, e.g. example.com.")
    args = parser.parse_args(argv)

    with open(args.file, encoding="utf-8") as fh:
        text = fh.read()

    if args.mode == "hosts":
        findings = audit_hosts(text)
    else:
        findings = audit_zone(text, origin=args.origin)

    if not findings:
        print("no findings: %s looks clean" % args.file)
        return 0
    for f in findings:
        print(str(f))
    errors = sum(1 for f in findings if f.severity == ERROR)
    print("%d finding(s), %d error(s)" % (len(findings), errors))
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
