# dns-audit

Offline reviewer for DNS configuration files. It reads a BIND-style
zone file or an `/etc/hosts` file and reports common mistakes before
you load the config into a server. No dependencies, no network access:
it only ever reads the file you give it.

## What it checks

### hosts files

- Invalid IP addresses.
- Exact duplicate entries (with the line of the first copy).
- `localhost` (or its common aliases) pointing at a non-loopback
  address, which breaks local resolution.
- Entries with no hostname.
- One hostname mapped to several addresses (informational).

### Zone files

- Missing SOA or NS records.
- A CNAME sharing its owner name with other records (not allowed).
- NS/MX/CNAME targets that look absolute but miss the trailing dot, so
  the resolver would treat them as relative to the zone origin.
- Wildcard records (informational: they match every unmatched name).
- SOA serials that do not follow the `YYYYMMDDNN` convention
  (informational).
- Unrecognized record lines.

Handles multi-line SOA records with parentheses and `;` comments.

## Usage

```sh
python3 dns_audit.py hosts /path/to/hosts
python3 dns_audit.py zone /path/to/db.example.com --origin example.com.
```

Exit code is 0 when there are no errors, 1 when at least one ERROR was
found, so it fits in pre-commit hooks and CI:

```sh
python3 dns_audit.py zone db.example.com || echo "zone file has errors"
```

## Development

```sh
python3 -m unittest test_dns_audit -v
```

## Status

Initial release.

## License

MIT. See LICENSE.
