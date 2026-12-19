# check-snmp-extend

Read-only SNMP manager-side Nagios check for configured Net-SNMP extend entries. It requests
`nsExtendOutputFull` and `nsExtendResult` in one application GET and returns
the agent's output (including perfdata) and Nagios status 0–3. SNMPv3 may
also perform its own engine discovery. Malformed or missing output or status
returns UNKNOWN.

## Requirements

Perl 5, Net::SNMP and the SNMPv3 crypto modules. On Debian/Ubuntu:

```sh
sudo apt install libnet-snmp-perl libcrypt-des-perl libcrypt-rijndael-perl libdigest-hmac-perl
sudo install -m 0755 check_snmp_extend_get.pl /usr/lib/nagios/plugins/check_snmp_extend_get.pl
```

## Usage

```sh
./check_snmp_extend_get.pl -H 192.0.2.10 -C demo-community -E backup-status
./check_snmp_extend_get.pl -H 192.0.2.10 --snmpv3 --login demo-monitor --passwd demo-auth-123 --privpass demo-priv-456 -E backup-status
```

SNMPv2c still requires an explicit community. The timeout is per attempt
(5 seconds by default) and one retry is allowed by default.

SNMPv3 defaults to SHA-1 (`sha`) and AES-128 (`aes`). Protocol names are
case-insensitive. This Net::SNMP version supports `sha` or `md5` for
authentication and `aes`, `aes128`, `des`, or `3des` for privacy. Both
passphrases are required. Net::SNMP derives authPriv from those passphrases.
Community options and SNMPv3 options are mutually exclusive. There is no
version fallback. Invalid authentication arguments and SNMPv3 transport or
authentication errors return UNKNOWN (3). Raw parser and library diagnostics
can disclose secrets and are replaced with generic messages.

The credentials in these examples are fictitious. CLI credentials are
visible in the process arguments to users with sufficient access. Use a
read-only agent view and avoid entering real passphrases in shell history. Prefer SNMPv3 authPriv to community-based SNMPv2c; the latter does not encrypt traffic. Only use legacy MD5/DES/3DES if required for compatibility. Restrict access to trusted agents: querying an extend entry may cause the agent to execute its preconfigured command. The reader sends no arbitrary shell command or SET request. Agent output and exit status are forwarded intentionally, including multiline output and performance data; only monitor agents and extend entries you trust.

## Development

Requires Perl, Net::SNMP and its packaged SNMPv3 crypto dependencies. Run
`perl -c check_snmp_extend_get.pl` and `python3 -m unittest discover -s tests -v`.
The regression suite uses Net::SNMP mocks without contacting an agent.

## Why this exists

Inspired by [William Leibzon's check_by_snmp.pl](https://github.com/willixix/WL-NagiosPlugins/blob/master/check_by_snmp.pl), part of WL-NagiosPlugins. This separate, narrowly scoped implementation requests the complete output and exit status for one named extend entry in a single GET, rather than walking the table. It is not a fork or a drop-in replacement for the broader upstream plugin.

## Upstream references

- [Net::SNMP Perl module](https://metacpan.org/pod/Net::SNMP)
- [Net-SNMP agent project](https://github.com/net-snmp/net-snmp)

## License

GPL-3.0-or-later; see [LICENSE](LICENSE).
