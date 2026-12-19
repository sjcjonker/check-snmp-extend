#!/usr/bin/perl
# SPDX-License-Identifier: GPL-3.0-or-later
# check-snmp-extend - Stijn Jonker (2026)
use strict;
use warnings;
use Getopt::Long qw(GetOptions);
use Net::SNMP;

# One GET PDU for nsExtendOutputFull and nsExtendResult. Never walk the table.
sub unknown { print "UNKNOWN: $_[0]\n"; exit 3; }
my ($snmpv3, $login, $passwd, $privpass, $authproto, $privproto);
my ($host, $community, $name, $help, $version);
my ($port, $timeout, $retries) = (161, 5, 1);
Getopt::Long::Configure('no_auto_abbrev', 'no_ignore_case');
my $valid_options;
{
    # Getopt diagnostics can echo malformed arguments, including secrets.
    local $SIG{__WARN__} = sub {};
    $valid_options = GetOptions('snmpv3' => \$snmpv3, 'login=s' => \$login, 'passwd=s' => \$passwd,
           'privpass=s' => \$privpass, 'authproto=s' => \$authproto,
           'privproto=s' => \$privproto,
           'H|hostname=s' => \$host, 'C|community=s' => \$community,
           'E|extend=s' => \$name, 'p|port=i' => \$port,
           't|timeout=i' => \$timeout, 'r|retries=i' => \$retries,
           'h|help' => \$help, 'version' => \$version);
}
unknown('invalid arguments') unless $valid_options;
if ($version) { print "check-snmp-extend 0.1.0\n"; exit 0; }
if ($help) {
    print "Usage: $0 -H host -C community -E extend-name [-p 161] [-t 5] [-r 1]\n";
    print "       $0 -H host --snmpv3 --login USER --passwd AUTH --privpass PRIV [--authproto sha|md5] [--privproto aes|aes128|des|3des] -E extend-name [-p 161] [-t 5] [-r 1]\n";
    print "SNMPv3 requires both passphrases and conflicts with -C. Defaults: SHA-1 and AES-128.\n";
    print "Timeout per attempt, one retry by default. Full output and status in one GET.\n";
    exit 0;
}
my @security;
if ($snmpv3) {
    unknown('SNMPv3 conflicts with community-based options') if defined($community);
    unknown('SNMPv3 requires a login and both passphrases')
        unless defined($login) && length($login) && length($login) <= 32
            && defined($passwd) && length($passwd) && defined($privpass) && length($privpass);
    $authproto = lc($authproto // 'sha');
    $privproto = lc($privproto // 'aes');
    unknown('unsupported SNMPv3 authentication protocol') unless $authproto =~ /\A(?:sha|md5)\z/;
    unknown('unsupported SNMPv3 privacy protocol') unless $privproto =~ /\A(?:aes(?:128)?|des|3des(?:ede)?)\z/;

    # Net::SNMP derives authPriv from the presence of both passphrases.
    @security = (-version => 'snmpv3', -username => $login,
                 -authpassword => $passwd, -privpassword => $privpass,
                 -authprotocol => $authproto, -privprotocol => $privproto);
} else {
    unknown('SNMPv3 options require --snmpv3')
        if grep { defined $_ } ($login, $passwd, $privpass, $authproto, $privproto);
    @security = (-version => 'snmpv2c', -community => $community);
}

unknown('host, community and one extend name are required')
    unless defined($host) && length($host) && ($snmpv3 || (defined($community) && length($community)))
        && defined($name) && $name =~ /\A[A-Za-z0-9_-]{1,64}\z/ && !@ARGV;
unknown('invalid port, timeout or retries')
    unless $port > 0 && $port <= 65535 && $timeout >= 1 && $timeout <= 30
        && $retries >= 0 && $retries <= 3;
$SIG{ALRM} = sub { unknown('SNMP request exceeded overall timeout'); };
alarm($timeout * ($retries + 1) + 5);
my ($session) = Net::SNMP->session(
    -hostname => $host, @security,
    -port => $port, -timeout => $timeout, -retries => $retries,
    -maxmsgsize => 10000, -translate => [-octetstring => 0],
);
# Do not expose library diagnostics from session creation or requests.
unknown('cannot open SNMP session') unless defined $session;
my $index = join('.', length($name), unpack('C*', $name));
my $output_oid = "1.3.6.1.4.1.8072.1.3.2.3.1.2.$index";
my $status_oid = "1.3.6.1.4.1.8072.1.3.2.3.1.4.$index";
my $result = $session->get_request(-varbindlist => [$output_oid, $status_oid]);
unless (ref($result) eq 'HASH') {
    $session->close();
    unknown("SNMP GET failed for $name on $host (authentication, timeout or protocol error)");
}
my ($output, $status) = @{$result}{$output_oid, $status_oid};
$session->close();
alarm(0);
unknown("missing or invalid exit status for $name")
    unless defined($status) && !ref($status) && $status =~ /\A[0-3]\z/;
unknown("missing or empty output for $name")
    unless defined($output) && !ref($output) && $output =~ /\S/
        && $output !~ /\A(?:noSuchObject|noSuchInstance|endOfMibView)\z/;
print $output;
print "\n" unless $output =~ /\n\z/;
exit int($status);
