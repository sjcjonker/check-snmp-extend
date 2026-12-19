"""Exercise the real CLI with a mocked Net::SNMP transport."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

PLUGIN = Path(__file__).resolve().parents[1] / 'check_snmp_extend_get.pl'
AUTH = ('--snmpv3', '--login', 'demo-user', '--passwd', 'demo-auth-123',
        '--privpass', 'demo-priv-456')
EXTEND_BASE = '1.3.6.1.4.1.8072.1.3.2.3.1.'
EXTEND_INDEX = '6.115.97.109.112.108.101'


class AuthPriv(unittest.TestCase):
    def run_check(self, options=AUTH, failure='', target=None):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'Net').mkdir()
            (root / 'Net/SNMP.pm').write_text(r'''package Net::SNMP;
use strict;
use warnings;
use JSON::PP;
sub record {
    open my $fh, '>>', $ENV{TRACE} or die $!;
    print $fh encode_json($_[0]), "\n";
    close $fh;
}
sub session {
    my ($class, %args) = @_;
    record({session => \%args});
    return (undef, 'demo-user demo-auth-123 demo-priv-456')
        if $ENV{FAILURE} eq 'session';
    return (bless({}, $class), undef);
}
sub error { return 'demo-user demo-auth-123 demo-priv-456'; }
sub close {}
sub get_request {
    my ($self, %args) = @_;
    my $oids = $args{'-varbindlist'};
    record({oids => $oids});
    return undef if $ENV{FAILURE} eq 'auth' || $ENV{FAILURE} eq 'timeout';
    my %result = ($oids->[0] => "OK: example | value=1\n", $oids->[1] => 1);
    delete $result{$oids->[0]} if $ENV{FAILURE} eq 'missing' && @$oids > 1;
    $result{$oids->[0]} = 'noSuchInstance' if $ENV{FAILURE} eq 'invalid' && @$oids > 1;
    return \%result;
}
1;
''')
            log = root / 'trace'
            env = {**os.environ, 'PERL5LIB': str(root), 'TRACE': str(log),
                   'FAILURE': failure}
            if target is None:
                target = ('-E', 'sample')
            result = subprocess.run(
                ['perl', str(PLUGIN), '-H', 'fixture.invalid', *target, *options],
                env=env, capture_output=True, text=True, timeout=5,
            )
            trace = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        for secret in ('demo-user', 'demo-auth-123', 'demo-priv-456', 'demo-community'):
            self.assertNotIn(secret, result.stdout + result.stderr)
        return result, trace

    def test_authpriv_parameters_and_unchanged_monitoring_output(self):
        community = ('-C', 'demo-community')
        legacy, legacy_trace = self.run_check(community)
        result, trace = self.run_check()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual((result.stdout, result.returncode), (legacy.stdout, legacy.returncode))
        self.assertEqual(len(trace), 2)
        self.assertEqual(len(legacy_trace), len(trace))
        for entry in trace[::2]:
            args = entry['session']
            self.assertEqual(args['-version'], 'snmpv3')
            self.assertNotIn('-community', args)
            self.assertEqual(args['-username'], 'demo-user')
            self.assertEqual(args['-authpassword'], 'demo-auth-123')
            self.assertEqual(args['-privpassword'], 'demo-priv-456')
            self.assertEqual(args['-authprotocol'], 'sha')
            self.assertEqual(args['-privprotocol'], 'aes')
        for entry in legacy_trace[::2]:
            self.assertEqual(entry['session']['-version'], 'snmpv2c')
        self.assertEqual(trace[1]['oids'], [
            EXTEND_BASE + '2.' + EXTEND_INDEX, EXTEND_BASE + '4.' + EXTEND_INDEX,
        ])
        self.assertEqual(result.stdout, 'OK: example | value=1\n')

    def test_invalid_options_fail_before_contacting_agent(self):
        invalid = [AUTH[:i] + AUTH[i + 2:] for i in (1, 3, 5)]
        invalid += [AUTH[1:], AUTH + ('-C', 'demo-community'),
                    AUTH + ('--authproto', 'invalid'), AUTH + ('--privproto', 'invalid'),
                    AUTH + ('--passwd=','--demo-auth-123'), AUTH + ('--privpass=',)]
        for options in invalid:
            with self.subTest(options=options):
                result, trace = self.run_check(options)
                self.assertEqual(result.returncode, 3, result.stdout)
                self.assertEqual(trace, [])

    def test_failures_are_unknown_without_fallback_or_secret_diagnostics(self):
        options = AUTH
        for failure in ('session', 'auth', 'timeout', 'missing', 'invalid'):
            with self.subTest(failure=failure):
                result, trace = self.run_check(options, failure=failure)
                self.assertEqual(result.returncode, 3, result.stdout)
                sessions = [e['session'] for e in trace if 'session' in e]
                self.assertEqual([s['-version'] for s in sessions], ['snmpv3'])

    def test_case_insensitive_protocol_names(self):
        result, trace = self.run_check(AUTH + ('--authproto', 'SHA', '--privproto', 'AES128'))
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(trace[0]['session']['-authprotocol'], 'sha')
        self.assertEqual(trace[0]['session']['-privprotocol'], 'aes128')
