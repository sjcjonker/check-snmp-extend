"""Execute the Perl reader against a fake SNMP agent; no network access."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / 'check_snmp_extend_get.pl'


class ExtendGetTests(unittest.TestCase):
    def run_plugin(self, scenario='ok', name='sample', extra=(), stderr=''):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'Net').mkdir()
            (root / 'Net/SNMP.pm').write_text(r'''package Net::SNMP;
use strict;
use warnings;
sub session {
    my ($class, %args) = @_;
    die 'wrong version' unless $args{'-version'} eq 'snmpv2c';
    die 'unbounded retry' unless $args{'-timeout'} == 5 && $args{'-retries'} == 1;
    die 'octet translation enabled' unless $args{'-translate'}->[1] == 0;
    return (undef, 'secret') if $ENV{SCENARIO} eq 'session';
    return (bless({}, $class), undef);
}
sub get_request {
    my ($self, %args) = @_;
    open my $log, '>>', $ENV{REQUEST_LOG} or die $!;
    print $log join(',', @{$args{'-varbindlist'}}), "\n";
    close $log;
    my ($output, $status) = @{$args{'-varbindlist'}};
    die 'not exactly two varbinds' unless @{$args{'-varbindlist'}} == 2;
    return undef if $ENV{SCENARIO} eq 'timeout';
    my %result = ($output => "OK: latency\nsecond line | latency=1ms;5;10\n", $status => 0);
    $result{$status} = $ENV{SCENARIO} if $ENV{SCENARIO} =~ /^[0-3]$/;
    $result{$status} = 'noSuchInstance' if $ENV{SCENARIO} eq 'exception';
    $result{$status} = -1 if $ENV{SCENARIO} eq 'invalid';
    delete $result{$status} if $ENV{SCENARIO} eq 'missing-status';
    delete $result{$output} if $ENV{SCENARIO} eq 'missing-output';
    $result{$output} = '' if $ENV{SCENARIO} eq 'empty';
    $result{$output} = 'noSuchObject' if $ENV{SCENARIO} eq 'output-exception';
    return \%result;
}
sub close { 1 }
1;
''')
            log = root / 'requests'
            env = {**os.environ, 'PERL5LIB': str(root), 'SCENARIO': scenario,
                   'REQUEST_LOG': str(log)}
            result = subprocess.run(['perl', str(PLUGIN), '-H', 'fixture.invalid',
                                     '-C', 'secret', '-E', name, *extra],
                                    env=env, capture_output=True, text=True, timeout=5)
            requests = log.read_text().splitlines() if log.exists() else []
            self.assertEqual(result.stderr, stderr)
            return result, requests

    def test_version_without_network(self):
        result, requests = self.run_plugin(extra=('--version',))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), 'check-snmp-extend 0.1.0')
        self.assertEqual(requests, [])

    def test_single_get_has_exact_full_output_and_status_oids(self):
        result, requests = self.run_plugin()
        self.assertEqual(result.returncode, 0, result.stdout)
        index = '6.115.97.109.112.108.101'
        base = '1.3.6.1.4.1.8072.1.3.2.3.1.'
        self.assertEqual(requests, [base + '2.' + index + ',' + base + '4.' + index])
        self.assertEqual(result.stdout, 'OK: latency\nsecond line | latency=1ms;5;10\n')

    def test_other_extend_names_and_all_nagios_states(self):
        for status in range(4):
            with self.subTest(status=status):
                result, requests = self.run_plugin(str(status), 'sample-service')
                self.assertEqual(result.returncode, status)
                self.assertEqual(len(requests), 1)
                self.assertIn('.14.115.97.109.112.108.101.45.115.101.114.118.105.99.101', requests[0])

    def test_failures_are_unknown_without_cached_ok_or_secrets(self):
        for scenario in ('timeout', 'session', 'exception', 'invalid', 'missing-status',
                         'missing-output', 'empty', 'output-exception'):
            with self.subTest(scenario=scenario):
                result, requests = self.run_plugin(scenario)
                self.assertEqual(result.returncode, 3)
                self.assertTrue(result.stdout.startswith('UNKNOWN:'), result.stdout)
                self.assertNotIn('secret', result.stdout)
                self.assertLessEqual(len(requests), 1)

    def test_invalid_arguments_do_not_contact_agent(self):
        for name, extra in [('x,y', ()), ('', ()), ('x', ('-t', '0')),
                            ('x', ('-r', '4'))]:
            result, requests = self.run_plugin(name=name, extra=extra)
            self.assertEqual(result.returncode, 3)
            self.assertEqual(requests, [])

    def test_unknown_option_is_rejected(self):
        result, requests = self.run_plugin(extra=('--bogus',))
        self.assertEqual(result.returncode, 3)
        self.assertEqual(requests, [])


if __name__ == '__main__':
    unittest.main()
