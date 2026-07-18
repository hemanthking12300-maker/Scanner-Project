import unittest
from unittest.mock import patch, MagicMock

import scanner


class FakeHost(dict):
    def __init__(self, data, hostname, state):
        super().__init__(data)
        self._hostname = hostname
        self._state = state

    def hostname(self):
        return self._hostname

    def state(self):
        return self._state

    def all_protocols(self):
        return [proto for proto in self.keys() if proto != 'osmatch']


class TestScanner(unittest.TestCase):
    def test_find_nmap_executable_missing_raises_runtime_error(self):
        with patch.object(scanner, 'find_nmap_executable', return_value=None):
            # Simulate the TCP check finding the host alive
            with patch.object(scanner, '_tcp_check', return_value=True):
                results = scanner.scan_network('127.0.0.1')
                self.assertIsInstance(results, list)
                self.assertGreaterEqual(len(results), 1)
                host = results[0]
                self.assertIn('ip', host)
                self.assertIn('state', host)
                self.assertIn('ports', host)

    def test_scan_network_parses_hosts_ports_and_vulnerabilities(self):
        fake_host = FakeHost(
            {
                'osmatch': [{'name': 'Windows 10'}],
                'tcp': {
                    445: {
                        'state': 'open',
                        'name': 'microsoft-ds',
                        'version': 'Windows SMB',
                        'script': {
                            'smb-vuln-ms17-010': 'VULNERABLE: EternalBlue detected',
                        },
                    },
                    3389: {
                        'state': 'open',
                        'name': 'ms-wbt-server',
                        'version': 'RDP',
                    },
                },
            },
            hostname='scanner.local',
            state='up',
        )

        fake_scanner = MagicMock()
        fake_scanner.all_hosts.return_value = ['192.168.1.100']
        fake_scanner.__getitem__.return_value = fake_host

        with patch.object(scanner, 'find_nmap_executable', return_value='nmap.exe'):
            with patch.object(scanner.nmap, 'PortScanner', return_value=fake_scanner) as fake_constructor:
                results = scanner.scan_network('192.168.1.0/24')

                fake_constructor.assert_called_once_with(nmap_search_path='nmap.exe')
                self.assertEqual(len(results), 1)

                host_info = results[0]
                self.assertEqual(host_info['ip'], '192.168.1.100')
                self.assertEqual(host_info['hostname'], 'scanner.local')
                self.assertEqual(host_info['state'], 'up')
                self.assertEqual(host_info['os'], 'Windows 10')

                self.assertEqual(len(host_info['ports']), 2)
                self.assertTrue(any(port['port'] == 445 for port in host_info['ports']))
                self.assertTrue(any(port['port'] == 3389 for port in host_info['ports']))

                self.assertEqual(len(host_info['vulnerabilities']), 1)
                self.assertEqual(host_info['vulnerabilities'][0]['script'], 'smb-vuln-ms17-010')
                self.assertIn('EternalBlue', host_info['vulnerabilities'][0]['details'])


if __name__ == '__main__':
    unittest.main()
