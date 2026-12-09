# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026.
#
# This work is licensed under the terms of the GNU GPL, version 3 or
# later.  See the COPYING file in the top-level directory.

"""Test cases for module Docker"""

from unittest import mock

from tests import common
from bleachbit import Docker


PRUNE_OUTPUT = """Deleted Containers:
4a7f9c0e1b2d

Deleted Images:
untagged: example:latest
deleted: sha256:0123456789abcdef

Deleted build cache objects:
r1x2y3z4

Total reclaimed space: 1.25GB
"""


class DockerTestCase(common.BleachbitTestCase):
    """Test cases for module Docker"""

    def test_parse_reclaimed(self):
        """Parse the size docker prints after pruning"""
        self.assertEqual(Docker.parse_reclaimed(PRUNE_OUTPUT), 1250000000)
        self.assertEqual(Docker.parse_reclaimed(
            'Total reclaimed space: 0B'), 0)
        self.assertEqual(Docker.parse_reclaimed(
            'Total reclaimed space: 512.5kB'), 512500)
        self.assertEqual(Docker.parse_reclaimed('nothing here'), 0)
        self.assertEqual(Docker.parse_reclaimed(None), 0)

    def test_validate_until(self):
        """Only plain Docker durations are accepted"""
        self.assertEqual(Docker.validate_until(''), Docker.DEFAULT_UNTIL)
        self.assertEqual(Docker.validate_until('24h'), '24h')
        for bad in ('7d', '24h; rm -rf /', '--volumes', 'h'):
            with self.assertRaises(ValueError):
                Docker.validate_until(bad)

    def test_prune_skips_without_docker(self):
        """Nothing runs when docker is missing"""
        with mock.patch.object(Docker, 'docker_exe', return_value=None), \
                mock.patch('bleachbit.General.run_external') as run:
            self.assertEqual(Docker.system_prune(), 0)
        run.assert_not_called()

    def test_prune_skips_when_engine_stopped(self):
        """Nothing is pruned when the engine does not answer"""
        with mock.patch.object(Docker, 'docker_exe', return_value='docker'), \
                mock.patch('bleachbit.General.run_external',
                           return_value=(1, '', 'cannot connect')) as run:
            self.assertEqual(Docker.system_prune(), 0)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(run.call_args[0][0][1], 'info')

    def test_prune_runs_with_age_filter(self):
        """Prune keeps volumes and passes the age filter"""
        calls = []

        def fake_run(args, **_kwargs):
            calls.append(args)
            if args[1] == 'info':
                return (0, '28.1.1', '')
            return (0, PRUNE_OUTPUT, '')

        with mock.patch.object(Docker, 'docker_exe', return_value='docker'), \
                mock.patch('bleachbit.General.run_external',
                           side_effect=fake_run):
            self.assertEqual(Docker.system_prune('72h'), 1250000000)
        prune_args = calls[-1]
        self.assertEqual(prune_args[:3], ['docker', 'system', 'prune'])
        self.assertIn('--force', prune_args)
        self.assertIn('until=72h', prune_args)
        self.assertNotIn('--volumes', prune_args)

    def test_prune_error(self):
        """A failing prune is reported"""
        def fake_run(args, **_kwargs):
            if args[1] == 'info':
                return (0, '28.1.1', '')
            return (1, '', 'boom')

        with mock.patch.object(Docker, 'docker_exe', return_value='docker'), \
                mock.patch('bleachbit.General.run_external',
                           side_effect=fake_run):
            with self.assertRaises(RuntimeError):
                Docker.system_prune()

    def test_action(self):
        """The CleanerML action yields one prune command"""
        from bleachbit.CleanerML import CleanerML
        with mock.patch.object(Docker, 'docker_exe', return_value='docker'):
            cleaner = CleanerML('cleaners/docker_prune.xml').get_cleaner()
            commands = list(cleaner.get_commands('system_prune_7_days'))
        self.assertEqual(len(commands), 1)
        self.assertIn('168h', commands[0].label)
        with mock.patch.object(Docker, 'docker_exe', return_value=None):
            self.assertEqual(
                list(cleaner.get_commands('system_prune_7_days')), [])
