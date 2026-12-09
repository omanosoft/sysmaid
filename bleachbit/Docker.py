# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026.
#
# This work is licensed under the terms of the GNU GPL, version 3 or
# later.  See the COPYING file in the top-level directory.

"""Prune unused Docker data through the docker command-line tool"""

import logging
import os
import re
import shutil
import subprocess

from bleachbit import General, IS_WINDOWS

logger = logging.getLogger(__name__)

DEFAULT_UNTIL = '168h'

_UNITS = {
    '': 1, 'b': 1,
    'kb': 1000, 'mb': 1000 ** 2, 'gb': 1000 ** 3, 'tb': 1000 ** 4,
    'kib': 1024, 'mib': 1024 ** 2, 'gib': 1024 ** 3, 'tib': 1024 ** 4,
}
_RECLAIMED_RE = re.compile(
    r'Total reclaimed space:\s*([\d.]+)\s*([a-zA-Z]*)', re.IGNORECASE)
_UNTIL_RE = re.compile(r'^\d+[smh]$')


def docker_exe():
    """Return the path to the docker client, or None if it is not installed"""
    candidates = []
    if IS_WINDOWS:
        for env in ('ProgramW6432', 'ProgramFiles'):
            base = os.environ.get(env)
            if base:
                candidates.append(os.path.join(
                    base, 'Docker', 'Docker', 'resources', 'bin', 'docker.exe'))
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    return shutil.which('docker')


def parse_size(number, unit):
    """Convert a size printed by docker, such as 1.5 and GB, to bytes"""
    factor = _UNITS.get(unit.lower())
    if factor is None:
        raise ValueError(f'Unknown Docker size unit: {unit}')
    return int(float(number) * factor)


def parse_reclaimed(output):
    """Return bytes from the 'Total reclaimed space' line of prune output"""
    match = _RECLAIMED_RE.search(output or '')
    if not match:
        return 0
    return parse_size(match.group(1), match.group(2))


def validate_until(until):
    """Return a safe value for the docker 'until' filter"""
    until = (until or DEFAULT_UNTIL).strip()
    if not _UNTIL_RE.match(until):
        raise ValueError(
            f'Invalid Docker age "{until}"; use a number followed by s, m, or h')
    return until


def daemon_running(exe):
    """Return True if the Docker engine answers"""
    try:
        (rc, _stdout, _stderr) = General.run_external(
            [exe, 'info', '--format', '{{.ServerVersion}}'], timeout=30)
    except (OSError, subprocess.TimeoutExpired) as e:
        logger.debug('docker info failed: %s', e)
        return False
    return rc == 0


def system_prune(until=DEFAULT_UNTIL):
    """Remove unused Docker data older than `until` and return bytes freed

    Removes stopped containers, unused networks, images not used by any
    container, and build cache. Volumes are never removed, so database
    and other persistent data stay intact. When Docker is not installed
    or its engine is not running, nothing is done.
    """
    until = validate_until(until)
    exe = docker_exe()
    if not exe:
        logger.info('Docker is not installed; skipping prune')
        return 0
    if not daemon_running(exe):
        logger.info('Docker engine is not running; skipping prune')
        return 0
    args = [exe, 'system', 'prune', '--all', '--force',
            '--filter', f'until={until}']
    (rc, stdout, stderr) = General.run_external(args, timeout=1800)
    if rc != 0:
        raise RuntimeError(
            f"Error calling '{' '.join(args)}':\n{stderr or stdout}")
    freed = parse_reclaimed(stdout)
    logger.info('Docker prune freed %d bytes', freed)
    return freed
