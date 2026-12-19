"""Data-only Git operations for upstream synchronization. No checkout, hooks or submodules."""
import base64
import json
import os
import re
import subprocess
import tempfile
import unicodedata
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = build_opener(NoRedirect())

UPSTREAM = 'aaffffffffff123-lang/block-puzzle'
FORK = 'cdaily1995-create/block-puzzle'
BASELINE = '7954ffef99d2a9a443d3691a62a110e115ba2027'
SHA = re.compile(r'[0-9a-f]{40}\Z')


class Git:
    def __enter__(self):
        self.temp = tempfile.TemporaryDirectory(prefix='block-puzzle-data-')
        self.dir = Path(self.temp.name)
        # Do not inherit Git config, credentials, hooks or filter/diff drivers.
        self.env = {k: v for k, v in os.environ.items()
                    if not k.startswith('GIT_') and k not in ('GH_TOKEN', 'GITHUB_TOKEN')}
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
                        GIT_CONFIG_NOSYSTEM='1', GIT_TERMINAL_PROMPT='0', GIT_NO_REPLACE_OBJECTS='1')
        self.run('init', '--bare', '--template=')
        return self

    def __exit__(self, *_):
        self.temp.cleanup()

    def run(self, *args, check=True, env=None, data=None):
        result = subprocess.run(['git', '-c', 'core.hooksPath=' + str(self.dir / 'no-hooks'),
                                 '-c', 'fetch.fsckObjects=true', '-c', 'core.protectHFS=true',
                                 '-c', 'core.protectNTFS=true', '-c', 'http.followRedirects=false', *args],
                                cwd=self.dir, env=self.env if env is None else env,
                                input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=150)
        if check and result.returncode:
            # Do not print attacker-controlled Git output to Actions or leak request headers.
            raise RuntimeError(f'Git {args[0]} failed ({result.returncode})')
        return result

    def fetch(self, repo, *refs):
        if repo not in (FORK, UPSTREAM):
            raise ValueError('Unexpected public repository')
        self.run('fetch', '--no-tags', '--no-recurse-submodules',
                 'https://github.com/' + repo + '.git', *refs)

    def refs(self):
        self.fetch(UPSTREAM, 'refs/heads/main:refs/local/source')
        self.fetch(FORK, 'refs/heads/upstream-main:refs/local/mirror', 'refs/heads/main:refs/local/base')
        return tuple(self.rev('refs/local/' + ref) for ref in ('source', 'mirror', 'base'))

    def rev(self, ref):
        value = self.run('rev-parse', '--verify', ref + '^{commit}').stdout.decode('ascii').strip()
        if not SHA.fullmatch(value):
            raise RuntimeError('Invalid commit ID')
        return value

    def ancestor(self, a, b):
        rc = self.run('merge-base', '--is-ancestor', a, b, check=False).returncode
        if rc not in (0, 1):
            raise RuntimeError('Cannot verify ancestry')
        return rc == 0

    def commits(self, a, b):
        return self.run('rev-list', '--reverse', a + '..' + b).stdout.decode('ascii').splitlines()

    def sensitive_tree(self, sha):
        # Read every new commit tree, including intermediate commits that add then remove a workflow.
        for entry in self.run('ls-tree', '-r', '-z', sha).stdout.split(b'\0'):
            if not entry:
                continue
            meta, raw_path = entry.split(b'\t', 1)
            try:
                path = raw_path.decode('utf-8')
            except UnicodeDecodeError:
                return True
            parts = [unicodedata.normalize('NFKC', x).casefold().rstrip(' .') for x in path.split('/')]
            if (meta.split(b' ', 1)[0] not in (b'100644', b'100755')
                    or '\\' in path or ':' in path or any(ord(c) < 32 or ord(c) == 127 for c in path)
                    or any(not x or x.startswith('.git') or x in ('automation', 'codeowners') for x in parts)):
                return True
        return False

    def assess(self, source, mirror, base):
        if not self.ancestor(BASELINE, mirror) or not self.ancestor(mirror, source):
            return 'rewrite', None
        # Include full history not already approved at bootstrap, even in a manually moved mirror.
        for sha in self.commits(BASELINE, source):
            if self.sensitive_tree(sha):
                return 'sensitive', sha
        if self.ancestor(source, base):
            return 'up-to-date', None
        result = self.run('merge-tree', '--write-tree', base, source, check=False)
        if result.returncode == 1:
            return 'conflict', None
        if result.returncode != 0:
            raise RuntimeError('Could not verify mergeability')
        return 'clean', None

    def push_mirror(self, source, mirror):
        if not self.ancestor(mirror, source):
            raise RuntimeError('Refusing non-fast-forward push')
        ref = 'refs/heads/upstream-main'
        url = 'https://github.com/' + FORK + '.git'
        auth = base64.b64encode(('x-access-token:' + os.environ['GH_TOKEN']).encode()).decode('ascii')
        env = self.env | {'GIT_CONFIG_COUNT': '1', 'GIT_CONFIG_KEY_0': 'http.' + url + '.extraHeader',
                          'GIT_CONFIG_VALUE_0': 'Authorization: Basic ' + auth}
        # Only after proving ancestry: the exact lease prevents racing an external ref change.
        self.run('push', '--no-verify', '--no-follow-tags', '--recurse-submodules=no',
                 '--force-with-lease=' + ref + ':' + mirror, url, source + ':' + ref, env=env)


class Api:
    def __init__(self, repo, *, authenticated=True):
        host = 'https://api.github.com/repos/'
        self.root = host + repo
        self.headers = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'}
        if authenticated:
            self.headers['Authorization'] = 'Bearer ' + os.environ['GH_TOKEN']

    def request(self, endpoint, method='GET', data=None, *, missing=False):
        payload = json.dumps(data, ensure_ascii=False).encode('utf-8') if data is not None else None
        headers = self.headers | ({'Content-Type': 'application/json'} if payload else {})
        req = Request(self.root + ('/' + endpoint if endpoint else ''), data=payload, headers=headers, method=method)
        try:
            with OPENER.open(req, timeout=45) as response:
                return json.load(response)
        except HTTPError as err:
            if missing and err.code == 404:
                return None
            # Caller input and response text are deliberately not dumped into logs.
            raise RuntimeError(f'GitHub API {method} failed (HTTP {err.code})') from None

    def pages(self, endpoint, **query):
        for page in range(1, 101):
            rows = self.request(endpoint + '?' + urlencode(dict(query, page=page, per_page=100)))
            yield from rows
            if len(rows) < 100:
                return
        raise RuntimeError('GitHub pagination safety limit exceeded')
