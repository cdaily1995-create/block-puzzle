"""Mirror upstream and offer a fork-local PR without ever checking out upstream."""
import os

from sync_core import Api, BASELINE, FORK, UPSTREAM, Git


def synchronize():
    if os.environ.get('GITHUB_REPOSITORY') != FORK or os.environ.get('GITHUB_REF') != 'refs/heads/main':
        raise RuntimeError('Use the fork default branch only')
    api = Api(FORK)
    with Git() as git:
        source, mirror, base = git.refs()
        if base != os.environ['GITHUB_SHA']:
            raise RuntimeError('Fork main changed after dispatch; rerun on current main')
        if not git.ancestor(BASELINE, base):
            raise RuntimeError('Fork main no longer contains the bootstrap commit')
        workflows = git.run('ls-tree', '-r', '--name-only', '-z', base, '--', '.github/workflows').stdout
        if workflows != b'.github/workflows/upstream-sync.yml\0':
            raise RuntimeError('Unexpected workflow files in fork main; review before synchronizing')
        status, blocked = git.assess(source, mirror, base)
        print(f'source={source} mirror={mirror} fork_main={base} status={status}')
        if status in ('rewrite', 'sensitive'):
            raise RuntimeError(f'Sync blocked: {status}' + (f' in {blocked}' if blocked else ''))
        if source != mirror:
            git.push_mirror(source, mirror)
            print(f'Mirror advanced to {source}')
        if status == 'conflict':
            raise RuntimeError('Merge conflict; fork main unchanged. See the private monitor.')
        if status == 'up-to-date':
            print('Fork main already contains upstream; no PR needed.')
            return
        head = 'upstream-main'
        owner = FORK.split('/')[0]
        pulls = list(api.pages('pulls', state='open', base='main', head=f'{owner}:{head}'))
        if pulls:
            if len(pulls) != 1 or pulls[0]['head']['repo']['full_name'] != FORK:
                raise RuntimeError('Unexpected matching pull requests')
            print(f'Existing fork sync PR #{pulls[0]["number"]} tracks the updated mirror.')
            return
        pr = api.request('pulls', 'POST', {
            'title': 'Sync upstream main', 'head': head, 'base': 'main',
            'body': f'Review the changes from [{UPSTREAM}](https://github.com/{UPSTREAM}/commits/main). '
                    'This PR does not merge automatically. Use a merge commit to preserve upstream ancestry.'})
        print(f'Opened fork sync PR #{pr["number"]}')


if __name__ == '__main__':
    synchronize()
