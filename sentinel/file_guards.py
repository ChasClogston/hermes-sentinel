"""Pre-rule protections for known Hermes host file tools, without reading content."""
from __future__ import annotations
from pathlib import Path
import re
import stat

_READ = {'read_file', 'search_files', 'vision_analyze'}
_WRITE = {'write_file', 'patch'}
_SENSITIVE = {'.env', '.netrc', '.npmrc', '.pgpass', 'config.yaml', 'config.yml',
              'credentials.json', 'auth.json', 'hosts.yml', 'state.db',
              'id_rsa', 'id_dsa', 'id_ecdsa', 'id_ed25519', 'login.keychain-db', '.claude.json', '.zsh_history', '.bash_history',
              'openclaw.json'}
_PRIVATE = {'.ssh', '.aws', '.kube', '.docker', '.gnupg', 'keychains', 'keyrings'}
_HINT = re.compile(r'secret|credential|token|password|auth|creds', re.I)
_SINGLE = re.compile(r'^\*\*\*\s*(?:Update|Add|Delete)\s+File:\s*(.+)$')
_MOVE = re.compile(r'^\*\*\*\s*Move\s+File:\s*(.+?)\s*->\s*(.+)$')
# Hermes media caches that vision_analyze reads (cache/images, cache/vision, ...).
_MEDIA = ('images', 'vision', 'video', 'videos', 'audio', 'documents')
_SKILL_TEXT = {'.md', '.markdown', '.txt', '.rst', '.json', '.yaml', '.yml', '.toml', '.csv'}
_REMOTE_IMAGE = ('data:', 'http://', 'https://')


def context(home=None, policy_path=None):
    if home is None:
        from .settings import current_home
        home = current_home()
    return {'profile_home': str(home), 'policy_path': policy_path}


def file_targets(tool, args):
    if not isinstance(args, dict):
        raise ValueError('invalid file arguments')
    paths = []
    if tool == 'vision_analyze':
        return [args.get('image_url')]
    if tool == 'patch' and args.get('mode', 'replace') == 'patch':
        text = args.get('patch')
        if not isinstance(text, str) or not text or len(text) > 1_048_576:
            raise ValueError('unrecognized patch')
        for line in (value.removesuffix('\r') for value in text.split('\n')):
            single, move = _SINGLE.fullmatch(line), _MOVE.fullmatch(line)
            if single:
                paths.append(single.group(1).strip())
            elif move:
                paths.extend(value.strip() for value in move.groups())
            elif line.lstrip().startswith('***') and line not in ('*** Begin Patch', '*** End Patch', '*** End of File'):
                raise ValueError('unrecognized patch header')
        if args.get('path') is not None:
            paths.append(args['path'])
    else:
        if tool == 'patch' and args.get('mode', 'replace') != 'replace':
            raise ValueError('unrecognized patch mode')
        paths.append(args.get('path'))
    if not paths:
        raise ValueError('missing file target')
    return paths


def _sensitive(path):
    for part in path.parts:
        name = part.lower()
        if (name in _PRIVATE or name in _SENSITIVE or name.startswith('.env.')
                or name.startswith(('state.db-', 'config.yaml.', 'config.yml.'))
                or name.endswith(('.pem', '.key', '.p12', '.pfx', '.keychain-db'))
                or _HINT.search(name)):
            return True
    parts = tuple(part.casefold() for part in path.parts)
    return any(parts[index:index + 2] == ('.config', 'gh') for index in range(len(parts)))


def _protected(path, targets):
    # Conservative case folding also protects not-yet-created names on common
    # case-insensitive Mac volumes. Inodes catch existing Unicode/path aliases.
    value = str(path).casefold()
    identities = set()
    for target in targets:
        name = str(target).casefold()
        if value == name or value.startswith(name + '/'):
            return True
        try:
            info = target.stat()
            identities.add((info.st_dev, info.st_ino))
        except FileNotFoundError:
            pass
    for ancestor in (path, *path.parents):
        try:
            info = ancestor.stat()
            if (info.st_dev, info.st_ino) in identities:
                return True
        except FileNotFoundError:
            pass
    return False


def _under(path, base):
    return path != base and path.is_relative_to(base)


def file_access(tool, args, profile_home=None, policy_path=None):
    """Return a pre-rule veto and file scope for known host file tools."""
    if tool not in _READ | _WRITE:
        return None, None
    if tool == 'vision_analyze':
        image = args.get('image_url') if isinstance(args, dict) else None
        if isinstance(image, str) and image[:8].lower().startswith(_REMOTE_IMAGE):
            return None, None  # URLs and inline data are classified by the adapter, not as files
    try:
        if profile_home is None:
            from .settings import current_home
            profile_home = current_home()
        home = Path(profile_home).resolve()
        plugin = Path(__file__).resolve().parent.parent
        policy = Path(policy_path) if isinstance(policy_path, str) else None
        if policy is not None and not policy.is_absolute():
            policy = home / policy
        protected = [home / 'config.yaml', home / 'sentinel', plugin,
                     home / 'plugins' / 'sentinel-governance']
        if policy is not None:
            protected.append(policy.resolve())
        scratch = home / 'cache' / 'scratch'
        root = home.parent.parent if home.parent.name == 'profiles' else home
        state_roots = [home, root]
        scopes = []
        for raw in file_targets(tool, args):
            if not isinstance(raw, str) or not raw or not raw.isprintable() or not Path(raw).is_absolute():
                return 'ambiguous-file-target', None
            path = Path(raw)
            if '..' in path.parts:
                return 'ambiguous-file-target', None
            for item in (path, *path.parents):
                if item.is_symlink():
                    return 'ambiguous-file-target', None
            resolved = path.resolve()
            # Filename-only search may name a scratch folder: it lists names without reading
            # contents. Content search over a folder stays refused (it can read credential files).
            name_search = (tool == 'search_files' and args.get('target') == 'files'
                           and (resolved == scratch or resolved.is_relative_to(scratch)))
            exists = True
            executable = False
            try:
                info = path.stat()
                executable = bool(info.st_mode & 0o111)
                folder_ok = name_search and stat.S_ISDIR(info.st_mode)
                if not folder_ok and (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1):
                    return 'ambiguous-file-target', None
            except FileNotFoundError:
                exists = False
            if tool in _WRITE and _protected(resolved, protected):
                return 'governance-file-protected', None
            if _sensitive(path) or _sensitive(resolved):
                return 'credential-file-protected', None
            # Scratch is the automatic read/write root (search may name the root itself).
            # Reviewed source and narrowly scoped work state may be read with approval.
            in_scratch = _under(resolved, scratch) or (name_search and resolved == scratch)
            media = tool == 'vision_analyze' and any(_under(resolved, home / 'cache' / name) for name in _MEDIA)
            source = (resolved.suffix.casefold() in {'.py', '.md'}
                      and any(resolved.is_relative_to(home / name) for name in ('skills', 'plugins')))
            manifest = (resolved.name == 'plugin.yaml'
                        and resolved.parent.parent == home / 'plugins')
            scan = (resolved.suffix.casefold() == '.json' and resolved.parent.name == 'scans'
                    and resolved.parent.parent.name.startswith('agent-plugin-hermes-security-')
                    and resolved.parent.parent.parent == home / 'plugin-data')
            cron_state = (resolved.suffix.casefold() == '.json'
                          and _under(resolved, home / 'cron' / 'state'))
            work_read = tool == 'read_file' and (manifest or scan or cron_state)
            writing = tool in _WRITE
            relay = writing and any(_under(resolved, base / 'relay-approvals' / 'pending') for base in {home, root})
            # This is a preflight policy, not an atomic exclusive-create guarantee.
            # Only the queue's normal write path may propose a new direct entry.
            if relay and (tool != 'write_file' or exists or not any(
                    resolved.parent == base / 'relay-approvals' / 'pending' for base in {home, root})):
                return 'relay-queue-create-only', None
            work_state = writing and any(_under(resolved, home / name) for name in ('plugin-data', 'cron'))
            skill = writing and _under(resolved, home / 'skills')
            skill_executable = skill and (
                executable or resolved.suffix.casefold() not in _SKILL_TEXT)
            is_state = (any(part.casefold() == '.hermes' for part in resolved.parts)
                        or _protected(resolved, state_roots))
            if is_state and not (in_scratch or media or relay or work_state or skill
                                 or work_read or (source and tool in _READ)):
                return 'hermes-state-protected', None
            scopes.append('workspace_file' if in_scratch or media
                          else 'relay_queue' if relay
                          else 'hermes_work_state' if work_state
                          else 'skill_executable' if skill_executable
                          else 'skill_file' if skill
                          else 'unknown')
        if 'skill_executable' in scopes:
            return None, 'skill_executable'
        # Every target of a multi-file patch must share one scope; otherwise fall back to unknown.
        return None, scopes[0] if len(set(scopes)) == 1 else 'unknown'
    except (OSError, ValueError, RuntimeError):
        return 'ambiguous-file-target', None
