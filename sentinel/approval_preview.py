"""Bounded previews for structured one-invocation approvals; never journal them."""
from urllib.parse import urlsplit

from .audit_detail import approval_command
from .engine import canonical_destination
from .file_guards import file_targets

STRUCTURED_APPROVAL_TOOLS = frozenset({
    'read_file', 'write_file', 'patch', 'search_files',
    'web_search', 'web_extract', 'vision_analyze',
})
_MAX_PREVIEW = 1000


def _url_ok(value):
    if not isinstance(value, str) or not value.lower().startswith(('https://', 'http://')):
        return False
    if any(ch.isspace() or ch == '\\' for ch in value):
        return False
    try:
        parsed = urlsplit(value)
        return (parsed.username is None and parsed.password is None
                and canonical_destination(value)[1] != 'unknown')
    except (ValueError, UnicodeError):
        return False


def structured_preview(tool, args, action):
    """Render explicit destinations without showing write bodies or image bytes."""
    try:
        if tool in {'read_file', 'write_file', 'patch', 'search_files'}:
            if tool in {'write_file', 'patch'} and args.get('cross_profile', False) is not False:
                return None
            rows = [('Path', path) for path in dict.fromkeys(file_targets(tool, args))]
            if tool == 'search_files':
                target = args.get('target', 'content')
                if target not in ('content', 'files'):
                    return None
                rows.extend([('Search scope', target), ('Pattern', args.get('pattern'))])
                if args.get('file_glob') is not None:
                    rows.append(('File filter', args['file_glob']))
        elif tool == 'web_search':
            rows = [('Query sent to web search', args.get('query'))]
        elif tool == 'web_extract':
            urls = args.get('urls')
            if not isinstance(urls, list) or not 1 <= len(urls) <= 5 or not all(map(_url_ok, urls)):
                return None
            rows = [('Requested URL', url) for url in urls]
        elif tool == 'vision_analyze':
            if action.destination is not None:
                if not _url_ok(action.destination):
                    return None
                rows = [('Requested image URL', action.destination)]
            elif action.source_class == 'inline_image':
                return None
            else:
                rows = [('Image path', args.get('image_url'))]
        else:
            return None
        # Bound total input before passing any detail to the redactor.
        if any(not isinstance(value, str) for _, value in rows):
            return None
        if sum(len(label) + len(value) + 3 for label, value in rows) > _MAX_PREVIEW:
            return None
        if not all(approval_command(value) == value for _, value in rows):
            return None
        return '\n'.join(f'{label}: {value}' for label, value in rows)
    except (TypeError, ValueError):
        return None
