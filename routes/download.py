"""
SubZero Project ZIP Bundle Generator Blueprint.
Safely archives clean source files under .runtime/ with locking and atomic replacement.
"""
__author__ = "SubZero Community"

import os
import tempfile
import threading
import zipfile
from pathlib import Path

from flask import Blueprint, send_file

download_bp = Blueprint('download', __name__)
_ZIP_LOCK = threading.Lock()

_EXCLUDE_DIRS = frozenset({
    '__pycache__', '.git', '.runtime', '.pytest_cache', '.venv',
    'bin', 'scratch', 'history_data', '.mypy_cache', '.ruff_cache',
})
_EXCLUDE_EXTENSIONS = frozenset({
    '.pyc', '.pyo', '.pyd', '.zip', '.tmp', '.db', '.sqlite', '.sqlite3',
    '.pem', '.key', '.pfx', '.p12', '.log', '.env',
})
_EXCLUDE_BASENAMES = frozenset({'.env', '.env.local', '.env.production', '.env.development', '2.6'})
_TRACKED_EXTENSIONS = frozenset({
    '.py', '.html', '.css', '.js', '.md', '.bat', '.sh', '.txt',
    '.json', '.toml', '.yml', '.yaml', '.cfg', '.ini',
})


def _should_exclude_file(filename: str) -> bool:
    low = filename.lower()
    if low in _EXCLUDE_BASENAMES or low.startswith('.env.'):
        return True
    if any(low.endswith(ext) for ext in _EXCLUDE_EXTENSIONS):
        return True
    return False


def _generate_project_zip(output_path: Path) -> None:
    project_dir = Path(__file__).resolve().parents[1]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix='subzero_zip_', suffix='.tmp', dir=str(output_path.parent))
    os.close(fd)
    temp_zip = Path(tmp_name)
    try:
        with zipfile.ZipFile(temp_zip, 'w', zipfile.ZIP_DEFLATED) as zf:
            for root, dirs, files in os.walk(project_dir):
                dirs[:] = sorted(d for d in dirs if d not in _EXCLUDE_DIRS)
                for f in sorted(files):
                    if _should_exclude_file(f):
                        continue
                    file_path = Path(root) / f
                    arcname = Path(project_dir.name) / file_path.relative_to(project_dir)
                    zf.write(file_path, arcname)
        os.replace(str(temp_zip), str(output_path))
    except Exception:
        try:
            if temp_zip.exists():
                temp_zip.unlink()
        except OSError:
            pass
        raise


def _is_zip_stale(zip_path: Path, project_dir: Path) -> bool:
    """Checks whether the cached zip is missing or older than any tracked project file."""
    if not zip_path.is_file():
        return True
    try:
        zip_mtime = zip_path.stat().st_mtime
        for root, dirs, files in os.walk(project_dir):
            dirs[:] = [d for d in dirs if d not in _EXCLUDE_DIRS]
            for f in files:
                if _should_exclude_file(f):
                    continue
                if any(f.lower().endswith(ext) for ext in _TRACKED_EXTENSIONS) or f in ('Dockerfile', 'subzero'):
                    if (Path(root) / f).stat().st_mtime > zip_mtime:
                        return True
        return False
    except Exception:
        return True


@download_bp.get('/api/download/zip')
def download_project_zip():
    """Provides instant one-click download of the complete clean project archive."""
    project_dir = Path(__file__).resolve().parents[1]
    zip_path = project_dir / '.runtime' / 'SubZero_Pro.zip'
    with _ZIP_LOCK:
        if _is_zip_stale(zip_path, project_dir):
            _generate_project_zip(zip_path)
    return send_file(
        str(zip_path),
        mimetype='application/zip',
        as_attachment=True,
        download_name='SubZero_Pro.zip',
    )
