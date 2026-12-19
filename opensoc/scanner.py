"""Optional YARA wrapper for scanning a single local regular file."""
from pathlib import Path


def scan(file, rules):
    source = Path(file)
    if source.is_symlink() or not source.is_file():
        raise ValueError("Expected a regular, non-symlink file")
    if source.stat().st_size > 50 * 1024 * 1024:
        raise ValueError("File exceeds the 50 MiB scan limit")
    try:
        import yara
    except ImportError as exc:
        raise ValueError("Install the optional YARA dependency: pip install '.[yara]'") from exc
    try:
        compiled = yara.compile(filepath=str(rules), includes=False)
        matches = compiled.match(filepath=str(source), timeout=10)
    except yara.Error as exc:
        raise ValueError(f"YARA scan failed: {exc}") from exc
    return [{"rule": match.rule, "namespace": match.namespace, "tags": match.tags} for match in matches]
