"""Intake for multi-file Solidity projects: import graph, target pick, zip unpacking.

Standard library only, and no compiler here: triage_scan owns solc and the remap
list, and hands its dependency roots (import prefix -> directory) to this module as
plain data. That keeps one source of truth for where third-party imports live.

Three jobs:
  preflight()      parse every import, resolve it against the project and the
                   bundled dependency trees, and name what is missing;
  select_targets() pick the files worth scanning (entry points first);
  extract_zip()    unpack an uploaded archive safely under a size budget.
"""
import io
import posixpath
import re
import zipfile
from pathlib import Path

MAX_ZIP_BYTES = 20 * 1024 * 1024
MAX_UNCOMPRESSED_BYTES = 80 * 1024 * 1024
MAX_SOL_FILES = 400
MAX_FILE_BYTES = 1024 * 1024
MAX_ENTRIES = 4000
MAX_GRAPH_FILES = 3000

# Directories holding vendored code, build output or tests: imports may resolve
# through them, but scanning them as targets only buys noise and compile time.
SKIP_DIRS = {"node_modules", ".git", "out", "cache", "artifacts", "build", "dist",
             "coverage", ".github", "test", "tests", "script", "scripts"}

BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.S)
LINE_COMMENT = re.compile(r"//[^\n]*")
IMPORT_RE = re.compile(r"""^\s*import\s+(?:[^"';]*?\bfrom\s+)?["']([^"'\n]+)["']""", re.M)
PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
CONTRACT_RE = re.compile(r"^\s*(?:abstract\s+)?contract\s+\w+", re.M)


def strip_comments(text):
    return LINE_COMMENT.sub("", BLOCK_COMMENT.sub("", text))


def imports_of(text):
    seen, out = set(), []
    for literal in IMPORT_RE.findall(text):
        literal = literal.strip()
        if literal and literal not in seen:
            seen.add(literal)
            out.append(literal)
    return out


def pragma_of(text):
    match = PRAGMA_RE.search(text)
    return match.group(1).strip() if match else ""


def norm_rel(rel):
    rel = posixpath.normpath(str(rel).replace("\\", "/"))
    return "" if rel in (".", "") else rel.lstrip("/")


def sol_files(root, limit=MAX_GRAPH_FILES):
    """Every .sol below root, as posix paths relative to root."""
    root = Path(root)
    found = []
    for path in sorted(root.rglob("*.sol")):
        if not path.is_file():
            continue
        rel = norm_rel(path.relative_to(root).as_posix())
        if any(part.lower() == ".git" for part in rel.split("/")[:-1]):
            continue
        found.append(rel)
        if len(found) >= limit:
            break
    return found


def _inside(root, rel):
    return (Path(root) / rel).is_file()


def resolve_import(literal, importer, root, dep_roots):
    """Resolve one import literal; returns {import, kind, path, ok, message}."""
    literal = (literal or "").strip()
    missing = {"import": literal, "kind": "unresolved", "path": None, "ok": False,
               "message": "unresolved import %s (imported by %s)" % (literal, importer)}
    if not literal:
        return missing
    if literal.startswith("."):
        candidate = norm_rel(posixpath.join(posixpath.dirname(importer), literal))
        if not candidate or candidate.startswith(".."):
            return dict(missing, message="import escapes the project root: %s (imported by %s)"
                                            % (literal, importer))
        for option in (candidate, candidate + ".sol"):
            if _inside(root, option):
                return {"import": literal, "kind": "project", "path": option, "ok": True, "message": ""}
        return missing
    for option in (norm_rel(literal), norm_rel(literal) + ".sol"):
        if option and _inside(root, option):
            return {"import": literal, "kind": "project", "path": option, "ok": True, "message": ""}
    for prefix, dep_root in dep_roots.items():
        if literal.startswith(prefix):
            candidate = Path(dep_root) / literal[len(prefix):]
            if candidate.is_file():
                return {"import": literal, "kind": "dependency", "path": str(candidate),
                        "ok": True, "message": ""}
    return missing


def preflight(root, files, dep_roots):
    """Per-file import table: what resolves, what does not, and a few features for ranking."""
    root = Path(root)
    table = {}
    for rel in files:
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            table[rel] = {"imports": [], "problems": ["cannot read %s: %s" % (rel, exc)],
                          "declares_contract": False, "pragma": ""}
            continue
        body = strip_comments(text)
        imports = [resolve_import(literal, rel, root, dep_roots) for literal in imports_of(body)]
        table[rel] = {
            "imports": imports,
            "problems": [imp["message"] for imp in imports if not imp["ok"]],
            "declares_contract": bool(CONTRACT_RE.search(body)),
            "pragma": pragma_of(body),
        }
    return table


def transitive_problems(table, rel, seen=None):
    """Import problems anywhere in this file's closure (cycles cannot loop)."""
    seen = set() if seen is None else seen
    if rel in seen:
        return []
    seen.add(rel)
    entry = table.get(rel) or {}
    problems = list(entry.get("problems") or [])
    for imp in entry.get("imports") or []:
        if imp.get("ok") and imp.get("kind") == "project":
            problems.extend(transitive_problems(table, imp["path"], seen))
    return problems


def unique(messages):
    seen, out = set(), []
    for message in messages:
        if message not in seen:
            seen.add(message)
            out.append(message)
    return out


def _rank(table, rel):
    entry = table.get(rel) or {}
    return (not entry.get("declares_contract"), rel.count("/"), rel.lower())


def select_targets(table, files, max_targets=12, explicit=None):
    """Files to scan: entry points (imported by nobody) first, capped; returns (targets, skipped)."""
    if explicit:
        wanted = [norm_rel(item) for item in explicit if item.strip()]
        return [rel for rel in wanted if rel in table], [rel for rel in wanted if rel not in table]
    imported = set()
    for entry in table.values():
        for imp in entry["imports"]:
            if imp["ok"] and imp["kind"] == "project":
                imported.add(imp["path"])
    pool = [rel for rel in files
            if not any(part.lower() in SKIP_DIRS for part in rel.split("/")[:-1])]
    entries = [rel for rel in pool if rel not in imported]
    leaves = [rel for rel in pool if rel in imported]
    ordered = sorted(entries, key=lambda r: _rank(table, r)) + sorted(leaves, key=lambda r: _rank(table, r))
    return ordered[:max_targets], ordered[max_targets:]


def _safe_member(name):
    """Reject absolute, drive-qualified and parent-escaping archive members."""
    clean = name.replace("\\", "/")
    if not clean or clean.startswith("/") or re.match(r"^[A-Za-z]:", clean):
        raise ValueError("archive member has an absolute path: %s" % name)
    parts = [part for part in clean.split("/") if part not in ("", ".")]
    if any(part == ".." for part in parts):
        raise ValueError("archive member escapes the project: %s" % name)
    return "/".join(parts)


def _top_level(path):
    parts = path.split("/")
    return parts[0] if len(parts) > 1 else ""


def project_root(extracted):
    """Descend into a single wrapping directory, so 'proj/src/X.sol' resolves like 'src/X.sol'."""
    extracted = Path(extracted)
    tops = {_top_level(path) for path in sol_files(extracted, limit=200)}
    if "" in tops or len(tops) != 1:
        return extracted
    return extracted / tops.pop()


def extract_zip(data, dest):
    """Unpack a .zip under dest with zip-slip, bombs and size budgets enforced."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    if len(data) > MAX_ZIP_BYTES:
        raise ValueError("zip is %d KB; the limit is %d KB" % (len(data) // 1024, MAX_ZIP_BYTES // 1024))
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ValueError("not a readable .zip archive")
    with archive:
        infos = [info for info in archive.infolist() if not info.is_dir()]
        if len(infos) > MAX_ENTRIES:
            raise ValueError("zip holds %d entries; the limit is %d" % (len(infos), MAX_ENTRIES))
        sol = [info for info in infos if info.filename.lower().endswith(".sol")]
        if len(sol) > MAX_SOL_FILES:
            raise ValueError("zip holds %d .sol files; the limit is %d" % (len(sol), MAX_SOL_FILES))
        if not sol:
            raise ValueError("zip holds no .sol file")
        plan, total, skipped = [], 0, []
        for info in infos:
            member = _safe_member(info.filename)
            if not member:
                continue
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                skipped.append({"member": member, "reason": "symlink"})
                continue
            if info.file_size > MAX_FILE_BYTES:
                if member.lower().endswith(".sol"):
                    raise ValueError("%s is %d KB; the per-file limit is %d KB"
                                     % (member, info.file_size // 1024, MAX_FILE_BYTES // 1024))
                skipped.append({"member": member, "reason": "larger than %d KB" % (MAX_FILE_BYTES // 1024)})
                continue
            total += info.file_size
            if total > MAX_UNCOMPRESSED_BYTES:
                raise ValueError("zip expands to more than %d MB" % (MAX_UNCOMPRESSED_BYTES // (1024 * 1024)))
            plan.append((info, member))
        written = []
        for info, member in plan:
            target = dest / member
            target.parent.mkdir(parents=True, exist_ok=True)
            resolved = target.resolve()
            if dest.resolve() not in resolved.parents and resolved != dest.resolve():
                raise ValueError("archive member escapes the project: %s" % info.filename)
            target.write_bytes(archive.read(info))
            written.append(member)
    root = project_root(dest)
    return {"dest": dest, "root": root, "files": written,
            "sol_files": [rel for rel in sol_files(root)], "skipped": skipped, "bytes": total}
