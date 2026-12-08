"""Static import graph over a project tree: resolve a declared type to the file and
function body that defines it.

Deterministic, single-process, no compiler. Used where one file is not enough: a token
symbol declared in the alert file is implemented somewhere else, and whether a failed
transfer reverts or returns false is decided there.
"""

import re
from pathlib import Path

import triage_scan

IMPORT_RE = re.compile(r'^\s*import\s+(?:[^;]*?\bfrom\s+)?["\']([^"\']+)["\']', re.M)
CONTRACT_RE = re.compile(r"\b(abstract\s+contract|contract|interface|library)\s+(\w+)([^{;]*)\{")
FUNC_RE = re.compile(r"\bfunction\s+(\w+)\s*\(([^;{]*)\)([^{;]*)\{")
DECL_RE = re.compile(r"\b([A-Z]\w*)\s+(?:(?:public|private|internal|immutable|constant|override|virtual)\s+)*(\w+)\s*(?:;|=)")
BASE_RE = re.compile(r"\bis\b(.*)$", re.S)
MOD_RE = re.compile(r"\bmodifier\s+(\w+)\s*([^{;]*)\{")
GUARD_MOD_BODY = re.compile(r"msg\.sender|_checkOwner|_checkRole|_isAuthorized|isAuthorized\s*\(")
GUARD_FN_REVERT = re.compile(r"\brevert\b")
GUARD_FN_CALLER = re.compile(r"(msg\.sender|_checkOwner|_checkRole|_isAuthorized|hasRole|roles\s*\[|_owner)")
GUARD_FN_NAME = re.compile(r"(^|_)(only|check|require|authoriz|ensure|verify)", re.I)

MAX_FILES = 300


def _span(text, open_idx):
    depth = 0
    for i in range(open_idx, len(text)):
        c = text[i]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def _line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def parse_file(path):
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    info = {"path": str(path), "text": text, "imports": IMPORT_RE.findall(text), "contracts": {}}
    for match in CONTRACT_RE.finditer(text):
        kind, name, spec = match.group(1), match.group(2), match.group(3)
        open_idx = match.end() - 1
        close_idx = _span(text, open_idx)
        bases = []
        found = BASE_RE.search(spec)
        if found:
            for part in found.group(1).split(","):
                base = part.strip().split("(")[0].strip()
                if base:
                    bases.append(base)
        funcs = {}
        for fm in FUNC_RE.finditer(text, open_idx, close_idx):
            fname = fm.group(1)
            fbody_open = fm.end() - 1
            if fname in funcs:
                continue
            funcs[fname] = {
                "line": _line_of(text, fm.start()),
                "header": (fm.group(0) or "").split("{")[0].strip(),
                "body": text[fbody_open:_span(text, fbody_open) + 1],
                "body_start": fbody_open,
            }
        mods = {}
        for mm in MOD_RE.finditer(text, open_idx, close_idx):
            mname = mm.group(1)
            mopen = mm.end() - 1
            mods[mname] = {
                "line": _line_of(text, mm.start()),
                "header": (mm.group(0) or "").split("{")[0].strip(),
                "body": text[mopen:_span(text, mopen) + 1],
            }
        info["contracts"][name] = {
            "kind": kind,
            "name": name,
            "bases": bases,
            "line": _line_of(text, match.start()),
            "funcs": funcs,
            "mods": mods,
        }
    return info


def resolve_import(project_root, from_path, spec):
    if spec.startswith("."):
        cand = Path(from_path).parent / spec
        return cand.resolve() if cand.exists() else None
    for prefix, dep in triage_scan.DEPENDENCY_REMAPS.items():
        if spec.startswith(prefix):
            cand = Path(dep) / spec[len(prefix):]
            if cand.exists():
                return cand.resolve()
    vendored = Path(project_root) / spec
    if vendored.exists():
        return vendored.resolve()
    hits = list(Path(project_root).rglob(Path(spec).name))
    return hits[0].resolve() if hits else None


class Graph:
    """Import closure of one entry file, plus helpers to look a type up in it."""

    def __init__(self, project_root, entry):
        self.root = Path(project_root)
        self.entry = str(Path(entry).resolve())
        self.files = {}
        self.missing = []
        self._walk()

    def _roots(self):
        """The project root plus its ancestors, so a leaf folder still finds vendored trees."""
        out = []
        current = Path(self.root)
        for _ in range(4):
            if str(current) not in out:
                out.append(str(current))
            if current.parent == current:
                break
            current = current.parent
        return out

    def _walk(self):
        roots = self._roots()
        queue = [self.entry]
        while queue and len(self.files) < MAX_FILES:
            path = queue.pop(0)
            if path in self.files:
                continue
            info = parse_file(path)
            if info is None:
                continue
            self.files[path] = info
            for spec in info["imports"]:
                target = None
                for root in roots:
                    target = resolve_import(root, path, spec)
                    if target:
                        break
                if target is None:
                    self.missing.append(spec)
                elif str(target) not in self.files:
                    queue.append(str(target))

    def declaration(self, obj):
        """Type name declared for `obj` in the entry file, or None."""
        text = self.files.get(self.entry, {}).get("text") or ""
        best = None
        for match in DECL_RE.finditer(text):
            if match.group(2) == obj:
                best = (match.group(1), _line_of(text, match.start()))
        return best

    def contract(self, name):
        """(info, contract) for a declared contract/interface named `name`."""
        order = [self.entry] + [p for p in self.files if p != self.entry]
        for path in order:
            info = self.files.get(path)
            if not info:
                continue
            if name in info["contracts"]:
                return info, info["contracts"][name]
        return None, None

    def function(self, contract_name, names, depth=4):
        """First body for any of `names`, following the inheritance chain."""
        seen = set()
        queue = [(contract_name, 0)]
        while queue:
            current, level = queue.pop(0)
            if current in seen or level > depth:
                continue
            seen.add(current)
            info, contract = self.contract(current)
            if not contract:
                continue
            for name in names:
                found = contract["funcs"].get(name)
                if found:
                    return {"path": info["path"], "contract": current, "name": name,
                            "line": found["line"], "header": found["header"], "body": found["body"]}
            for base in contract["bases"]:
                queue.append((base, level + 1))
        return None


    def modifier(self, contract_name, names, depth=4):
        """First modifier body for any of `names`, following the inheritance chain."""
        seen = set()
        queue = [(contract_name, 0)]
        while queue:
            current, level = queue.pop(0)
            if current in seen or level > depth:
                continue
            seen.add(current)
            info, contract = self.contract(current)
            if not contract:
                continue
            for name in names:
                found = (contract.get("mods") or {}).get(name)
                if found:
                    return {"path": info["path"], "contract": current, "name": name,
                            "line": found["line"], "header": found["header"], "body": found["body"]}
            for base in contract["bases"]:
                queue.append((base, level + 1))
        return None

    def chain(self, contract_name, depth=4):
        """That contract plus everything it inherits, nearest first."""
        out = []
        seen = set()
        queue = [(contract_name, 0)]
        while queue:
            current, level = queue.pop(0)
            if current in seen or level > depth:
                continue
            seen.add(current)
            info, contract = self.contract(current)
            if not contract:
                continue
            out.append((current, contract))
            for base in contract["bases"]:
                queue.append((base, level + 1))
        return out


def _caller_signal(body, header):
    """A body line that inspects the caller, directly or through a parameter."""
    args = header.split("(", 1)[-1].split(")", 1)[0]
    params = [p for p in re.findall(r"[A-Za-z_]\w*", args) if p not in ("memory", "calldata", "storage", "address", "uint256", "bytes", "bool", "view", "pure")]
    cond = re.compile(r"\b(if|require|assert|revert)\b")
    for line in body.splitlines():
        if GUARD_FN_CALLER.search(line):
            return True
        if not cond.search(line):
            continue
        for p in params:
            if re.search(r"\b" + re.escape(p) + r"\b\s*(==|!=)|\[\s*" + re.escape(p) + r"\s*\]", line):
                return True
    return False


def guard_names(graph):
    """Modifier and internal-function names in the entry file chain that enforce a guard."""
    mods, funcs = set(), set()
    entry = graph.files.get(graph.entry) or {}
    for name in (entry.get("contracts") or {}):
        for cname, contract in graph.chain(name):
            for mname, mod in (contract.get("mods") or {}).items():
                if GUARD_MOD_BODY.search(mod["body"]):
                    mods.add(mname)
            for fname, fn in (contract.get("funcs") or {}).items():
                if re.search(r"\b(public|external)\b", fn["header"]):
                    continue
                body = fn["body"]
                # The name alone is not evidence: `_requireNotPaused` reverts about state, not
                # about the caller. Require a caller signal in the body first.
                if not _caller_signal(body, fn["header"]):
                    continue
                if GUARD_FN_NAME.search(fname) or GUARD_FN_REVERT.search(body):
                    funcs.add(fname)
    return mods, funcs


def graph_for(path, project_root=None):
    """Build a graph from the file that holds the alert."""
    path = Path(path).resolve()
    root = Path(project_root) if project_root else path.parent
    return Graph(root, path)