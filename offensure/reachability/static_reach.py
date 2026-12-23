"""Static reachability from entry points using an objdump call graph."""
import re
import subprocess
from functools import lru_cache

def _disassembly(binary: str) -> str:
    result = subprocess.run(["objdump", "-d", "-C", binary], capture_output=True,
                            text=True, check=False)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "objdump failed")
    return result.stdout

def list_functions(binary: str) -> list:
    result = subprocess.run(["nm", "-C", "--defined-only", binary],
                            capture_output=True, text=True, check=False)
    if result.returncode:
        raise RuntimeError(result.stderr.strip() or "nm failed")
    functions = []
    for line in result.stdout.splitlines():
        parts = line.split(maxsplit=2)
        if len(parts) == 3 and parts[1] in ("T", "t", "W", "w"):
            functions.append(parts[2])
    return functions

def build_call_graph(binary: str) -> dict:
    graph = {}
    current = None
    for line in _disassembly(binary).splitlines():
        header = re.match(r"^\s*[0-9a-fA-F]+ <(.+)>:$", line)
        if header:
            current = header.group(1)
            graph.setdefault(current, set())
            continue
        if current is None:
            continue
        # Direct calls are represented as call/callq followed by a symbol annotation.
        if re.search(r"\bcallq?\b", line):
            target = re.search(r"<([^>]+)>", line)
            if target:
                graph[current].add(target.group(1).split("+0x", 1)[0])
    return graph

def get_callees(binary: str, func: str) -> list:
    return sorted(build_call_graph(binary).get(func, set()))

def get_callers(binary: str, func: str) -> list:
    graph = build_call_graph(binary)
    return sorted(caller for caller, callees in graph.items() if func in callees)

def is_reachable_from(binary: str, target: str, entry: str = "main", depth: int = 20) -> bool:
    """Return whether target is reachable by following caller -> callee edges."""
    if depth < 0:
        raise ValueError("depth must be non-negative")
    graph = build_call_graph(binary)
    target = target.removesuffix("+0x0")
    frontier, visited = [entry], set()
    for _ in range(depth + 1):
        next_frontier = []
        for function in frontier:
            if function in visited:
                continue
            visited.add(function)
            if function == target or function.split("(", 1)[0] == target.split("(", 1)[0]:
                return True
            next_frontier.extend(graph.get(function, ()))
        frontier = next_frontier
        if not frontier:
            break
    return False
