import ast

# High-risk function calls often associated with injection or RCE vulnerabilities
DANGEROUS_CALLS = {
    "eval", "exec", "compile", "system", "popen",
    "execute", "executemany", "loads", "load", "Popen", "run", "call"
}


def extract_code_slices(source_code: str) -> list[dict]:
    # Parse Python code into AST and extract function-level slices with risk hints
    try:
        tree = ast.parse(source_code)
    except SyntaxError as e:
        return [{
            "name": "module_syntax_error",
            "start_line": e.lineno or 1,
            "end_line": e.lineno or 1,
            "code": source_code,
            "risky_calls": ["SyntaxError"],
        }]

    lines = source_code.splitlines()
    slices = []

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            start = node.lineno
            end = getattr(node, "end_lineno", start)
            func_code = "\n".join(lines[start - 1:end])

            risky_found = []
            for subnode in ast.walk(node):
                if isinstance(subnode, ast.Call):
                    call_name = _get_call_name(subnode.func)
                    if call_name in DANGEROUS_CALLS:
                        risky_found.append(call_name)

            slices.append({
                "name": node.name,
                "start_line": start,
                "end_line": end,
                "code": func_code,
                "risky_calls": list(set(risky_found)),
            })

    # Fallback if code has top-level statements outside functions
    if not slices and source_code.strip():
        slices.append({
            "name": "module_level",
            "start_line": 1,
            "end_line": len(lines),
            "code": source_code,
            "risky_calls": [],
        })

    return slices


def _get_call_name(func_node: ast.AST) -> str:
    # Helper to extract function or method name from an AST Call node
    if isinstance(func_node, ast.Name):
        return func_node.id
    if isinstance(func_node, ast.Attribute):
        return func_node.attr
    return ""