#!/usr/bin/env python3
"""Zero-dependency Python 3.8+ AST source-range splicing mutation generator.

Never calls ast.unparse on the whole file: splices only the mutated operator
or literal token back into the original UTF-8 bytes so comments (# noqa,
# type: ignore), blank lines, docstrings, quote styles, and CRLF endings
outside the mutated token remain byte-identical.
"""
import argparse
import ast
import json
import re
import sys

COMPARE_SWAPS = {
    ast.Eq: ("==", "!=", "comparison-flip", 2),
    ast.NotEq: ("!=", "==", "comparison-flip", 2),
    ast.Lt: ("<", "<=", "boundary", 4),
    ast.LtE: ("<=", "<", "boundary", 4),
    ast.Gt: (">", ">=", "boundary", 3),
    ast.GtE: (">=", ">", "boundary", 3),
    ast.In: ("in", "not in", "membership-flip", 2),
    ast.NotIn: ("not in", "in", "membership-flip", 2),
    ast.Is: ("is", "==", "identity-flip", 2),
    ast.IsNot: ("is not", "!=", "identity-flip", 2),
}

BINOP_SWAPS = {
    ast.Add: ("+", "-", "arithmetic-flip", 5),
    ast.Sub: ("-", "+", "arithmetic-flip", 5),
    ast.Mult: ("*", "/", "arithmetic-flip", 5),
    ast.Div: ("/", "*", "arithmetic-flip", 5),
    ast.FloorDiv: ("//", "*", "arithmetic-flip", 5),
}

BOOLOP_SWAPS = {
    ast.And: ("and", "or", "boolean-logic", 1),
    ast.Or: ("or", "and", "boolean-logic", 1),
}

SINGLETON_VALUES = (None, True, False)


def _is_singleton_constant(node):
    return isinstance(node, ast.Constant) and any(node.value is v for v in SINGLETON_VALUES)


def _line_byte_starts(raw_bytes):
    starts = [0]
    for line in raw_bytes.splitlines(keepends=True):
        starts.append(starts[-1] + len(line))
    return starts


def _byte_offset(starts, lineno, col_offset):
    return starts[lineno - 1] + col_offset


def _byte_to_line_col(starts, offset):
    lo, hi = 0, len(starts) - 2
    while lo <= hi:
        mid = (lo + hi) // 2
        if starts[mid] <= offset < starts[mid + 1]:
            return mid + 1, offset - starts[mid]
        if offset < starts[mid]:
            hi = mid - 1
        else:
            lo = mid + 1
    idx = max(0, len(starts) - 2)
    return idx + 1, offset - starts[idx]


def _find_operator_span(raw_bytes, left_end, right_start, token_text):
    segment = raw_bytes[left_end:right_start]
    # Mask comments so we never match an operator inside a trailing `# ...`.
    text = segment.decode("utf-8", errors="ignore")
    masked_chars = []
    in_comment = False
    for ch in text:
        if ch == "#":
            in_comment = True
        if in_comment:
            masked_chars.append(" " if ch != "\n" else "\n")
        else:
            masked_chars.append(ch)
            if ch == "\n":
                in_comment = False
    masked = "".join(masked_chars)

    if token_text == "not in":
        pattern = r"\bnot\s+in\b"
    elif token_text == "is not":
        pattern = r"\bis\s+not\b"
    elif token_text.isalpha():
        pattern = r"\b" + re.escape(token_text) + r"\b"
    elif token_text == "+":
        pattern = r"(?<!\+)\+(?!\+|=" + ")"
    elif token_text == "-":
        pattern = r"(?<!-)-(?!-|=|>)"
    elif token_text == "*":
        pattern = r"(?<!\*)\*(?!\*|=)"
    elif token_text == "/":
        pattern = r"(?<!/)/(?!/|=)"
    elif token_text == "//":
        pattern = r"//(?!=)"
    else:
        pattern = re.escape(token_text)

    match = re.search(pattern, masked)
    if not match:
        return None
    start_byte = left_end + len(text[: match.start()].encode("utf-8"))
    end_byte = left_end + len(text[: match.end()].encode("utf-8"))
    return start_byte, end_byte


def generate_mutants(source, target_lines, max_mutants):
    raw_bytes = source.encode("utf-8")
    starts = _line_byte_starts(raw_bytes)
    tree = ast.parse(source)
    target_set = set(int(n) for n in target_lines)

    while_tests = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.While):
            while_tests.add(id(node.test))

    candidates = []

    def add_candidate(start_b, end_b, kind, priority, after_text):
        line, col = _byte_to_line_col(starts, start_b)
        if line not in target_set:
            return
        end_line, end_col = _byte_to_line_col(starts, end_b)
        before_text = raw_bytes[start_b:end_b].decode("utf-8")
        mutated_bytes = raw_bytes[:start_b] + after_text.encode("utf-8") + raw_bytes[end_b:]
        candidates.append({
            "line": line,
            "col": col,
            "endLine": end_line,
            "endCol": end_col,
            "kind": kind,
            "priority": priority,
            "before": before_text,
            "after": after_text,
            "mutatedSource": mutated_bytes.decode("utf-8"),
        })

    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            left = node.left
            for op, right in zip(node.ops, node.comparators):
                op_type = type(op)
                if op_type in COMPARE_SWAPS:
                    if op_type in (ast.Is, ast.IsNot):
                        if _is_singleton_constant(left) or _is_singleton_constant(right):
                            left = right
                            continue
                    token, after, kind, prio = COMPARE_SWAPS[op_type]
                    l_end = _byte_offset(starts, left.end_lineno, left.end_col_offset)
                    r_start = _byte_offset(starts, right.lineno, right.col_offset)
                    span = _find_operator_span(raw_bytes, l_end, r_start, token)
                    if span:
                        add_candidate(span[0], span[1], kind, prio, after)
                left = right

        elif isinstance(node, ast.BoolOp):
            op_type = type(node.op)
            if op_type in BOOLOP_SWAPS:
                token, after, kind, prio = BOOLOP_SWAPS[op_type]
                for i in range(len(node.values) - 1):
                    left = node.values[i]
                    right = node.values[i + 1]
                    l_end = _byte_offset(starts, left.end_lineno, left.end_col_offset)
                    r_start = _byte_offset(starts, right.lineno, right.col_offset)
                    span = _find_operator_span(raw_bytes, l_end, r_start, token)
                    if span:
                        add_candidate(span[0], span[1], kind, prio, after)

        elif isinstance(node, ast.BinOp):
            op_type = type(node.op)
            if op_type in BINOP_SWAPS:
                token, after, kind, prio = BINOP_SWAPS[op_type]
                l_end = _byte_offset(starts, node.left.end_lineno, node.left.end_col_offset)
                r_start = _byte_offset(starts, node.right.lineno, node.right.col_offset)
                span = _find_operator_span(raw_bytes, l_end, r_start, token)
                if span:
                    add_candidate(span[0], span[1], kind, prio, after)

        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            if node.value is True and id(node) in while_tests:
                continue
            s_b = _byte_offset(starts, node.lineno, node.col_offset)
            e_b = _byte_offset(starts, node.end_lineno, node.end_col_offset)
            add_candidate(s_b, e_b, "literal-bool", 6, "False" if node.value else "True")

    candidates.sort(key=lambda c: (c["priority"], c["line"], c["col"]))
    for c in candidates:
        c.pop("priority", None)
    return candidates[: max(0, int(max_mutants))]


def main():
    parser = argparse.ArgumentParser(description="DFC Python AST range-splicing mutator")
    parser.add_argument("--file", required=True, help="Path to Python source file")
    parser.add_argument("--lines", required=True, help="JSON array of 1-based line numbers")
    parser.add_argument("--max", dest="max_mutants", type=int, default=15, help="Maximum mutants")
    args = parser.parse_args()

    try:
        target_lines = json.loads(args.lines)
        if not isinstance(target_lines, list):
            raise ValueError("--lines must be a JSON array")
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2

    with open(args.file, "rb") as fh:
        raw = fh.read()
    # utf-8-sig strips a leading BOM so ast.parse() does not raise
    # SyntaxError: invalid non-printable character U+FEFF; the byte-exact
    # prefix is restored on each mutant below.
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    source = raw.decode("utf-8-sig")

    try:
        mutants = generate_mutants(source, target_lines, args.max_mutants)
    except SyntaxError as exc:
        print(json.dumps({"error": f"SyntaxError: {exc}"}), file=sys.stderr)
        return 1

    if has_bom:
        for mutant in mutants:
            mutant["mutatedSource"] = "\ufeff" + mutant["mutatedSource"]

    print(json.dumps(mutants))
    return 0


if __name__ == "__main__":
    sys.exit(main())
