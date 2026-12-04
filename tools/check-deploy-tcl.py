#!/usr/bin/env python3
"""Find exec and hidden failures in the Tcl the template runs on a BIG-IP.

Checks the implementation block (without the embedded iRules) and the Tcl blocks of the
form. Every exec fails: a BIG-IP user without exec cannot deploy. A catch fails when it
hides an error. A catch passes in one of three ways:

  1. it captures the error into a variable and the unit then reads that variable;
  2. a comment directly above it starts with "# Not known:" and says what stays unknown;
  3. its script only writes output (puts or tmsh::log).

Findings are compared with tests/known-failures.txt as a multiset. A finding that is not
listed and a listed entry that no longer fails both make the run fail.

A BIG-IP runs this code in Tcl 8.4.6, so it also fails the Tcl 8.5+ constructs that
tools/lint-irules.sh refuses in iRules, read from that script. Differences: puts is allowed,
exec is left to the exec check, and file is refused.

Usage: tools/check-deploy-tcl.py [--template FILE] [--known FILE] [--lint-script FILE]
Exit status: 0 nothing unlisted or stale, 1 otherwise, 2 the input could not be read.
"""

import argparse
import re
import sys
from collections import Counter, namedtuple
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

Unit = namedtuple("Unit", "name first_line text")
Finding = namedtuple("Finding", "kind key line why")

WHY = {
    "catch": 'a catch must use its error, have "# Not known: ..." directly above it, or only write output',
    "exec": "the template must not call exec: a BIG-IP without it refuses the deploy",
    "tcl84": "the deploy and form interpreters of a BIG-IP lack this command, form or {*}, or refuse it for some roles (file and open for Resource Administrator and Manager)",
}
DEPLOY_DROPPED = ("puts", "exec")
DEPLOY_ADDED = ("file",)
COMMAND = re.compile(r"(?:^[ \t]*|[\[;{][ \t]*)(?:::)?(exec|catch)(?=[ \t{])", re.MULTILINE)
PROC = re.compile(r"^proc (\S+)\s")
FIELD = re.compile(r"^\s*(choice|multichoice)\s+(\w+)\b.*\btcl \{\s*$")
TCL_END = re.compile(r"\btcl \{\s*$")
SECTION = re.compile(r"^\s*section (\w+) \{")


def collapse(text):
    return " ".join(text.split())


def braced_end(text, start):
    """Index of the } that closes the { at text[start]; a backslash skips the next character."""
    depth, i = 0, start
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise ValueError("unterminated braced word at character %d" % start)


def word_end(text, start):
    """Index just past the word that starts at the first non-blank at or after start."""
    i = start
    while i < len(text) and text[i] in " \t":
        i += 1
    if i >= len(text) or text[i] in "\r\n":
        raise ValueError("a word is missing")
    if text[i] == "{":
        return braced_end(text, i) + 1
    while i < len(text) and not text[i].isspace():
        i += 1
    return i


def blank(text):
    return re.sub(r"[^\n]", " ", text)


def find_line(lines, wanted, start=0):
    for i in range(start, len(lines)):
        if lines[i].strip() == wanted:
            return i
    raise ValueError("the template has no line %r" % wanted)


def code_units(template):
    lines = template.replace("\r", "").split("\n")
    first = find_line(lines, "implementation {") + 1
    last = find_line(lines, "macro {", first)
    skip_from = find_line(lines, "# iRule bodies", first)
    skip_to = find_line(lines, "# Create or update each iRule", skip_from)
    if not first <= skip_from < skip_to < last:
        raise ValueError("the iRule bodies are not inside the implementation block")
    impl = "\n".join("" if skip_from <= i <= skip_to else lines[i] for i in range(first, last))
    units = []
    for number, line in enumerate(impl.split("\n")):
        match = PROC.match(line)
        if not match:
            continue
        start = len(impl) - len("\n".join(impl.split("\n")[number:]))
        end = word_end(impl, word_end(impl, word_end(impl, start + 4)))
        units.append(Unit(match.group(1), first + 1 + number, impl[start:end]))
        impl = impl[:start] + blank(impl[start:end]) + impl[end:]
    units.insert(0, Unit("implementation", first + 1, impl))
    return units + presentation_units(lines)


def presentation_units(lines):
    begin = find_line(lines, "presentation {")
    text = "\n".join(lines[begin:])
    units, section, offset = [], "", 0
    for number, line in enumerate(text.split("\n")):
        next_line = offset + len(line) + 1
        field = FIELD.match(line)
        if SECTION.match(line):
            section = SECTION.match(line).group(1)
        elif field:
            end = braced_end(text, text.rindex("{", offset, next_line))
            units.append(Unit("presentation %s.%s" % (section, field.group(2)), begin + number + 2,
                              text[next_line:end]))
        offset = next_line
    for number, line in enumerate(text.split("\n")):
        if TCL_END.search(line) and not FIELD.match(line):
            raise ValueError("line %d: a tcl block on a field the check does not read: %s" % (begin + number + 1, collapse(line)))
    return units


def mask_comments(text):
    return "\n".join(blank(l) if l.lstrip().startswith("#") else l for l in text.split("\n"))


def commands(script):
    """The commands of a script: split on newlines and on ; outside braces, brackets and quotes."""
    parts, depth, quoted, current, i = [], 0, False, "", 0
    while i < len(script):
        c = script[i]
        if c == "\\":
            current += script[i:i + 2]
            i += 2
            continue
        if c == '"' and depth <= 0:
            quoted = not quoted
        depth += (c in "{[") - (c in "}]")
        if depth <= 0 and not quoted and c in "\n;":
            parts.append(current)
            current = ""
        else:
            current += c
        i += 1
    return [p.strip() for p in parts + [current] if p.strip()]


def only_output(script):
    return all(re.match(r"(puts|tmsh::log)(\s|$)", c) for c in commands(script))


def parse_catch(text, at):
    """(script, end of the catch command, variable or None) for the catch word at `at`."""
    start = at + len("catch")
    script_end = word_end(text, start)
    raw = text[start:script_end].strip()
    script = raw[1:-1] if raw.startswith("{") else raw
    var = re.match(r"[ \t]+([A-Za-z_][A-Za-z0-9_:]*)", text[script_end:])
    return script, (script_end + var.end() if var else script_end), (var.group(1) if var else None)


def find_unit(unit):
    text = unit.text.replace("\r", "")
    masked = mask_comments(text)
    original = text.split("\n")
    matches = list(COMMAND.finditer(masked))
    catches = [(m.start(1),) + parse_catch(masked, m.start(1)) for m in matches if m.group(1) == "catch"]
    found = []
    for m in matches:
        line_no = masked.count("\n", 0, m.start(1))
        line = original[line_no]
        if m.group(1) == "exec":
            found.append(Finding("exec", "%s: %s" % (unit.name, collapse(line)), unit.first_line + line_no, WHY["exec"]))
            continue
        pos = m.start(1)
        script, end, var = next(c[1:] for c in catches if c[0] == pos)
        if var:
            limit = next((c[0] for c in catches if c[0] > pos and c[3] == var), len(masked))
            used = re.search(r"\$(?:%s(?![A-Za-z0-9_]|::)|\{%s\})" % (re.escape(var), re.escape(var)), masked[end:limit])
            if used:
                continue
        above, marked = line_no - 1, False
        while above >= 0 and original[above].lstrip().startswith("#") and not marked:
            marked = original[above].lstrip().startswith("# Not known:")
            above -= 1
        if marked:
            continue
        if only_output(script):
            continue
        first = next((collapse(l) for l in script.split("\n") if l.strip()), "")
        found.append(Finding("catch", "%s: %s" % (unit.name, first), unit.first_line + line_no, WHY["catch"]))
    return found


def deploy_words(banned):
    return [w for w in banned if w not in DEPLOY_DROPPED] + list(DEPLOY_ADDED)


def read_lint_lists(text):
    """The BANNED words and the FORMS of lint-irules.sh, as Python regex strings."""
    text = text.replace("\r", "")

    def quoted(name, quote):
        m = re.search(r"^%s=%s(.*?)%s\s*$" % (name, quote, quote), text, re.MULTILINE)
        if not m:
            raise ValueError("%s not found in the lint script" % name)
        return m.group(1)

    banned, cmd = quoted("BANNED", "'"), quoted("CMD", "'")
    expr_open = quoted("EXPR_OPEN", "'")
    expr = quoted("EXPR", '"').replace("${EXPR_OPEN}", expr_open)
    block = re.search(r"^FORMS=\(\s*(.*?)^\)", text, re.MULTILINE | re.DOTALL)
    if not block:
        raise ValueError("FORMS not found in the lint script")
    forms = []
    for line in block.group(1).split("\n"):
        line = line.strip()
        if line:
            form = line[1:-1] if line.startswith('"') and line.endswith('"') else line
            form = form.replace("${EXPR_OPEN}", expr_open).replace("${EXPR}", expr).replace("${CMD}", cmd)
            forms.append(form.replace("[:space:]", r"\s").replace("[:alnum:]", "0-9A-Za-z")
                         .replace("[][{;]", r"[\]\[{;]"))
    if not forms:
        raise ValueError("FORMS is empty in the lint script")
    words = [w.replace("[:alnum:]", "0-9A-Za-z") for w in banned.split("|")]
    if any(not w for w in words):
        raise ValueError("BANNED has an empty alternative in the lint script")
    for item in words + forms:
        if "${" in item or "[:" in item:
            raise ValueError("the lint script has a part that is not expanded: %s" % item)
    return words, forms


def find_tcl84(units, banned, forms):
    """One finding per code line that uses a Tcl 8.5+ word, form or {*}; as the shell lint matches."""
    word = re.compile(r"(^|[\]\[{;])\s*(%s)\s" % "|".join(banned))
    forms = [re.compile(f) for f in forms]
    found = []
    for unit in units:
        masked = mask_comments(unit.text.replace("\r", ""))
        for number, line in enumerate(masked.split("\n")):
            blanked = re.sub(r'"[^"]*"', '""', line)
            if word.search(line) or "{*}" in line or any(f.search(blanked) for f in forms):
                found.append(Finding("tcl84", "%s: %s" % (unit.name, collapse(line)),
                                     unit.first_line + number, WHY["tcl84"]))
    return found


def find(template):
    return sorted((f for unit in code_units(template) for f in find_unit(unit)), key=lambda f: f.line)


def parse_known(text):
    known = Counter()
    for number, line in enumerate(text.replace("\r", "").split("\n"), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        kind, _, key = line.partition(" ")
        if kind not in ("restricted", "exec", "catch", "tcl84"):
            raise ValueError("line %d: unknown kind %r" % (number, kind))
        if kind != "restricted":
            if not key.strip():
                raise ValueError("line %d: no key after %r" % (number, kind))
            known[(kind, collapse(key))] += 1
    return known


def compare(findings, known):
    left = Counter(known)
    unlisted = []
    for f in findings:
        if left[(f.kind, f.key)] > 0:
            left[(f.kind, f.key)] -= 1
        else:
            unlisted.append(f)
    return unlisted, list(left.elements())


def main(argv=None):
    parser = argparse.ArgumentParser(description="Find exec, hidden catch failures and Tcl 8.4 words and forms in the template's Tcl.")
    parser.add_argument("--template", default="iApp/MIDEYE_SHIELD.tmpl")
    parser.add_argument("--known", default="tests/known-failures.txt")
    parser.add_argument("--lint-script", default="tools/lint-irules.sh")
    args = parser.parse_args(argv)
    try:
        template = (ROOT / args.template).read_text(encoding="utf-8")
        known = parse_known((ROOT / args.known).read_text(encoding="utf-8"))
        findings = find(template)
        banned, forms = read_lint_lists((ROOT / args.lint_script).read_text(encoding="utf-8"))
        findings += find_tcl84(code_units(template), deploy_words(banned), forms)
    except (ValueError, OSError) as err:
        print("check-deploy-tcl: %s" % err, file=sys.stderr)
        return 2
    unlisted, stale = compare(findings, known)
    for f in unlisted:
        print("NOT LISTED  line %d  %s %s" % (f.line, f.kind, f.key))
        print("            " + f.why)
    for kind, key in stale:
        print("STALE       %s %s" % (kind, key))
        print("            it no longer fails: delete its line from tests/known-failures.txt")
    if unlisted or stale:
        return 1
    print("check-deploy-tcl: %d listed failures still fail; nothing else found." % len(findings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
