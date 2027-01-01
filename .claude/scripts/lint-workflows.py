# Parses every GitHub Actions workflow so one that GitHub would reject fails verify.ps1 before a
# push (#291). Run as a verify.steps entry in project.json.
#
# Usage:  python .claude/scripts/lint-workflows.py
# Exit:   0 all workflows parse   1 a workflow is broken, or PyYAML is missing (fails closed)
#
# Always: a YAML parse that also rejects what GitHub does and PyYAML alone does not: duplicate keys,
# merge keys, no trigger, no jobs.
# Also, when actionlint is on PATH: its checks of the workflow schema and expressions.
import pathlib
import shutil
import subprocess
import sys

try:
    import yaml
except ImportError:
    print("lint-workflows: PyYAML is missing; install it with: python -m pip install --user pyyaml")
    sys.exit(1)


def fail(problem, node):
    raise yaml.constructor.ConstructorError(None, None, problem, node.start_mark)


class Loader(yaml.BaseLoader):
    """Keeps every scalar a string: YAML 1.1 would turn `on` into True and choke on odd dates."""

    def construct_object(self, node, deep=False):
        if not node.tag.startswith("tag:yaml.org,2002:"):
            fail(f"unknown tag '{node.tag}'", node)
        return super().construct_object(node, deep)

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key, _ in node.value:
            if not isinstance(key, yaml.ScalarNode):
                continue
            if key.value == "<<" and key.style is None:
                fail("GitHub does not support merge keys ('<<')", key)
            name = key.value.lower()  # GitHub compares keys without regard to case
            if name in seen:
                fail(f"duplicate key '{key.value}'", key)
            seen.add(name)
        return super().construct_mapping(node, deep)


def check(text):
    """Returns what is wrong with one workflow's text, or None."""
    try:
        doc = yaml.load(text, Loader=Loader)
    except yaml.MarkedYAMLError as e:
        mark = e.problem_mark or e.context_mark
        where = f"{mark.line + 1}:{mark.column + 1}:" if mark else ""
        return f"{where} {e.problem or e.context or 'invalid YAML'}"
    except yaml.YAMLError as e:
        return f" {e}"
    if not isinstance(doc, dict) or "jobs" not in doc:
        return " not a workflow: no top-level 'jobs' key"
    if not isinstance(doc["jobs"], dict) or not doc["jobs"]:
        return " 'jobs' has no jobs in it"
    if not doc.get("on"):
        return " no 'on' trigger"
    return None


def check_file(path):
    try:
        return check(path.read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeError) as e:
        return f" {e}"


# Checked on every run, so an edit here or a PyYAML update cannot quietly disarm the lint.
GOOD = (
    "on: push\njobs: {a: {env: {D: 2026-02-30, E: =}}}",
    "'on': push\njobs: {a: &x {b: 1}, c: *x}",
)
BAD = (
    "on: push\njobs:\n  a:\n    run: cargo test net::",  # the line from #288
    "on: push\njobs: {a: 1, a: 2}",
    "on: push\njobs: {a: {env: {PATH: 1, Path: 2}}}",
    "on: push\n'on': push\njobs: {a: 1}",
    "on: push\njobs: {a: &x {b: 1}, c: {<<: *x}}",
    "on: push\njobs: !x {a: 1}",
    "on: push\njobs:",
    "jobs: {a: 1}",
    "",
)


def main():
    sys.stdout.reconfigure(errors="replace")
    wrong = [t for t in GOOD if check(t)] + [t for t in BAD if not check(t)]
    if wrong:
        print(f"lint-workflows: self-check failed, wrong result for: {wrong}")
        return 1

    root = pathlib.Path(__file__).resolve().parents[2]
    folder = root / ".github" / "workflows"
    files = sorted(p for p in folder.glob("*") if p.suffix in (".yml", ".yaml"))
    if not files:
        print("lint-workflows: no workflow files found in .github/workflows")
        return 1

    failed = False
    for path in files:
        problem = check_file(path)
        if problem:
            print(f"{path.relative_to(root).as_posix()}:{problem}")
            failed = True
    if failed:
        return 1

    actionlint = shutil.which("actionlint")
    if actionlint:
        # shellcheck and pyflakes off: they run only where installed, so results would differ
        # from one machine to the next.
        sys.stdout.flush()
        args = [actionlint, "-no-color", "-shellcheck=", "-pyflakes="]
        if subprocess.run(args, cwd=root).returncode != 0:
            return 1
    print(f"lint-workflows: {len(files)} workflow file(s) ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
