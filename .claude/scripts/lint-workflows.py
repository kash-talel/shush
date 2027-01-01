# Parses every GitHub Actions workflow so one that GitHub would reject fails verify.ps1 before a
# push (#291). Run as a verify.steps entry in project.json.
#
# Usage:  python .claude/scripts/lint-workflows.py
# Exit:   0 all workflows parse   1 a workflow is broken, or PyYAML is missing (fails closed)
#
# Always: a YAML parse that also rejects duplicate keys (GitHub does; PyYAML alone does not).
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


class Loader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        seen = set()
        for key, _ in node.value:
            if not isinstance(key, yaml.ScalarNode) or key.value == "<<":
                continue
            if (key.tag, key.value) in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key '{key.value}'", key.start_mark
                )
            seen.add((key.tag, key.value))
        return super().construct_mapping(node, deep)


def check(path):
    """Returns what is wrong with one workflow file, or None."""
    try:
        doc = yaml.load(path.read_text(encoding="utf-8-sig"), Loader=Loader)
    except yaml.MarkedYAMLError as e:
        mark = e.problem_mark or e.context_mark
        where = f"{mark.line + 1}:{mark.column + 1}: " if mark else ""
        return where + (e.problem or e.context or "invalid YAML")
    except (yaml.YAMLError, UnicodeError) as e:
        return str(e)
    if not isinstance(doc, dict) or "jobs" not in doc:
        return "not a workflow: no top-level 'jobs' key"
    return None


def main():
    sys.stdout.reconfigure(errors="replace")
    root = pathlib.Path(__file__).resolve().parents[2]
    folder = root / ".github" / "workflows"
    files = sorted(p for p in folder.glob("*") if p.suffix in (".yml", ".yaml"))
    if not files:
        print("lint-workflows: no workflow files found in .github/workflows")
        return 1

    failed = False
    for path in files:
        problem = check(path)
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
