"""Verify each failure using a disposable copy of a clean package build."""
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import tomllib


def expect_failure(root, problem, marker):
    result = subprocess.run(["make", "check"], cwd=root, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    if not result.returncode or marker not in result.stdout:
        raise SystemExit(f"Unexpected result for {problem}\n{result.stdout}")
    print(f"Detected {problem}")


def reject_string_agent(root, problem, expression):
    source = root / "src/invalid_reference.gleam"
    source.write_text("import dream_access\n"
                      f"pub fn invalid() {{ {expression} }}\n")
    result = subprocess.run(["gleam", "check"], cwd=root, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    markers = ("Type mismatch", "AgentRef", "String")
    if not result.returncode or not all(marker in result.stdout for marker in markers):
        raise SystemExit(f"Unexpected result for {problem}\n{result.stdout}")
    source.unlink()
    print(f"Detected {problem}")


def main():
    package = tomllib.loads(Path("gleam.toml").read_text())["name"]
    with tempfile.TemporaryDirectory() as directory:
        copy = Path(directory) / package
        shutil.copytree(".", copy, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        guide = copy / "build/dev/docs" / package / "guides/index.html"
        rendered = guide.read_text()
        guide.write_text(rendered.replace("</body>", (
            '<a href="#missing-section">Missing section</a>'
            '<a href="missing-guide.html">Missing guide</a></body>'
        )))
        broken = subprocess.run(["python3", "scripts/check-guide-links.py"],
                                cwd=copy, text=True, capture_output=True)
        if broken.returncode != 1 or not all(
            target in broken.stderr for target in ("-> #missing-section", "-> missing-guide.html")
        ):
            raise SystemExit(f"Expected both broken links in the guide report\n{broken.stderr}")
        guide.write_text(rendered)
        print("Detected a missing guide page and a missing section")

        suite = copy / "test/dream_access_test.gleam"
        original = suite.read_text()
        expected, wrong = 'be_equal(Allow)', 'be_equal(Deny("fixture"))'
        if expected not in original:
            raise SystemExit(f"Fixture assertion missing from {suite}")
        suite.write_text(original.replace(expected, wrong, 1))
        subprocess.run(["gleam", "format", str(suite)], check=True, cwd=copy)
        expect_failure(copy, "a failing assertion", "1 failed")
        suite.write_text(original)

        readme = copy / "README.md"
        original = readme.read_text()
        readme.write_text(original.replace("// ->", "// stale ->", 1))
        expect_failure(copy, "a stale example", "README.md:")
        readme.write_text(original)

        reject_string_agent(copy, "a string delegation matcher",
                            'dream_access.through(dream_access.anyone(), "support")')
        reject_string_agent(copy, "a string self matcher",
                            'dream_access.itself("support")')
        reject_string_agent(copy, "a string self identity",
                            'dream_access.AsItself("support", "org", [])')
        reject_string_agent(copy, "a string path",
                            'dream_access.Actor(dream_access.ForPerson('
                            'dream_access.Principal("lee", "org", [])), ["support"])')

        consumer = copy / "scripts/consumer"
        reject_string_agent(consumer, "a downstream string delegation matcher",
                            'dream_access.through(dream_access.anyone(), "support")')
        # A lock with an unexpected indirect dependency must fail the graph check.
        lock = consumer / "manifest.toml"
        original_lock = lock.read_text()
        check_graph = runpy.run_path(str(copy / "scripts/check-consumer.py"))["check_graph"]
        for name in ("dream_agent", "dream_agent_http"):
            fixture = f'packages = [{{ name = "{name}" }},'
            lock.write_text(original_lock.replace("packages = [", fixture))
            try:
                check_graph(consumer.resolve())
            except SystemExit as rejection:
                if str(rejection) != f"Unexpected runtime or web dependencies: ['{name}']":
                    raise
                print(f"Detected a downstream {name} dependency")
            else:
                raise SystemExit(f"Undetected dependency on {name}")
        lock.write_text(original_lock)

        internal = copy / "src" / package / "internal"
        internal.mkdir(parents=True, exist_ok=True)
        (internal / "fixture.gleam").write_text("pub type Secret { Secret }\n")
        surface = copy / "src" / "invalid_surface.gleam"
        surface.write_text(f"import {package}/internal/fixture.{{type Secret, Secret}}\n"
                           "pub fn create_secret() -> Secret { Secret }\n")
        subprocess.run(["gleam", "format", "src"], check=True, cwd=copy)
        expect_failure(copy, "a leaked internal type", "Public items name hidden types:")


if __name__ == "__main__":
    main()
