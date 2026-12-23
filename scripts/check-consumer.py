"""Build against public modules in a separate Gleam project and check its graph."""

from pathlib import Path
import subprocess
import tomllib


def check_graph(consumer):
    with (consumer / "manifest.toml").open("rb") as source:
        resolved = {item["name"]: item for item in tomllib.load(source)["packages"]}
    access = resolved["dream_access"]
    if access["source"] != "local" or (consumer / access["path"]).resolve() != consumer.parents[1]:
        raise SystemExit("The consumer must exercise the current Dream Access checkout")
    # Check the whole resolution, including indirect package edges.
    upper_layers = {
        "dream_agent", "dream_agent_http", "dream_auth",
        "dream", "dream_http_server", "dream_http_client",
    }
    unexpected = sorted(upper_layers.intersection(resolved))
    if unexpected:
        raise SystemExit(f"Unexpected runtime or web dependencies: {unexpected}")
    print("Resolved consumer packages:", ", ".join(sorted(resolved)))


def main():
    consumer = Path(__file__).resolve().parent / "consumer"
    subprocess.run(["gleam", "format", "--check", "src", "test"], cwd=consumer, check=True)
    subprocess.run(["gleam", "build", "--warnings-as-errors"], cwd=consumer, check=True)
    check_graph(consumer)
    subprocess.run(["gleam", "test"], cwd=consumer, check=True)


if __name__ == "__main__":
    main()
