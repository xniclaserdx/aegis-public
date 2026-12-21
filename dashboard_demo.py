"""Build a standalone dashboard with generated traffic and no network calls."""

from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined


def render_demo():
    root = Path(__file__).resolve().parent
    env = Environment(loader=FileSystemLoader([root / "templates", root]), undefined=StrictUndefined, autoescape=True)
    return env.get_template("dashboard.html").render(demo=True)


if __name__ == "__main__":
    output = Path("build/dashboard.html")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render_demo(), encoding="utf-8")
    print(output.resolve())
