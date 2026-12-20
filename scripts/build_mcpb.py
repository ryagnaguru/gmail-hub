"""Build dist/gmail-hub-<version>.mcpb, the double-click extension for Claude Desktop."""
import json
import tomllib
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
REPO = "https://github.com/ryagnaguru/gmail-hub"

manifest = {
    "manifest_version": "0.4",
    "name": "gmail-hub",
    "display_name": "Gmail Hub",
    "version": project["version"],
    "description": "Several Gmail accounts in one place.",
    "author": {"name": "gmail-hub contributors"},
    "repository": {"type": "git", "url": REPO},
    "documentation": f"{REPO}#readme",
    "license": "Apache-2.0",
    "server": {
        "type": "uv",
        "entry_point": "src/gmail_hub/__main__.py",
        "mcp_config": {
            "command": "uv",
            "args": ["run", "--no-dev", "--directory", "${__dirname}", "gmail-hub"],
            "env": {
                "GMAIL_HUB_CREDENTIALS": "${user_config.credentials_file}",
                "GMAIL_HUB_ALLOW_SEND": "${user_config.allow_send}",
            },
        },
    },
    "user_config": {
        "credentials_file": {
            "type": "file",
            "title": "Google OAuth client file",
            "description": f"The 'Desktop app' client_secret JSON from Google Cloud. Steps: {REPO}#google-cloud-setup",
            "required": True,
        },
        "allow_send": {
            "type": "boolean",
            "title": "Allow sending mail",
            "description": "Off: the assistant can only save drafts.",
            "default": False,
        },
    },
    "compatibility": {"platforms": ["darwin", "win32", "linux"], "runtimes": {"python": ">=3.11"}},
}

files = [ROOT / n for n in ("pyproject.toml", "uv.lock", "README.md", "LICENSE", "NOTICE")]
files += sorted((ROOT / "src").rglob("*.py"))
out = ROOT / "dist" / f"gmail-hub-{project['version']}.mcpb"
out.parent.mkdir(exist_ok=True)
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    z.writestr("manifest.json", json.dumps(manifest, indent=2))
    for f in files:
        z.write(f, f.relative_to(ROOT).as_posix())
print(out.relative_to(ROOT).as_posix())
