"""The README's verified-install block fails closed when run as published, under bash."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

README = Path(__file__).parents[1] / "README.md"
BASH = shutil.which("bash")
# Update from independently checked production provenance, never a release candidate.
VERSION = "0.2.0"
COMMIT = "5be645f2baef2f300ad983ce45992b2dd164b434"
WHEEL = f"nexus_symbiote-{VERSION}-py3-none-any.whl"

STUBS = {
    "python3": """#!/bin/sh
mkdir -p .venv/bin
cp "$STUB_DIR/venv-python" .venv/bin/python
echo 'PATH="$PWD/.venv/bin:$PATH"' > .venv/bin/activate
""",
    "venv-python": """#!/bin/sh
echo "pip $*" >> "$STUB_LOG"
case "$*" in
  *"pip download"*)
    if [ "$STUB_FAIL" = download ]; then exit 1; fi
    mkdir -p dist && : > "dist/$STUB_WHEEL" ;;
  *"--require-hashes"*) if [ "$STUB_FAIL" = lock ]; then exit 1; fi ;;
  *"--no-deps dist/"*)
    printf '#!/bin/sh\\necho "nexus-symbiote, version %s (verified venv)"\\n' \\
      "$STUB_VERSION" > .venv/bin/nexus-symbiote
    chmod +x .venv/bin/nexus-symbiote
    if [ "$STUB_FAIL" = wheel ]; then exit 1; fi ;;
esac
""",
    "git": """#!/bin/sh
echo "git $*" >> "$STUB_LOG"
if [ -n "$STUB_TAG" ]; then printf '%s\\trefs/tags/v%s^{}\\n' "$STUB_TAG" "$STUB_VERSION"; fi
if [ "$STUB_FAIL" = git ]; then exit 128; fi
""",
    "gh": """#!/bin/sh
echo "gh $*" >> "$STUB_LOG"
exit "${STUB_GH_STATUS:-0}"
""",
    "curl": """#!/bin/sh
echo "curl $*" >> "$STUB_LOG"
if [ "$STUB_FAIL" = curl ]; then exit 22; fi
while [ $# -gt 0 ]; do
  if [ "$1" = -o ]; then : > "$2"; shift; fi
  shift
done
""",
    "nexus-symbiote": """#!/bin/sh
echo "nexus-symbiote, version 0.0.9 (stale install on PATH)"
""",
}


def _block() -> str:
    # The whole published fence, exactly as a reader pastes it.
    section = README.read_text(encoding="utf-8").split("### Install a verified release", 1)[1]
    match = re.search(r"```bash\n(.*?)\n```", section, re.S)
    assert match
    return match.group(1)


def _run(
    tmp_path: Path,
    *,
    tag: str = COMMIT,
    gh_status: int = 0,
    gh: bool = True,
    fail: str = "",
    existing: str = "",
):
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    for name, body in STUBS.items():
        if name == "gh" and not gh:
            continue
        (stubs / name).write_text(body)
        (stubs / name).chmod(0o755)
    work = tmp_path / "work"
    work.mkdir()
    if existing:
        (work / existing).symlink_to("absent-target")
    log = tmp_path / "calls.log"
    log.touch()
    system = "/usr/bin:/bin"
    if not gh:
        without_gh = tmp_path / "system-without-gh"
        without_gh.mkdir()
        for directory in ("/bin", "/usr/bin"):
            for tool in Path(directory).iterdir():
                if tool.name != "gh" and not os.path.lexists(without_gh / tool.name):
                    (without_gh / tool.name).symlink_to(tool)
        system = str(without_gh)
    env = {
        "PATH": f"{stubs}:{system}",
        "HOME": str(tmp_path),
        "STUB_DIR": str(stubs),
        "STUB_LOG": str(log),
        "STUB_TAG": tag,
        "STUB_VERSION": VERSION,
        "STUB_WHEEL": WHEEL,
        "STUB_GH_STATUS": str(gh_status),
        "STUB_FAIL": fail,
    }
    result = subprocess.run(  # noqa: S603 - the README block under a fixed interpreter
        [BASH or "bash", "-c", _block()],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return result, log.read_text(), work


pytestmark = pytest.mark.skipif(BASH is None or os.name != "posix", reason="needs bash")


def test_verified_install_prints_the_venv_version_after_every_step_succeeds(tmp_path):
    result, calls, work = _run(tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"nexus-symbiote, version {VERSION} (verified venv)"
    origin = "https://github.com/aisecnomad/Nexus-Symbiote.git"
    assert f"git ls-remote {origin} refs/tags/v{VERSION}^{{}}\n" in calls
    assert (
        f"pip download --no-deps --only-binary=:all: nexus-symbiote=={VERSION} -d dist\n" in calls
    )
    assert f"gh attestation verify dist/{WHEEL} " in calls
    assert "--repo aisecnomad/Nexus-Symbiote" in calls
    assert "--signer-workflow aisecnomad/Nexus-Symbiote/.github/workflows/release.yml" in calls
    assert (
        f"--source-ref refs/heads/main --source-digest {COMMIT} --deny-self-hosted-runners" in calls
    )
    raw = "https://raw.githubusercontent.com/aisecnomad/Nexus-Symbiote"
    assert f"{raw}/{COMMIT}/requirements-action.lock\n" in calls
    assert "pip install --require-hashes --only-binary=:all: -r requirements-action.lock" in calls
    assert f"pip install --no-deps dist/{WHEEL}\n" in calls
    assert (work / ".venv/bin/nexus-symbiote").exists()


@pytest.mark.parametrize(
    ("failure", "before_attestation"),
    [
        ({"gh_status": 1}, True),
        ({"gh": False}, True),
        ({"tag": ""}, True),
        ({"tag": "a" * 40}, True),
        ({"fail": "git"}, True),
        ({"fail": "download"}, True),
        ({"fail": "curl"}, False),
        ({"fail": "lock"}, False),
        ({"fail": "wheel"}, False),
    ],
    ids=[
        "attestation-fails",
        "gh-missing",
        "tag-missing",
        "tag-on-another-commit",
        "git",
        "download",
        "curl",
        "lock",
        "wheel",
    ],
)
def test_verified_install_stops_and_installs_nothing_after_a_failed_step(
    tmp_path, failure, before_attestation
):
    result, calls, work = _run(tmp_path, **failure)
    assert result.returncode != 0
    assert "version" not in result.stdout
    if failure != {"fail": "wheel"}:
        # The wheel stub leaves an entry point behind on purpose: the block must still
        # stop at the failed install instead of running it.
        assert not (work / ".venv/bin/nexus-symbiote").exists()
    if failure == {"gh": False}:
        assert result.returncode == 127 and "gh: command not found" in result.stderr
    if before_attestation:
        assert "--require-hashes" not in calls and "--no-deps dist/" not in calls


def test_install_pin_matches_latest_production_record():
    records = (README.parent / "docs/releasing.md").read_text(encoding="utf-8")
    latest = records.split("\n## Release record\n", 1)[1].strip().split("\n- **", 1)[0]
    assert latest.startswith(f"- **{VERSION}.**")
    assert f"release commit `{COMMIT}`" in latest
    install = README.read_text(encoding="utf-8").split("### Install a verified release", 1)[1]
    assert f"`v{VERSION}`" in install.split("```bash", 1)[0]


@pytest.mark.parametrize("existing", [".venv", "dist", "requirements-action.lock"])
def test_verified_install_refuses_to_reuse_work_paths(tmp_path, existing):
    result, calls, work = _run(tmp_path, existing=existing)
    assert result.returncode != 0
    assert "Use a fresh directory" in result.stderr
    assert not calls
    assert (work / existing).is_symlink()
    assert not (work / "absent-target").exists()
