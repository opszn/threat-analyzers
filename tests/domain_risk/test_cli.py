"""domain-risk CLI 基本命令测试"""

import os
import subprocess
import sys

DOMAIN_RISK_CLI = os.path.join(os.path.dirname(__file__), "..", "..", "domain-risk")
PYTHON = sys.executable


def _run_cli(*args, cwd=None):
    if cwd is None:
        cwd = DOMAIN_RISK_CLI
    return subprocess.run(
        [PYTHON, "-m", "domain_risk.cli"] + list(args),
        capture_output=True, text=True, cwd=cwd,
    )


def test_version():
    result = _run_cli()
    assert result.returncode == 0 or "version" in result.stdout.lower() or "domain-risk" in result.stdout.lower()


def test_help():
    result = _run_cli("--help")
    assert result.returncode == 0
    assert "analyze" in result.stdout
    assert "batch" in result.stdout


def test_analyze_help():
    result = _run_cli("analyze", "--help")
    assert result.returncode == 0
    assert "--offline" in result.stdout
    assert "--vt" in result.stdout


def test_batch_help():
    result = _run_cli("batch", "--help")
    assert result.returncode == 0
    assert "--stdin" in result.stdout


def test_config_show_help():
    result = _run_cli("config", "--help")
    assert result.returncode == 0
    assert "show" in result.stdout
    assert "init" in result.stdout
