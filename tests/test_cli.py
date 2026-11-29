"""CLI help menu behaviour."""
from __future__ import annotations

import pytest

from s3mbura import __version__
from s3mbura.cli import main


def test_no_args_prints_full_help(capsys):
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "usage: s3mbura" in out
    assert "examples:" in out
    assert "exit codes:" in out


@pytest.mark.parametrize("flag", ["-h", "--help"])
def test_help_flag(flag, capsys):
    with pytest.raises(SystemExit) as exc:
        main([flag])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "--discover" in out
    assert "target formats:" in out


@pytest.mark.parametrize("flag", ["-V", "--version"])
def test_version_flag(flag, capsys):
    with pytest.raises(SystemExit) as exc:
        main([flag])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out
