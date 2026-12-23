"""CLI usability regression tests."""
import pytest

from moprix import cli


def test_scan_commands_no_longer_require_permission_flag():
    args = cli.build_parser().parse_args(["quick", "example.com"])
    assert args.command == "quick"
    assert args.target == "example.com"
    assert not hasattr(args, "i_have_permission")


def test_bare_target_defaults_to_quick_scan(monkeypatch, capsys):
    called = {}

    def fake_run(args, host):
        called["command"] = args.command
        called["host"] = host
        return {}

    monkeypatch.setattr(cli, "run", fake_run)
    monkeypatch.setattr(cli.report, "build", lambda host, **sections: {})
    monkeypatch.setattr(cli.report, "to_terminal", lambda data: "report")

    result = cli.main(["example.com"])

    assert result == 0
    assert called == {"command": "quick", "host": "example.com"}
    assert "report" in capsys.readouterr().out



def test_progress_reports_elapsed_time_and_completion(monkeypatch, capsys):
    from moprix import ui

    from io import StringIO

    class TTY(StringIO):
        def isatty(self):
            return True

    stream = TTY()
    monkeypatch.setattr(ui.sys, "stderr", stream)
    class Clock:
        ticks = iter([10.0, 12.4, 13.1])

        @staticmethod
        def monotonic():
            return next(Clock.ticks)

    monkeypatch.setattr(ui, "time", Clock)

    progress = ui.Progress("ports")
    progress(5, 10)
    progress.close()

    output = stream.getvalue()
    assert "ports: 5/10 (50%)" in output
    assert "00:02" in output
    assert "ports completed in 00:03" in output


def test_progress_handles_empty_total_without_division_error(monkeypatch, capsys):
    from moprix import ui

    from io import StringIO

    class TTY(StringIO):
        def isatty(self):
            return True

    stream = TTY()
    monkeypatch.setattr(ui.sys, "stderr", stream)
    class Clock:
        @staticmethod
        def monotonic():
            return 1.0

    monkeypatch.setattr(ui, "time", Clock)

    progress = ui.Progress("empty")
    progress(0, 0)
    progress.close()

    assert "empty: 0/0 (0%)" in stream.getvalue()



def test_progress_reports_stopped_state(monkeypatch):
    from io import StringIO
    from moprix import ui

    class TTY(StringIO):
        def isatty(self):
            return True

    stream = TTY()
    monkeypatch.setattr(ui.sys, "stderr", stream)

    class Clock:
        @staticmethod
        def monotonic():
            return 4.0

    monkeypatch.setattr(ui, "time", Clock)
    progress = ui.Progress("ports")
    progress.close(completed=False)

    assert "ports stopped after 00:00" in stream.getvalue()


def test_port_progress_closes_as_stopped_when_scan_raises(monkeypatch):
    closed = []

    class FakeProgress:
        def __init__(self, *args, **kwargs):
            pass

        def close(self, completed=True):
            closed.append(completed)

    monkeypatch.setattr(cli.ui, "Progress", FakeProgress)

    def fail_scan(*args, **kwargs):
        raise RuntimeError("simulated scan failure")

    monkeypatch.setattr(cli.ports, "scan", fail_scan)
    args = cli.build_parser().parse_args(["quick", "example.test", "-q"])

    with pytest.raises(RuntimeError, match="simulated scan failure"):
        cli.run(args, "example.test")

    assert closed == [False]


@pytest.mark.parametrize(("choice", "expected_command"), [("1", "quick"), ("2", "all")])
def test_interactive_menu_keeps_only_simple_scan_choices(monkeypatch, capsys, choice, expected_command):
    answers = iter([choice, "example.com", "report.pdf"])
    called = {}
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli, "main", lambda args: called.setdefault("args", args) or 0)

    result = cli.interactive()

    assert called["args"] == [expected_command, "example.com", "-o", "report.pdf"]
    assert result == 0
    output = capsys.readouterr().out
    assert "Quick scan" in output
    assert "Full scan" in output
    assert "Deep full scan" not in output


def test_interactive_menu_allows_skipping_report(monkeypatch):
    answers = iter(["1", "example.com", ""])
    called = {}
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli, "main", lambda args: called.setdefault("args", args) or 0)

    cli.interactive()

    assert called["args"] == ["quick", "example.com"]


def test_interactive_menu_exit_does_not_start_a_scan(monkeypatch):
    monkeypatch.setattr("builtins.input", lambda _prompt="": "0")
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True)
    monkeypatch.setattr(cli, "main", lambda args: pytest.fail("scan must not start on exit"))

    assert cli.interactive() == 0
