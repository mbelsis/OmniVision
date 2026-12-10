"""Tests for the start-up banner."""
import io

from omnivision import __version__, banner, cli


class Terminal(io.StringIO):
    def isatty(self):
        return True


def test_banner_names_the_tool_and_version_in_plain_characters():
    text = banner.render()
    assert "OmniVision" in text and f"version {__version__}" in text
    assert text.isascii() and "\033" not in text
    assert max(len(line) for line in text.splitlines()) <= 80
    assert len({len(art) for art, _ in banner.ROWS}) == 1          # the drawing is a clean rectangle


def test_colors_only_when_asked_and_the_art_is_unchanged():
    colored = banner.render(color=True)
    assert banner.TEAL in colored and banner.BOLD in colored
    for code in (banner.TEAL, banner.BOLD, banner.DIM, banner.RESET):
        colored = colored.replace(code, "")
    assert [line.rstrip() for line in colored.splitlines()] == banner.render().splitlines()


def test_banner_goes_to_terminals_only(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    terminal, pipe = Terminal(), io.StringIO()
    assert banner.show(terminal) is True and "OmniVision" in terminal.getvalue()
    assert banner.TEAL in terminal.getvalue()
    assert banner.show(pipe) is False and pipe.getvalue() == ""
    assert banner.show(Terminal(), enabled=False) is False

    monkeypatch.setenv("NO_COLOR", "1")
    plain = Terminal()
    banner.show(plain)
    assert "OmniVision" in plain.getvalue() and "\033" not in plain.getvalue()


def test_no_banner_flag():
    assert cli.build_parser().parse_args(["example.com", "--no-banner"]).no_banner is True
    assert cli.build_parser().parse_args(["example.com"]).no_banner is False
