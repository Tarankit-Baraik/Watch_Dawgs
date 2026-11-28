from watch_dawgs.config import load_dotenv


def test_load_dotenv_sets_only_missing_non_blank_keys(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text(
        "# comment\nWD_A=1\nWD_B = 'two words'\nWD_C=\nWD_D=\"x=y\"\nnot a pair\nWD_KEEP=from-file\n", encoding="utf-8"
    )
    for k in ("WD_A", "WD_B", "WD_C", "WD_D"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("WD_KEEP", "from-shell")
    assert load_dotenv(env) == ["WD_A", "WD_B", "WD_D"]
    import os

    assert (os.environ["WD_A"], os.environ["WD_B"], os.environ["WD_D"]) == ("1", "two words", "x=y")
    assert "WD_C" not in os.environ  # blank means not configured
    assert os.environ["WD_KEEP"] == "from-shell"  # the shell wins
    assert load_dotenv(tmp_path / "missing.env") == []
