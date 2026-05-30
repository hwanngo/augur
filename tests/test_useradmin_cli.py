from futurescope.useradmin import main
from futurescope.auth.store import connect, UserStore


def test_cli_add_and_list(tmp_path, monkeypatch, capsys):
    db = str(tmp_path / "c.db")
    monkeypatch.setenv("FUTURESCOPE_ENV", "test")
    monkeypatch.setenv("FUTURESCOPE_DB", db)
    main(["add", "--username", "root", "--role", "admin", "--password", "password1234"])
    us = UserStore(connect(db))
    u = us.get_by_username("root")
    assert u and u.role == "admin"
    main(["list"])
    assert "root" in capsys.readouterr().out
