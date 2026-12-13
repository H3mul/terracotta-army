from test_ws_keys import load




def test_agent_forwarding_is_off_unless_switched_on(tmp_path, monkeypatch):
    m = load()
    tpl = tmp_path / "tpl"
    tpl.write_text("AllowAgentForwarding no\n")
    monkeypatch.setattr(m, "SSHD_TEMPLATE", tpl)
    assert "AllowAgentForwarding no" in m.render_sshd_config(tmp_path / "k", tmp_path / "o").read_text()
    monkeypatch.setenv("WS_ALLOW_AGENT_FORWARDING", "1")
    assert "AllowAgentForwarding yes" in m.render_sshd_config(tmp_path / "k", tmp_path / "o").read_text()
