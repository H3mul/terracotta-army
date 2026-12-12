"""ta-release-speed D2: the tag gate fails closed."""

import importlib.util
import pathlib

spec = importlib.util.spec_from_file_location("release_gate", pathlib.Path(__file__).parents[2] / "tools" / "release_gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def run(name, status="completed", conclusion="success"):
    return {"name": name, "status": status, "conclusion": conclusion}


GREEN = [run("general"), run("secrets"), run("integration")]


def test_all_green_on_main_passes():
    assert gate.decide(GREEN, "behind")[0] == "ok"
    assert gate.decide(GREEN, "identical")[0] == "ok"


def test_not_on_main_is_refused_even_when_green():  # an unmerged PR head has green checks too
    assert gate.decide(GREEN, "ahead")[0] == "fail"
    assert gate.decide(GREEN, "diverged")[0] == "fail"


def test_red_fails_and_missing_or_pending_waits():
    assert gate.decide([run("general"), run("secrets"), run("integration", conclusion="failure")], "behind")[0] == "fail"
    assert gate.decide([run("general"), run("secrets")], "behind")[0] == "wait"
    assert gate.decide([run("general"), run("secrets"), run("integration", status="in_progress", conclusion=None)], "behind")[0] == "wait"
    assert gate.decide([], "behind")[0] == "wait"


def test_one_success_is_enough_when_a_rerun_followed_a_failure():
    assert gate.decide([run("general", conclusion="failure")] + GREEN, "behind")[0] == "ok"


def test_skipped_does_not_count_as_green():
    assert gate.decide([run("general"), run("secrets"), run("integration", conclusion="skipped")], "behind")[0] == "fail"
