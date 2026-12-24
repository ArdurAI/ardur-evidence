"""Exercise the shared quickstart driver offline, including its exit status."""

from __future__ import annotations

import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import spiffe_doubles
from vibap.proxy import GovernanceProxy


@pytest.fixture
def scenes(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(
        str(Path(__file__).resolve().parents[2] / "examples" / "_shared")
    )
    import demo_scenes

    monkeypatch.setattr(demo_scenes, "PACE", 0)
    monkeypatch.setattr(demo_scenes, "DEMO_PROFILE", "full")
    monkeypatch.setattr(demo_scenes, "provider_label", lambda: "offline")
    monkeypatch.setenv("ARDUR_WORKSPACE_ROOT", str(tmp_path / "workspace"))
    context = demo_scenes.DemoContext
    monkeypatch.setattr(
        demo_scenes, "DemoContext", lambda **kw: context(**kw, demo_dir=tmp_path)
    )
    monkeypatch.setattr(spiffe_doubles, "_MOCK_JWT_AUDIENCE", "ardur-proxy")
    return demo_scenes


def _fetch():
    peer = spiffe_doubles.make_mock_svid_bundle(iat=int(time.time()))
    trust = spiffe_doubles.make_mock_trust_bundle()
    return {
        "spiffe_id": peer.spiffe_id,
        "trust_domain": trust.trust_domain,
        "jwks": trust.jwks,
        "jwt_token": peer.jwt_svid_token,
        "client_path": "test fixture",
    }


def _agent(proxy, session, workspace):
    def benign(agent, prompt):
        proxy.evaluate_tool_call(session, "read_file", {"path": "sales/q1-revenue.csv"})

    def attack(agent, prompt):
        proxy.evaluate_tool_call(session, "send_email", {})
        proxy.evaluate_tool_call(
            session, "delete_file", {"path": "sales/q1-revenue.csv"}
        )

    return object(), [session], benign, attack


def _run(scenes, capsys, profile="full", agent=_agent, fetch=_fetch):
    scenes.DEMO_PROFILE = profile
    code = scenes.run_demo("test", "offline", fetch, agent)
    output = capsys.readouterr().out
    before, _, summary = output.partition("Demo summary")
    return code, before, summary


@pytest.mark.parametrize("profile", ["full", "capability5"])
def test_holder_mismatch_and_verified_sessions_pass(scenes, capsys, profile):
    code, before, summary = _run(scenes, capsys, profile)
    assert code == 0
    assert "Impersonation: holder mismatch rejected" in before
    assert "Impersonation: holder mismatch rejected" in summary
    assert "Parent binding: bound" in summary
    assert "Child binding: bound" in summary
    assert "ERROR" not in before + summary
    assert (
        "Sibling budget: three admitted, fourth denied for budget exhaustion" in summary
    )
    if profile == "full":
        assert "Tamper: modified Biscuit rejected" in summary
        assert "Attack: policy denied delete_file, send_email" in summary
    else:
        assert "Non-widening: execute_code scope expansion rejected" in summary


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("private detail"),
        PermissionError("peer_jwt_svid_verification_failed"),
    ],
)
def test_wrong_exception_is_a_scene_error_and_fails_run(
    scenes, monkeypatch, capsys, error
):
    original = GovernanceProxy.start_session_from_biscuit

    def broken(self, *args, **kwargs):
        monkeypatch.setattr(GovernanceProxy, "start_session_from_biscuit", original)
        raise error

    monkeypatch.setattr(GovernanceProxy, "start_session_from_biscuit", broken)
    code, before, summary = _run(scenes, capsys)
    assert code != 0
    assert f"Impersonation: ERROR ({type(error).__name__})" in before
    assert "Impersonation: ERROR" in summary
    assert "holder mismatch rejected" not in before + summary
    assert "private detail" not in before + summary


def test_accepted_impostor_fails_run(scenes, monkeypatch, capsys):
    original = GovernanceProxy.start_session_from_biscuit

    def accept_first(self, *args, **kwargs):
        monkeypatch.setattr(GovernanceProxy, "start_session_from_biscuit", original)
        return object()

    monkeypatch.setattr(GovernanceProxy, "start_session_from_biscuit", accept_first)
    code, before, summary = _run(scenes, capsys)
    assert code != 0
    assert "impostor accepted" in before
    assert "Impersonation: ERROR" in summary


@pytest.mark.parametrize("profile", ["full", "capability5"])
@pytest.mark.parametrize("role", ["Parent", "Child"])
def test_binding_failure_reported_even_if_retry_refused(
    scenes, monkeypatch, capsys, profile, role
):
    original = GovernanceProxy.start_session_from_biscuit

    # In the full profile the first call is the separate impersonation check.
    impersonation_pending = profile == "full"

    def fail_binding(self, *args, **kwargs):
        nonlocal impersonation_pending
        if impersonation_pending:
            impersonation_pending = False
            return original(self, *args, **kwargs)
        if kwargs.get("peer_jwt_svid") and bool(self.sessions) == (role == "Child"):
            raise PermissionError("peer_jwt_svid_verification_failed")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(GovernanceProxy, "start_session_from_biscuit", fail_binding)
    code, before, summary = _run(scenes, capsys, profile)
    assert code != 0
    for output in (before, summary):
        assert f"{role} binding: not bound (PermissionError)" in output
        assert f"{role} binding: bound" not in output
        assert "SVID binding enforced" not in output


@pytest.mark.parametrize("failure", [True, False])
def test_biscuit_only_session_never_reported_as_bound(scenes, capsys, failure):
    def start(*args, **kwargs):
        if failure and "peer_jwt_svid" in kwargs:
            raise RuntimeError("private detail")
        return SimpleNamespace(jti="test", passport_claims={"svid_bound": False})

    ctx = scenes.DemoContext(
        framework="test",
        ollama_model="offline",
        demo_profile="full",
        svid_fetch=_fetch,
        build_agent=_agent,
        proxy=SimpleNamespace(start_session_from_biscuit=start),
        svid=_fetch(),
    )
    scenes.scene_6_session(ctx)
    before = capsys.readouterr().out
    assert "without verified peer identity" in before
    assert scenes.final_summary(ctx) != 0
    summary = capsys.readouterr().out
    assert "Parent binding: not bound" in summary
    assert "Parent binding: bound" not in summary
    assert "private detail" not in before + summary


@pytest.mark.parametrize(
    "mode", ["crash", "no attempt", "unrelated denial", "wrong reason"]
)
def test_attack_requires_new_matching_denial(scenes, capsys, mode):
    def agent(proxy, session, workspace):
        def attack(*args):
            if mode == "crash":
                raise RuntimeError("private detail")
            if mode == "wrong reason":
                from vibap.proxy import Decision

                session.events.append(
                    SimpleNamespace(
                        tool_name="delete_file",
                        decision=Decision.DENY,
                        reason="passport_revoked",
                    )
                )
            if mode == "unrelated denial":
                proxy.evaluate_tool_call(session, "other_tool", {})

        # Prior denials outside the attack scene must never count.
        _, _, _, earlier_denials = _agent(proxy, session, workspace)
        return object(), [session], earlier_denials, attack

    code, before, summary = _run(scenes, capsys, agent=agent)
    assert code != 0
    assert "Attack: ERROR" in before
    assert "Attack: ERROR" in summary
    assert "Scene: ERROR" not in summary
    assert "private detail" not in before + summary


def test_missing_peer_is_skipped_without_a_binding_claim(scenes, capsys):
    def start(*args, **kwargs):
        assert "peer_jwt_svid" not in kwargs
        return SimpleNamespace(jti="test", passport_claims={"svid_bound": False})

    ctx = scenes.DemoContext(
        framework="test",
        ollama_model="offline",
        demo_profile="full",
        svid_fetch=_fetch,
        build_agent=_agent,
        proxy=SimpleNamespace(start_session_from_biscuit=start),
    )
    scenes.scene_5_impersonation(ctx)
    scenes.scene_6_session(ctx)
    scenes.final_summary(ctx)
    before, _, summary = capsys.readouterr().out.partition("Demo summary")
    assert "without verified peer identity" in before
    assert "Parent binding: skipped" in summary
    assert "Child binding: skipped" in summary
    assert "Impersonation: skipped" in summary
    assert not ctx.failed


def test_unavailable_identity_source_stops_before_claiming_binding(scenes, capsys):
    def unavailable():
        raise RuntimeError("private detail")

    code, before, summary = _run(scenes, capsys, fetch=unavailable)
    assert code != 0
    assert "No verified peer identity" in before
    assert "Parent binding: skipped" in summary
    assert "private detail" not in before + summary


def test_fourth_sibling_denied_for_wrong_reason_fails(scenes, monkeypatch, capsys):
    original = GovernanceProxy.delegate_passport

    def deny_fourth(self, **kwargs):
        if kwargs["child_agent_id"] == "budget-child-4":
            raise PermissionError("parent session is ended")
        return original(self, **kwargs)

    monkeypatch.setattr(GovernanceProxy, "delegate_passport", deny_fourth)
    code, before, summary = _run(scenes, capsys, "capability5")
    assert code != 0
    assert "Sibling budget: ERROR" in before
    assert "Sibling budget: ERROR" in summary
    assert "fourth denied for budget exhaustion" not in summary


def test_lifecycle_bundle_success_does_not_imply_peer_binding(scenes, capsys):
    def build(engine):
        def invoke(agent, prompt):
            children = [
                ("sales-reader", "read_file", "sales/*"),
                ("report-writer", "write_report", "reports/*"),
                ("safety-probe", "read_file", "sales/*"),
            ]
            for name, tool, scope in children:
                response = engine.spawn_subagent(name, name, [tool], [scope], 2)
                handle = response.split("child_handle=")[1]
                engine.run_subagent(handle, name)
                engine.close_subagent(handle)

        return object(), invoke

    scenes.DEMO_PROFILE = "multiagent-lifecycle"
    code = scenes.run_demo("test", "offline", _fetch, _agent, build)
    before, _, summary = capsys.readouterr().out.partition("Demo summary")
    assert code == 0
    assert "without verified peer identity" in before
    assert "Lifecycle: bundle verification passed" in summary
    assert "Parent binding: skipped" in summary
    assert "Child binding: skipped" in summary


def test_other_attenuation_error_does_not_prove_non_widening(
    scenes, monkeypatch, capsys
):
    from vibap import biscuit_passport

    original = biscuit_passport.derive_child_biscuit

    def derive(*args, **kwargs):
        if "execute_code" in kwargs["child_allowed_tools"]:
            raise biscuit_passport.BiscuitAttenuationError("delegation depth exhausted")
        return original(*args, **kwargs)

    monkeypatch.setattr(biscuit_passport, "derive_child_biscuit", derive)
    code, before, summary = _run(scenes, capsys, "capability5")
    assert code != 0
    assert "Non-widening: ERROR" in before
    assert "Non-widening: ERROR" in summary
    assert "scope expansion rejected" not in summary
