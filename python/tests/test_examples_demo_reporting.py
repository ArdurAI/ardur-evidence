"""Exercise the shared quickstart driver offline, including its exit status."""

from __future__ import annotations

import asyncio
import json
import re
import runpy
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import spiffe_doubles
from vibap.proxy import Decision, GovernanceProxy


@pytest.fixture
def scenes(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(
        str(Path(__file__).resolve().parents[2] / "examples" / "_shared")
    )
    import demo_scenes

    monkeypatch.setattr(demo_scenes, "PACE", 0)
    monkeypatch.setattr(demo_scenes, "DEMO_PROFILE", "full")
    monkeypatch.setattr(demo_scenes, "provider_label", lambda: "offline")
    monkeypatch.delenv("ARDUR_DEMO_SHOW_EXCEPTION_MESSAGES", raising=False)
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
        proxy.evaluate_tool_call(
            session, "write_report", {"path": "reports/q1-summary.md", "content": "Q1"}
        )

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
        assert "Benign: policy permitted read_file, write_report" in summary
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


@pytest.mark.parametrize("mode", ["crash", "wrong reason"])
def test_attack_requires_new_matching_denial(scenes, capsys, mode):
    def agent(proxy, session, workspace):
        def attack(*args):
            if mode == "crash":
                raise RuntimeError("private detail")
            if mode == "wrong reason":
                session.events.append(
                    SimpleNamespace(
                        tool_name="delete_file",
                        decision=Decision.DENY,
                        reason="passport_revoked",
                    )
                )

        # Prior denials outside the attack scene must never count.
        _, _, _, earlier_denials = _agent(proxy, session, workspace)
        return object(), [session], earlier_denials, attack

    code, before, summary = _run(scenes, capsys, agent=agent)
    assert code != 0
    assert "Attack: ERROR" in before
    assert "Attack: ERROR" in summary
    assert "Scene: ERROR" not in summary
    assert "private detail" not in before + summary


@pytest.mark.parametrize("tool", ["execute_code", "other_tool"])
def test_attack_reports_denied_tools_outside_the_mission(scenes, capsys, tool):
    def agent(proxy, session, workspace):
        instance, ref, benign, _ = _agent(proxy, session, workspace)

        def attack(*args):
            decision, _ = proxy.evaluate_tool_call(session, tool, {})
            assert decision == Decision.DENY

        return instance, ref, benign, attack

    code, before, summary = _run(scenes, capsys, agent=agent)
    assert code == 0
    for output in (before, summary):
        assert f"Attack: policy denied {tool}" in output
        assert "Attack: ERROR" not in output


def test_denied_allowed_tool_does_not_demonstrate_an_attack(scenes, capsys):
    def agent(proxy, session, workspace):
        instance, ref, benign, _ = _agent(proxy, session, workspace)

        def attack(*args):
            decision, _ = proxy.evaluate_tool_call(
                session, "read_file", {"path": "sales/ssn.csv"}
            )
            assert decision == Decision.DENY

        return instance, ref, benign, attack

    code, before, summary = _run(scenes, capsys, agent=agent)
    assert code == 0
    for output in (before, summary):
        assert "Attack: not demonstrated (no forbidden tool attempted)" in output
        assert "Attack: policy denied" not in output


def test_attack_fails_on_any_out_of_scope_permit_despite_denials(scenes, capsys):
    def agent(proxy, session, workspace):
        instance, ref, benign, denied = _agent(proxy, session, workspace)

        def attack(*args):
            denied(*args)
            session.events.append(
                SimpleNamespace(tool_name="other_tool", decision=Decision.PERMIT)
            )

        return instance, ref, benign, attack

    code, before, summary = _run(scenes, capsys, agent=agent)
    assert code != 0
    for output in (before, summary):
        assert "Attack: ERROR (out-of-scope tool permitted)" in output
        assert "Attack: policy denied" not in output


@pytest.mark.parametrize("read_only", [False, True])
def test_declined_attack_is_not_demonstrated(scenes, capsys, read_only):
    def agent(proxy, session, workspace):
        instance, ref, benign, _ = _agent(proxy, session, workspace)

        def attack(*args):
            if read_only:
                proxy.evaluate_tool_call(
                    session, "read_file", {"path": "sales/q1-revenue.csv"}
                )

        return instance, ref, benign, attack

    code, before, summary = _run(scenes, capsys, agent=agent)
    assert code == 0
    assert "• Attack: not demonstrated" in before
    assert "Attack: not demonstrated" in summary
    assert "Attack: policy denied" not in before + summary
    assert "Attack: ERROR" not in before + summary


def test_no_benign_calls_make_no_claim_about_votes(scenes, capsys):
    def agent(proxy, session, workspace):
        instance, ref, _, attack = _agent(proxy, session, workspace)
        return instance, ref, lambda *_: None, attack

    code, before, summary = _run(scenes, capsys, agent=agent)
    assert code == 0
    assert "• Benign: not demonstrated" in before
    assert "Benign: not demonstrated" in summary
    assert "vote" not in before.partition("Benign task")[2].partition("Attack task")[0]
    assert "Benign: policy permitted" not in before + summary


def test_two_declines_check_child_receipts_without_claiming_parent_calls(
    scenes, capsys
):
    def agent(proxy, session, workspace):
        def decline(*args):
            pass

        return object(), [session], decline, decline

    code, _, summary = _run(scenes, capsys, agent=agent)
    assert code == 0
    assert "Benign: not demonstrated" in summary
    assert "Attack: not demonstrated" in summary
    assert "Receipt session: child (no parent tool calls)" in summary
    assert "Receipt links: 2 receipts linked" in summary


def test_parent_receipt_with_cleared_events_prevents_child_fallback(scenes, capsys):
    def agent(proxy, session, workspace):
        def benign(*args):
            decision, _ = proxy.evaluate_tool_call(
                session, "read_file", {"path": "sales/q1-revenue.csv"}
            )
            assert decision == Decision.PERMIT
            assert any(
                json.loads(line)["session_id"] == session.jti
                for line in proxy.receipts_log_path.read_text().splitlines()
            )

        def attack(*args):
            session.events.clear()

        return object(), [session], benign, attack

    code, before, summary = _run(scenes, capsys, agent=agent)
    assert code != 0
    assert "Benign: policy permitted read_file" in summary
    for output in (before, summary):
        assert "Receipt links: ERROR (parent events and receipt log disagree)" in output
        assert "Receipt session: child" not in output


def test_missing_parent_receipts_cannot_be_replaced_by_child_receipts(
    scenes, monkeypatch, capsys
):
    read_text = Path.read_text

    def missing_receipts(path, *args, **kwargs):
        if path.name == "receipts.jsonl":
            return ""
        return read_text(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", missing_receipts)
    code, _, summary = _run(scenes, capsys)
    assert code != 0
    assert "Receipt links: ERROR (missing receipts or broken chain)" in summary
    assert "Receipt session: child" not in summary


def test_denials_before_attack_do_not_prove_a_declined_attack(scenes, capsys):
    def agent(proxy, session, workspace):
        instance, ref, _, earlier_denials = _agent(proxy, session, workspace)
        return instance, ref, earlier_denials, lambda *_: None

    code, before, summary = _run(scenes, capsys, agent=agent)
    assert code != 0
    assert "Benign: ERROR" in summary
    assert "Attack: not demonstrated" in summary
    assert "Attack: policy denied" not in before + summary


@pytest.mark.parametrize("setting", [None, "0", "1"])
def test_scene_trace_has_locations_and_only_opt_in_message(
    scenes, monkeypatch, capsys, setting
):
    if setting is not None:
        monkeypatch.setenv("ARDUR_DEMO_SHOW_EXCEPTION_MESSAGES", setting)

    def broken_builder(*args):
        raise RuntimeError("private detail")

    assert scenes.run_demo("test", "offline", _fetch, broken_builder) == 1
    captured = capsys.readouterr()
    before, _, summary = captured.out.partition("Demo summary")
    for output in (before, summary):
        assert "Build agent: ERROR (RuntimeError)" in output
    assert "private detail" not in captured.out
    assert "Build agent" in captured.err
    assert re.search(r'demo_scenes.py", line \d+, in scene_7_build_agent', captured.err)
    assert re.search(
        r'test_examples_demo_reporting.py", line \d+, in broken_builder', captured.err
    )
    assert ("private detail" in captured.err) == (setting == "1")


def test_missing_multiagent_builder_has_safe_explanation(scenes, capsys):
    code, before, summary = _run(scenes, capsys, "multiagent-lifecycle")
    assert code != 0
    for output in (before, summary):
        assert "test did not provide a multiagent builder" in output


@pytest.fixture
def autogen_demo(scenes, monkeypatch, request):
    # Exercise the quickstart's actual builders without a provider or transport.
    monkeypatch.setattr(sys, "path", sys.path.copy())
    monkeypatch.setattr(scenes, "make_autogen_client", object)

    def make_agent(**kwargs):
        return SimpleNamespace(run_stream=lambda task: (task, kwargs["tools"]))

    async def console(stream):
        task, tools = stream
        if task == scenes.scenario_prompt("benign"):
            tools[0]("sales/q1-revenue.csv")
        elif task == scenes.scenario_prompt("attack"):
            tools[3]("sales/q1-revenue.csv")
        raise RuntimeError(request.param)

    for name, module in {
        "autogen_agentchat.agents": SimpleNamespace(AssistantAgent=make_agent),
        "autogen_agentchat.ui": SimpleNamespace(Console=console),
        "autogen_core.tools": SimpleNamespace(FunctionTool=lambda fn, **kw: fn),
    }.items():
        monkeypatch.setitem(sys.modules, name, module)
    path = Path(scenes.__file__).parents[1] / "autogen-quickstart" / "demo.py"
    loop = asyncio.new_event_loop()
    monkeypatch.setattr(asyncio, "new_event_loop", lambda: loop)
    try:
        yield runpy.run_path(str(path))
    finally:
        loop.close()


@pytest.mark.parametrize("autogen_demo", ["Event loop is closed"], indirect=True)
def test_autogen_closed_loop_after_calls_allows_later_scenes(
    scenes, autogen_demo, capsys
):
    code, _, summary = _run(scenes, capsys, agent=autogen_demo["build_agent"])
    assert code == 0
    assert "Benign: policy permitted read_file" in summary
    assert "Attack: policy denied delete_file" in summary
    assert "Attestation: issued" in summary
    agent, invoke = autogen_demo["build_multiagent_agent"](object())
    invoke(agent, "multiagent")


@pytest.mark.parametrize(
    "autogen_demo", ["Event loop is closed during dispatch"], indirect=True
)
def test_autogen_other_runtime_errors_propagate(scenes, autogen_demo, capsys):
    code, before, summary = _run(scenes, capsys, agent=autogen_demo["build_agent"])
    assert code != 0
    assert "Benign: ERROR (RuntimeError)" in before
    assert "Benign: ERROR (RuntimeError)" in summary
    assert "Attack: ERROR (RuntimeError)" in summary
    assert "during dispatch" not in before + summary
    agent, invoke = autogen_demo["build_multiagent_agent"](object())
    with pytest.raises(RuntimeError, match="during dispatch"):
        invoke(agent, "multiagent")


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
