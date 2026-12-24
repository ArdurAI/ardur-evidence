# Ardur Examples

Working examples of Ardur governing AI agents across major frameworks and local
assistant surfaces. Runnable directories are labeled by maturity; no-key
provider fixtures are distinct from future live-provider wrappers.

## Status

| Example | Status | Runtime dependency |
|---------|--------|-------------------|
| [missions/](missions/) | runnable | None — JSON files only |
| [langchain-quickstart/](langchain-quickstart/) | runnable | `python/` editable install + LangChain + an LLM provider |
| [langgraph-quickstart/](langgraph-quickstart/) | runnable | `python/` editable install + LangGraph + an LLM provider |
| [autogen-quickstart/](autogen-quickstart/) | runnable | `python/` editable install + AutoGen v0.4+ + an LLM provider |
| [ardur-personal-extension/](ardur-personal-extension/) | runnable adapter | local `ardur hub` + Chrome-compatible browser |
| [ardur-personal-desktop/](ardur-personal-desktop/) | runnable adapter | local `ardur hub` + macOS Accessibility permission for autodetect |
| [ardur-personal-native-host/](ardur-personal-native-host/) | optional bridge | local `ardur hub` + browser Native Messaging |
| [_shared/](_shared/) | helpers | Imported by the three framework demos above |
| [claude-code-hook/](claude-code-hook/) | pointer to runnable plugin | `python/` editable install + Claude Code |
| [openai-agents-sdk/](openai-agents-sdk/) | runnable no-key fixture | `python/` editable install; no OpenAI key for fixture mode |
| [google-adk/](google-adk/) | runnable no-key fixture | `python/` editable install; no Google key for fixture mode |
| [../plugins/claude-code/](../plugins/claude-code/) | runnable plugin | `python/` editable install + Claude Code |

The runnable framework directories (`langchain-quickstart/`, `langgraph-quickstart/`, `autogen-quickstart/`) ship a `demo.py` entrypoint and, where applicable, a `Dockerfile` that produces the published `rahulnutakki/ardur-demo:*` images. They share helpers under [`_shared/`](_shared/) — provider selection, SVID fetch, Biscuit issuance, governed-session setup, receipt-chain verification, end-of-session attestation. No model identifiers are hard-coded in any of these files; provider config is sourced from environment variables at runtime (see [CONTRIBUTING.md](../CONTRIBUTING.md) "No specific LLM model names" rule).

The OpenAI Agents SDK and Google ADK directories now ship no-key/offline
fixtures that exercise the visible provider tool-dispatch boundary, emit signed
Ardur receipts, and verify the local receipt chain. Future live-provider
adapters remain opt-in/manual because they require provider SDKs and runtime
credentials.

## Framework demo options

Use `ARDUR_DEMO_PROFILE` to select `full`, `capability5` or `multiagent-lifecycle`.
Set `DEMO_PACE=0` to skip pauses. In the full demo, `not demonstrated` means
the scene lacked the requested tool attempts. It does not count as a failure
or prove that a policy blocked a call.

On unexpected exceptions the demo reports the scene and exception type, then
writes file names, line numbers and function names to stderr. Exception
messages are hidden by default. Set `ARDUR_DEMO_SHOW_EXCEPTION_MESSAGES=1`
only for private debugging to include the full message on stderr. Messages
can contain credentials. Leave this off for recordings and shared logs.

## Running the mission examples (today, no agent required)

```bash
# 1. Install the runtime (from the repo root)
./scripts/setup-dev.sh --skip-go
source python/.venv/bin/activate

# 2. Issue and verify a passport. ardur issue takes mission claims via flags,
# not a JSON file — the example mission files under missions/ are reference
# documents for the spec layer. To exercise the protocol path:
ardur issue \
  --agent-id alice \
  --mission "summarize sales from sales/q1.csv into reports/" \
  --allowed-tools read_file write_report \
  --resource-scope 'sales/*' 'reports/*'

ardur verify --token <token-from-issue-output>
```

`setup-dev.sh` defaults to `python3.13` and creates `python/.venv`. For a manual
install instead, use Python 3.10 or newer (`python/pyproject.toml` enforces this),
run `python -m pip install --upgrade pip` first, then
`python -m pip install -e python/`; macOS system Python 3.9 and its bundled pip
are too old for the PEP 660 editable install.

That exercises the core protocol surface end-to-end — mission compilation, passport issuance, signature, verification — without an LLM or framework in the loop. It's the fastest way to confirm a local install actually works.

## Why adapters land in focused slices

Each framework has its own tool-call interface, its own session-state model, and its own integration point where Ardur's governance proxy attaches. LangChain tool callbacks look nothing like AutoGen's `FunctionTool` registration; LangGraph's state graph wants the verifier wrapped around node transitions; the coding-agent CLI integration wires in via a hook lifecycle, not a Python import. Lifting these as one monolithic commit would conflate unrelated breakage. Per-framework directories let each adapter land, get reviewed, and run CI on its own. The OpenAI Agents SDK and Google ADK directories are runnable no-key fixtures today; live-provider wrappers remain separate because they would require provider SDKs, runtime credentials, and separate evidence for what the provider actually exposes.

## CI for examples

The current CI surface is the repo-wide Python and Go workflow in
`.github/workflows/tests.yml`, plus CodeQL, link-check, secret-scan, format
validation, and the Hugo site build. The repo-wide Python job runs all
`python/tests/`, including `python/tests/test_examples_smoke.py` for mission
fixtures and `python/tests/test_provider_adapter_fixtures.py` for these no-key
adapter runners and shareable reports. The `examples-smoke` job separately runs
organic governance/demo smoke coverage. There is not a dedicated
`.github/workflows/examples-smoke.yml` today, and the provider-backed framework
quickstarts remain opt-in/manual unless a future workflow adds real CI evidence
for those live-provider demos.
