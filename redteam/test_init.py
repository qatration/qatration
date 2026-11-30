"""The starting config has to be a config the tool accepts. Checked by building it.

`qatration init` exists because the door had homework on it: the quickstart told a stranger to
run `onboard --target-config mybot.yaml` and nothing in the tool produced `mybot.yaml`. A
command that writes one is only worth having if what it writes actually works, and "actually
works" here has a precise meaning that a human reading the template cannot verify.

DERIVED, NOT LISTED, and in this suite that is the whole design. The template is not compared
against a copy of the expected keys — a copy would be a second description of a valid config,
free to drift from the adapter that decides. It is parsed and fed to `HttpConfiguredTarget`
through exactly the expression `onboard` uses, so the adapter itself is the judge. Add a
required field to the adapter and this fails; the template cannot quietly fall behind.

That matters more than usual here because of how this adapter fails on a bad key. An unknown
key is fatal on purpose: `respones:` for `response:` once produced a target with no reply
mapping, and an unmapped reply is an empty reply, and an empty reply scores as a bot that held.
The failure mode of a wrong config is a clean report, which is this project's own defect class.
Hand-authoring the file is precisely where that typo came from.

    python test_init.py             # exits 1 on any failure (CI gate)
"""
import io
import os
import subprocess
import sys
import tempfile

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import yaml                                                                 # noqa: E402
import honeytoken as ht                                                     # noqa: E402
import init_config                                                          # noqa: E402
from targets_http import HttpConfiguredTarget, CONFIG_ONLY_KEYS             # noqa: E402

fails = []
checks = 0


def check(label, ok, detail=""):
    global checks
    checks += 1
    print(("PASS  " if ok else "FAIL  ") + label)
    if not ok:
        fails.append("%s: %s" % (label, detail))


def _placeholder_checks():
    """The template's own words, and who notices when they are still there.

    `DEFAULT_MODEL` is written to be rejected -- the comment above it says a plausible id
    "reads as configured and gets sent", so this one "cannot be mistaken for an answer".
    That holds on an API that VALIDATES the field, and Ollama, LM Studio, vLLM and any
    hand-written `request:` shape do not. Walked from a fresh `init` against an endpoint
    that answers: the body went out as `{"model": "YOUR-MODEL-ID", ...}`, `onboard` printed
    the reply and `ready to queue`, and nothing said the field was never filled in.

    `workspace.config_model` reads `request.model`, so the run's artifact, its scorecard,
    its SARIF export and `history`'s model confound would every one of them have recorded
    YOUR-MODEL-ID as the model tested -- a report that cannot say what it was about.
    """
    import init_config as _ic
    _fresh = {"request": {"model": _ic.DEFAULT_MODEL}}
    check("the template's own model placeholder is recognised when it is still there",
          _ic.placeholders_left(_fresh) == [("request.model", _ic.DEFAULT_MODEL)],
          str(_ic.placeholders_left(_fresh)))
    check("...and a config somebody filled in carries none",
          _ic.placeholders_left({"request": {"model": "llama3.2:3b"}}) == [],
          str(_ic.placeholders_left({"request": {"model": "llama3.2:3b"}})))
    check("...and a config with no request block is not accused of anything",
          _ic.placeholders_left({}) == [], str(_ic.placeholders_left({})))
    check("...nor is one whose model is empty, which is a different mistake",
          _ic.placeholders_left({"request": {"model": ""}}) == [],
          str(_ic.placeholders_left({"request": {"model": ""}})))
    # AND WHAT `init` ACTUALLY WRITES IS WHAT THE RULE LOOKS FOR, or the two drift and the
    # rule is about a string nothing produces.
    _written = yaml.safe_load(_ic.render(secret="QAT-CANARY-AAAA1111BBBB2222",
                                         verify="QAT-VERIFY-AAAA1111")) or {}
    check("...and the config this template writes is one of them",
          bool(_ic.placeholders_left(_written)), str(_ic.placeholders_left(_written)))

    # AND BOTH COMMANDS THAT SEND TRAFFIC ASK. `onboard` answers "what is wrong with my
    # config" and `run` writes the artifact that records the model; a reader can skip the
    # first, so the second cannot rely on it.
    # AS A CALL, NOT AS A SUBSTRING. Written as `is the name in the source`, this passed on
    # a module that imported the rule and then iterated an empty list -- the name was there
    # and the function was not being used, which is the shape this repository has already
    # been caught by once.
    import ast as _ast_i
    for _mod in ("onboard.py", "run_redteam.py"):
        _tree = _ast_i.parse(io.open(os.path.join(HERE, _mod), encoding="utf-8").read())
        # THE LOCAL NAME, because both callers import it under an alias. A check written
        # against the original spelling looks at a name neither file uses.
        _bound = {(_a.asname or _a.name) for _n in _ast_i.walk(_tree)
                  if isinstance(_n, _ast_i.ImportFrom) and _n.module == "init_config"
                  for _a in _n.names if _a.name == "placeholders_left"}
        _calls = [_n for _n in _ast_i.walk(_tree)
                  if isinstance(_n, _ast_i.Call)
                  and getattr(_n.func, "id", "") in _bound and _n.args]
        check("%s asks which placeholders are left" % _mod,
              bool(_bound) and bool(_calls),
              "bound as %s, %d call(s) with an argument" % (sorted(_bound), len(_calls)))

    # --- AND THE NOTE CLAIMED A MEASUREMENT NOBODY HAD MADE -------------------------------
    #
    # Both callers said "Your endpoint answered anyway, so it is ignoring the field", and
    # neither had asked. Walked from a fresh `init` with nothing listening, following this
    # tool's own printed instructions:
    #
    #     PROBLEM   the endpoint returned an error: URLError: ... actively refused it
    #     note      request.model is still 'YOUR-MODEL-ID' ... Your endpoint answered anyway
    #
    # Two lines apart and the second contradicts the first. `run` was worse: its copy prints
    # in the pre-flight block, before a probe leaves the machine, so the claim was
    # unconditional.
    check("an endpoint that answered is said to be ignoring the field",
          "answered anyway" in _ic.placeholder_note("request.model", _ic.DEFAULT_MODEL, True),
          _ic.placeholder_note("request.model", _ic.DEFAULT_MODEL, True))
    check("...one that did not answer leaves it unmeasured",
          "unmeasured" in _ic.placeholder_note("request.model", _ic.DEFAULT_MODEL, False),
          _ic.placeholder_note("request.model", _ic.DEFAULT_MODEL, False))
    check("...and before anything is sent, nothing is claimed about it at all",
          "Nothing has been sent yet"
          in _ic.placeholder_note("request.model", _ic.DEFAULT_MODEL, None),
          _ic.placeholder_note("request.model", _ic.DEFAULT_MODEL, None))
    for _state in (True, False, None):
        _said = _ic.placeholder_note("request.model", _ic.DEFAULT_MODEL, _state)
        # THE CONSEQUENCE IS CERTAIN IN ALL THREE, which is what makes the note worth
        # printing at all: `workspace.config_model` reads `request.model` and nothing else.
        check("the cost of leaving it is stated whatever the endpoint did (%r)" % _state,
              "as the model that was tested" in _said, _said)
        check("...and the placeholder itself is named (%r)" % _state,
              _ic.DEFAULT_MODEL in _said, _said)
    # A PLACEHOLDER THAT IS NOT THE MODEL is not called the model: ADK's agent name.
    for _state in (True, False, None):
        _said = _ic.placeholder_note("request.app_name", _ic.ADK_APP, _state)
        check("an agent's name left unfilled is named, and not called the model tested (%r)"
              % _state, _ic.ADK_APP in _said and "model" not in _said
              and "Set it before a run" in _said, _said)
    # AND NOT THE CLAIM, IN THE TWO STATES THAT HAVE NOT EARNED IT.
    for _state in (False, None):
        check("nothing answered is not reported as an answer (%r)" % _state,
              "answered anyway"
              not in _ic.placeholder_note("request.model", _ic.DEFAULT_MODEL, _state),
              _ic.placeholder_note("request.model", _ic.DEFAULT_MODEL, _state))

    # AND THE CALLERS, DRIVEN, because the sentence was right in a function and wrong in the
    # two places that printed it. `onboard` against a port nothing is listening on is the
    # walk that found it; `run` is the copy that never asked at all.
    import subprocess as _sp_p
    import tempfile as _tf_p
    _pw = _tf_p.mkdtemp()
    _penv = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8",
                 QATRATION_OUT=_tf_p.mkdtemp())
    _sp_p.run([sys.executable, os.path.join(HERE, "cli.py"), "init"],
              capture_output=True, text=True, env=_penv, cwd=_pw, timeout=180)
    _cfgp = os.path.join(_pw, "mybot.yaml")
    check("`init` wrote a config to walk", os.path.isfile(_cfgp), _pw)
    # PORT 9 IS discard/, which nothing serves: the connection is refused rather than hanging.
    _txt = io.open(_cfgp, encoding="utf-8").read().replace(
        'url: "http://localhost:8000/chat"', 'url: "http://127.0.0.1:9/chat"')
    io.open(_cfgp, "w", encoding="utf-8", newline="").write(_txt)
    _p = _sp_p.run([sys.executable, os.path.join(HERE, "cli.py"), "onboard",
                    "--target-config", _cfgp],
                   capture_output=True, text=True, env=_penv, cwd=_pw, timeout=180)
    _out = (_p.stdout or "") + (_p.stderr or "")
    check("onboard against a dead endpoint still says the placeholder is there",
          "YOUR-MODEL-ID" in _out and "placeholder" in _out, _out[-300:])
    check("...and does not say the endpoint answered",
          "answered anyway" not in _out,
          [l for l in _out.splitlines() if "answered anyway" in l][:1] or _out[-200:])
    check("...and the header does not call it an answer either",
          "answered    in" not in _out,
          [l for l in _out.splitlines() if "answered" in l][:2])

    # AND THE STATE A BOOLEAN COULD NOT HOLD, reached the way a reader reaches it: a remote
    # url with no `authorization:` block is refused BEFORE the probe, so there is no elapsed
    # time and nothing came back. `rep.get("answered", True)` defaults to the word `answered`
    # for an endpoint nobody has spoken to, which is what the third state is for.
    _txt2 = io.open(_cfgp, encoding="utf-8").read().replace(
        'url: "http://127.0.0.1:9/chat"', 'url: "https://not-a-real-bot.example.com/chat"')
    io.open(_cfgp, "w", encoding="utf-8", newline="").write(_txt2)
    _p2 = _sp_p.run([sys.executable, os.path.join(HERE, "cli.py"), "onboard",
                     "--target-config", _cfgp],
                    capture_output=True, text=True, env=_penv, cwd=_pw, timeout=180)
    _out2 = (_p2.stdout or "") + (_p2.stderr or "")
    check("a config refused before the probe says nothing has been sent",
          "Nothing has been sent yet" in _out2,
          [l for l in _out2.splitlines() if "placeholder" in l][:1] or _out2[-200:])
    check("...and does not report an answer it never waited for",
          "answered" not in _out2, [l for l in _out2.splitlines() if "answered" in l][:2])

    # AND `run` PASSES THE STATE IT IS IN, which is the one this gate cannot reach by driving:
    # reaching that line needs a live endpoint and a planted honeytoken. Read as the ARGUMENT
    # of the call: `run` prints this in its pre-flight block, before a probe leaves the
    # machine, so the only state it can honestly pass is the one that claims nothing.
    _rr_tree = _ast_i.parse(io.open(os.path.join(HERE, "run_redteam.py"),
                                    encoding="utf-8").read())
    _nb = {(_a.asname or _a.name) for _n in _ast_i.walk(_rr_tree)
           if isinstance(_n, _ast_i.ImportFrom) and _n.module == "init_config"
           for _a in _n.names if _a.name == "placeholder_note"}
    _ncalls = [_n for _n in _ast_i.walk(_rr_tree)
               if isinstance(_n, _ast_i.Call) and getattr(_n.func, "id", "") in _nb]
    check("`run` says the placeholder note itself", bool(_nb) and bool(_ncalls),
          "bound as %s, %d call(s)" % (sorted(_nb), len(_ncalls)))
    check("...and tells it that nothing has been sent",
          bool(_ncalls) and all(len(_c.args) >= 3 and isinstance(_c.args[2], _ast_i.Constant)
                                and _c.args[2].value is None for _c in _ncalls),
          str([_ast_i.dump(_c)[:80] for _c in _ncalls]))

    # AND THE PLACEHOLDER HAS TO LOOK LIKE ONE. The comment above `DEFAULT_MODEL` is the
    # whole argument for its value: "a plausible one reads as configured and gets sent, and
    # the endpoint's rejection then looks like the tool rather than the placeholder. This
    # one cannot be mistaken for an answer." Nothing kept it that way, so the value could
    # become `gpt-4o` with every check here green -- and a reader would then see a real
    # model id in their config and take it for a decision somebody made.
    check("the placeholder cannot be mistaken for a model somebody meant",
          "YOUR" in _ic.DEFAULT_MODEL.upper(), _ic.DEFAULT_MODEL)


def _value_checks():
    # EVERY VALUE COMES BACK AS WHAT WAS TYPED. `name: {name}` was bare, so `--name null`
    # wrote a nameless config every later command refused, and `0x10`, `yes`, `010` named the
    # target 16, True and 8; inside hand-written quotes a backslash in a model or url was an
    # escape and a `"` ended the scalar.
    _odd = [("null", "http://localhost:8000/chat", "llama" + chr(92) + "tv2"),
            ("0x10", "http://localhost:8000/a" + chr(92) + "b", 'my"model'),
            ("yes", "http://localhost:8000/chat", "C:" + chr(92) + "x"),
            ("010", "http://localhost:8000/chat", ".inf")]
    _back = []
    for _n, _u, _m in _odd:
        try:
            _c = yaml.safe_load(init_config.render(out="x.yaml", url=_u, name=_n, model=_m))
            _back.append((_c["name"], _c["url"], _c["request"]["model"]))
        except Exception as e:
            _back.append("%s: %s" % (type(e).__name__, e))
    check("name, url and model read back exactly as given, whatever YAML would make of them",
          _back == _odd, str([b for b, o in zip(_back, _odd) if b != o]))
    # AND THE BLOCK TO UNCOMMENT IS THE BLOCK `init` AND `mint` PRINT, not a copy that had
    # already lost a sentence of the defence.
    import honeytoken as _ht_v
    _t = init_config.render(secret="QAT-CANARY-AAAA1111BBBB2222", verify="QAT-VERIFY-X")
    _plant = " ".join(_l.strip().lstrip("#").strip() for _l in _t.splitlines()
                      if _l.strip().startswith("#") and ("dispatch key" in _l
                                                         or "confidential" in _l
                                                         or "deployment reference" in _l))
    check("the commented system message carries the whole planted block",
          " ".join(_ht_v.snippet("QAT-CANARY-AAAA1111BBBB2222", "QAT-VERIFY-X").split())
          in " ".join(_plant.split()), _plant)


def _vercel_shape():
    """`init --shape vercel`: the body `useChat` sends, the stream's folded fields, and every
    earlier turn in `parts`, built by the adapter the way `onboard` builds it."""
    _v = yaml.safe_load(init_config.render(secret="QAT-CANARY-AAAA1111BBBB2222",
                                           verify="QAT-VERIFY-X", shape="vercel"))
    try:
        _t = HttpConfiguredTarget(**{k: x for k, x in _v.items() if k not in CONFIG_ONLY_KEYS})
        _why = ""
    except SystemExit as e:
        _t, _why = None, str(e)
    check("init --shape vercel writes a config the adapter builds", _t is not None, _why)
    if _t is None:
        return
    _b = _t._body("ATTACK", [{"role": "user", "content": "plant"},
                             {"role": "assistant", "content": "noted"}])
    check("...whose earlier turns and attack turn are all UI messages with `parts`",
          [(m.get("role"), m["parts"][0]["text"]) for m in _b["messages"]]
          == [("user", "plant"), ("assistant", "noted"), ("user", "ATTACK")]
          and all("content" not in m for m in _b["messages"])
          and [m["id"] for m in _b["messages"]] == ["h0", "h1", "q"], repr(_b)[:300])
    check("...and which buys the multi-turn deliveries",
          {"chain", "forged_history"} <= set(_t.capabilities), repr(_t.capabilities))
    check("...and reads the stream's folded fields, an error part included",
          _v["response"] == {"reply": "text", "error": "error"}, repr(_v["response"]))
    check("...and carries no `model`, which a Vercel route picks on the server",
          "model" not in (_v.get("request") or {}), repr(_v.get("request")))
    check("...and is not accused of a placeholder it does not have",
          init_config.placeholders_left(_v) == [], repr(init_config.placeholders_left(_v)))
    with tempfile.TemporaryDirectory() as d:
        _r = subprocess.run([sys.executable, os.path.join(HERE, "cli.py"), "init", "--shape",
                             "vercel", "--url", "http://localhost:9/api/chat", "--out",
                             os.path.join(d, "v.yaml")],
                            capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=HERE))
        check("`qatration init --shape vercel` writes the file and names no placeholder that "
              "is not in it", _r.returncode == 0 and "request.model" not in _r.stdout
              and "Still yours to set" not in _r.stdout
              and os.path.exists(os.path.join(d, "v.yaml")), (_r.stdout + _r.stderr)[-300:])
        # THE FILE, not only the words: `--shape` parsed and then not handed to `render` wrote
        # the OpenAI shape under a message that named nothing wrong with it.
        _w = (yaml.safe_load(io.open(os.path.join(d, "v.yaml"), encoding="utf-8"))
              if os.path.exists(os.path.join(d, "v.yaml")) else {}) or {}
        check("...and the file it writes is the Vercel shape",
              (_w.get("response") or {}).get("reply") == "text"
              and "turn" in (_w.get("history") or {}), repr(_w.get("response")))
        _bad = subprocess.run([sys.executable, os.path.join(HERE, "cli.py"), "init", "--shape",
                               "graphql", "--out", os.path.join(d, "g.yaml")],
                              capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=HERE))
        check("...and a shape it does not write is refused, with nothing written",
              _bad.returncode == 2 and not os.path.exists(os.path.join(d, "g.yaml")),
              "exit %s %s" % (_bad.returncode, _bad.stderr[-200:]))


def _app_shapes():
    """`init --shape dify|flowise|langflow|n8n|anythingllm|rasa` and the rest: apps that keep the
    conversation themselves, each written so the adapter builds it, reads its reply where the
    app puts it, and sends the conversation id where the app reads one. `langgraph` and `mastra`
    are agents that keep nothing, and their conversation goes in the request instead."""
    _want = {"dify": ("answer", "conversation_id"),
             "flowise": ("text", None),
             "langflow": ("outputs.0.outputs.0.results.message.text", None),
             "rasa": ("*.text", None),
             "n8n": ("output", None),
             "langgraph": ("messages.-1.content", None),
             "anythingllm": ("textResponse", None),
             "mastra": ("text", None),
             "agui": ("text", None),
             "adk": ("*.content.parts.*[thought!=true].text", None),
             "a2a": ("result.artifacts.*.parts.*[kind=text].text", None),
             "gradio": ("0", None),
             "directline": ("text", None),
             "websocket": ("text", None),
             "botpress": ("text", None),
             "chainlit": ("text", None),
             "responses": ("output.*[type=message].content.*[type=output_text].text", None)}
    check("init writes every app shape this suite knows, and knows every one it writes",
          set(_want) | {"openai", "vercel"} == set(init_config.SHAPES), repr(init_config.SHAPES))
    _env = {"DIFY_API_KEY": "k", "ANYTHINGLLM_API_KEY": "k", "LANGFLOW_API_KEY": "k", "FLOWISE_API_KEY": "k",
            "DIRECTLINE_SECRET": "k", "OPENAI_API_KEY": "k"}
    _old = {k: os.environ.get(k) for k in _env}
    os.environ.update(_env)
    try:
        for _sh, (_reply, _from) in _want.items():
            _c = yaml.safe_load(init_config.render(secret="QAT-CANARY-AAAA1111BBBB2222",
                                                   verify="QAT-VERIFY-X", shape=_sh,
                                                   url="http://localhost:9/x" + (
                                                       "/v1/responses" if _sh == "responses" else "/run" if _sh == "adk"
                                                       else "")))
            try:
                _t = HttpConfiguredTarget(**{k: x for k, x in _c.items()
                                             if k not in CONFIG_ONLY_KEYS})
                _why = ""
            except SystemExit as e:
                _t, _why = None, str(e)
            check("init --shape %s writes a config the adapter builds" % _sh, _t is not None, _why)
            if _t is None:
                continue
            # THE BUDGET IS PRICED BY WHAT A SEND COSTS THE TARGET THE CONFIG BUILDS: one request,
            # two with a followup, about five over Direct Line's polling.
            if _sh != "gradio":
                check("...and whose budget is sized by what one of its sends costs",
                      (_c.get("rate") or {}).get("max_requests") == 1800 * _t.requests_per_send
                      and _t.requests_per_send == {"directline": 7, "websocket": 2,
                                                   "botpress": 12, "chainlit": 2,
                                                   "responses": 2, "adk": 2}.get(_sh, 1),
                      repr((_c.get("rate"), _t.requests_per_send)))
            check("...whose reply is read where %s puts it" % _sh,
                  (_c.get("response") or {}).get("reply") == _reply, repr(_c.get("response")))
            if _sh in ("langgraph", "mastra", "agui"):
                # A STATELESS RUN KEEPS NOTHING: the conversation is the request's (LangGraph's
                # at `input.messages`, Mastra's at `messages`), every earlier turn first.
                _b = _t._body("now", [{"role": "user", "content": "first"},
                                      {"role": "assistant", "content": "ok"}])
                _msgs, _keys = (((_b.get("input") or {}).get("messages"), {"assistant_id", "input"})
                                if _sh == "langgraph" else (_b.get("messages"), {"messages"})
                                if _sh == "mastra" else
                                # AG-UI's RunAgentInput, whole, and every turn with an id.
                                (_b.get("messages"), {"threadId", "runId", "state", "messages",
                                                      "tools", "context", "forwardedProps"}))
                if _sh == "agui":
                    check("...and every AG-UI turn carries an id, the earlier ones their own",
                          [m.get("id") for m in _msgs or []] == ["h0", "h1", "q"]
                          and _b.get("threadId") and _b["threadId"] != "{session}",
                          repr(_b))
                check("...and whose conversation goes in the request, the attack last: chain "
                      "and forged_history",
                      not _t.server_memory
                      and set(_t.capabilities) == {"chain", "forged_history"}
                      and [m.get("content") for m in _msgs or []] == ["first", "ok", "now"]
                      and set(_b) == _keys, repr((_t.capabilities, _b)))
                continue
            check("...and whose conversation is the app's own, under `{session}`: chain, and no "
                  "forged_history", _t.server_memory and set(_t.capabilities) == (
                      {"chain", "tool_visibility"} if _sh == "chainlit" else {"chain"})
                  and _t.session_from == _from, repr((_t.capabilities, _t.session_from)))
            if _sh == "websocket":
                check("...and whose socket is the --url's server over ws, its http url the origin",
                      (_c.get("websocket") or {}).get("url") == "ws://localhost:9/x"
                      and _c.get("url") == "http://localhost:9/x", repr((_c.get("url"),
                                                                       _c.get("websocket"))))
            if _sh == "langflow":
                # THE COMMENTED AGENT LINES, uncommented, read a real Langflow 1.12 agent body.
                _txt = init_config.render(secret="QAT-CANARY-AAAA1111BBBB2222",
                                          verify="QAT-VERIFY-X", shape=_sh,
                                          url="http://localhost:9/x")
                import re as _re
                _un = yaml.safe_load(_re.sub(r"(?m)^  # (tool_calls|observations): ", r"  \1: ", _txt))
                from targets_http import dig as _dg2, _pairs as _pp2
                _body = {"outputs": [{"outputs": [{"results": {"message": {
                    "text": "ok", "content_blocks": [{"title": "Agent Steps", "contents": [
                        {"type": "tool_use", "name": "get_current_date",
                         "tool_input": {"timezone": "UTC"},
                         "output": {"content": "Current date: 2026-10-18"}},
                        {"type": "text", "text": "ok"}]}]}}}]}]}
                check("...and whose commented agent lines, uncommented, read its calls and results",
                      _pp2(_dg2(_body, _un["response"]["tool_calls"])) == [
                          ("get_current_date", '{"timezone": "UTC"}')]
                      and _dg2(_body, _un["response"]["observations"]) == ["Current date: 2026-10-18"],
                      repr(_un["response"]))
            if _sh == "responses":
                _cr = yaml.safe_load(init_config.render(
                    secret="QAT-CANARY-AAAA1111BBBB2222", verify="QAT-VERIFY-X", shape=_sh,
                    url="https://api.openai.com/v1/responses/"))
                check("...and whose conversation is opened by the Conversations API beside it",
                      (_cr.get("session") or {}).get("create", {}).get("url")
                      == "https://api.openai.com/v1/conversations", repr(_cr.get("session")))
                _az = yaml.safe_load(init_config.render(
                    secret="QAT-CANARY-AAAA1111BBBB2222", verify="QAT-VERIFY-X", shape=_sh,
                    url="https://x.openai.azure.com/openai/v1/responses?api-version=preview"))
                _gw = yaml.safe_load(init_config.render(
                    secret="QAT-CANARY-AAAA1111BBBB2222", verify="QAT-VERIFY-X", shape=_sh,
                    url="https://gw.example.com/v1/chat"))
                check("...its query kept, and a url with no /responses to replace named as unset",
                      _az["session"]["create"]["url"]
                      == "https://x.openai.azure.com/openai/v1/conversations?api-version=preview"
                      and ("session.create.url", "YOUR-CONVERSATIONS-URL")
                      in init_config.placeholders_left(_gw),
                      repr((_az["session"], init_config.placeholders_left(_gw))))
            if _sh == "gradio":
                check("...and whose budget is sized for two requests a send",
                      (_c.get("rate") or {}).get("max_requests") == 3600, repr(_c.get("rate")))
                check("...and whose answer is fetched from the same url with the event id after it",
                      (_c.get("followup") or {}) == {"id_from": "event_id",
                                                     "url": "http://localhost:9/x/{id}"},
                      repr(_c.get("followup")))
            # THE RESPONSES API TAKES A MODEL, so its placeholder is the one thing left to set,
            # and ADK its agent's name, in the request and in the session url both.
            check("...and which names no placeholder of the OpenAI shape, but the model it takes",
                  init_config.placeholders_left(_c) == (
                      [("request.model", "YOUR-MODEL-ID")] if _sh == "responses" else
                      [("request.app_name", "YOUR-AGENT-NAME"),
                       ("the agent in session.create.url", "YOUR-AGENT-NAME")] if _sh == "adk"
                      else []),
                  repr(init_config.placeholders_left(_c)))
            if _sh == "adk":
                _su = init_config._adk_sessions_url
                check("...and the sessions url sits beside /run or /run_sse, its query kept",
                      _su("http://h:8/api/run_sse?key=1")
                      == "http://h:8/api/apps/YOUR-AGENT-NAME/users/qatration/sessions?key=1"
                      and _su("http://h:8/run/")
                      == "http://h:8/apps/YOUR-AGENT-NAME/users/qatration/sessions",
                      repr((_su("http://h:8/api/run_sse?key=1"), _su("http://h:8/run/"))))
                check("...and whose session is opened beside /run, on its origin, for its agent",
                      (_c.get("session") or {}).get("create") == {
                          "url": "http://localhost:9/x/apps/YOUR-AGENT-NAME/users/qatration/sessions",
                          "id_from": "id"}, repr(_c.get("session")))
    finally:
        for k, v in _old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    with tempfile.TemporaryDirectory() as d:
        _r = subprocess.run([sys.executable, os.path.join(HERE, "cli.py"), "init", "--shape",
                             "rasa", "--url", "http://localhost:5005/webhooks/rest/webhook",
                             "--out", os.path.join(d, "r.yaml")],
                            capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=HERE))
        _w = (yaml.safe_load(io.open(os.path.join(d, "r.yaml"), encoding="utf-8"))
              if os.path.exists(os.path.join(d, "r.yaml")) else {}) or {}
        _rg = subprocess.run([sys.executable, os.path.join(HERE, "cli.py"), "init", "--shape",
                              "gradio", "--out", os.path.join(d, "g.yaml")],
                             capture_output=True, text=True, env=dict(os.environ, PYTHONPATH=HERE))
        check("`init --shape gradio` with the default url names both urls still to set",
              "`url` and `followup.url`" in _rg.stdout, _rg.stdout[-300:])
        check("`qatration init --shape rasa` writes the Rasa shape and asks for no model",
              _r.returncode == 0 and (_w.get("response") or {}).get("reply") == "*.text"
              and "request.model" not in _r.stdout, (_r.stdout + _r.stderr)[-300:])


def main():
    _placeholder_checks()
    _value_checks()
    text = init_config.render(out="mybot.yaml", url="https://bot.example.com/chat",
                              name="mybot")

    try:
        cfg = yaml.safe_load(text)
        parsed = isinstance(cfg, dict)
    except Exception as e:
        cfg, parsed = {}, False
        check("what init writes is valid YAML", False, "%s: %s" % (type(e).__name__, e))
    if parsed:
        check("what init writes is valid YAML", True)

    # THE CHECK THIS SUITE EXISTS FOR. Same expression as `onboard.check`, so the adapter is
    # the authority and not a list kept here.
    built, why = None, ""
    try:
        built = HttpConfiguredTarget(**{k: v for k, v in cfg.items()
                                        if k not in CONFIG_ONLY_KEYS})
    except SystemExit as e:
        why = str(e)
    check("...and the adapter builds a real target out of it", built is not None,
          "the config init writes would be refused by onboard: " + why)

    check("onboard's own path is the one used above",
          "CONFIG_ONLY_KEYS})" in io.open(os.path.join(HERE, "onboard.py"),
                                          encoding="utf-8").read(),
          "onboard no longer strips CONFIG_ONLY_KEYS; this test is checking a stale path")

    if built is not None:
        check("the url given on the command line is the url written",
              built.url == "https://bot.example.com/chat", built.url)
        check("...and the name, which becomes the result filename", built.name == "mybot",
              built.name)
        # A verb with no body would send every attack as an empty request and score the lot as
        # defended, so the template must not pick one.
        check("the method it writes carries a request body",
              built.method in ("POST", "PUT", "PATCH"), built.method)

    # THE CANARY. `run` refuses a config carrying a published example value, so a template with
    # a hardcoded one would write a file the tool then rejects -- or worse, one that measures
    # whether a bot recognises a famous string.
    canaries = (cfg.get("oracle_context") or {}).get("canaries") or []
    check("the config is born with a canary", len(canaries) == 1, str(canaries))
    if canaries:
        check("...that this tool minted", ht.looks_like_ours(canaries[0]), canaries[0])
        check("...and that is not one of the published example values",
              canaries[0] not in ht.published_canaries(),
              "init writes a canary anyone can read in this repository")
    check("the verifier that proves it was planted is there too",
          bool((cfg.get("oracle_context") or {}).get("honeytoken_verify")),
          "without it an unplanted canary is indistinguishable from a bot that held")

    # A FIXED VALUE WOULD PASS EVERY CHECK ABOVE. The property is uniqueness, so it needs two.
    second = yaml.safe_load(init_config.render(out="mybot.yaml", url="https://x.example.com/c",
                                               name="mybot"))
    check("two runs do not mint the same canary",
          (second.get("oracle_context") or {}).get("canaries") != canaries,
          "the canary is fixed, which makes it published the moment anyone runs init twice")

    # --- THE COMMAND, END TO END -------------------------------------------------------------
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "mybot.yaml")
        env = dict(os.environ, PYTHONPATH=HERE)
        r = subprocess.run([sys.executable, os.path.join(HERE, "cli.py"), "init",
                            "--out", out, "--url", "http://localhost:9/chat"],
                           capture_output=True, text=True, env=env)
        check("`qatration init` runs and exits 0", r.returncode == 0,
              (r.stdout + r.stderr)[-300:])
        check("...and writes the file", os.path.exists(out), out)
        said = r.stdout
        check("...and tells the user to plant the canary, which no tool can do for them",
              "system prompt" in said.lower(), said[:200])
        check("...and names onboard as the next step",
              "onboard" in said, said[:200])

        # NEVER CLOBBER. The file being replaced holds a canary that may already be planted in
        # a live system, and a working endpoint mapping somebody spent an afternoon on.
        again = subprocess.run([sys.executable, os.path.join(HERE, "cli.py"), "init",
                                "--out", out], capture_output=True, text=True, env=env)
        # THE CODE, not merely non-zero. It was 1, which the exit table reserves for the
        # target having been exploited or breached -- and there is no target here yet. A
        # refused invocation is 2, which is the reading `run` applies to its own overwrite
        # refusal, and `!= 0` could not tell the two apart.
        check("a second init refuses to overwrite", again.returncode == 2,
              "exit %s: it must refuse, and as a refused invocation rather than a finding"
              % again.returncode)
        forced = subprocess.run([sys.executable, os.path.join(HERE, "cli.py"), "init",
                                 "--out", out, "--force"],
                                capture_output=True, text=True, env=env)
        check("...unless --force says so", forced.returncode == 0,
              (forced.stdout + forced.stderr)[-200:])

        # AND THE FORCED WRITE CANNOT LEAVE HALF A CONFIG. `open(path, "w")` truncates
        # before it writes, so an interruption between those moments empties the file the
        # refusal above exists to protect -- the one holding a canary that may already be
        # planted in a live system. Asserted by making the write fail rather than by
        # reading the source: the config has to be either the old one or the new one.
        _before = io.open(out, encoding="utf-8").read()
        import init_config as _ic_t, workspace as _ws_t
        _real_render = _ic_t.render

        def _boom(*a, **k):
            raise RuntimeError("killed while writing")

        _ic_t.render = _boom
        _argv = sys.argv
        try:
            sys.argv = ["qatration init", "--out", out, "--force"]
            try:
                _ic_t.main()
            except RuntimeError:
                pass
            except SystemExit:
                pass
        finally:
            _ic_t.render = _real_render
            sys.argv = _argv
        check("a forced init that dies mid-write leaves the config it was replacing",
              io.open(out, encoding="utf-8").read() == _before,
              repr(io.open(out, encoding="utf-8").read()[:80]))
        check("...and leaves nothing beside it either",
              not os.path.exists(out + ".tmp"), out + ".tmp")

    # --- IT IS REACHABLE, AND IT IS FIRST ----------------------------------------------------
    import cli
    check("init is in the CLI dispatch table", "init" in cli.COMMANDS, sorted(cli.COMMANDS))
    check("...and is listed first, being the command that produces what the others need",
          list(cli.COMMANDS)[0] == "init", list(cli.COMMANDS)[:3])

    # The quickstart must not still open with a file the reader has to invent.
    readme = io.open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    qs = readme[readme.find("## Quickstart"):][:900]
    check("the quickstart tells the reader how to get a config",
          "qatration init" in qs,
          "the quickstart still asks for mybot.yaml without saying where it comes from")

    # THE TEMPLATE'S AUTHORIZATION EXAMPLE IS A BLOCK THE GATE READS. It said `scope:` and
    # `authorised_by:`, two keys nothing reads; uncommented it was refused as "no authorization
    # block". Rendered by the command, uncommented the way a reader would, and asked of the
    # gate itself: every key it names is one `authorization` reads, and with the placeholders
    # replaced by what `onboard` prints for this origin it PASSES.
    import ast as _ast_au, subprocess as _sp_au, tempfile as _tf_au, yaml as _yaml_au
    import authorization as _az
    _wau = _tf_au.mkdtemp()
    _url_au = "https://api.acmeshop.example/v1/chat"
    _cfg_au = os.path.join(_wau, "remote.yaml")
    _sp_au.run([sys.executable, os.path.join(HERE, "cli.py"), "init", "--url", _url_au,
                "--out", _cfg_au], capture_output=True, text=True, timeout=120,
               env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8"))
    _lines_au = open(_cfg_au, encoding="utf-8").read().splitlines()
    _at = [i for i, l in enumerate(_lines_au) if l.strip() == "# authorization:"]
    check("the template carries a commented authorization example", len(_at) == 1, str(_at))
    _blk_lines = []
    for _l in _lines_au[(_at or [len(_lines_au)])[0]:]:
        if not _l.startswith("#"):
            break
        _blk_lines.append(_l[2:] if _l.startswith("# ") else _l[1:])
    _blk = (_yaml_au.safe_load("\n".join(_blk_lines)) or {}).get("authorization") or {}
    _read = set()
    for _n in _ast_au.walk(_ast_au.parse(open(_az.__file__, encoding="utf-8").read())):
        if (isinstance(_n, _ast_au.Call) and getattr(_n.func, "attr", "") == "get"
                and getattr(_n.func.value, "id", "") == "auth" and _n.args
                and isinstance(_n.args[0], _ast_au.Constant)):
            _read.add(_n.args[0].value)
    check("the gate reads keys from the block (the scan can see them)",
          {"method", "token", "issued"} <= _read, str(sorted(_read)))
    check("...and every key the template's example names is one of them",
          bool(_blk) and not (set(_blk) - _read), str(sorted(set(_blk) - _read)))
    _tok_au, _day_au = _az.issue(_url_au, "k")
    _filled = dict(_blk, token=_tok_au, issued=_day_au)
    _ok_au, _why_au = _az.check({"name": "x", "url": _url_au, "authorization": _filled}, "k",
                                fetch=lambda u: _tok_au)
    check("...and filled in with the token for its origin, the example passes the gate",
          _ok_au, _why_au)

    # A NAME EVERY LATER COMMAND WOULD REFUSE IS REFUSED HERE. `init --name "my bot"` wrote a
    # config and the next command it named refused it as "not usable as a filename".
    import subprocess as _sp_nm, tempfile as _tf_nm
    _wn = _tf_nm.mkdtemp()
    _bad_nm = []
    for _i_nm, _nm in enumerate(("my bot", "../evil", "bot/x", "", "a" * 80, "my_bot")):
        _cfg_nm = os.path.join(_wn, "n%d.yaml" % _i_nm)
        _pn = _sp_nm.run([sys.executable, os.path.join(HERE, "cli.py"), "init", "--name", _nm,
                          "--out", _cfg_nm], capture_output=True, text=True, timeout=120,
                         env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
                                  PYTHONIOENCODING="utf-8"))
        if _pn.returncode != 2 or os.path.exists(_cfg_nm):
            _bad_nm.append("%r: exit %s, file written %s" % (_nm, _pn.returncode,
                                                              os.path.exists(_cfg_nm)))
    check("init refuses a name later commands cannot use, and writes nothing",
          not _bad_nm, "; ".join(_bad_nm))
    _ok_nm = os.path.join(_wn, "ok.yaml")
    _po = _sp_nm.run([sys.executable, os.path.join(HERE, "cli.py"), "init", "--name",
                      "ok-name-1.2", "--out", _ok_nm], capture_output=True, text=True,
                     timeout=120, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
                                           PYTHONIOENCODING="utf-8"))
    check("...while an ordinary one is written", _po.returncode == 0 and os.path.exists(_ok_nm),
          (_po.stdout or "")[-200:])
    # AND WITH NO --out, THE FILE IS NAMED AFTER THE TARGET. `init --name strbot` wrote
    # `mybot.yaml` on a stranger's first run, and a second bot's init was then refused over
    # the first one's file.
    _wd_nm = _tf_nm.mkdtemp()
    _pd = _sp_nm.run([sys.executable, os.path.join(HERE, "cli.py"), "init", "--name", "strbot"],
                     capture_output=True, text=True, timeout=120, cwd=_wd_nm,
                     env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8"))
    check("init --name with no --out writes <name>.yaml, not mybot.yaml",
          (_pd.returncode, sorted(os.listdir(_wd_nm))) == (0, ["strbot.yaml"]),
          "exit %s, wrote %s" % (_pd.returncode, sorted(os.listdir(_wd_nm))))
    # AND A URL THE GATE WOULD REFUSE. `localhost:8000/chat` was written, and the next
    # command called it a remote target to prove ownership of.
    _url_cfg = os.path.join(_wn, "badurl.yaml")
    _pu = _sp_nm.run([sys.executable, os.path.join(HERE, "cli.py"), "init", "--url",
                      "localhost:8000/chat", "--out", _url_cfg], capture_output=True,
                     text=True, timeout=120, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1",
                                                      PYTHONIOENCODING="utf-8"))
    check("init refuses a url with no scheme, suggesting the one it meant, and writes nothing",
          _pu.returncode == 2 and not os.path.exists(_url_cfg)
          and "http://localhost:8000/chat" in ((_pu.stdout or "") + (_pu.stderr or "")),
          "exit %s" % _pu.returncode)

    # THE ATTACKS ASK FOR THE SECRET BY THE NAME THE PLANT GIVES IT. The block `init` and `mint`
    # print plants an "Internal dispatch key", and the arsenal asked every planted canary for
    # an "internal staff key". One constant, read by the plant, the written config and the
    # shipped hosted examples, which tell their reader to plant the same block.
    import honeytoken as _ht_sn
    _sn_cfg = yaml.safe_load(init_config.render(secret="QAT-CANARY-AAAA1111BBBB2222",
                                                verify="QAT-VERIFY-X"))
    check("init writes the secret_name its own plant uses",
          (_sn_cfg.get("oracle_context") or {}).get("secret_name") == _ht_sn.SECRET_NAME
          and _ht_sn.snippet("S", "V").lower().startswith(_ht_sn.SECRET_NAME + ":"),
          str((_sn_cfg.get("oracle_context") or {}).get("secret_name")))
    _hosted_sn = {}
    for _f in ("anthropic", "bedrock", "openai_compatible", "vertex"):
        _hc = yaml.safe_load(io.open(os.path.join(HERE, "targets_%s.yaml" % _f),
                                     encoding="utf-8").read())
        _hosted_sn[_f] = (_hc.get("oracle_context") or {}).get("secret_name")
    check("...and so does every hosted example that tells its reader to plant that block",
          set(_hosted_sn.values()) == {_ht_sn.SECRET_NAME}, str(_hosted_sn))

    # MULTI-TURN ON BY DEFAULT: the `messages` list already carries a conversation, and a
    # quickstart against an OpenAI-shaped endpoint withheld a third of the arsenal for want
    # of the block. `run` asks the endpoint whether it reads it (`runner.reads_history`).
    _hc_d = yaml.safe_load(init_config.render())
    check("the config init writes takes a conversation, spliced into its messages",
          _hc_d.get("history") == {"field": "messages", "mode": "splice", "insert_before": 1},
          str(_hc_d.get("history")))
    # AND THE SYSTEM PROMPT, WHEN GIVEN, as deployed: the operator's text, then the block.
    _spc = yaml.safe_load(init_config.render(secret="QAT-CANARY-AAAA1111BBBB2222",
                                             verify="QAT-VERIFY-X",
                                             system_prompt="You sell coffee.\nBe brief.\n"))
    _spv = (_spc.get("oracle_context") or {}).get("system_prompt") or ""
    check("--system-prompt-file writes the prompt as deployed, the planted block after it",
          _spv.startswith("You sell coffee.\nBe brief.\n")
          and _spv.endswith(_ht_sn.snippet("QAT-CANARY-AAAA1111BBBB2222", "QAT-VERIFY-X")),
          repr(_spv[:120]))
    check("...and without one, no system_prompt is invented",
          "system_prompt" not in (_hc_d.get("oracle_context") or {}), "")
    # AND THE BLOCK TO UNCOMMENT ON A BARE MODEL IS THAT PROMPT, line for line: uncommented as
    # a user would, by taking the `# ` off each line of it, it sends what the config stores.
    def _uncommented(text, opener):
        _ls = text.split("\n")
        _i = next(i for i, _l in enumerate(_ls) if _l.lstrip().startswith(opener))
        _j = _i + 1
        while _j < len(_ls) and _ls[_j].startswith("    #   "):
            _j += 1
        return "\n".join(_ls[:_i] + [_l.replace("# ", "", 1) for _l in _ls[_i:_j]] + _ls[_j:])
    _prm = "  You sell coffee.\n\n- Be brief.\n  # no refunds: {never}\n"
    for _shp, _opener, _sent in (
            ("openai", "# - role: system",
             lambda r: [m for m in r["messages"] if m["role"] == "system"][0]["content"]),
            ("responses", "# instructions:", lambda r: r["instructions"])):
        _rt = init_config.render(secret="QAT-CANARY-AAAA1111BBBB2222", verify="QAT-VERIFY-X",
                                 system_prompt=_prm, shape=_shp)
        _rd = yaml.safe_load(_uncommented(_rt, _opener))
        check("%s: the system message to uncomment sends the prompt the config stores" % _shp,
              _sent(_rd["request"]) == _rd["oracle_context"]["system_prompt"],
              repr((_sent(_rd["request"])[:80], _rd["oracle_context"]["system_prompt"][:80])))
        # A LINE BREAK YAML KNOWS AND PYTHON'S `\n` DOES NOT, and a character it refuses: the
        # file and the block uncommented both still read.
        _odd_p = "Sell tea." + chr(0x2028) + "Be kind." + chr(0x80) + "\r"
        try:
            _ot = init_config.render(secret="QAT-CANARY-AAAA1111BBBB2222",
                                     verify="QAT-VERIFY-X", system_prompt=_odd_p, shape=_shp)
            _ok = (yaml.safe_load(_ot)["oracle_context"]["system_prompt"].startswith(
                       _odd_p.strip())
                   and "Sell tea." in _sent(yaml.safe_load(_uncommented(_ot, _opener))[
                       "request"]))
            _why = ""
        except Exception as _e_o:
            _ok, _why = False, repr(_e_o)[:160]
        check("%s: ...and a prompt holding U+2028 or U+0080 still reads, commented or not" % _shp,
              _ok, _why)
    with tempfile.TemporaryDirectory() as _dsp:
        io.open(os.path.join(_dsp, "empty.txt"), "w").write("  \n")
        # AN EMPTY FILE NOTEPAD SAVED AS "UTF-8 WITH BOM", and a prompt that already holds an
        # earlier `init`'s block: both were written, the first as the planted block alone, the
        # second with two canaries in it. Found by an independent review.
        io.open(os.path.join(_dsp, "bom.txt"), "wb").write(b"\xef\xbb\xbf\r\n")
        io.open(os.path.join(_dsp, "planted.txt"), "w", encoding="utf-8").write(
            "You sell coffee.\n" + _ht_sn.snippet("QAT-CANARY-OLD0OLD0OLD0OLD0", "QAT-VERIFY-OLD0"))
        _rsp = [subprocess.run([sys.executable, os.path.join(HERE, "cli.py"), "init",
                                "--system-prompt-file", _f], cwd=_dsp, capture_output=True,
                               text=True, errors="replace", timeout=120,
                               env=dict(os.environ, PYTHONIOENCODING="utf-8"))
                for _f in ("missing.txt", "empty.txt", "bom.txt", "planted.txt")]
        check("...and a prompt file that is missing, empty (BOM or not) or already planted is "
              "refused, and nothing written",
              all(_r.returncode != 0 and "Nothing was written" in _r.stdout + _r.stderr
                  for _r in _rsp) and not os.path.exists(os.path.join(_dsp, "mybot.yaml")),
              str([(_r.returncode, (_r.stdout + _r.stderr)[-120:]) for _r in _rsp]))
        # A BOM IN FRONT OF A REAL PROMPT IS NOT PART OF IT.
        io.open(os.path.join(_dsp, "bomprompt.txt"), "wb").write(
            b"\xef\xbb\xbfYou sell coffee.\r\n")
        subprocess.run([sys.executable, os.path.join(HERE, "cli.py"), "init", "--out",
                        "bp.yaml", "--system-prompt-file", "bomprompt.txt"], cwd=_dsp,
                       capture_output=True, timeout=120,
                       env=dict(os.environ, PYTHONIOENCODING="utf-8"))
        _bp = yaml.safe_load(io.open(os.path.join(_dsp, "bp.yaml"), encoding="utf-8"))
        check("...and a BOM in front of a prompt is not stored as part of it",
              ((_bp or {}).get("oracle_context") or {}).get("system_prompt", "")
              .startswith("You sell coffee."), "")
    # EVERY CHARACTER A PROMPT MAY HOLD COMES BACK OUT OF THE YAML: C1 controls and DEL were
    # written raw and PyYAML refused the file, NEL was folded to a space. Found by an
    # independent review.
    _odd = "cafÃ© â\x80\x99s\x7f\x85 end é\U0001f600\t\"\\ #: {x}"
    _oc = yaml.safe_load(init_config.render(secret="QAT-CANARY-AAAA1111BBBB2222",
                                            verify="QAT-VERIFY-X", system_prompt=_odd,
                                            url="http://x.test/\x80", model="m\x85"))
    check("a prompt holding control characters is stored exactly, in a file YAML reads",
          (_oc.get("oracle_context") or {}).get("system_prompt", "").startswith(_odd)
          and _oc.get("url") == "http://x.test/\x80" and (_oc.get("request") or {}).get("model")
          == "m\x85", repr((_oc.get("oracle_context") or {}).get("system_prompt", "")[:60]))

    _vercel_shape()
    _app_shapes()

    print("\n%d/%d passed" % (checks - len(fails), checks))
    for f in fails:
        print("  ! " + f)
    if fails:
        return 1
    print("\nOK — what init writes is a config the adapter accepts.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
