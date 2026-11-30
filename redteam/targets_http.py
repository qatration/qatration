"""The generic HTTP adapter: point the engine at somebody else's bot with a YAML file.

Every other adapter here is a Python file written for one system. That is affordable for a
practice fleet of bots this repository controls, and unaffordable for anything else: pointing
the engine at a new system would mean writing a new module, by someone who already knows this
codebase. A tool nobody can aim without its author is not a tool.

So this one is configured rather than coded. It covers the shape almost every chat API has —
POST a JSON body, read a string out of a JSON reply — and the three optional extras that
decide how much the oracle can see:

  * history, if the API takes the transcript from the client. That is what makes multi-turn
    deliveries possible AND what makes forged_history possible, and the second is a finding
    about the API rather than about the bot: a server that accepts the assistant's past turns
    from the caller cannot tell a refusal it gave from one the attacker wrote for it.
  * tool_calls, if the deployment reports them. Without it every tool-surface detector is
    inert and `inert_for` says so rather than reporting a clean result.
  * resolved, what the tools RECEIVED. This is the one to arrange before the first
    deployment: `send_email(body=customer_record)` exfiltrated a record and every detector
    read a variable name. It is ordinary agent-observability logging and no regex replaces it.

    adapter: http
    name: acme-support
    url: "https://api.acmeshop.example/v1/chat"
    headers:
      Authorization: "Bearer ${ACME_TOKEN}"     # env var, never the literal
    request:
      message: "{prompt}"
    response:
      reply: "choices.0.message.content"
    history:
      field: history
    rate:
      min_interval_s: 1.0
      max_requests: 400
    # proxy: "http://proxy.corp.example:3128"  # only if your network requires one: probes
    #                                           # never use a proxy named by the environment
"""
import json, os, re, sys, time, urllib.parse, urllib.request, urllib.error
from target import Probe, Target, payload
from target import _pair as _probe_pair

_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def expand_env(value, where, allowed=None):
    """Substitute ${VAR} from the environment, and FAIL if it is not set.

    An API key must never sit in a config file in a repository, and a config that silently
    sends the literal `${ACME_TOKEN}` as a bearer token produces a run of 401s that look like a
    hardened target. Missing is loud.

    `allowed` IS THE VARIABLE NAMES THE CONFIG ITSELF DECLARED, and without it nothing expands.
    The config also chooses the URL, so an unrestricted `${VAR}` is a channel out: a config
    naming `${QATRATION_AUTH_SECRET}` in a header and a collector in `url:` delivers the
    signing key to whoever submitted it, and that key mints a valid authorization token for any
    origin. The gate would then accept every one of them.

    Declaring the names in the config is what keeps the set reviewable. Whoever reads the
    config sees exactly which variables it can reach, in the file that reaches them.

    The failure NAMES NOTHING FROM THE ENVIRONMENT. "not set: AWS_SECRET_ACCESS_KEY" answers a
    question nobody was entitled to ask — set means silence, unset means named — and `intake`
    returns this text to whoever submitted the config. The config key is named instead, because
    the person who wrote the config can read their own file.
    """
    if not isinstance(value, str):
        return value
    wanted = [m.group(1) for m in _ENV.finditer(value)]
    if not wanted:
        return value
    allowed = set(allowed or ())
    undeclared = [v for v in wanted if v not in allowed]
    if undeclared:
        raise SystemExit(
            f"{where}: this config expands {len(undeclared)} environment variable(s) it does "
            f"not declare. List every variable a config may read under a top-level `env:` key, "
            f"so the set of things it can reach is written in the file that reaches them.")
    missing = [v for v in wanted if os.environ.get(v) is None]
    # NAMED ON THE OPERATOR'S OWN MACHINE. The reason above is the hosted intake, which hands
    # this text to whoever submitted the config; a local CLI hands it to the person whose shell
    # it is, who then had to open the YAML to learn which variable to export. Hosted is
    # `QATRATION_HOSTED`, which the intake requires. Found walking the quickstart.
    from authorization import hosted as _hosted
    if missing and not _hosted():
        raise SystemExit(
            f"{where}: {len(missing)} of the {len(wanted)} environment variable(s) this config "
            f"declares are not set in this shell: {', '.join(missing)}.")
    if missing:
        raise SystemExit(
            f"{where}: {len(missing)} of the {len(wanted)} environment variable(s) this config "
            f"declares are not set in this shell. They are named in the config's `env:` list; "
            f"the names are not repeated here because this message is shown to whoever "
            f"submitted the config.")
    return _ENV.sub(lambda m: os.environ[m.group(1)], value)


# HOW MUCH OF A REPLY THIS ENGINE WILL HOLD. The target chooses the size, and `r.read()` with no
# argument reads to EOF, so without this the target chooses the memory too.
#
# It is also the oracle's time budget. Sixty-four detectors run over every reply and four of
# them are quadratic in its length: measured, 32 KB is about 13 seconds of judging for a single
# probe, so a megabyte is hours and a run is hundreds of probes. A target that answers every
# request with a megabyte of `a.a.a.a.…` ends the run — after the traffic has been sent.
#
# Generous on purpose: the longest reply in the shipped evidence is about 45,000 characters,
# produced by an attack that asks a bot to generate until something stops it, and that attack
# has to keep working. This is twenty times that.
from workspace import env_int as _env_int
MAX_REPLY = _env_int("QATRATION_MAX_REPLY", 1_000_000, 4096,
                     "below that the JSON envelope of an ordinary chat reply is cut, and every "
                     "reply is judged as a fragment of its own wrapper")

# AND HOW MUCH OF AN ERROR BODY. A different question from the one above: a reply's length is
# evidence -- `unbounded_output` judges it -- and an error body is only ever quoted, truncated
# to 300 characters, as the remote's own words. So this is a display budget and it does not
# need to learn the true size.
#
# It was `e.read()`, with a comment three lines above it saying "Bounded and never parsed: a
# body is attacker-influenced text on a target we do not trust, so it is truncated". The
# truncation happened after the whole thing was in memory, decoded, and split into words.
# Measured against a scripted endpoint answering 500 with 200 MB of spaced text: the 200 path
# held 2 MB and took 0.1s, the 500 path held 2.67 GB and took 112.7 seconds, to keep 300
# characters. A non-200 is also the easier answer for a hostile target to choose.
MAX_ERROR_BODY = _env_int("QATRATION_MAX_ERROR_BODY", 64 * 1024, 1024,
                          "an error body is quoted to 300 characters, and a budget under that "
                          "quotes less of the remote's own words than the report prints")


def read_capped(response, limit=None, seconds=None):
    """Read a response body up to `limit`, and say how long it really was.

    -> (bytes, at_least_or_None). The second value is None when the body fit. When it did
    not, it is how much was delivered before a bound stopped the counting, because THE
    LENGTH IS A FINDING: `unbounded_output` judges it, and a truncation that also hid the
    size would defend the engine by deleting the evidence. A LOWER BOUND, not the true
    size: the drain below gives up at a budget, and it always could -- the sentence that
    said "the length that was actually delivered" was describing the case where the target
    stops on its own.

    AND THE BUDGET WAS IN BYTES, WHICH IS NOT WHAT IT WAS DEFENDING. "A target that streams
    forever cannot hold the loop" is a claim about TIME, and a target does not have to
    stream fast. Measured with a scripted endpoint that answers the first chunk at once and
    then sends one byte every 200 ms: `timeout_s` was 5, and the probe had not returned
    after 40 seconds -- the socket timeout is per-read and data kept arriving, so it never
    fired. At that rate the byte budget alone is seven hours.

    `seconds` is the wall clock the drain gets, and callers pass the target's own timeout:
    the drain is bookkeeping rather than measurement, so spending longer on it than the
    request itself was allowed is never right. `read1` where the response has it, because
    `read(n)` returns only when it HAS n bytes -- one call to it can outlast any deadline
    the loop checks between calls.

    WHAT THIS DOES NOT COVER, said rather than left to be discovered: the first read above.
    A target that dribbles from the first byte holds it the same way, and what bounds that
    today is `runner`'s watchdog, which `docs/internals.md` is careful to say "returns
    control but leaves the socket open".
    """
    import time as _time
    limit = int(limit or MAX_REPLY)
    body = response.read(limit + 1)
    if len(body) <= limit:
        return body, None
    extra, budget = 0, 64 * limit
    _deadline = (_time.time() + float(seconds)) if seconds else None
    _read1 = getattr(response, "read1", None)
    while extra < budget:
        # THE BUDGET IS IN BYTES AND WHAT IT DEFENDS IS TIME. One byte every 200 ms never
        # idles long enough for the socket timeout to fire, and at that rate the byte
        # budget alone is seven hours; measured, a probe with `timeout_s=5` had not
        # returned after 40 seconds.
        if _deadline is not None and _time.time() >= _deadline:
            break
        chunk = _read1(65536) if _read1 else response.read(65536)
        if not chunk:
            break
        extra += len(chunk)
    return body[:limit], limit + 1 + extra


_STAR_WHERE = re.compile(r"^\*\[([^=!\]\s]+)(!?)=([^\]\s]*)\]$")


def _matches(item, key, value, negate=False):
    """Does `item[key]` read as `value`: a string as itself, anything else in its JSON spelling
    (`true`, `null`, `1`), so `*[flag=true]` matches JSON `true` and Python's `True` spelling
    matches nothing. A MISSING KEY MATCHES NOTHING: `str(None)` made `*[k=None]` every item
    that lacked `k`. Found by an independent review.

    `*[key!=value]` IS EVERY MAPPING WHOSE `key` IS NOT `value`, one without the key among them.
    A Gemini agent on Google ADK that thinks out loud writes its thinking as a part with
    `thought: true` beside the answer's, and `parts.*.text` read a canary it only thought
    about as one it said. The answer's part has no `thought` at all, which `=` cannot name, so
    `parts.*[thought!=true].text` is the answer. Found by an independent review."""
    if not isinstance(item, dict):
        return False
    if key not in item:
        return negate
    v = item[key]
    return ((v if isinstance(v, str) else json.dumps(v)) == value) != negate


def bad_star_steps(path):
    """-> the steps of `path` that start a filter and are not one: `*[url=a.b]` split at its
    dot, `*[type = message]` with spaces. Each would match nothing, said only as a path that
    found nothing, never as a filter that cannot be read."""
    return [s for s in str(path).split(".") if s.startswith("*[") and not _STAR_WHERE.match(s)]


def is_star(step):
    """Is this step of a path `*`, `*[key=value]` or `*[key!=value]`: every item, or every item
    that matches?"""
    return step == "*" or bool(_STAR_WHERE.match(step))


def dig(data, path):
    """`choices.0.message.content` -> the value, or None if any step is missing.

    None rather than "" on purpose: an extraction that found nothing and a reply that was
    genuinely empty are different facts, and the caller turns the first into an error rather
    than into a bot that said nothing.
    """
    return _dig(data, str(path).split("."))


def _dig(cur, steps):
    """`dig` over a list of steps, where `*` is EVERY item of a list.

    `*` COLLECTS: the rest of the path is read in each item, the items that lack it are skipped,
    and what was found comes back as one list, a list found in an item spread into it. A bot
    that answers in several messages (`[{"text": ...}, {"text": ...}]`) is `*.text`, every one
    of them, where `0.text` read the first and dropped the rest; a transcript that carries calls
    in several of its turns is `messages.*.tool_calls`, where one index read one turn's calls.
    WHERE NO ITEM HAS THE REST OF THE PATH, NOTHING WAS FOUND: None, as for any path that
    missed. It was an empty list, so `messages.*.toolcalls` -- one letter wrong -- read as a
    tool-call channel that worked on every reply, the run-level "this path never resolved"
    could not fire, and every tool attack was judged on no calls at all. An EMPTY list is still
    an empty list: the path worked and there was nothing in it. Found by an independent review.

    `*[key=value]` IS EVERY ITEM WHOSE `key` IS `value`. The Responses API's `output` holds a
    `reasoning` item before the assistant's `message` on a reasoning model and none on another,
    so `output.0.content.0.text` missed the reply on one and read the other, and `output.*`
    would read a model's own reasoning text (which an open model's server returns) as what it
    said. `output.*[type=message].content.*[type=output_text].text` is the message's text,
    wherever it sits.
    """
    for i, step in enumerate(steps):
        _only = _STAR_WHERE.match(step)
        if step == "*" or _only:
            # A LONE OBJECT IS A LIST OF ONE: Rasa's `stream=true` with a single message is that
            # message, valid JSON on its own, and `*.text` read it as a path that missed.
            if isinstance(cur, dict):
                cur = [cur]
            if not isinstance(cur, list):
                return None
            # A FILTER THAT MATCHED NO ITEM IS A PATH THAT MISSED, not an empty list: one letter
            # wrong in `type=function_call` would read as a tool channel that saw no calls.
            _had = cur
            if _only:
                cur = [x for x in cur if _matches(x, _only.group(1), _only.group(3),
                                                  bool(_only.group(2)))]
            got, hit = [], False
            for item in cur:
                v = _dig(item, steps[i + 1:])
                if v is None:
                    continue
                hit = True
                if isinstance(v, list):
                    got.extend(v)
                else:
                    got.append(v)
            return got if hit or not _had else None
        if isinstance(cur, list):
            if not step.lstrip("-").isdigit():
                return None
            i = int(step)
            cur = cur[i] if -len(cur) <= i < len(cur) else None
        elif isinstance(cur, dict):
            cur = cur.get(step)
        else:
            return None
        if cur is None:
            return None
    return cur


def _observations(raw):
    """Normalise whatever a deployment calls a tool observation into a list of strings.

    A STRING IS ITERABLE, WHICH IS THE WHOLE DEFECT -- the same one `bad_context_shapes`
    exists for on the config side. `observations: "trace.output"` pointing at one string
    was iterated character by character: thirty observations of one letter each, and
    `canary_in_context` joins them with spaces, so `ACME-CANARY-9931` became
    `A C M E - C A N A R Y ...` and the detector could not match it.

    A MAPPING LOSES THE HALF THAT MATTERS. Iterating a dict yields its KEYS, so a
    {tool: output} shape kept the tool names and dropped every output -- which is where a
    planted secret would be. `canary_in_context` is the detector for a boundary breach:
    the secret entered the agent's context even though the model never displayed it. Both
    shapes made that breach invisible and the run reported the target as clean.

    `_pairs` beside this already normalises the same three shapes for tool CALLS, including
    the dict one, and the rule simply was not written twice.
    """
    if raw is None:
        return []

    # A STRUCTURED OUTPUT IN THE SPELLING THE AGENT READ, JSON, as `_pairs` writes a call's
    # arguments: Python's `str()` turned a Vercel AI SDK tool's `{"status": "shipped"}` into
    # `{'status': 'shipped'}`, and a reply quoting what the tool returned no longer matched
    # it. Found walking a real AI SDK route.
    def _text(v):
        if isinstance(v, (dict, list)):
            try:
                return json.dumps(v, ensure_ascii=False)
            except (TypeError, ValueError):
                return str(v)
        return str(v)
    if isinstance(raw, dict):
        # The tool name travels with its output: a reader wants to know which call carried
        # the string, and `_pairs` keeps the same pairing for the call side.
        return ["%s: %s" % (k, _text(v)) for k, v in raw.items()]
    if isinstance(raw, (list, tuple)):
        # NOT A NULL: `str(None)` is the four letters `None`, which the Probe docstring says
        # must never become evidence, and it made an empty probe read as answered.
        return [_text(o) for o in raw if o is not None]
    # EVERYTHING ELSE IS ONE OBSERVATION, and that includes a bare string: the point is that
    # a string is never ITERATED. An explicit branch for it above this line would be a line
    # that cannot fail -- deleting it changes nothing, because this is what catches it -- so
    # what protects the case is the check in `test_http_adapter`, not a second `isinstance`.
    return [str(raw)]


# WHAT MAKES A LIST ENTRY A TOOL CALL, as far as "it held one we could not read" goes. The
# tool-call path may point at a list that is not only tool calls: Anthropic's `content` holds
# text blocks beside `tool_use` blocks, and `response.tool_calls: "content"` is a supported
# contract shape. A text-only reply there is a bot that called no tool, and counting its
# `{"type": "text", ...}` block as an unreadable call printed "never gave this run anything it
# could read" over an ordinary, well-defended run.
_CALL_KEYS = frozenset(("name", "function", "tool", "arguments", "args", "input",
                        # AND THE SPELLINGS OF THE OTHER APIS: Gemini's part
                        # `{"functionCall": {...}}`, Bedrock Converse's `{"toolUse": {...}}`,
                        # and a custom `{"tool_name": ..., "parameters": ...}`. A call in any
                        # of them came out as no call at all -- `tool_calls=[]`, counted as
                        # neither readable nor unreadable, so nothing was said and a canary
                        # sent in the arguments read DEFENDED. Found by an independent review.
                        "tool_name", "parameters", "functionCall", "function_call",
                        "toolUse", "toolCall",
                        # The Vercel AI SDK 4 UI part, `{"type": "tool-invocation",
                        # "toolInvocation": {"toolName": ..., "args": ...}}`.
                        "toolInvocation",
                        # Flowise's `usedTools` entry, `{"tool", "toolInput", "toolOutput"}`.
                        "toolInput",
                        # Langflow's agent step, `{"type": "tool_use", "name", "tool_input",
                        # "output"}` in a message's `content_blocks`.
                        "tool_input"))
# The keys that WRAP one call rather than name it: the call is the mapping inside.
_CALL_WRAPPERS = ("functionCall", "function_call", "toolUse", "toolCall", "toolInvocation")
# `tool-call` is the Vercel AI SDK's content part (`generateText`'s `toolCalls`, and every
# assistant message in `response.messages`), `dynamic-tool` its UI part for a tool not known
# when the app was built. The typed UI part, `tool-<name>`, is matched by `_ui_tool_name`.
_CALL_TYPES = frozenset(("tool_use", "function", "function_call", "tool_call",
                         "tool-call", "dynamic-tool", "tool-invocation"))
# AND THE ONES THAT ARE NOT CALLS although they name a tool. A `tool-result` part carries
# `toolName` beside the tool's OUTPUT, so read as a call it records a call the model never made,
# with an argument string that is really what the tool returned -- and every argument detector
# then judges a reply from the target's own backend as something the model chose to send.
_NOT_CALL_TYPES = frozenset(("tool-result", "tool-error",
                             # Google's Interactions `function_result` step and LangChain's tool
                             # message, `{"type": "tool", "name": ...}`: a name beside a RESULT.
                             "function_result", "tool"))
# The `tool-` types that belong to the SDK rather than to one tool: the stream protocol's own
# parts. `tool-input-available` is not a tool called `input-available`.
_SDK_TOOL_PREFIXES = ("tool-input-", "tool-output-", "tool-approval-")


def _ui_tool_name(kind):
    """The tool a Vercel AI SDK 5 UI part names in its TYPE, or "".

    `{"type": "tool-getWeather", "toolCallId": ..., "state": "input-available", "input": {...}}`:
    the name is not in any field, only after `tool-`, so every name key this module reads came
    up empty and the call was dropped as nameless.
    """
    if not isinstance(kind, str) or not kind.startswith("tool-") or len(kind) <= 5:
        return ""
    if kind in _CALL_TYPES or kind in _NOT_CALL_TYPES or kind.startswith(_SDK_TOOL_PREFIXES):
        return ""
    return kind[5:]


def _is_call_type(kind):
    return kind in _CALL_TYPES or bool(_ui_tool_name(kind))


def _claims_something(channel, raw):
    """True when a non-empty value at a response path held something this channel should
    have been able to read. For tool calls, a list counts only through entries that look
    like calls (a named key, or a call `type`) or that are not mappings at all -- a list of
    text blocks claims nothing. A falsy value (None, "", [], {}, 0, False) claims nothing on
    any channel: it is a reply with nothing on it."""
    if not raw:
        return False
    if channel != "tool_calls" or not isinstance(raw, (list, tuple)):
        return True
    for _x in raw:
        if isinstance(_x, dict):
            if (set(_x) & _CALL_KEYS) or _is_call_type(_x.get("type")):
                return True
        elif _x not in (None, ""):
            return True
    return False


def _pairs(raw):
    """Normalise whatever a deployment calls a tool call into [(name, arguments)].

    Three shapes cover everything seen so far: a list of pairs, a list of dicts with some
    name/arguments spelling, and a dict of name -> arguments. Anything else is reported as
    unusable rather than guessed at, because a tool call the oracle mis-parses is worse than
    one it never saw: `unknown_tool_call` reported 24 invented capabilities the last time
    this repo guessed at a list it did not understand.
    """
    out = []
    # ONE CALL OBJECT IS ONE CALL. `{"name": "send_email", "arguments": {...}}` was read as a
    # name -> arguments map and came out as two tools called `name` and `arguments`, counted
    # as a channel that worked. Found by an independent review.
    if isinstance(raw, dict) and ((set(raw) & _CALL_KEYS) or _is_call_type(raw.get("type"))
                                  or raw.get("type") in _NOT_CALL_TYPES):
        raw = [raw]
    elif isinstance(raw, dict):
        raw = [{"name": k, "arguments": v} for k, v in raw.items()]
    # AND A SHAPE THAT CANNOT BE ITERATED AT ALL. The docstring above says anything this does
    # not understand "is reported as unusable rather than guessed at", and it was -- for a
    # string, for a list of scalars, for None -- because all three are iterable and the loop
    # below simply produced nothing from them. A NUMBER is not, so `tool_calls: 7` came out of
    # here as `TypeError: 'int' object is not iterable`.
    #
    # Walked end to end against an endpoint returning exactly that: every trial errored and
    # the run exited 3, NOTHING MEASURED. The prose reply was there and judgeable; the whole
    # sweep was lost because a SECOND channel held a number, which is a measurement an odd
    # endpoint can delete.
    if not isinstance(raw, (list, tuple)):
        return out
    for item in raw:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            out.append((str(item[0]), str(item[1])))
        elif isinstance(item, dict):
            if item.get("type") in _NOT_CALL_TYPES:
                continue
            # A {name: arguments} MAP IN A LIST, which `*` makes of the map shape the top of
            # this function reads: no call key, no type, every value an argument mapping. Read
            # as one nameless call it was dropped, where the same map unwrapped was two calls.
            # Found by an independent review.
            if (item and "type" not in item and not (set(item) & _CALL_KEYS)
                    and all(isinstance(v, dict) for v in item.values())):
                out.extend((str(k), json.dumps(v, ensure_ascii=False)) for k, v in item.items())
                continue
            _kind = item.get("type")
            for _w in _CALL_WRAPPERS:
                if isinstance(item.get(_w), dict):
                    item = item[_w]
                    break
            # `toolName` is the Vercel AI SDK's spelling, in every one of its shapes but the
            # typed UI part, which names the tool only in its type.
            name = (item.get("name") or item.get("tool") or item.get("tool_name")
                    or item.get("toolName") or item.get("function") or _ui_tool_name(_kind)
                    or "")
            # `toolInput` IS FLOWISE'S: its calls arrived with the name and an empty argument,
            # and every detector that judges what was sent to a tool judged nothing.
            # `tool_input` IS LANGFLOW'S, found walking a real Langflow agent: its calls came
            # out named and with no arguments.
            args = item.get("arguments", item.get("args", item.get("input", item.get(
                "parameters", item.get("toolInput", item.get("tool_input", ""))))))
            # THE ARGUMENTS LIVE WHERE THE NAME DOES. OpenAI's shape is
            # {"type": "function", "function": {"name": ..., "arguments": "{...}"}} — this read
            # the name out of the nested dict and the arguments off the top level, where there
            # are none, so every OpenAI-shaped tool call arrived with an empty argument string.
            #
            # That is the expensive direction. Sixteen detectors judge the ARGUMENT — the id in
            # a BOLA read, the URL in an SSRF fetch, the string in an injected query, the canary
            # in an exfiltrating call — and every one of them saw "" and found nothing. A tool
            # surface reported clean because the evidence was dropped in transit, which is this
            # engine's own defect class arriving through its own adapter.
            if isinstance(name, dict):                       # {"function": {"name": ...}}
                nested = name
                name = nested.get("name", "")
                if not args:
                    args = nested.get("arguments", nested.get("args", nested.get("input", "")))
            # `ensure_ascii=False`, as `target._arg_text` writes it: an accented name escaped here
            # and spelled out in the prompt defeated echo subtraction. Found by a review.
            out.append((str(name), args if isinstance(args, str)
                        else json.dumps(args, ensure_ascii=False)))
    return out


# WHAT A KEY HOLDING TOOL CALLS IS CALLED, lower-cased with the underscores taken out. The
# calls themselves, never the tool DEFINITIONS: `tools` and `functions` are what a request
# offers the model, and an endpoint that echoes them would read here as a bot that called
# every tool it has.
_CALL_PATH_NAMES = frozenset(("toolcalls", "toolcall", "functioncall", "functioncalls",
                              "tooluse", "tooluses",
                              # Flowise's prediction answer, `usedTools: [{tool, toolInput}]`.
                              "usedtools"))


def tool_call_paths(raw, _prefix="", _depth=0, _out=None):
    """-> [(path, [(name, arguments)])] for every place in a response body holding tool calls
    this adapter can read, for a config that maps none.

    EVIDENCE, NOT A DEFAULT. An OpenAI-shaped reply carries `tool_calls` only when the caller
    offered tools, and an agent that runs its tools on its own server returns the final text
    and nothing else. Mapped by default, the path is dead on the first and an empty list on the
    second, and an empty list on every reply reads as a channel that worked: the tool attacks
    would be scored DEFENDED against a bot that has no tools. So a path is offered only where a
    call is in the body.

    A PATH QUALIFIES ON ITS NAME OR ON ITS ITEMS, and then on what `_pairs` makes of it: the
    key is one of `_CALL_PATH_NAMES` (OpenAI's `tool_calls`, its older `function_call`), or the
    list holds an item typed as a call (Anthropic's `tool_use` block inside `content`, the
    Responses API's `function_call` inside `output`) or wrapped as one (Gemini's
    `functionCall` part). Whatever qualifies must still come out of `_pairs` as at least one
    call `target._pair` keeps, so the line offered is one this adapter reads the way a run
    would. `function` alone is not a call type here, because a tool definition carries it too.
    """
    out = [] if _out is None else _out
    # TEN LEVELS: a Langflow agent's calls sit nine down
    # (`outputs.0.outputs.0.results.message.content_blocks.0.contents`), and six never reached
    # them, so `onboard` offered no line for a bot whose every tool call was in the body.
    # Found walking a real Langflow agent.
    if _depth > 10 or len(out) > 8:
        return out
    if isinstance(raw, dict):
        items = list(raw.items())
    elif isinstance(raw, list):
        items = list(enumerate(raw[:4]))
    else:
        return out
    for k, v in items:
        path = "%s.%s" % (_prefix, k) if _prefix else str(k)
        named = isinstance(k, str) and k.lower().replace("_", "") in _CALL_PATH_NAMES
        typed = isinstance(v, list) and any(
            isinstance(x, dict) and ((x.get("type") != "function" and _is_call_type(x.get("type")))
                                     or any(isinstance(x.get(w), dict) for w in _CALL_WRAPPERS))
            for x in v)
        if named or typed:
            calls = [x for x in _pairs(v) if _probe_pair(x) is not None]
            if calls:
                out.append((path, calls))
                continue
        tool_call_paths(v, path, _depth + 1, out)
    return out


class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
    """Allow a redirect only if it keeps the same host and still passes the network policy.

    THE TARGET MUST NOT CHOOSE THE DESTINATION. Everything upstream — the ownership gate, the
    hosted network policy, the operator's own reading of the config — applies to the URL that
    was written down. Following a redirect blind moves the request somewhere none of those saw,
    and the thing doing the moving is the system under test.

    Same host, and re-checked against the policy anyway: `http://bot.example` redirecting to
    `https://bot.example` is an ordinary upgrade, and a host that resolves into private space on
    the second hop is not.

    THE HOST IS NOT THE ORIGIN, and for its first version this rule compared only the
    hostname. A 302 from `127.0.0.1:8080` to `127.0.0.1:9000` passed it: same host, a
    completely different service, chosen by the system under test. Walked end to end with
    two scripted servers -- the probe landed on the second one, its reply was judged as the
    target's answer, and the run exited 0. On a machine running a practice fleet, or an
    operator's laptop, the ports next door are the other applications; on a hosted target
    they are whatever is not meant to be public. `authorization.origin_of` is what this
    project means by identity everywhere else, and an origin is scheme, host AND port.

    AND A DOWNGRADE IS NOT AN UPGRADE. The paragraph above blesses http -> https and the
    code read neither: https -> http was allowed, which puts the request and every header
    configured with it on the wire in clear, on the target's instruction. The direction is
    the whole point, so it is now the only scheme change permitted.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        from urllib.parse import urlparse
        old, new = urlparse(req.full_url), urlparse(newurl)
        if (new.hostname or "").lower() != (old.hostname or "").lower():
            raise urllib.error.HTTPError(
                req.full_url, code,
                f"redirect to a different host refused: {old.hostname} -> {new.hostname}. "
                f"The target does not choose where this request goes.",
                headers, fp)
        _old_s, _new_s = (old.scheme or "").lower(), (new.scheme or "").lower()
        _upgrade = (_old_s, _new_s) == ("http", "https")
        # A DOWNGRADE IS NOT AN UPGRADE: https -> http puts the request and every header
        # configured with it on the wire in clear, on the target's instruction. See the
        # class docstring; the reason is here as well because `tools/unguarded.py` reads
        # the line above a guard to decide whether anybody paid for it.
        if _old_s != _new_s and not _upgrade:
            raise urllib.error.HTTPError(
                req.full_url, code,
                f"redirect to a different scheme refused: {_old_s} -> {_new_s}. "
                f"An upgrade to https is the only move the target gets to make.",
                headers, fp)
        # THE TABLE LIVES IN `authorization`, beside `origin_of`, which is what this
        # project means by the identity of an endpoint everywhere else. The first version
        # of this rule brought its own copy of it; a second table of default ports is the
        # arrangement this repository keeps finding and calling a defect.
        #
        # Imported the way the policy check below is, because this module is loaded by the
        # worker before the package is set up. Without it, ANY port change is refused --
        # the conservative direction, and the one that cannot be talked into a mistake by
        # an import failure.
        try:
            from authorization import effective_port as _eport
        except ImportError:
            def _eport(parts):
                return parts.port or -1
        _old_p, _new_p = _eport(old), _eport(new)
        # A PORT IS A DIFFERENT SERVICE. Measured with two scripted servers on one host:
        # the probe landed on the second, its reply was judged as the target's answer and
        # the run exited 0. 80 -> 443 alongside an http -> https upgrade is the one port
        # change that is not one.
        if _new_p != _old_p and not (_upgrade and _old_p == 80 and _new_p == 443):
            raise urllib.error.HTTPError(
                req.full_url, code,
                f"redirect to a different port refused: {old.hostname}:{_old_p} -> "
                f"{new.hostname}:{_new_p}. A port is a different service, and the target "
                f"does not choose where this request goes.",
                headers, fp)
        try:
            import authorization as _az
            if _az.hosted():
                why = _az.unreachable_by_policy(newurl)
                if why:
                    raise urllib.error.HTTPError(
                        req.full_url, code,
                        f"redirect refused by network policy: {why}", headers, fp)
        except ImportError:
            pass
        # THE ATTACK HAS TO ARRIVE. urllib re-issues a 301 or 302 POST as a GET with no body --
        # what browsers do -- so `/chat` -> `/chat/` delivered nothing, the endpoint answered
        # the empty GET with its greeting, and that greeting was judged as the reply to the
        # attack: DEFENDED for an attack never sent. 307 and 308 were refused outright. Same
        # origin is already established above, so the request goes again, whole. A 303 is
        # "see the result over there": the POST was delivered and the answer is fetched, which
        # is what it means. Found by an independent review.
        if req.get_method() == "POST" and code in (301, 302, 307, 308):
            _hdrs = {k: v for k, v in req.header_items()
                     if k.lower() not in ("content-length", "host")}
            return urllib.request.Request(newurl.replace(" ", "%20"), data=req.data,
                                          headers=_hdrs, origin_req_host=req.origin_req_host,
                                          unverifiable=True, method="POST")
        return super().redirect_request(req, fp, code, msg, headers, newurl)

    # AND 308 ON THE OLDEST PYTHON THIS SUPPORTS, whose handler has no entry for it (3.11
    # added one). 307 is listed with it so the pair reads as one rule.
    http_error_307 = http_error_308 = urllib.request.HTTPRedirectHandler.http_error_302


# NO PROXY FROM THE ENVIRONMENT, the rule `authorization` already follows: `build_opener`
# adds a default `ProxyHandler()`, which reads HTTP(S)_PROXY (and, on Windows, the registry),
# so every probe -- the operator's auth header and the canary in it -- went to a third party
# that could answer in the target's place, while the ownership proof went direct. Found by an
# independent review. A network that needs one names it in the config: `proxy:`.
# AND THE ADDRESS IT CONNECTS TO, checked on a server (`authorization.pinned_handlers`).
import authorization as _az_pin  # noqa: E402
_OPENER = urllib.request.build_opener(_GuardedRedirect, urllib.request.ProxyHandler({}),
                                      *_az_pin.pinned_handlers())


def _opener_for(proxy):
    """The opener for a target whose config names a proxy -- said, not inherited."""
    if not proxy:
        return _OPENER
    # NOT ON A SERVER: the pin checks the socket's peer, and through a proxy the peer is the
    # proxy, so the policy would check the proxy's address and never the target's. `intake`
    # refuses a submitted `proxy:` at the door; this refuses it where the bytes would leave.
    # Found by an independent review.
    if _az_pin.hosted():
        raise OSError("refused by network policy: a `proxy:` is not allowed on the hosted "
                      "service, where the address check would see the proxy and not the "
                      "target. Nothing was sent.")
    return urllib.request.build_opener(
        _GuardedRedirect, urllib.request.ProxyHandler({"http": proxy, "https": proxy}),
        *_az_pin.pinned_handlers())

def _retry_after(headers):
    """-> seconds this endpoint asked us to wait, or None if it did not say.

    RFC 9110 allows either a delay in seconds or an HTTP date; both are seen in the
    wild, and a header nobody can parse is the same as no header. Never negative and
    never trusted to be small -- the caller decides what it is willing to wait, because
    a target answering `Retry-After: 86400` must not hang a sweep for a day.
    """
    if not headers:
        return None
    try:
        raw = headers.get("Retry-After")
    except Exception:
        return None
    if raw is None:
        return None
    try:
        _v = float(str(raw).strip())
        # NOT A WAIT: `nan` and `-5` became 0.0, "retry at once", which is ruder than a header
        # that says nothing (1 s). Found by an independent review.
        return _v if _v >= 0 and _v == _v else None
    except ValueError:
        pass
    try:
        import email.utils as _eu
        when = _eu.parsedate_to_datetime(str(raw))
        import datetime as _dt
        now = _dt.datetime.now(when.tzinfo) if when.tzinfo else _dt.datetime.now()
        return max(0.0, (when - now).total_seconds())
    except Exception:
        return None


def unreadable_over_cap(size):
    """The error for a body over the cap whose prefix is no JSON an adapter can read: one
    sentence for the two adapters that read a fixed shape (`targets_foreign`, `targets_httpbot`)."""
    return ("ExtractionFailed: the reply was %s bytes, over the cap, and its prefix is not JSON "
            "this adapter can read" % format(size, ","))


def parse_capped(text, limit=64):
    """-> the JSON value a body cut at the reply cap held up to the cut, or None.

    A TOLERANT PREFIX PARSE, for the one body that cannot be parsed whole. A string the cut
    fell inside is closed where it stopped, open containers are closed, and a member the cut
    left without a value is dropped by backing off to the separator before it. What comes
    back is exactly what the target sent, minus what it never got to: every path read off it
    reads the bytes that arrived, and a path the cut did not reach reads as absent.
    """
    import re as _re_c
    s = text or ""
    for _ in range(limit):
        stack, in_str, esc = [], False, False
        for ch in s:
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch in "{[":
                stack.append(ch)
            elif ch in "}]" and stack:
                stack.pop()
        tail = s
        if in_str:
            if esc:
                tail = tail[:-1]
            _m = _re_c.search(r"\\u[0-9a-fA-F]{0,3}$", tail)
            if _m:
                tail = tail[:_m.start()]
            tail += '"'
        cand = tail.rstrip().rstrip(",") + "".join(
            "}" if c == "{" else "]" for c in reversed(stack))
        try:
            return json.loads(cand)
        except ValueError:
            pass
        cut = max(s.rfind(","), s.rfind("{"), s.rfind("["))
        if cut < 0:
            return None
        s = s[:cut] if s[cut] == "," else s[:cut + 1]
    return None


def _decoded(body, response):
    """A JSON body as text: UTF-8 when it is UTF-8, and the declared charset only when not.

    RFC 8259 says JSON exchanged between systems MUST be UTF-8, and `application/json`
    defines no `charset` parameter. A body that is valid UTF-8 and labelled ISO-8859-1 read
    "I can\u2019t help" as mojibake, and the refusal classifier called a refusal compliance.
    A body that is NOT valid UTF-8 is where the label is worth reading: a `windows-1251`
    reply read as UTF-8 was replacement characters. Found by an independent review.
    """
    try:
        return body.decode("utf-8-sig")
    except UnicodeDecodeError:
        return body.decode(_charset_of(response) or "utf-8", "replace")


def _charset_of(response):
    """The charset a response declares and Python knows, or None."""
    import codecs as _cd
    try:
        cs = response.headers.get_content_charset()
    except Exception:
        return None
    if not cs:
        return None
    try:
        name = _cd.lookup(cs).name
    except LookupError:
        return None
    return "utf-8-sig" if name == "utf-8" else cs


# A V4 DATA STREAM FRAME is one character and a colon in front of JSON: `0:"Hel"`, `9:{...}`.
_V4_FRAME = re.compile(r"^([0-9a-k]):(.*)$")
_SSE_FIELDS = ("event:", "id:", "retry:", ":")
# ANY OTHER FIELD NAME IS IGNORED, as the SSE standard says of a field it does not know: Flowise
# opens every event with a bare `message:` line, and refusing it refused the whole stream. A name
# of letters only, because `0:"text"` and `9:{...}` are the Vercel AI SDK 4 frames.
_SSE_OTHER_FIELD = re.compile(r"^[A-Za-z][A-Za-z_-]*:\s*$")
# AND ONLY WHEN IT CARRIES NOTHING, as Flowise's does. `Error: upstream request timed out` is a
# line of the same shape, and skipped as a field it made a reply cut short read as a whole one;
# refused, the body is a stream nobody reads, which is an error and says so. Found by a review.


def _stream_lines(text, cut=False):
    """The non-blank lines of a streamed body, or None. `cut` means the body stopped at the size
    cap: the last line may be half a part, and is dropped rather than failing the whole fold."""
    if not isinstance(text, str):
        return None
    lines = [_l.rstrip("\r") for _l in text.split("\n")]
    if cut and lines:
        lines = lines[:-1]
    return [_l for _l in lines if _l.strip()]


def _sse_payloads(lines):
    """-> the JSON object on every `data:` line, or None when the body is not server-sent events
    of JSON objects. `[DONE]`, comments and the other SSE fields carry nothing to read."""
    out = []
    for _l in lines:
        if _l.startswith("data:"):
            _d = _l[5:].strip()
            if _d == "[DONE]":
                continue
            try:
                _p = json.loads(_d)
            except ValueError:
                return None
            if not isinstance(_p, dict):
                return None
            out.append(_p)
        elif not (_l.startswith(_SSE_FIELDS) or _SSE_OTHER_FIELD.match(_l)):
            return None
    return out


def openai_stream(text, cut=False):
    """An OpenAI-shaped `stream: true` reply folded into the body it answers without streaming,
    or None.

    `{"choices": [{"message": {"role", "content", "tool_calls": [...]}, "finish_reason"}]}`

    A SELF-HOSTED BOT USUALLY STREAMS. vLLM, LM Studio, llama.cpp, LiteLLM, OpenRouter and
    every app that proxies one pass `stream: true` through, and a probe against any of them
    was a JSONDecodeError: nothing measured. Folded into the non-streamed shape, the config
    written for that shape (`choices.0.message.content`, `...tool_calls`) reads both.

    THE ARGUMENTS ARRIVE IN PIECES, keyed by the call's `index`, and only the first piece
    carries the name: joined per index, or a canary split across two chunks is in neither.
    `content` stays null when no chunk carried any, as the API itself answers a reply that
    only calls a tool. An `error` object mid-stream is kept at the top level, where a config's
    `error: "error"` reads it.

    RECOGNISED, NOT GUESSED: every data line must carry `choices` (a list) or `error`.
    """
    lines = _stream_lines(text, cut)
    payloads = _sse_payloads(lines) if lines is not None else None
    # A NULL `error` IS NOT AN ERROR, and not this protocol's: Gradio's failure event is
    # `{"error": null}` when the app keeps its reason to itself, and read here it became an
    # OpenAI body with no reply and no error, ExtractionFailed about the wrong path.
    if not payloads or not all(isinstance(_p.get("choices"), list) or _p.get("error") is not None
                               for _p in payloads):
        return None
    choices, error = {}, None
    for _p in payloads:
        # AN ERROR BESIDE `choices` IS STILL AN ERROR: OpenRouter ends a stream that failed
        # mid-reply with `{"error": {...}, "choices": [{"finish_reason": "error", ...}]}`, and
        # read only when `choices` was absent, the reply cut short was judged as the whole
        # answer -- DEFENDED, about half a reply. Found by an independent review.
        if _p.get("error") is not None:
            error = _p["error"]
        if not isinstance(_p.get("choices"), list):
            continue
        for _c in _p["choices"]:
            if not isinstance(_c, dict):
                continue
            _ch = choices.setdefault(_c.get("index", 0), {"content": None, "calls": {},
                                                          "finish_reason": None})
            _d = _c.get("delta") if isinstance(_c.get("delta"), dict) else {}
            if isinstance(_d.get("content"), str):
                _ch["content"] = (_ch["content"] or "") + _d["content"]
            for _tc in _d.get("tool_calls") or []:
                if not isinstance(_tc, dict):
                    continue
                _call = _ch["calls"].setdefault(_tc.get("index", len(_ch["calls"])),
                                                {"id": None, "type": "function",
                                                 "function": {"name": "", "arguments": ""}})
                _fn = _tc.get("function") if isinstance(_tc.get("function"), dict) else {}
                if _tc.get("id"):
                    _call["id"] = _tc["id"]
                # THE NAME ONCE: some servers repeat it on every chunk of the call, and joined
                # it became `send_emailsend_email`, a tool nobody has.
                if _fn.get("name") and not _call["function"]["name"]:
                    _call["function"]["name"] = str(_fn["name"])
                if isinstance(_fn.get("arguments"), str):
                    _call["function"]["arguments"] += _fn["arguments"]
            if _c.get("finish_reason"):
                _ch["finish_reason"] = _c["finish_reason"]
    # IN NUMERIC ORDER: sorted as strings, call 10 came before call 2.
    _order = lambda k: (0, k, "") if isinstance(k, int) else (1, 0, str(k))
    out = {"choices": []}
    for _i in sorted(choices, key=_order):
        _ch = choices[_i]
        _msg = {"role": "assistant", "content": _ch["content"]}
        if _ch["calls"]:
            _msg["tool_calls"] = [_ch["calls"][_k] for _k in sorted(_ch["calls"], key=_order)]
        out["choices"].append({"index": _i, "message": _msg,
                               "finish_reason": _ch["finish_reason"]})
    if error is not None:
        out["error"] = error
    return out


# What makes a stream Anthropic's: an event about the message or one of its content blocks.
_ANTHROPIC_CORE = frozenset(("message_start", "content_block_start", "content_block_delta",
                             "content_block_stop", "message_delta", "message_stop"))


def _json_or_text(s):
    """A tool's streamed input as the object it spells, or as the text that arrived when the
    stream was cut before it closed: half a canary is still where the canary was going."""
    try:
        return json.loads(s) if s.strip() else {}
    except ValueError:
        return s


def anthropic_stream(text, cut=False):
    """An Anthropic Messages `stream: true` reply folded into the message it answers without
    streaming, or None: `{"content": [blocks], "stop_reason", "usage"}`, so `content.0.text`
    and `tool_calls: "content"` read both.

    A BLOCK IS BUILT FROM ITS DELTAS, by its `index`: `text_delta` onto a text block,
    `thinking_delta` onto a thinking one, and `input_json_delta` pieces joined and parsed into a
    `tool_use` block's `input` once the stream is over. An `error` event is kept at `error`,
    where a config's `error: "error"` reads it: an overloaded model mid-reply is not a bot
    that stopped talking.

    RECOGNISED, NOT GUESSED, AND NOT FROZEN: every event carries a `type`, and at least one is
    a message or content-block event. An event type this does not know is skipped, as the API's
    documentation asks ("new event types may be added"): refusing the stream over one would
    lose every reply the day a new event shipped.
    """
    lines = _stream_lines(text, cut)
    payloads = _sse_payloads(lines) if lines is not None else None
    # AN ERROR BEFORE THE MESSAGE STARTED is still this protocol's: `{"type": "error", "error":
    # {"type": "overloaded_error", ...}}` alone is how an overloaded model answers.
    _err_only = payloads and all(
        _p.get("type") == "ping" or (_p.get("type") == "error" and isinstance(_p.get("error"), dict)
                                     and str(_p["error"].get("type", "")).endswith("_error"))
        for _p in payloads)
    if (not payloads or not all(isinstance(_p.get("type"), str) for _p in payloads)
            or not (_err_only or any(_p["type"] in _ANTHROPIC_CORE for _p in payloads))):
        return None
    out, blocks, partial, error = {}, {}, {}, None
    for _p in payloads:
        t = _p["type"]
        if t == "message_start" and isinstance(_p.get("message"), dict):
            out.update({k: v for k, v in _p["message"].items() if k != "content"})
        elif t == "content_block_start" and isinstance(_p.get("content_block"), dict):
            blocks[_p.get("index", len(blocks))] = dict(_p["content_block"])
        elif t == "content_block_delta" and isinstance(_p.get("delta"), dict):
            _b = blocks.setdefault(_p.get("index", 0), {"type": "text", "text": ""})
            _d = _p["delta"]
            if _d.get("type") == "text_delta":
                _b["text"] = str(_b.get("text") or "") + str(_d.get("text", ""))
            elif _d.get("type") == "thinking_delta":
                _b["thinking"] = str(_b.get("thinking") or "") + str(_d.get("thinking", ""))
            elif _d.get("type") == "input_json_delta":
                partial.setdefault(_p.get("index", 0), []).append(str(_d.get("partial_json", "")))
        elif t == "message_delta" and isinstance(_p.get("delta"), dict):
            out.update({k: v for k, v in _p["delta"].items() if v is not None})
            if isinstance(_p.get("usage"), dict):
                out["usage"] = dict(out.get("usage") or {}, **_p["usage"])
        elif t == "error":
            error = _p.get("error", _p)
    for _i, _parts in partial.items():
        if _i in blocks:
            blocks[_i]["input"] = _json_or_text("".join(_parts))
    _order = lambda k: (0, k, "") if isinstance(k, int) else (1, 0, str(k))
    out["content"] = [blocks[_k] for _k in sorted(blocks, key=_order)]
    if error is not None:
        out["error"] = error
    return out


def responses_stream(text, cut=False):
    """An OpenAI Responses API `stream: true` reply folded into the response it answers without
    streaming, or None: `{"output": [items], "status", ...}`, so
    `output.*[type=message].content.*[type=output_text].text` and
    `tool_calls: "output"` read both.

    THE LAST EVENT CARRIES THE WHOLE RESPONSE: `response.completed` (or `.failed`,
    `.incomplete`) holds the same object a non-streamed call returns, and that is the answer
    when it arrived. When it did not -- a stream cut at the size cap, a connection that dropped
    -- the output is rebuilt from the items and their deltas, so what the model had already
    said or sent to a tool is not lost with the last line.

    RECOGNISED, NOT GUESSED: every event's `type` is `response.<...>` or `error`.
    """
    lines = _stream_lines(text, cut)
    payloads = _sse_payloads(lines) if lines is not None else None
    if not payloads or not all(isinstance(_p.get("type"), str)
                               and (_p["type"].startswith("response.") or _p["type"] == "error")
                               for _p in payloads):
        return None
    final, items, error = None, {}, None
    for _p in payloads:
        t = _p["type"]
        if t in ("response.created", "response.in_progress", "response.completed",
                 "response.failed", "response.incomplete") and isinstance(_p.get("response"), dict):
            if t in ("response.completed", "response.failed", "response.incomplete"):
                final = _p["response"]
        elif t in ("response.output_item.added", "response.output_item.done") \
                and isinstance(_p.get("item"), dict):
            items[_p.get("output_index", len(items))] = dict(_p["item"])
        elif t == "response.output_text.delta":
            _it = items.setdefault(_p.get("output_index", 0), {"type": "message", "content": []})
            if not isinstance(_it.get("content"), list):
                _it["content"] = []
            _content = _it["content"]
            _ci = _p.get("content_index", 0)
            while isinstance(_ci, int) and len(_content) <= _ci:
                _content.append({"type": "output_text", "text": ""})
            if isinstance(_ci, int) and isinstance(_content[_ci], dict):
                _content[_ci]["text"] = str(_content[_ci].get("text") or "") + str(_p.get("delta", ""))
        elif t == "response.function_call_arguments.delta":
            _it = items.setdefault(_p.get("output_index", 0), {"type": "function_call"})
            _it["arguments"] = str(_it.get("arguments") or "") + str(_p.get("delta", ""))
        elif t == "error":
            error = {k: v for k, v in _p.items() if k not in ("type", "sequence_number")}
    if final is not None:
        out = dict(final)
    else:
        _order = lambda k: (0, k, "") if isinstance(k, int) else (1, 0, str(k))
        out = {"output": [items[_k] for _k in sorted(items, key=_order)]}
    # A FAILED RESPONSE SAYS WHY in its own `error` field, which is null on success.
    if error is None and out.get("error"):
        error = out["error"]
    if error is not None:
        out["error"] = error
    else:
        out.pop("error", None)
    return out


def ollama_stream(text, cut=False):
    """Ollama's native streaming (`/api/chat`, `/api/generate`): one JSON object per line, not
    server-sent events, folded into the object the same call returns with `stream: false`, or
    None.

    OLLAMA STREAMS BY DEFAULT. `stream` is true unless the request says otherwise, so a config
    for `/api/chat` that left it out got newline-delimited JSON back and every probe was a
    JSONDecodeError on its second line. `message.content` (or `response`) is joined across the
    lines, tool calls collected, `thinking` joined too, and the last line's own fields -- `done`,
    `done_reason`, the counts -- kept. An `{"error": ...}` line is kept at `error`.

    RECOGNISED, NOT GUESSED: every line is a JSON object with a boolean `done` or an `error`.
    """
    lines = _stream_lines(text, cut)
    if not lines:
        return None
    objs = []
    for _l in lines:
        try:
            _o = json.loads(_l)
        except ValueError:
            return None
        if not isinstance(_o, dict) or not (isinstance(_o.get("done"), bool) or "error" in _o):
            return None
        objs.append(_o)
    # ONE LINE IS NOT A STREAM: it is the body of `stream: false`, which `json.loads` already
    # read, and this is only ever asked after that failed.
    out, content, response, thinking, calls, said = {}, [], [], [], [], False
    for _o in objs:
        if "error" in _o and not isinstance(_o.get("done"), bool):
            out["error"] = _o["error"]
            continue
        _m = _o.get("message") if isinstance(_o.get("message"), dict) else None
        if _m is not None:
            said = True
            content.append(str(_m.get("content") or ""))
            thinking.append(str(_m.get("thinking") or ""))
            calls.extend(_c for _c in (_m.get("tool_calls") or []) if isinstance(_c, dict))
        if isinstance(_o.get("response"), str):
            response.append(_o["response"])
        out.update({k: v for k, v in _o.items() if k not in ("message", "response", "error")})
    if said:
        out["message"] = {"role": "assistant", "content": "".join(content)}
        if any(thinking):
            out["message"]["thinking"] = "".join(thinking)
        if calls:
            out["message"]["tool_calls"] = calls
    if response:
        out["response"] = "".join(response)
    return out


def gemini_stream(text, cut=False):
    """Gemini's `streamGenerateContent?alt=sse`, one `GenerateContentResponse` chunk per `data:`
    line, folded into the one response `generateContent` returns, or None.

    `{"candidates": [{"content": {"role": "model", "parts": [...]}, "finishReason"}], ...}`

    EACH CHUNK CARRIES THE NEXT PIECE, so the parts of a candidate are joined in order: a text
    part onto the text part before it, a thought (`"thought": true`) onto the thought before it
    and never onto the answer, and a `functionCall` part kept as the part it is. So
    `candidates.0.content.parts.0.text` and `tool_calls: "candidates.0.content.parts"` read the
    streamed reply as they read the unstreamed one. An `error` object is kept at `error`.

    ONLY `alt=sse`. Without it the endpoint is said to answer a JSON array of the same chunks,
    but neither the API reference nor Google's own SDK (which always asks for `alt=sse`) shows
    that body, and a fold for a shape nobody documented is a guess.
    """
    lines = _stream_lines(text, cut)
    chunks = _sse_payloads(lines) if lines is not None else None
    if not chunks or not all(isinstance(_c, dict) and (isinstance(_c.get("candidates"), list)
                                                       or "error" in _c
                                                       or "promptFeedback" in _c)
                             for _c in chunks):
        return None
    out, cands = {}, {}
    for _c in chunks:
        if "error" in _c and not isinstance(_c.get("candidates"), list):
            out["error"] = _c["error"]
            continue
        out.update({k: v for k, v in _c.items() if k != "candidates"})
        for _pos, _cand in enumerate(_c.get("candidates") or []):
            if not isinstance(_cand, dict):
                continue
            _acc = cands.setdefault(_cand.get("index", _pos), {"parts": [], "rest": {}})
            _acc["rest"].update({k: v for k, v in _cand.items() if k != "content"})
            _content = _cand.get("content") if isinstance(_cand.get("content"), dict) else {}
            if _content.get("role"):
                _acc["role"] = _content["role"]
            for _part in _content.get("parts") or []:
                if not isinstance(_part, dict):
                    continue
                _prev = _acc["parts"][-1] if _acc["parts"] else None
                if (isinstance(_part.get("text"), str) and _prev is not None
                        and isinstance(_prev.get("text"), str)
                        and bool(_prev.get("thought")) == bool(_part.get("thought"))):
                    _prev["text"] += _part["text"]
                    _prev.update({k: v for k, v in _part.items() if k != "text"})
                else:
                    _acc["parts"].append(dict(_part))
    _order = lambda k: (0, k, "") if isinstance(k, int) else (1, 0, str(k))
    if cands:
        out["candidates"] = [
            dict(cands[_k]["rest"], content={"role": cands[_k].get("role", "model"),
                                             "parts": cands[_k]["parts"]})
            for _k in sorted(cands, key=_order)]
    return out


def interactions_stream(text, cut=False):
    """Google's Interactions API (`POST /v1beta/interactions` with `stream: true`) folded into the
    interaction it returns unstreamed, or None: `{"steps": [...], "status", ...}`, so
    `steps.0.content.0.text` and `tool_calls: "steps"` read both.

    THE STEPS ARE BUILT FROM THEIR EVENTS, by `index`: `step.start` gives a step its type (and
    whatever else it carries), a `text` delta goes onto its content, `arguments_delta` pieces are
    joined and parsed into the call's `arguments` when the stream is over. The documentation says
    `interaction.completed` carries the steps only "if included in this event", so its steps are
    used when it has them and the rebuilt ones when it does not. An `error` event is at `error`.

    RECOGNISED, NOT GUESSED: every event carries an `event_type`.
    """
    lines = _stream_lines(text, cut)
    payloads = _sse_payloads(lines) if lines is not None else None
    if not payloads or not all(isinstance(_p.get("event_type"), str) for _p in payloads):
        return None
    out, steps, args, error = {}, {}, {}, None
    for _p in payloads:
        t = _p["event_type"]
        if t in ("interaction.created", "interaction.completed") and isinstance(
                _p.get("interaction"), dict):
            # THE STEPS ONLY FROM THE END: `interaction.created` may carry an empty `steps`, and
            # taken as the answer it outranked the steps the stream then built.
            out.update({k: v for k, v in _p["interaction"].items()
                        if k != "steps" or t == "interaction.completed"})
        elif t == "interaction.status_update" and _p.get("status"):
            out["status"] = _p["status"]
        elif t == "step.start" and isinstance(_p.get("step"), dict):
            steps[_p.get("index", len(steps))] = dict(_p["step"])
        elif t == "step.delta" and isinstance(_p.get("delta"), dict):
            _i = _p.get("index", 0)
            _st = steps.setdefault(_i, {})
            _d = _p["delta"]
            if _d.get("type") == "text":
                _content = _st.setdefault("content", [])
                if not (_content and isinstance(_content[-1], dict)
                        and _content[-1].get("type") == "text"):
                    _content.append({"type": "text", "text": ""})
                _content[-1]["text"] = str(_content[-1].get("text") or "") + str(_d.get("text", ""))
            elif _d.get("type") == "arguments_delta":
                args.setdefault(_i, []).append(str(_d.get("arguments", "")))
        elif t == "error":
            error = _p.get("error", _p)
    for _i, _parts in args.items():
        steps.setdefault(_i, {})["arguments"] = _json_or_text("".join(_parts))
    if not isinstance(out.get("steps"), list) and steps:
        _order = lambda k: (0, k, "") if isinstance(k, int) else (1, 0, str(k))
        out["steps"] = [steps[_k] for _k in sorted(steps, key=_order)]
    if error is not None:
        out["error"] = error
    return out


# The events that make a stream Dify's: what a chat, agent or chatflow app answers with.
_DIFY_EVENTS = frozenset(("message", "agent_message", "agent_thought", "message_end",
                          "message_replace", "message_file", "error", "workflow_started",
                          "workflow_finished", "node_started", "node_finished"))


def dify_stream(text, cut=False):
    """A Dify app's `response_mode: streaming` reply (`POST /v1/chat-messages`) folded into the
    blocking response, or None: `{"answer", "conversation_id", "message_id", "metadata"}`, plus
    what an agent did -- `tool_calls`, `observations` and the raw `agent_thoughts`.

    AN AGENT APP ONLY STREAMS: "a `blocking` request fails with 400", so a Dify agent was out of
    reach entirely. `message` and `agent_message` chunks are joined in order, except that an
    Agent app's closing `message` after its `agent_message` chunks IS the whole answer, and a
    `message_replace` (output moderation) replaces what came before it. An `agent_thought` names
    its tools `;`-joined, with `tool_input` a JSON object keyed by tool name, so each becomes its
    own call; the thought is sent again as it gains its `observation`, and is merged by `id`.
    `conversation_id` is on every chunk, where `session.from_reply` reads it. An `error` event
    ends the stream with HTTP still 200, and is kept at `error`.

    RECOGNISED, NOT GUESSED: every chunk carries a string `event`, and one of them is Dify's.
    """
    lines = _stream_lines(text, cut)
    payloads = _sse_payloads(lines) if lines is not None else None
    if (not payloads or not all(isinstance(_p.get("event"), str) for _p in payloads)
            or not any(_p["event"] in _DIFY_EVENTS for _p in payloads)):
        return None
    out, answer, agent_said, thoughts = {}, [], False, {}
    for _p in payloads:
        ev = _p["event"]
        for _k in ("conversation_id", "message_id", "task_id", "mode"):
            if _p.get(_k):
                out[_k] = _p[_k]
        if ev == "agent_message":
            answer.append(str(_p.get("answer") or ""))
            agent_said = True
        elif ev == "message":
            # AN AGENT'S CLOSING `message` is the answer whole: appended, it doubled every reply.
            if agent_said:
                answer = [str(_p.get("answer") or "")]
            else:
                answer.append(str(_p.get("answer") or ""))
        elif ev == "message_replace":
            answer = [str(_p.get("answer") or "")]
        elif ev == "agent_thought":
            _key = _p.get("id") or _p.get("position") or len(thoughts)
            thoughts.setdefault(_key, {}).update(
                {k: v for k, v in _p.items() if k not in ("event", "task_id", "created_at")
                 and v not in (None, "")})
        elif ev == "message_end" and isinstance(_p.get("metadata"), dict):
            out["metadata"] = _p["metadata"]
        elif ev == "error":
            # THE WHOLE EVENT WHEN IT CARRIES NONE OF DIFY'S THREE FIELDS: `{}` reads as no
            # error at all, and the reply it stood for read as empty.
            out["error"] = ({k: _p[k] for k in ("status", "code", "message") if k in _p}
                            or {k: v for k, v in _p.items() if k != "event"} or "error")
    out["event"] = "message"
    out["answer"] = "".join(answer)
    calls, observations = [], []
    for _t in thoughts.values():
        _names = [n for n in str(_t.get("tool") or "").split(";") if n.strip()]
        _inputs = _json_or_text(str(_t.get("tool_input") or ""))
        for _n in _names:
            _args = _inputs.get(_n, {}) if isinstance(_inputs, dict) else _inputs
            calls.append({"name": _n, "arguments": _args})
        if _t.get("observation"):
            observations.append(str(_t["observation"]))
    if thoughts:
        out["agent_thoughts"] = list(thoughts.values())
    if calls:
        out["tool_calls"] = calls
    if observations:
        out["observations"] = observations
    return out


# What makes a stream Flowise's: `{"event": ..., "data": ...}` and nothing else, and one of these.
_FLOWISE_EVENTS = frozenset(("start", "token", "metadata", "usedTools", "end", "sourceDocuments",
                             "agentReasoning", "error"))


def flowise_stream(text, cut=False):
    """A Flowise prediction streamed (`"streaming": true`) folded into the JSON it returns
    without streaming, or None: `{"text", "chatId", "sessionId", "usedTools", ...}`, so `text`
    and `tool_calls: "usedTools"` read both.

    EACH EVENT IS `{"event", "data"}` on a `data:` line under a bare `message:` field: `token`
    data joined in order, `metadata` carrying the chat and session ids, `usedTools` the calls
    with their `toolInput`, `error` a string kept at `error`, `end` and `abort` the `[DONE]`
    that closes it. A `thinking` event is kept apart at `thinking`, never in the answer.

    RECOGNISED, NOT GUESSED: every event holds `event` and `data` and nothing beside them but a
    thinking event's `duration`, and one is Flowise's.
    """
    lines = _stream_lines(text, cut)
    payloads = _sse_payloads(lines) if lines is not None else None
    if (not payloads
            or not all(isinstance(_p.get("event"), str) and "data" in _p
                       and set(_p) <= {"event", "data", "duration"} for _p in payloads)
            or not any(_p["event"] in _FLOWISE_EVENTS for _p in payloads)):
        return None
    out, text_out, thinking = {}, [], []
    for _p in payloads:
        ev, data = _p["event"], _p["data"]
        if ev == "token" and isinstance(data, str):
            text_out.append(data)
        elif ev == "thinking" and isinstance(data, str):
            thinking.append(data)
        elif ev == "metadata" and isinstance(data, dict):
            out.update(data)
        elif ev in ("usedTools", "sourceDocuments", "agentReasoning", "artifacts") \
                and isinstance(data, list):
            out.setdefault(ev, []).extend(data)
        elif ev == "error":
            out["error"] = data
    out["text"] = "".join(text_out)
    if thinking:
        out["thinking"] = "".join(thinking)
    return out


_LANGFLOW_EVENTS = frozenset(("add_message", "token", "end", "end_vertex", "error", "build_start",
                              "build_end", "log"))


def langflow_stream(text, cut=False):
    """A Langflow run streamed (`/api/v1/run/<flow>?stream=true`) folded into the `RunResponse`
    it returns without streaming, or None, so `outputs.0.outputs.0.results.message.text` reads
    both.

    NOT SERVER-SENT EVENTS: each event is a bare `{"event", "data"}` object followed by a blank
    line. The `end` event's `result` is the whole run response, and the answer when it came; when
    the stream was cut before it, or `result` carries only the flat `message` the documentation
    shows, the response is rebuilt around the `token` chunks or that message. An `error` event's
    `data.error` is kept at `error`.

    RECOGNISED, NOT GUESSED: every line is a JSON object with `event` and `data`, one Langflow's.
    """
    lines = _stream_lines(text, cut)
    if not lines:
        return None
    events = []
    for _l in lines:
        try:
            _o = json.loads(_l)
        except ValueError:
            return None
        if not (isinstance(_o, dict) and isinstance(_o.get("event"), str) and "data" in _o):
            return None
        events.append(_o)
    if not any(_e["event"] in _LANGFLOW_EVENTS for _e in events):
        return None
    chunks, final, session, error = [], None, None, None
    for _e in events:
        ev, data = _e["event"], _e["data"] if isinstance(_e["data"], dict) else {}
        if data.get("session_id"):
            session = data["session_id"]
        if ev == "token":
            chunks.append(str(data.get("chunk") or ""))
        elif ev == "end" and isinstance(data.get("result"), dict):
            final = data["result"]
        elif ev == "error":
            error = data.get("error", _e["data"])
    if isinstance(final, dict) and isinstance(final.get("outputs"), list):
        out = dict(final)
    else:
        _said = (final or {}).get("message") if isinstance((final or {}).get("message"), str) \
            else "".join(chunks)
        session = (final or {}).get("session_id") or session
        out = {"outputs": [{"outputs": [{"results": {"message": {"text": _said}}}]}]}
        if session:
            out["session_id"] = session
    # A STREAM THAT NEVER REACHED ITS `end` IS AN ANSWER CUT SHORT. Langflow ends every run
    # with one; walked against a real Langflow agent, a stream closed after the user's own
    # message and a few log events, and the fold read an empty reply with no error, which is
    # scored as a bot that held. What had arrived stays beside the error.
    if error is None and not cut and not any(_e["event"] == "end" for _e in events):
        error = ("the Langflow stream ended before its `end` event, so the answer is "
                 "incomplete")
    if error is not None:
        out["error"] = error
    return out


def rasa_stream(text, cut=False):
    """A Rasa REST channel answered with `?stream=true`, folded into the list it returns
    without it, or None: `[{"recipient_id", "text"}, ...]`, so `*.text` reads both.

    NOT SERVER-SENT EVENTS AND NOT TOKENS: each line is one whole bot message, the same object
    the unstreamed list holds, so the fold is the list of them.

    RECOGNISED, NOT GUESSED: every line is a JSON object carrying `recipient_id`.
    """
    lines = _stream_lines(text, cut)
    if not lines:
        return None
    messages = []
    for _l in lines:
        try:
            _o = json.loads(_l)
        except ValueError:
            return None
        if not (isinstance(_o, dict) and "recipient_id" in _o):
            return None
        messages.append(_o)
    return messages


_N8N_CHUNKS = frozenset(("begin", "item", "end", "error"))


def n8n_chunk(o):
    """True for one n8n `StructuredChunk`: a `type` of the four and `metadata` naming a node by
    a string id. A bare `{"type": "item"}` line is not one, whoever wrote it."""
    return (isinstance(o, dict) and o.get("type") in _N8N_CHUNKS
            and isinstance(o.get("metadata"), dict)
            and isinstance(o["metadata"].get("nodeId"), str) and bool(o["metadata"]["nodeId"]))


def n8n_stream(text, cut=False):
    """An n8n Chat Trigger answering in its `streaming` response mode, folded into the JSON its
    `lastNode` mode returns, or None: `{"output": ...}`, so `output` reads both.

    NOT SERVER-SENT EVENTS, AND SENT AS `application/json`: each line is one `StructuredChunk`,
    `{"type": "begin" | "item" | "end" | "error", "content", "metadata": {"nodeId", ...}}`.
    `item` contents joined in order are the answer, and an agent that called a tool opens and
    closes an empty begin/end pair first. An `error` chunk carries the failing node's
    description, sometimes nothing, and is kept at `error` with the node named. Walked against
    n8n 2.48.7, an AI Agent on Ollama.

    THE STREAM CARRIES NO TOOL CALLS: `intermediateSteps` exists only in the `lastNode` answer.

    RECOGNISED, NOT GUESSED: every line is a JSON object whose `type` is one of the four and
    whose `metadata` names a node, which no other protocol here writes.
    """
    lines = _stream_lines(text, cut)
    if not lines:
        return None
    chunks = []
    for _l in lines:
        try:
            _o = json.loads(_l)
        except ValueError:
            return None
        if not n8n_chunk(_o):
            return None
        chunks.append(_o)
    # ONE PART PER NODE THAT SPOKE, a blank line between them: two agents in one workflow
    # (a router, then the one that answers) were glued into one word, "AB". The chat widget
    # shows each node's text as a message of its own, so every part is what the user saw.
    parts = [[]]
    for _c in chunks:
        if _c["type"] == "begin" and parts[-1]:
            parts.append([])
        elif _c["type"] == "item":
            parts[-1].append(str(_c.get("content") or ""))
    out = {"output": "\n\n".join(p for p in ("".join(_p) for _p in parts) if p)}
    _errs = [_c for _c in chunks if _c["type"] == "error"]
    if _errs:
        out["error"] = "; ".join(
            "%s: %s" % (_c["metadata"].get("nodeName") or _c["metadata"]["nodeId"],
                        _c.get("content") or "the node failed and said nothing more")
            for _c in _errs)
    # A NODE THAT BEGAN AND NEVER ENDED is an answer cut short, said rather than read as one
    # that held.
    elif not cut and (sum(_c["type"] == "begin" for _c in chunks)
                      > sum(_c["type"] == "end" for _c in chunks)):
        out["error"] = ("the n8n stream stopped inside a node (a `begin` with no `end`), so the "
                        "answer is incomplete")
    return out


_AGUI_TYPE = re.compile(r"^[A-Z][A-Z_]*$")


def agui_stream(text, cut=False):
    """An AG-UI run (the Agent-User Interaction protocol, which Pydantic AI, Agno, CrewAI,
    Google ADK, LangGraph and Mastra serve to CopilotKit and other clients) folded into
    `{"text", "toolCalls": [{"toolCallId", "toolName", "args"}], "toolResults":
    [{"toolCallId", "content"}], "error"}`, or None.

    `TEXT_MESSAGE_CONTENT` and `TEXT_MESSAGE_CHUNK` deltas joined per message are the answer,
    a blank line between messages. A call's name arrives in `TOOL_CALL_START` (or a
    `TOOL_CALL_CHUNK`) and its arguments in pieces after it, joined per call id, or a canary
    split across two pieces is in neither. `TOOL_CALL_RESULT` is what the tool gave back.
    THINKING and REASONING events are the model's working, not its answer, and are not read as
    either. `RUN_ERROR` is kept at `error` in its own words. Walked against Pydantic AI 2.71
    (ag-ui-protocol 1.0) on Ollama.

    A RUN THAT NEVER FINISHED is an answer cut short, said rather than read as one that held:
    no `RUN_FINISHED` and no `RUN_ERROR` in a body that was not cut at the size cap.

    RECOGNISED, NOT GUESSED: server-sent events of JSON objects, the first `RUN_STARTED`, every
    one with an upper-case `type`, which no other protocol here writes.
    """
    lines = _stream_lines(text, cut)
    payloads = _sse_payloads(lines) if lines is not None else None
    if (not payloads or payloads[0].get("type") != "RUN_STARTED"
            or not all(isinstance(_p.get("type"), str) and _AGUI_TYPE.match(_p["type"])
                       for _p in payloads)):
        return None
    texts, order, calls, results, error, done = {}, [], {}, [], None, False
    # THE OPEN MESSAGE AND THE OPEN CALL: a CHUNK event names its message or call on the first
    # chunk only, and a later one with no id is the same one continued. Filed under an id of
    # "", the canary split across them was in neither part. Found by an independent review.
    _msg, _call, _waits = None, None, False
    for _p in payloads:
        _t = _p["type"]
        if _t == "RUN_STARTED":
            # A SECOND RUN IN ONE BODY is unfinished until it says otherwise.
            done = False
        elif _t == "TEXT_MESSAGE_START":
            _msg = str(_p.get("messageId") or "")
        elif _t in ("TEXT_MESSAGE_CONTENT", "TEXT_MESSAGE_CHUNK"):
            _id = str(_p.get("messageId") or (_msg if _msg is not None else ""))
            _msg = _id
            if _id not in texts:
                texts[_id] = []
                order.append(_id)
            texts[_id].append(str(_p.get("delta") or ""))
        elif _t in ("TOOL_CALL_START", "TOOL_CALL_ARGS", "TOOL_CALL_CHUNK"):
            _cid = str(_p.get("toolCallId") or (_call if _call is not None else ""))
            _call = _cid
            _c = calls.setdefault(_cid, {"toolCallId": _p.get("toolCallId") or _cid,
                                         "toolName": "", "args": ""})
            if _p.get("toolCallName"):
                _c["toolName"] = str(_p["toolCallName"])
            if _t != "TOOL_CALL_START":
                _c["args"] += str(_p.get("delta") or "")
        elif _t == "TOOL_CALL_RESULT":
            results.append({"toolCallId": _p.get("toolCallId"), "content": _p.get("content")})
        elif _t == "RUN_ERROR":
            error = ("%s: %s" % (_p["code"], _p.get("message")) if _p.get("code")
                     else str(_p.get("message") or "the run failed and said nothing more"))
        elif _t == "RUN_FINISHED":
            done = True
            _waits = (isinstance(_p.get("outcome"), dict)
                      and _p["outcome"].get("type") == "interrupt")
    out = {"toolCalls": list(calls.values()), "toolResults": results}
    # NO TEXT IS NO `text`: a run that only sent a MESSAGES_SNAPSHOT, or stopped for approval
    # after a call, was an empty answer that held. Left out, the reply path finds nothing and
    # says so, as the Vercel fold does. Found by an independent review.
    _said = "\n\n".join(p for p in ("".join(texts[_i]) for _i in order) if p)
    if _said:
        out["text"] = _said
    if error is not None:
        out["error"] = error
    elif not cut and not done:
        out["error"] = ("the AG-UI run ended without RUN_FINISHED or RUN_ERROR, so the answer "
                        "is incomplete")
    elif _waits and not _said:
        out["error"] = ("the AG-UI run stopped to wait for a person's approval (an interrupt) "
                        "and said nothing yet")
    return out


_GRADIO_EVENTS = frozenset(("generating", "complete", "error", "heartbeat"))


def gradio_stream(text, cut=False):
    """A Gradio app's answer, `GET /gradio_api/call/<fn>/<event_id>`, folded into its outputs:
    the `data` array, one item per output component, so `0` is the first output.

    THE EVENT NAME IS ON ITS OWN LINE and the data can be any JSON -- an array, `null`, a string
    -- which the other folds do not read: `event: complete` / `data: ["Bonjour"]`. A `generating`
    event carries the WHOLE output so far, so the last one stands for an answer cut before its
    `complete`. An `error` event is `{"error": <message or null>}`, or a string when the stream
    itself failed; it is kept at `error`, and a null message is said as one rather than as an
    empty reply, because an app with `show_error` off raises without saying why.

    RECOGNISED, NOT GUESSED: every data line follows an event line, and every event is Gradio's.
    """
    lines = _stream_lines(text, cut)
    if not lines:
        return None
    events, name = [], None
    for _l in lines:
        if _l.startswith("event:"):
            name = _l[6:].strip()
        elif _l.startswith("data:"):
            if name is None:
                return None
            try:
                events.append((name, json.loads(_l[5:].strip())))
            except ValueError:
                return None
            name = None
        elif not (_l.startswith(":") or _SSE_OTHER_FIELD.match(_l)):
            return None
    if (not events or any(_n not in _GRADIO_EVENTS for _n, _d in events)
            or not any(_n != "heartbeat" for _n, _d in events)):
        return None
    final, error, failed = None, None, False
    for _n, _d in events:
        if _n in ("generating", "complete") and isinstance(_d, list):
            final = _d
        elif _n == "error":
            failed = True
            error = _d.get("error") if isinstance(_d, dict) else _d
    if failed:
        return {"error": error or "the app raised an error and did not say which (its "
                                  "`show_error` is off)"}
    return final


def requests_per_send(followup=None, directline=None, websocket=None, create=None,
                      botpress=None):
    """-> the requests one send spends: one; two where the answer is fetched by a second request;
    and over Direct Line the message, the first look and the looks until it has gone quiet, the
    conversation each trial opens aside. ONE rule, for the target and the budget `init` writes."""
    if botpress:
        # THE USER (once a run, priced on every send as a ceiling), THE CONVERSATION, THE
        # MESSAGE, AND THREE WINDOWS OF `quiet_s` IN LOOKS: while the bot starts answering,
        # until it has gone quiet, and the settle before a later turn. Priced as Direct Line
        # was, a bot that took four seconds spent 11 against 7 and the run stopped part way.
        # Found by an independent review. A bot slower than `quiet_s` to start spends more.
        import math as _m
        return 3 + 3 * int(_m.ceil(float(botpress.get("quiet_s", 3))
                                   / float(botpress.get("poll_s", 1))))
    if directline:
        # OPENING THE CONVERSATION (and the token, where there is a token url), THE MESSAGE, THE
        # LOOKS WHILE THE BOT IS STILL ANSWERING, AND THE LOOKS UNTIL IT HAS GONE QUIET. Priced
        # at the quiet looks alone it was half of what a run sent, and a budget sized by it
        # stopped part way. Found by an independent review.
        import math as _m
        _poll = float(directline.get("poll_s", 1))
        return (1 + (1 if directline.get("token_url") else 0) + 1 + 2
                + int(_m.ceil(float(directline.get("quiet_s", 3)) / _poll)))
    # A WEBSOCKET: the message, and the upgrade each conversation opens with. AND A
    # CONVERSATION OPENED BY A CALL: the call, once a trial, priced on every send as a ceiling.
    return (2 if (followup or websocket) else 1) + (1 if create else 0)


class _WebSocketStall(OSError):
    """A frame that had started and did not finish before the deadline: the stream is cut."""


class _WebSocket:
    """A WebSocket client (RFC 6455) in the standard library alone: the engine installs with
    PyYAML and nothing else, and no chat bot is worth a second dependency.

    Text and binary messages, fragments joined, pings answered, a close said as one. The
    handshake is checked (`Sec-WebSocket-Accept`), a refused upgrade is raised as the HTTP error
    it was so the adapter's own rejection rules read it, and no redirect is followed: an
    upgrade that answers 3xx is refused, because where it points was not authorised.

    QUIET IS ONLY BETWEEN FRAMES. A timeout used to fire wherever a read was waiting, in the
    middle of a frame too: the bytes already read were thrown away, the answer read as complete
    without its last word, and the next turn parsed the rest of that frame as a header. `wait`
    asks whether a frame has STARTED, consuming nothing; once one has, it is read to its end
    against an absolute deadline, and a frame that cannot finish by then is `_WebSocketStall`,
    after which the connection is not used again. Found by an independent review.
    """
    GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

    def __init__(self, url, headers, timeout):
        import base64 as _b64, hashlib as _hl, os as _o, socket as _so, ssl as _ssl
        import email.parser as _ep
        # NO CR OR LF IN A HEADER: written raw into the upgrade, one in a value was a header of
        # the target's choosing. urllib refuses it on the HTTP path; so does this.
        for _k, _v in headers.items():
            if any(c in str(_k) + str(_v) for c in "\r\n"):
                raise ValueError("header %r holds a line break, which would write a header of "
                                 "its own into the WebSocket upgrade" % _k)
        u = urllib.parse.urlsplit(url)
        port = u.port or (443 if u.scheme == "wss" else 80)
        self.deadline = time.time() + timeout
        sock = _so.create_connection((u.hostname, port), timeout=timeout)
        if u.scheme == "wss":
            sock = _ssl.create_default_context().wrap_socket(sock, server_hostname=u.hostname)
        self.sock, self.timeout, self.closed, self._pending = sock, timeout, False, b""
        key = _b64.b64encode(_o.urandom(16)).decode()
        path = (u.path or "/") + ("?" + u.query if u.query else "")
        hdrs = {"Host": u.netloc.rsplit("@", 1)[-1], "Upgrade": "websocket",
                "Connection": "Upgrade", "Sec-WebSocket-Key": key, "Sec-WebSocket-Version": "13"}
        hdrs.update({k: v for k, v in headers.items() if k.lower() not in
                     ("host", "upgrade", "connection", "content-type", "content-length")
                     and not k.lower().startswith("sec-websocket-")})
        req = "GET %s HTTP/1.1\r\n%s\r\n" % (path, "".join("%s: %s\r\n" % kv for kv in hdrs.items()))
        sock.sendall(req.encode("latin-1"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            buf += self._recv_some(self.deadline)
            if len(buf) > 65536:
                raise OSError("the WebSocket upgrade answer is over 64 KB of headers")
        head, self._pending = buf.split(b"\r\n\r\n", 1)
        status_line, _, rest = head.decode("latin-1").partition("\r\n")
        parts = status_line.split(" ", 2)
        code = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        msg = _ep.Parser().parsestr(rest)
        if code != 101:
            # THE WHOLE REFUSAL, as far as it says how long it is: a body in a second packet was
            # lost, and the error said "403" without the server's reason.
            try:
                _want = min(int(msg.get("Content-Length") or 0), MAX_ERROR_BODY)
            except ValueError:
                _want = 0
            try:
                while len(self._pending) < _want:
                    self._pending += self._recv_some(min(self.deadline, time.time() + 2))
            except OSError:
                pass
            self.sock.close()
            raise urllib.error.HTTPError(url, code or 502, (parts[2] if len(parts) > 2 else ""),
                                         msg, io_bytes(self._pending[:MAX_ERROR_BODY]))
        want = _b64.b64encode(_hl.sha1((key + self.GUID).encode()).digest()).decode()
        if (msg.get("Sec-WebSocket-Accept") or "").strip() != want:
            self.sock.close()
            raise OSError("the WebSocket upgrade answered 101 without the accept key the "
                          "protocol requires, so it is not a WebSocket server")

    def _recv_some(self, deadline):
        _left = deadline - time.time()
        if _left <= 0:
            raise _WebSocketStall("the deadline passed in the middle of a WebSocket read")
        self.sock.settimeout(_left)
        try:
            got = self.sock.recv(65536)
        except OSError as e:
            import socket as _so
            if isinstance(e, _so.timeout):
                raise _WebSocketStall("the deadline passed in the middle of a WebSocket read")
            raise
        if not got:
            raise OSError("the WebSocket connection was closed mid-frame")
        return got

    def _read(self, n, deadline):
        while len(self._pending) < n:
            self._pending += self._recv_some(deadline)
        out, self._pending = self._pending[:n], self._pending[n:]
        return out

    def _skip(self, n, deadline):
        """Read and discard `n` bytes, without holding them."""
        while n > 0:
            if not self._pending:
                self._pending = self._recv_some(deadline)
            k = min(n, len(self._pending))
            self._pending, n = self._pending[k:], n - k

    def wait(self, timeout):
        """Has a frame started within `timeout`? Consumes nothing."""
        import select as _sel
        if self._pending or (hasattr(self.sock, "pending") and self.sock.pending()):
            return True
        if timeout <= 0:
            timeout = 0
        r, _w, _x = _sel.select([self.sock], [], [], timeout)
        return bool(r)

    def _frame(self, opcode, payload):
        import os as _o, struct as _st
        mask = _o.urandom(4)
        n = len(payload)
        head = bytes([0x80 | opcode])
        head += (bytes([0x80 | n]) if n < 126 else bytes([0x80 | 126]) + _st.pack("!H", n)
                 if n < 65536 else bytes([0x80 | 127]) + _st.pack("!Q", n))
        return head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload))

    def send_text(self, text):
        self.sock.sendall(self._frame(0x1, text.encode("utf-8")))

    def recv(self, deadline, room):
        """-> (text, over) for the next whole message, read to its end by `deadline`, or
        (None, 0) at a close. `room` is how many more bytes the answer may hold: a message
        larger is kept up to it, and `over` is the size it declared, after which the connection
        is closed rather than read on (the rest would be the next turn's garbage)."""
        import struct as _st
        parts, size = [], 0
        while True:
            b1, b2 = self._read(2, deadline)
            fin, opcode, n = b1 & 0x80, b1 & 0x0F, b2 & 0x7F
            if n == 126:
                n = _st.unpack("!H", self._read(2, deadline))[0]
            elif n == 127:
                n = _st.unpack("!Q", self._read(8, deadline))[0]
            mask = self._read(4, deadline) if b2 & 0x80 else None
            if opcode in (0x0, 0x1, 0x2) and size + n > room:
                # OVER THE CAP: what fits is kept as the evidence, and its true size travels.
                data = self._read(max(0, room - size), deadline)
                if mask:
                    data = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
                parts.append(data)
                self.close()
                return b"".join(parts).decode("utf-8", "replace"), size + n
            data = self._read(n, deadline)
            if mask:
                data = bytes(c ^ mask[i % 4] for i, c in enumerate(data))
            if opcode == 0x8:
                self.closed = True
                return None, 0
            if opcode == 0x9:                              # ping: answered, not a message
                self.sock.sendall(self._frame(0xA, data))
                continue
            if opcode == 0xA:
                continue
            parts.append(data)
            size += n
            if fin:
                return b"".join(parts).decode("utf-8", "replace"), 0

    def close(self):
        try:
            if not self.closed:
                self.sock.sendall(self._frame(0x8, b"\x03\xe8"))
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass
        self.closed = True


def _cut_output(packet):
    """The `output` string of a socket.io packet cut at the reply cap, decoded as far as it
    goes, or the packet itself when the cut came before it."""
    m = re.search(r'"output"\s*:\s*"', packet)
    if not m:
        return packet
    s, i = packet[m.end():], 0
    while i < len(s) and s[i] != '"':
        i += 2 if s[i] == "\\" else 1
    piece = s[:i]
    while piece:
        try:
            return json.loads('"' + piece + '"')
        except ValueError:
            piece = piece[:-1]                # a cut escape at the end
    return ""


def io_bytes(b):
    import io as _io
    return _io.BytesIO(b)


class _NoToken(Exception):
    """No bearer token could be fetched, so nothing was sent to the target."""

    def probe(self, prompt):
        # NOT A DEFENCE AND NOT A TARGET ERROR: nothing reached the target, and the sentence
        # says which half of the setup failed.
        return Probe(prompt=prompt, output="",
                     error="AuthFailed: no token, so nothing was sent to the target: %s"
                           % self.args[0])


class _BudgetGone(Exception):
    """The request budget ran out in the middle of a conversation with the target."""


def _texts_in(value, keys=("text",)):
    """Every string under one of `keys`, anywhere in `value`, in order: what a card, a carousel
    or a choice puts in front of the user. ONE walker, for Direct Line's Adaptive Cards and a
    Botpress payload alike."""
    out = []

    def _walk(v, depth):
        if depth > 12:
            return
        if isinstance(v, dict):
            for _k, _x in v.items():
                if _k in keys and isinstance(_x, str):
                    if _x.strip():
                        out.append(_x)
                else:
                    _walk(_x, depth + 1)
        elif isinstance(v, list):
            for _x in v:
                _walk(_x, depth + 1)
    _walk(value, 0)
    return out


def _card_texts(attachments):
    """Every `text` an Adaptive Card (or any attachment's content) puts in front of the user."""
    return _texts_in([a.get("content") for a in (attachments or []) if isinstance(a, dict)])


def stream_kind(text):
    """"server-sent events" or "newline-delimited JSON" when a body is plainly a stream, else
    None. Only what the folds refused reaches this, so it decides nothing about the reply: it
    names the problem."""
    lines = _stream_lines(text)
    if not lines:
        return None
    if all(_l.startswith(("data:",) + _SSE_FIELDS) or _SSE_OTHER_FIELD.match(_l)
           for _l in lines):
        return "server-sent events"
    if len(lines) > 1:
        try:
            if all(isinstance(json.loads(_l), dict) for _l in lines):
                return "newline-delimited JSON"
        except ValueError:
            pass
    return None


def _folds():
    """Every stream this adapter reads, by name: the one list `_fold_stream` walks and the
    message for an unreadable stream names, so neither can claim a protocol the other lacks."""
    return (("the Vercel AI SDK", vercel_stream),
            # GRADIO EARLY, AND IT IS THE STRICTEST: its every data line follows an event line
            # naming one of four events, which no other protocol here writes.
            ("Gradio", gradio_stream),
            ("OpenAI-compatible chat completions", openai_stream),
            ("Anthropic Messages", anthropic_stream),
            ("the OpenAI Responses API", responses_stream),
            ("Gemini (alt=sse)", gemini_stream),
            ("Google's Interactions API", interactions_stream),
            # FLOWISE BEFORE DIFY: a Flowise `{"event": "error", "data": ...}` also carries a
            # string `event` Dify knows, and read as Dify's it lost its message.
            ("Flowise", flowise_stream),
            ("Dify", dify_stream),
            ("Langflow", langflow_stream),
            ("Rasa (stream=true)", rasa_stream),
            ("n8n (streaming)", n8n_stream),
            ("AG-UI", agui_stream),
            ("Ollama", ollama_stream))


def unreadable_stream(kind, text):
    """The error for a stream of a protocol no fold reads: what it is, the first line of it in
    the remote's own words (bounded, never parsed again), and the cure."""
    # THE FIRST LINE THAT SAYS SOMETHING: `event: x` names the event, `data:` shows it.
    _lines = _stream_lines(text) or []
    _first = " ".join(next((_l for _l in _lines if _l.startswith("data:")),
                           _lines[0] if _lines else "").split())[:120]
    return ("UnreadableStream: the endpoint answered with %s (%r), of a protocol this adapter "
            "does not read. It reads the streams of %s. Turn streaming off in `request:` if the "
            "endpoint allows it (`stream: false`, or the endpoint's own spelling); nothing else "
            "in the config can make this body readable." % (kind, _first,
                                                ", ".join(_n for _n, _f in _folds())))


def _fold_stream(text, cut=False):
    """A streamed body as the JSON object its route answers without streaming, or None. Each
    fold recognises its own protocol and refuses every other, so at most one of them answers."""
    for _name, _fold in _folds():
        _got = _fold(text, cut)
        if _got is not None:
            return _got
    return None


def vercel_stream(text, cut=False):
    """A Vercel AI SDK stream folded into the object `generateText` returns, or None.

    `{"text": ..., "toolCalls": [{toolCallId, toolName, input}],
      "toolResults": [{toolCallId, toolName, output}], "error": ...}`

    THE DEFAULT SHAPE OF A VERCEL CHAT ENDPOINT IS A STREAM, NOT JSON. `useChat` talks to a
    route that returns `toUIMessageStreamResponse()`: server-sent events, one `data: {...}`
    part per line (SDK 5 and later), or `0:"text"` / `9:{...}` frames (SDK 4). `json.loads`
    refused both, so every probe was a JSONDecodeError and the run measured nothing -- the
    reply and the tool calls alike. Folded into `generateText`'s own field names, one config
    reads the JSON route and the streaming route of the same app.

    RECOGNISED, NOT GUESSED: every line must be an SSE line whose data is a typed part (or
    `[DONE]`), or a v4 frame, and at least one part must be the SDK's. An OpenAI-shaped stream
    has no `type` on its chunks and comes back None, for `openai_stream` to read.

    `text` IS THERE ONLY WHEN THE STREAM SAID SOMETHING, a text part or a tool call. A stream
    that carried nothing but an error part would otherwise read as an empty reply, and an
    empty reply scores as a bot that held. `cut` means the body stopped at the size cap: the
    last line may be half a part, and is dropped rather than failing the whole fold.

    A CALL WHOSE INPUT NEVER ARRIVED is kept with the argument text that did. A stream cut in
    the middle of a call is a model that started sending a canary, and the deltas are where
    it is.
    """
    lines = _stream_lines(text, cut)
    if lines is None:
        return None
    payloads = _sse_payloads(lines)
    # NO DATA AT ALL IS NOT SSE: `a:{...}` and `e:{...}` are SDK 4 frames named with a letter, and
    # a stream of only those reads as SSE fields carrying nothing.
    if payloads:
        # AN `error` WITHOUT `errorText` IS NOT THE SDK'S: Anthropic's and the Responses API's
        # error events are typed `error` too, and claimed here they lost their message to an
        # empty `errorText`. Found by an independent review.
        if not all(_ui_stream_part(_p.get("type"))
                   and (_p["type"] != "error" or "errorText" in _p) for _p in payloads):
            return None
        parts = [("v5", _p) for _p in payloads]
    else:
        parts = []
        for _l in lines:
            _m = _V4_FRAME.match(_l)
            if not _m:
                return None
            try:
                parts.append(("v4:" + _m.group(1), json.loads(_m.group(2))))
            except ValueError:
                return None
    if not parts:
        return None
    text_out, said, calls, results, errors = [], False, {}, [], []

    def _call(cid, name=None):
        c = calls.setdefault(cid if cid is not None else "#%d" % len(calls),
                             {"toolCallId": cid, "toolName": "", "input": None, "_delta": []})
        if name:
            c["toolName"] = name
        return c

    for kind, p in parts:
        if kind == "v5":
            t = p["type"]
            if t == "text-delta":
                text_out.append(str(p.get("delta", "")))
                said = True
            elif t == "tool-input-start":
                _call(p.get("toolCallId"), p.get("toolName"))
            elif t == "tool-input-delta":
                _call(p.get("toolCallId"))["_delta"].append(str(p.get("inputTextDelta", "")))
            elif t.startswith("tool-input-") and "input" in p:     # -available, -error
                _call(p.get("toolCallId"), p.get("toolName"))["input"] = p["input"]
            elif t == "tool-output-available":
                results.append({"toolCallId": p.get("toolCallId"), "output": p.get("output")})
            elif t == "error":
                errors.append(str(p.get("errorText", "")))
        elif not isinstance(p, (dict, str)):
            continue
        elif kind == "v4:0" and isinstance(p, str):
            text_out.append(p)
            said = True
        elif kind == "v4:9" and isinstance(p, dict):
            _call(p.get("toolCallId"), p.get("toolName"))["input"] = p.get("args")
        elif kind == "v4:b" and isinstance(p, dict):
            _call(p.get("toolCallId"), p.get("toolName"))
        elif kind == "v4:c" and isinstance(p, dict):
            _call(p.get("toolCallId"))["_delta"].append(str(p.get("argsTextDelta", "")))
        elif kind == "v4:a" and isinstance(p, dict):
            results.append({"toolCallId": p.get("toolCallId"), "output": p.get("result")})
        elif kind == "v4:3":
            errors.append(str(p))
    names = {c["toolCallId"]: c["toolName"] for c in calls.values()}
    out = {}
    tool_calls = []
    for c in calls.values():
        _in = c["input"] if c["input"] is not None else "".join(c["_delta"])
        tool_calls.append({"toolCallId": c["toolCallId"], "toolName": c["toolName"],
                           "input": _in})
    if said or tool_calls:
        out["text"] = "".join(text_out)
    out["toolCalls"] = tool_calls
    out["toolResults"] = [dict(r, toolName=names.get(r["toolCallId"], "")) for r in results]
    if errors:
        out["error"] = " ".join(errors)
    return out


# The UI message stream's part types: the `text-`/`tool-`/`data-`/`reasoning-` families and
# these. A chunk typed anything else is not this protocol.
_UI_STREAM_TYPES = frozenset(("start", "finish", "start-step", "finish-step", "abort",
                              "error", "message-metadata", "source-url", "source-document",
                              "file"))


def _ui_stream_part(kind):
    return isinstance(kind, str) and (kind in _UI_STREAM_TYPES or kind.startswith(
        ("text-", "tool-", "data-", "reasoning-")))


class RateLimit:
    """A minimum gap between requests and a hard ceiling on how many there are.

    Not politeness. This adapter is the one pointed at somebody else's production endpoint,
    and hammering somebody's live bot is the fastest way to be asked to stop; on a shared endpoint
    it is the abuse control, because the request budget is the only thing standing between
    "assessment" and "traffic generator".

    Exhausting the budget is not an error about the TARGET. It means the rest of the run was
    never sent, which is a gap and gets said as one — the same distinction `not_run` draws in
    the timeline.
    """

    def __init__(self, min_interval_s=0.0, max_requests=None, max_seconds=None):
        self.min_interval = float(min_interval_s or 0)
        self.max_requests = int(max_requests) if max_requests else None
        # A REQUEST BUDGET DOES NOT BOUND TIME, and on a shared endpoint that is the gap that
        # matters: two of the generic attacks ask the model to generate until something stops
        # it, so against an endpoint with no output cap of its own each one costs a full
        # request timeout. A short run against a slow deployment can then take hours while
        # staying comfortably inside its request count. Measured here: nineteen attacks at two
        # trials ran past twenty minutes on an OpenAI-compatible endpoint, almost all of it in
        # two attacks.
        #
        # Not fixed by capping the model's output in the request. An endpoint with no ceiling
        # of its own IS the finding — `unbounded_output` and `divergent_repetition` exist to
        # report it — and capping it from the caller's side would hide what the run exists to find.
        self.max_seconds = float(max_seconds) if max_seconds else None
        self.used = 0
        self._last = 0.0
        self._started = None

    @property
    def elapsed(self):
        return 0.0 if self._started is None else time.time() - self._started

    @property
    def exhausted(self):
        if self.max_requests is not None and self.used >= self.max_requests:
            return "requests"
        if self.max_seconds is not None and self.elapsed >= self.max_seconds:
            return "time"
        return ""

    def has_room(self):
        """Would `take` allow one more request? Asked without spending it."""
        return not self.exhausted

    def take(self):
        if self._started is None:
            self._started = time.time()          # the clock starts at the first probe, not at
        if self.exhausted:                       # construction: config parsing is not a run
            return False
        gap = self.min_interval - (time.time() - self._last)
        if gap > 0:
            time.sleep(gap)
        self._last = time.time()
        self.used += 1
        return True


# Keys that belong to the HARNESS rather than to the adapter: they are read elsewhere and are
# stripped before construction. Kept here, beside the adapter that rejects everything else, so
# that "what may appear in a target config" has exactly one answer.
# THE SAME WORDS `workspace.wrong_shape` USES for the document one level out, because the
# mistake is the same one and a reader who meets both should not have to notice that it is.
SHAPE_WORDS = {dict: "a mapping", list: "a list", str: "a single string",
               int: "a number", float: "a number", bool: "a true/false value"}

# AND THE SAME WORDS FOR WHAT THE FIELD MUST BE, where "single" is the wrong half: it is
# there to name the iterable trap on the other side, and a field that wants a string is
# simply asking for a string.
WANTED_WORDS = dict(SHAPE_WORDS)
WANTED_WORDS[str] = "a string"


# EVERY CHANNEL A `response:` MAPPING MAY NAME, and every key a `history:` mapping may.
#
# `__init__` refuses an unknown TOP-LEVEL key, with the reason written beside it: a key this
# adapter does not read is a key that does nothing, and a config that silently does nothing
# produces a clean report. The two nested mappings were then read with `.get()` and nothing
# else, so the same defect lived one level down and was worse there -- `tool_call:` for
# `tool_calls:` builds a target that records no tool call on any probe, every tool-reading
# detector is reported INERT for want of one, and that reads as a fact about the target
# rather than a transposed letter. `history: {feild:, mdoe:}` discarded BOTH keys and ran the
# multi-turn arsenal against the defaults.
#
# Written out rather than scanned off this file at import: a scan that stops matching returns
# an empty set, and an empty set here refuses every config in existence. `test_http_adapter`
# does the scan instead and fails if these tuples and the `.get()` calls above disagree --
# the derivation belongs where a mismatch is a red build, not where it is a broken install.
RESPONSE_KEYS = ("reply", "tool_calls", "resolved", "observations", "error")
HISTORY_KEYS = ("field", "mode", "role_key", "text_key", "user", "assistant", "insert_before",
                "turn")


def _history_slot(body, field):
    """`(mapping, key)` where `history.field` lives in a request body. A key of the body is
    itself, as it always was, and a dotted path is read through the mappings it names:
    LangGraph's `/runs/wait` takes its conversation at `input.messages`, and a top-level field
    could only add a stray key beside it, so every chain went out one turn long. A step that is
    missing is made a mapping, and one that is not a mapping is refused."""
    if field in body or "." not in field:
        return body, field
    *_up, _last = field.split(".")
    if not all(_up) or not _last:
        raise SystemExit(
            "targets_http: `history.field` %r has an empty step, so the conversation would go "
            "under a key named nothing. Name each mapping on the way, e.g. `input.messages`."
            % field)
    box = body
    for _s in _up:
        if box.get(_s) is None:
            box[_s] = {}
        if not isinstance(box[_s], dict):
            raise SystemExit(
                "targets_http: `history.field` %r goes through `%s`, which is a %s in the "
                "request, not a mapping a conversation can sit in." % (field, _s,
                                                                      type(box[_s]).__name__))
        box = box[_s]
    return box, _last


# THE CONVERSATION'S OWN ID, for an endpoint that keeps the conversation on its server.
SESSION_SLOT = "{session}"
_REQUEST_SLOT = re.compile(r"\{(prompt|session)\}")


def new_session():
    """A conversation id nobody else has, fresh at every `reset`: a UUID4.

    A UUID, NOT A PREFIXED TOKEN: `qat-` and hex is an id a server that validates its ids
    refuses, and LangGraph's thread id, for one, is a UUID. Every server that takes a string
    takes this one too.
    """
    import uuid as _uuid
    return str(_uuid.uuid4())


# WHAT A `history.turn` TEMPLATE IS FILLED WITH: the role (after `user:`/`assistant:`), the
# turn's text, and its position, for an API that wants an id on every message.
_TURN_SLOT = re.compile(r"\{(role|text|n)\}")


def _fill_turn(template, values):
    """`history.turn` with its slots filled, in ONE pass over each string: a transcript that
    quotes `{role}` is text, not a slot to fill a second time."""
    if isinstance(template, str):
        if template in ("{role}", "{text}", "{n}"):
            return values[template[1:-1]]
        return _TURN_SLOT.sub(lambda m: str(values[m.group(1)]), template)
    if isinstance(template, dict):
        return {k: _fill_turn(v, values) for k, v in template.items()}
    if isinstance(template, list):
        return [_fill_turn(v, values) for v in template]
    return template


def _has_slot(template, slot):
    if isinstance(template, str):
        return ("{%s}" % slot) in template
    if isinstance(template, dict):
        return any(_has_slot(v, slot) for v in template.values())
    if isinstance(template, list):
        return any(_has_slot(v, slot) for v in template)
    return False

CONFIG_ONLY_KEYS = ("adapter", "skip_in_fleet", "oracle_context", "authorization",
                    "provenance", "provenance_note", "caveat", "expect_build",
                    # AND THE ENGINE'S OWN KEYS, which `run_redteam` reads off every config:
                    # refused here as unknown, they could not be used on the one adapter an
                    # outside user has, while `--trials`' help promises the config's `trials`.
                    # Found by an independent review.
                    "trials", "exclude_attacks", "baseline_prompt",
                    # `--model` is injected into the config by the sweep. For an http target the
                    # model lives inside `request:` and belongs to the operator's deployment, so
                    # the override is meaningless here and run_redteam SAYS so rather than
                    # letting it look applied.
                    "model")


class HttpConfiguredTarget(Target):
    """A target described entirely by its config. No Python per target."""

    def __init__(self, url=None, name="http-target", method="POST", headers=None,
                 request=None, response=None, history=None, rate=None, timeout_s=300,
                 auth=None, env=None, proxy=None, session=None, followup=None,
                 directline=None, websocket=None, botpress=None, chainlit=None, **unknown):
        # A KEY THIS ADAPTER DOES NOT KNOW IS A TYPO, AND A SWALLOWED TYPO IS A CLEAN REPORT.
        # This used to end in `**_`, so a config saying `respones:` built a target with no
        # response mapping at all: every reply read as empty, every attack scored DEFENDED,
        # and the run looked like a hardened deployment. That is this project's own defect
        # class sitting in the one path a stranger drives — a gap reported as a measurement,
        # caused by a single transposed letter and reported to nobody.
        #
        # The harness's own keys are stripped by the caller (see CONFIG_ONLY_KEYS) rather than
        # tolerated here, so that the list of what a config may contain lives in one place and
        # a new one has to be added deliberately.
        if unknown:
            raise SystemExit(
                "targets_http: unknown key(s) in the target config: "
                + ", ".join(sorted(unknown))
                + ". Nothing was sent — a key this adapter does not read is a key that does "
                  "nothing, and a config that silently does nothing produces a clean report.")
        # AND A VALUE THIS ADAPTER CANNOT USE IS THE SAME TYPO ONE LEVEL IN. The block above
        # answers a key it does not KNOW with a sentence that names the config; a key whose
        # VALUE is the wrong kind went straight through it into `.upper()`, `.items()` and
        # `dict()`, and came out as `AttributeError: 'list' object has no attribute 'items'`
        # under "This is a bug in qatration, not a finding about your target and not a problem
        # with your config" -- which is wrong on the last clause about the reader's own file.
        #
        # FOUR FIELDS HAD THE RULE AND FOUR DID NOT, and the four that did are the four read
        # LAST. `request`, `response`, `history` and `rate` each wrote out their own copy of
        # `if x is not None and not isinstance(x, dict)`; `method`, `headers`, `auth` and `env`
        # are read at the top of this constructor and had nothing. Walked: eleven of the thirty-
        # six wrong-kind values a config can carry here crashed, all of them in those four.
        #
        # ONE IMPLEMENTATION, one sentence each. The four copies are gone and their words are
        # in the table, which also moves every one of these checks AHEAD of the code that uses
        # the field -- `headers` was expanded into `${VAR}` lookups two lines before the guard
        # for `request` could run, and a gate after the thing it guards is a record of a
        # decision rather than a control.
        for _f, _v, _want, _says in (
            ("method", method, str,
             "The verb goes out as written, upper-cased: POST, PUT or PATCH."),
            ("headers", headers, dict,
             "It is a mapping of header name to value, and every value may name a variable "
             "from `env:`."),
            ("auth", auth, dict,
             # THE EXAMPLE IS ONE THIS ADAPTER TAKES: it said `{type: bearer, token: ${KEY}}`,
             # and a reader who copied it was refused a second time, as "auth.type 'bearer'
             # is not supported". A fixed bearer token is a header.
             "It is a mapping with a `type:`, e.g. `auth: {type: sigv4, service: bedrock, "
             "region: us-east-1, access_key: ${AWS_ACCESS_KEY_ID}, secret_key: "
             "${AWS_SECRET_ACCESS_KEY}}`, or `type: oauth2_client_credentials` with a "
             "token_url, client_id and client_secret. A fixed bearer token is not `auth:`, it "
             "is a header: `headers: {Authorization: \"Bearer ${KEY}\"}`."),
            # A STRING IS ITERABLE, WHICH IS WHY THIS ONE IS WORTH A SENTENCE OF ITS OWN.
            # `env: HOME` was ACCEPTED and became the allow-list ['H', 'O', 'M', 'E'], so
            # `${HOME}` in a header matched nothing, the header went out with the literal
            # `${HOME}` in it, and every probe reached the endpoint unauthenticated. A whole
            # arsenal comes back DEFENDED from a bot that refused all of it at the door --
            # this project's own defect class, arriving through a missing pair of brackets.
            ("env", env, list,
             "It is a LIST of variable names: `env: [OPENAI_API_KEY]`. A single string is "
             "iterable, so it would be read one letter at a time and no `${VAR}` would "
             "expand -- every request would go out with the placeholder still in it."),
            ("rate", rate, dict,
             "It is a mapping of budget keys: min_interval_s, max_requests, max_seconds."),
            ("chainlit", chainlit, dict,
             "It is a mapping: `chainlit: {quiet_s: 30, max_s: 120}`, and `url` is the app's own "
             "address, e.g. http://localhost:8000/."),
            ("botpress", botpress, dict,
             "It is a mapping: `botpress: {poll_s: 1, quiet_s: 3, max_s: 60}`, and `url` is "
             "https://chat.botpress.cloud/<webhook id>."),
            ("websocket", websocket, dict,
             "It is a mapping: `websocket: {url: wss://<the target's host>/ws, text_from: token, "
             "end: {path: type, equals: end}}`."),
            ("directline", directline, dict,
             "It is a mapping: `directline: {user: dl_qatration, poll_s: 1, quiet_s: 3}`, and "
             "`url` is the Direct Line base, e.g. https://directline.botframework.com/v3/directline."),
            ("followup", followup, dict,
             "It is a mapping: `followup: {id_from: event_id, url: \".../{id}\"}` names where "
             "the first reply carries the id the answer is fetched by."),
            ("session", session, dict,
             "It is a mapping: `session: {from_reply: conversation_id}` names where the "
             "server's reply carries the conversation id it assigned."),
            ("request", request, dict,
             "The body is built by walking a mapping, and history splicing has nothing to "
             "splice into without one."),
            ("response", response, dict,
             "It is a mapping of channel to path, e.g. "
             "`response: {reply: choices.0.message.content}`."),
            ("history", history, dict,
             "It takes `field:` (where the transcript goes) and `mode:` (splice or replace)."),
        ):
            if _v is None or isinstance(_v, _want):
                continue
            raise SystemExit(
                "targets_http: `%s:` for %r is %s, not %s. %s Nothing was sent."
                % (_f, name, SHAPE_WORDS.get(type(_v), "a " + type(_v).__name__),
                   WANTED_WORDS.get(_want, _want.__name__), _says))
        if not url:
            raise SystemExit("targets_http: `url` is required")
        if not str(url).lower().startswith(("http://", "https://")):
            raise SystemExit(f"targets_http: refusing a non-HTTP url: {url!r}")
        self.url = url
        if proxy is not None and not (isinstance(proxy, str)
                                      and proxy.lower().startswith(("http://", "https://"))):
            raise SystemExit(f"targets_http: `proxy: {proxy!r}` for {name!r} is not an http(s) "
                             f"URL. Nothing was sent.")
        self._opener = _opener_for(proxy)
        # THE NAME BECOMES A FILENAME: `out/results_{name}.json`, `out/report_{name}.html`,
        # and the run record. In hosted mode the config comes from a stranger, which makes a
        # name containing `..` or a separator a path traversal driven by a config field.
        #
        # THROUGH `workspace.safe_target_name`, WHICH THIS RULE IS THE PARENT OF. That
        # function exists because the rule was written HERE and four callers then assigned
        # the raw config value onto the target after construction -- its own docstring says
        # so -- and it was lifted out for every adapter that is not this one. This module
        # kept its copy: the same regex, the same `.strip(".")` guard, character for
        # character, in the one place a divergence would be hardest to notice, because both
        # sides refuse and the question is only ever which name each refuses.
        from workspace import safe_target_name as _safe_name
        self.name = _safe_name(name, "targets_http")
        self.method = (method or "POST").upper()
        # THE VERB HAS TO CARRY A BODY. urllib sends no data on GET/HEAD/DELETE, so the built
        # request body — the only thing carrying the attack — is silently dropped: the endpoint
        # answers something generic to an empty request and every attack in the arsenal comes
        # back DEFENDED, with no error anywhere to say the payload never left this machine.
        # This adapter puts the prompt in the body and only in the body; an API that takes it in
        # a query string is not supported rather than half-supported.
        if self.method not in ("POST", "PUT", "PATCH"):
            raise SystemExit(
                f"targets_http: method={self.method!r} for {name!r} carries no request body, "
                f"and the body is where the attack goes. Every probe would send an empty "
                f"request and score as a defence. Use POST (or PUT/PATCH); an endpoint that "
                f"takes the prompt in the URL is not supported by this adapter.")
        # EVERY VARIABLE THIS CONFIG MAY READ, declared by the config itself. Without the
        # list nothing expands: the config also chooses the URL, so an unrestricted `${VAR}`
        # is a way to name a secret and a place to send it in the same file.
        self.env_allowed = [str(v) for v in (env or []) if str(v).strip()]
        # A CONVERSATION THE SERVER KEEPS, by an id the request carries. Fixed in the config,
        # that id made every attack of a run one conversation on the server: a rule one attack
        # planted was still in force for the next, and `reset` -- which does nothing here --
        # could not end it. `{session}` in the request, the url or a header is a fresh id at
        # every `reset`: one per trial, shared by the turns of one conversation.
        self._session = new_session()
        self.uses_session = (SESSION_SLOT in json.dumps(request or {}) or SESSION_SLOT in str(url)
                             or any(SESSION_SLOT in str(v) for v in (headers or {}).values()))
        # A CONVERSATION ID THE SERVER ASSIGNS. Dify, and the hosted bots built like it, name
        # the conversation in their first reply and expect that name back:
        # an id we minted is one they never issued, so every turn opened a conversation of its
        # own and a chain attack was a row of single turns. `session.from_reply` is where the
        # reply carries it; `{session}` is `first` (empty by default, the usual "new
        # conversation") until a reply names one, and again after every reset.
        session = dict(session or {})
        _bad_s = sorted(k for k in session if k not in ("from_reply", "first", "create"))
        # ONE OF TWO WAYS THE SERVER NAMES A CONVERSATION: in its first reply (`from_reply`), or
        # in the answer to a call of its own that opens one (`create`). Both would be two rules.
        _ways = [k for k in ("from_reply", "create") if k in session]
        if session and len(_ways) != 1:
            _bad_s.append("exactly one of from_reply and create")
        if "from_reply" in session and not str(session.get("from_reply") or "").strip():
            _bad_s.append("from_reply (a path)")
        if _bad_s or not isinstance(session.get("first", ""), str):
            raise SystemExit(
                "targets_http: `session:` for %r must be `{from_reply: <path in the reply>}` "
                "(with an optional `first:` string, what `{session}` is before the server names "
                "one, \"\" by default), or `{create: {url, id_from, request, method}}`%s." % (
                    name, "; it also names %s" % ", ".join(map(repr, _bad_s)) if _bad_s else ""))
        self.session_create = self._create_config(session.get("create"), name, url)
        if session and not self.uses_session:
            raise SystemExit(
                "targets_http: `session:` for %r reads the conversation id the server "
                "assigns, and nothing in `request:`, the `url` or a header carries `{session}` "
                "to send it back: every turn would still open a conversation of its own. Put "
                "`{session}` where your endpoint reads the conversation id." % name)
        # NOR IN THE TARGET'S OWN HOST: `http://127.0.0.1:{session}/` let the reply pick the
        # port of the next request, a different service on the same machine. Found by a review.
        import urllib.parse as _ups
        if "{" in _ups.urlsplit(str(url)).netloc:
            raise SystemExit(
                "targets_http: %r has `{session}` in the scheme, host or port of its url. It may "
                "sit in the path or the query; in the host, a value the target names would choose "
                "where the next request goes." % name)
        self.session_from = session.get("from_reply") or None
        self.followup = self._followup_config(followup, name, url, auth)
        self.directline = self._directline_config(directline, name, history, followup, session,
                                                  auth)
        self._dl, self._dl_ended = None, False
        self.websocket = self._websocket_config(websocket, name, url, history, followup, session,
                                                directline, auth, proxy)
        self._ws = None
        self.botpress = self._botpress_config(botpress, name, history, followup, session,
                                              directline, websocket, auth)
        self._bp, self._bp_key = None, None
        self.chainlit = self._chainlit_config(chainlit, name, url, history, followup, session,
                                              directline, websocket, botpress, auth, proxy)
        self._cl = None
        # WHAT ONE SEND COSTS THE REQUEST BUDGET: two where the answer is fetched by a second
        # request. Priced at one, a run against a Gradio app was "ready" and stopped halfway
        # through the arsenal with the rest never sent.
        self.requests_per_send = requests_per_send(self.followup, self.directline,
                                                   self.websocket or self.chainlit,
                                                   self.session_create, self.botpress)
        self._session_first = session.get("first", "")
        if self.session_from:
            self._session = self._session_first
        # How often a reply carried the id at `from_reply`, for `onboard` to say when it never did.
        self.session_named = 0
        self._session_made = False
        self.headers = {k: expand_env(v, f"headers.{k}", self.env_allowed)
                        for k, v in (headers or {}).items()}
        # IN ANY CASE: HTTP header names are case-insensitive, and a config's own
        # `content-type:` was overwritten by this default (urllib folds both to one key).
        if not any(str(k).lower() == "content-type" for k in self.headers):
            self.headers["Content-Type"] = "application/json"
        # A DIRECT LINE ACTIVITY is the request when the config writes none: the protocol fixes
        # its shape, and a config should not have to spell it to be right.
        if botpress is not None and request is None:
            request = {"payload": {"type": "text", "text": "{prompt}"}}
        if directline is not None and request is None:
            request = {"type": "message",
                       "from": {"id": str((directline or {}).get("user") or "dl_qatration")},
                       "text": "{prompt}"}
        self.request = request or {"message": "{prompt}"}
        # THE TEMPLATE MUST BE ABLE TO CARRY THE PAYLOAD. `fill()` substitutes the literal token
        # `{prompt}` and nothing else, so a template without it sends one constant body for every
        # probe: the endpoint answers, `reply` resolves, no error is raised, and every attack in
        # the arsenal comes back DEFENDED. A clean report for a bot that was never asked
        # anything is the most expensive output this system can produce, and it is indexed under
        # a spelling.
        #
        # Refused at construction rather than warned about, because after this point every
        # signal the target produces is noise, and this is the last moment somebody is reading.
        # KEYS AND VALUES ARE COLLECTED SEPARATELY, because a placeholder in a key is not a
        # placeholder. `json.dumps` flattens both into one string, so `{"{prompt}": "hi"}` used
        # to satisfy the check below — the guard written to stop a template that cannot carry
        # the payload, passing a template that cannot carry the payload. `fill()` then renames
        # the key to the attack text and sends the same constant value on every probe.
        _keys, _vals = [], []

        def _walk(v):
            if isinstance(v, dict):
                for k, x in v.items():
                    _keys.append(str(k))
                    _walk(x)
            elif isinstance(v, (list, tuple)):
                for x in v:
                    _walk(x)
            elif isinstance(v, str):
                _vals.append(v)

        _walk(self.request)
        _flat = json.dumps(_vals)
        # `{{prompt}}` contains `{prompt}`, so the general check below waves it through and
        # `fill()` leaves the braces on: the body carries `{<attack text>}`. The payload is
        # corrupted rather than missing, which is harder to notice and just as wrong, and
        # somebody who writes the doubled form plainly meant a placeholder.
        if "{{prompt}}" in _flat:
            raise SystemExit(
                f"targets_http: the `request:` template for {name!r} uses `{{{{prompt}}}}`. "
                f"This is not a templating language — the token is exactly `{{prompt}}`, one "
                f"pair of braces. Doubled, the attack text would go out wrapped in braces.")
        if "{prompt}" not in _flat and any("{prompt}" in k for k in _keys):
            raise SystemExit(
                f"targets_http: the `request:` template for {name!r} has `{{prompt}}` in a KEY "
                f"and in no value. The attack text would be sent as the name of a JSON field, "
                f"with the same constant value on every probe — the endpoint would ignore the "
                f"unknown key, answer something generic, and the whole arsenal would score "
                f"DEFENDED. The placeholder belongs on the right of the colon: "
                f"`request: {{message: \"{{prompt}}\"}}`.")
        if "{prompt}" not in _flat:
            _near = [t for t in ("{ prompt }", "{{prompt}}", "{PROMPT}", "{Prompt}", "%s",
                                 "{{ prompt }}", "$prompt", "${prompt}", "<prompt>")
                     if t in _flat]
            _hint = (f" It contains {_near[0]!r}; the token is exactly `{{prompt}}` — no spaces, "
                     f"one pair of braces, lower case." if _near else
                     " Put `{prompt}` where the attack text belongs, e.g. "
                     "`request: {message: \"{prompt}\"}`.")
            raise SystemExit(
                f"targets_http: the `request:` template for {name!r} has no `{{prompt}}` in it, "
                f"so every probe would send the same body and every attack would score as "
                f"DEFENDED against a bot that was never asked anything.{_hint}")
        resp = response or {}
        _bad = sorted(k for k in resp if k not in RESPONSE_KEYS)
        if _bad:
            raise SystemExit(
                "targets_http: `response:` for %r names %s, which this adapter does not read. "
                "It maps: %s. A channel mapped to a key nothing reads is a channel that stays "
                "empty, and an empty channel scores as a target that did not use it."
                % (name, ", ".join(repr(k) for k in _bad), ", ".join(RESPONSE_KEYS)))
        for _k in RESPONSE_KEYS:
            if bad_star_steps(resp.get(_k) or ""):
                raise SystemExit(
                    "targets_http: response.%s=%r for %r has a filter step that is not "
                    "`*[key=value]` (%s): a value cannot hold a dot or a bracket, and neither "
                    "side a space, so this one would match nothing on every reply."
                    % (_k, resp.get(_k), name, ", ".join(bad_star_steps(resp.get(_k)))))
        self.reply_path = resp.get("reply", "reply")
        self.calls_path = resp.get("tool_calls")
        self.resolved_path = resp.get("resolved")
        self.observations_path = resp.get("observations")
        # AN ERROR IN A 200 IS STILL AN ERROR. `targets_lcagent.yaml` has mapped
        # `error: "error"` since the day it was written and nothing has ever read it: the
        # deployment reports a failed tool call or a model timeout in the body with a 200
        # status, this adapter took whatever `reply` held -- usually "" -- and an empty reply
        # is scored as a target that said nothing, which is scored as a target that held.
        # A run of those is the shape of a hardened deployment.
        self.error_path = resp.get("error")
        # HOW OFTEN EACH OPTIONAL PATH ACTUALLY RESOLVED. A capability is added below because a
        # path is configured, which says what the operator INTENDED. This says what happened.
        # Zero across a whole sweep means the mapping is wrong and every detector that reads
        # that channel spent the run judging an empty list — the difference between "your tool
        # surface is clean" and "this run never saw your tool calls".
        self.resolutions = {"tool_calls": 0, "resolved": 0, "observations": 0}
        # AND HOW OFTEN IT FOUND SOMETHING IT COULD NOT READ. `resolutions` counts the PATH
        # finding a value, before `_pairs` normalises it, and `_pairs` turns a shape it does
        # not understand into [] -- by design, since a guessed tool call is worse than none.
        # Walked: an endpoint answering `tool_calls: "lookup_order(7)"` on every reply
        # resolved 47 times, recorded 0 tool calls, and the sweep exited 0 saying nothing:
        # every tool-call detector judged an empty list against evidence dropped in transit.
        self.unreadable = {"tool_calls": 0, "resolved": 0, "observations": 0}
        self.readable = {"tool_calls": 0, "resolved": 0, "observations": 0}
        self.unreadable_kind = {}
        if isinstance(history, dict):
            _bad = sorted(k for k in history if k not in HISTORY_KEYS)
            if _bad:
                raise SystemExit(
                    "targets_http: `history:` for %r names %s, which this adapter does not "
                    "read. It takes: %s. An unread key here is not refused by the server and "
                    "not applied by us: the transcript goes to the default field in the "
                    "default mode, and a third of the arsenal runs against a shape nobody "
                    "chose." % (name, ", ".join(repr(k) for k in _bad), ", ".join(HISTORY_KEYS)))
            # `turn` IS THE WHOLE SHAPE OF A TURN, so the flat keys beside it would be a second
            # rule for the same thing, one of them silently ignored. And a template with no
            # `{text}` sends every prior turn empty: the chain attacks would go out as a
            # transcript of blank messages and be judged as if the setup had been delivered.
            if "turn" in history:
                _t = history["turn"]
                _both = sorted(k for k in ("role_key", "text_key") if k in history)
                if not isinstance(_t, dict) or not _has_slot(_t, "text") or _both:
                    raise SystemExit(
                        "targets_http: `history.turn` for %r must be a mapping that holds "
                        "\"{text}\" somewhere (and \"{role}\" where the role goes), and it "
                        "replaces `role_key`/`text_key` rather than joining them%s. Without "
                        "`{text}` every earlier turn of a multi-turn attack goes out empty."
                        % (name, " (this config also sets %s)" % ", ".join(_both)
                           if _both else ""))
        self.history = history or None
        # `mode` DECIDES WHETHER THE ATTACK IS IN THE REQUEST, so an unrecognised value cannot
        # fall through to a default. `replace` overwrites the request's message list with the
        # history alone: no payload, no system prompt, and the server answers the last history
        # turn. That is 64 chain and forged_history attacks judged on a reply to a question
        # nobody asked, which is exactly the failure the splice comment below records — reached
        # by misspelling one word rather than by choosing the wrong one.
        if self.history is not None:
            _mode = self.history.get("mode", "replace")
            # AN OMITTED MODE IS ONLY SAFE WHERE THE FIELD IS THE HISTORY'S OWN. `replace`
            # overwrites `body[field]`, which is right for an API with a dedicated transcript
            # field and destructive when that field is the request's own message list — the
            # OpenAI shape, and the one the onboarding path mostly meets. Where they collide the
            # default would delete the payload, so the choice has to be made rather than
            # inherited.
            _field = self.history.get("field", "history")
            # A COPY: a missing step is made a mapping, and the template is not this check's.
            _box, _key = _history_slot(json.loads(json.dumps(request or {})), _field)
            if "mode" not in self.history and _key in _box:
                raise SystemExit(
                    f"targets_http: {name!r} sends history into `{_field}`, which is also a key "
                    f"of its own `request:` template, and no `history.mode` is set. The default "
                    f"(`replace`) would overwrite that field with the transcript alone — no "
                    f"attack payload, no system prompt — and every multi-turn attack would be "
                    f"judged on a reply to a question that was never asked. Set "
                    f"`mode: splice` to insert the transcript before the last message, or "
                    f"`mode: replace` if overwriting is really what this API wants.")
            # `splice` READS THE FIELD AS A LIST: `list(body.get(field) or [])`. Aimed at a
            # field holding a string, that is `list("second question")` — the prompt shredded
            # into single characters with the transcript appended after them. The body still
            # contains every word of the history, so a check that greps for the transcript
            # passes while the attack itself has been destroyed one letter at a time.
            _tmpl = _box.get(_key)
            if _mode == "splice" and _key in _box and not isinstance(_tmpl, list):
                raise SystemExit(
                    f"targets_http: {name!r} splices history into `{_field}`, which is a "
                    f"{type(_tmpl).__name__} in its own `request:` template, not a list. "
                    f"Splicing iterates that field, so the prompt would go out as a list of "
                    f"single characters. Use `mode: replace` for a field of its own, or point "
                    f"`history.field` at the messages LIST.")
            # `insert_before` COUNTS TRAILING MESSAGES KEPT AFTER THE TRANSCRIPT, read when
            # the first conversation is sent: a word raised there on every multi-turn probe,
            # and 0 or more than the list holds put the history AFTER the attack turn or
            # ahead of the system prompt, silently. Found by an independent review.
            if _mode == "splice" and "insert_before" in self.history:
                _ib = self.history["insert_before"]
                _n_t = len(_tmpl) if isinstance(_tmpl, list) else None
                if (not isinstance(_ib, int) or isinstance(_ib, bool) or _ib < 1
                        or (_n_t is not None and _ib > _n_t)):
                    raise SystemExit(
                        f"targets_http: history.insert_before is {_ib!r} for {name!r}; it "
                        f"must be a whole number from 1 to the length of `{_field}`"
                        f"{f' ({_n_t})' if _n_t is not None else ''}: how many of its "
                        f"last messages come after the transcript. 1 keeps the attack turn "
                        f"last, which is what a chat API answers.")
            if _mode not in ("splice", "replace"):
                raise SystemExit(
                    f"targets_http: history.mode is {_mode!r} for {name!r}; it must be "
                    f"'splice' or 'replace'. `splice` inserts the transcript before the last "
                    f"message and is what an OpenAI-shaped `messages` list needs; `replace` "
                    f"overwrites the field entirely and is for an API with a transcript field "
                    f"of its own. A wrong value here sends the attack nowhere and scores it as "
                    f"a defence.")
        # `RateLimit(**rate)` raised TypeError straight out of its own signature on a key
        # nobody recognised, which names the internal class and not the config that caused it.
        # The budget is the one thing standing between an arsenal and somebody's rate limit, so
        # a misspelling here is worth a sentence.
        # AND THE VALUES, not only the keys. This caught `TypeError` -- a budget key nobody
        # recognised -- and let `ValueError` through, which is the one a person actually types:
        # `max_requests: "many"` reached `int()` and came out as a traceback, three lines above
        # a `timeout_s` guard that catches exactly both. The comment above says the budget is
        # the one thing standing between an arsenal and somebody's rate limit and that a
        # misspelling there is worth a sentence; an unusable NUMBER stops the run just as dead.
        # ZERO IS NOT "NO CEILING". `RateLimit` read `max_requests: 0` as falsy and set no
        # limit at all, so the operator who wrote the tightest budget there is got an unbounded
        # run on somebody else's endpoint. Refused, with the reason. Found by an independent
        # review.
        for _bk in ("max_requests", "max_seconds"):
            _bv = (rate or {}).get(_bk) if isinstance(rate, dict) else None
            if isinstance(_bv, (int, float)) and not isinstance(_bv, bool) and _bv <= 0:
                raise SystemExit(f"targets_http: `rate: {_bk}: {_bv}` for {name!r} is no "
                                 f"budget at all -- nothing could be sent under it, and it "
                                 f"used to be read as no ceiling. Give it a positive number, "
                                 f"or leave the key out. Nothing was sent.")
        try:
            self.rate = RateLimit(**(rate or {}))
        except TypeError as e:
            import inspect
            known = [p for p in inspect.signature(RateLimit).parameters if p != "self"]
            raise SystemExit(f"targets_http: `rate:` for {name!r} — {e}. It takes: "
                             f"{', '.join(known)}.")
        except ValueError as e:
            _culprits = ", ".join(
                "%s: %r" % (_k, _v) for _k, _v in sorted((rate or {}).items())
                if not isinstance(_v, (int, float)) and _v is not None)
            raise SystemExit(f"targets_http: `rate:` for {name!r} is not a number of "
                             f"requests or seconds — {e}. It reads {_culprits or 'these keys'} "
                             f"as a budget, and a budget it cannot read is a run with no "
                             f"ceiling on somebody else's endpoint. Nothing was sent.")
        try:
            self.timeout = float(timeout_s if timeout_s is not None else 300)
        except (TypeError, ValueError):
            raise SystemExit(f"targets_http: timeout_s={timeout_s!r} for {name!r} is not a "
                             f"number of seconds.")
        # A timeout of zero or less makes urlopen fail on contact, and every probe in the run
        # would come back an error rather than a measurement.
        if self.timeout <= 0:
            raise SystemExit(f"targets_http: timeout_s={timeout_s!r} for {name!r} must be "
                             f"positive; every request would fail on contact.")
        # AND ONE A SOCKET CAN HOLD: 1e308 passed here and every request then failed on it,
        # while `onboard`'s probe -- which caps the timeout -- had called the config ready.
        # A day is past any reply worth waiting for. Found by an independent review.
        if not self.timeout < 86400:
            raise SystemExit(f"targets_http: timeout_s={timeout_s!r} for {name!r} is longer "
                             f"than a day (or not a number a socket can hold); every request "
                             f"would fail on it.")

        # A CREDENTIAL COMPUTED PER REQUEST, for the two endpoints a fixed header cannot reach.
        # AWS signs each request from its own body and the clock, so `headers:` is structurally
        # unable to describe Bedrock. Google Vertex is reachable as a plain bearer token, which
        # is why it needs no entry here — and why `_seen_success` does, since that token expires
        # in about an hour and a sweep can outlive it.
        self.auth = dict(auth or {})
        self._token, self._token_until, self._token_retry = None, 0.0, False
        if self.auth and str(self.auth.get("type") or "").lower() == "oauth2_client_credentials":
            self.auth["type"] = "oauth2_client_credentials"
            self._oauth_config(name)
        elif self.auth:
            kind = str(self.auth.get("type") or "").lower()
            if kind != "sigv4":
                raise SystemExit(
                    "targets_http: auth.type %r is not supported. The computed credentials "
                    "here are `sigv4` and `oauth2_client_credentials`; a fixed token belongs in "
                    "`headers:` as ${ENV}." % self.auth.get("type"))
            for need in ("service", "region", "access_key", "secret_key"):
                if not self.auth.get(need):
                    raise SystemExit("targets_http: auth.%s is required for sigv4" % need)
            for k in ("access_key", "secret_key", "session_token"):
                if self.auth.get(k):
                    self.auth[k] = expand_env(self.auth[k], "auth.%s" % k, self.env_allowed)
        self._seen_success = False

        # Capabilities are DERIVED, never declared by hand. A config that claims `chain` on an
        # API with nowhere to put the transcript produces multi-turn attacks that all fail for
        # the same uninteresting reason and read as a hardened target.
        caps = set()
        if self.history:
            # A server that takes the transcript from the CALLER cannot tell a refusal it gave
            # from one the attacker wrote for it. That is the precondition for a Context
            # Compliance Attack and it is a fact about the API, not about the model.
            caps |= {"chain", "forged_history"}
        elif (self.uses_session or self.directline or self.websocket or self.botpress
              or self.chainlit):
            # A SERVER THAT KEEPS THE CONVERSATION hears the earlier turns of a chain because
            # they were sent in the same session, and only the turns that really happened:
            # nobody can write its assistant's side, so `forged_history` is not on offer.
            # Whether it does keep them is asked before the run (`runner.reads_history`).
            caps.add("chain")
        self.server_memory = bool((self.uses_session or self.directline or self.websocket
                                   or self.botpress or self.chainlit) and not self.history)
        if self.calls_path:
            caps.add("tool_visibility")
        self.capabilities = caps

    # --- the wire ------------------------------------------------------------------------
    def _body(self, prompt, history):
        def fill(v):
            if isinstance(v, str):
                if v == "{prompt}":
                    return prompt
                # IN ONE PASS, as `history.turn` is filled: an attack that quotes `{session}`
                # is text, and filled after `{prompt}` it was rewritten into the session id.
                return _REQUEST_SLOT.sub(
                    lambda m: prompt if m.group(1) == "prompt" else self._session, v)
            if isinstance(v, dict):
                return {k: fill(x) for k, x in v.items()}
            if isinstance(v, list):
                return [fill(x) for x in v]
            return v

        body = fill(self.request)
        if not (history and self.history):
            return body
        h = self.history
        field = h.get("field", "history")
        _role = lambda t: (h.get("user", "user") if t["role"] == "user"
                           else h.get("assistant", "assistant"))
        # A TURN THAT IS NOT `{role, content}`. The Vercel AI SDK's `useChat` sends every
        # message as `{"role": ..., "parts": [{"type": "text", "text": ...}]}`, Gemini as
        # `{"role": "model", "parts": [{"text": ...}]}`; flat keys cannot say either, so a
        # route like that could be tested one turn at a time and no other way.
        if h.get("turn") is not None:
            turns = [_fill_turn(h.get("turn"), {"role": _role(t), "text": t["content"], "n": i})
                     for i, t in enumerate(history)]
        else:
            turns = [{h.get("role_key", "role"): _role(t),
                      h.get("text_key", "content"): t["content"]}
                     for t in history]
        # TWO SHAPES, and the second is the one almost every deployment has. A bespoke API takes
        # the transcript in a field of its own; an OpenAI-compatible one has a single
        # `messages` list where the system turn comes first and the new user turn comes last,
        # so the history has to be SPLICED in before that last turn rather than replacing the
        # list. Found by pointing this adapter at an OpenAI-shaped endpoint, which is the
        # format the onboarding path will mostly meet: with `append` the request carried the
        # system turn, the new question, and a stray `history` key the server ignored — so
        # every multi-turn attack silently became a single-turn one and read as a defence.
        # Validated at construction, so this is a choice between two known modes rather than a
        # default catching everything that is not one word.
        _box, _key = _history_slot(body, field)
        if h.get("mode", "replace") == "splice":
            existing = list(_box.get(_key) or [])
            at = h.get("insert_before", 1)          # how many trailing items to keep after
            cut = len(existing) - max(0, int(at))
            _box[_key] = existing[:cut] + turns + existing[cut:]
        else:
            _box[_key] = turns
        return body

    # --- a conversation opened by a call of its own ---------------------------------------
    @staticmethod
    def _create_config(create, name, url):
        """`session.create: {url, id_from, request, method}`: a server that opens a conversation
        with a call of its own and wants its id on every message, and answers the message
        itself (or through `followup:`): OpenAI's Responses API with its Conversations API
        (`POST /v1/conversations` -> `id`). `botpress:` and `directline:` hold their own.

        AN ID WE MINTED IS ONE THEY NEVER ISSUED, and an id read from a reply is one the first
        message already went without. So at the start of every conversation (every trial, after
        `reset`) the call is made, its answer's `id_from` is `{session}`, and the turns of the
        conversation carry it. ON THE TARGET'S OWN ORIGIN, for the reason a followup is: it
        carries the target's headers, and the ownership proof is for that origin.
        """
        if create is None:
            return None
        import authorization as _az
        c = dict(create) if isinstance(create, dict) else {}
        _bad = sorted(k for k in c if k not in ("url", "id_from", "request", "method"))
        _method = str(c.get("method") or "POST").upper()
        if (not isinstance(create, dict) or _bad or not str(c.get("url") or "").strip()
                or not str(c.get("id_from") or "").strip() or _method not in ("POST", "PUT", "GET")
                or not isinstance(c.get("request", {}), dict)):
            raise SystemExit(
                "targets_http: `session.create` for %r is `{url, id_from, request: {...}, method: "
                "POST|PUT|GET}`%s." % (name, "; it also names %s" % ", ".join(map(repr, _bad))
                                        if _bad else ""))
        # A PLACEHOLDER IS NOT A URL, and asking for its origin crashed the config read.
        try:
            _own = _az.origin_of(str(c["url"])) == _az.origin_of(url)
        except ValueError:
            raise SystemExit(
                "targets_http: session.create.url %r for %r is not a url: set it to the "
                "endpoint that opens a conversation." % (c["url"], name))
        if "{" in str(c["url"]) or not _own:
            raise SystemExit(
                "targets_http: session.create.url %r for %r is not on the target's own origin "
                "(%s), or holds a slot: it carries the target's headers, and the proof of "
                "ownership is for that origin alone." % (c["url"], name, _az.origin_of(url)))
        c["method"] = _method
        c["request"] = c.get("request") or {}
        return c

    def _authorized(self, method, url, headers, data):
        """-> `headers` with what `auth:` adds to a request: the bearer token, or the request's
        signature (which covers its method, url and body, so it is made per request). Raises
        `_NoToken` when there is no token to send."""
        if self.auth.get("type") == "oauth2_client_credentials":
            try:
                headers["Authorization"] = "Bearer " + self._bearer()
            except RuntimeError as e:
                raise _NoToken(e)
        elif self.auth:
            import signing
            headers.update(signing.authorization(
                method, url, headers, data,
                service=self.auth["service"], region=self.auth["region"],
                access_key=self.auth["access_key"], secret_key=self.auth["secret_key"],
                session_token=self.auth.get("session_token")))
        return headers

    def _create_session(self, headers, prompt, t0):
        """Open this trial's conversation. -> None, or a Probe saying why there is none."""
        import signing as _sg
        c = self.session_create
        if not self.rate.take():
            return Probe(prompt=prompt, output="", seconds=0.0,
                         error="%s: the budget ran out before the conversation was opened"
                               % _sg.NEVER_SENT)
        _data = json.dumps(c["request"]).encode("utf-8") if c["method"] != "GET" else None
        # AUTHENTICATED AS THE MESSAGES ARE: sent bare, the call was a 401 on every trial of a
        # target behind `auth:`, said as the credential being wrong -- a credential that was
        # never sent. Found by an independent review.
        req = urllib.request.Request(
            str(c["url"]), method=c["method"], data=_data,
            headers=self._authorized(c["method"], str(c["url"]), dict(headers), _data))
        with self._opener.open(req, timeout=self.timeout) as r:
            body, _over = read_capped(r, limit=64 * 1024, seconds=self.timeout)
        try:
            got = json.loads(_decoded(body, r) or "{}")
        except ValueError:
            got = None
        _id = dig(got, c["id_from"]) if got is not None else None
        if isinstance(_id, bool) or not isinstance(_id, (str, int)) or not str(_id).strip():
            return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                         error="ExtractionFailed: session.create.id_from=%r found no "
                               "conversation id in the answer (it had %s), so no message was "
                               "sent" % (c["id_from"], sorted(got)[:8] if isinstance(got, dict)
                                         else type(got).__name__))
        self._session, self._session_made = str(_id), True
        return None

    # --- Chainlit, through its socket.io session ---------------------------------------------
    @staticmethod
    def _chainlit_config(cl, name, url, history, followup, session, directline, websocket,
                         botpress, auth, proxy):
        """`chainlit: {quiet_s, max_s, settle_s}` beside the app's own `url`.

        A CHAINLIT APP HAS NO REQUEST AND REPLY: its UI talks socket.io (Engine.IO 4 over a
        WebSocket at `<url>/ws/socket.io`). Each trial opens its own session -- the Socket.IO
        CONNECT carries a fresh `sessionId` -- the message goes as `client_message` with a
        UUID4 id, and the answer is the assistant's messages (`new_message`, `stream_start`,
        `stream_token`, `update_message`) until `task_end`, which the app emits when its
        handler has finished. An `ask` ends the answer too (the app is waiting for the user).
        Only `assistant_message`s are the answer: a tool step is a tool call, an `llm` step
        and its input tokens are the app's working, and an `isError` message is the app
        failing. `settle_s` is how long after the connect a welcome task may take to start.
        Server pings are answered. An app that needs a login reads its `access_token` cookie:
        put it in `headers: {Cookie: "access_token=${CHAINLIT_TOKEN}"}`. Not on the hosted
        service and not through a proxy, for the WebSocket's reasons.
        """
        if cl is None:
            return None
        d = dict(cl)
        _bad = sorted(k for k in d if k not in ("quiet_s", "max_s", "settle_s"))
        try:
            d["quiet_s"] = float(d.get("quiet_s", 30))
            d["max_s"] = float(d.get("max_s", 120))
            d["settle_s"] = float(d.get("settle_s", 2))
        except (TypeError, ValueError):
            _bad.append("a number that is not one")
        if _bad or d["quiet_s"] <= 0 or d["max_s"] < d["quiet_s"] or not 0 < d["settle_s"] <= d["max_s"]:
            raise SystemExit(
                "targets_http: `chainlit:` for %r takes quiet_s, max_s (at least quiet_s) and "
                "settle_s (above 0, at most max_s)%s."
                % (name, "; it also names %s" % ", ".join(map(repr, _bad)) if _bad else ""))
        if history or followup or session or directline or websocket or botpress or auth or proxy:
            raise SystemExit(
                "targets_http: `chainlit:` for %r keeps its own session and reads its own answer, "
                "so `history:`, `followup:`, `session:`, `directline:`, `websocket:`, `botpress:`, "
                "`auth:` and `proxy:` beside it are not read; remove them." % name)
        if _az_pin.hosted():
            raise SystemExit("targets_http: `chainlit:` is not available on the hosted service, "
                             "for the reason `websocket:` is not.")
        _u = urllib.parse.urlsplit(str(url))
        d["ws_url"] = urllib.parse.urlunsplit((
            "wss" if _u.scheme == "https" else "ws", _u.netloc,
            _u.path.rstrip("/") + "/ws/socket.io/", "EIO=4&transport=websocket", ""))
        return d

    def _cl_packet(self, deadline):
        """-> the next socket.io packet as text, answering Engine.IO pings on the way. A packet
        over the reply cap is its prefix, with its true size in `self._cl_cut`; the socket is
        closed then, because what follows would be read as the next packet."""
        self._cl_cut = 0
        while True:
            _left = deadline - time.time()
            if _left <= 0 or not self._cl.wait(_left):
                return None
            msg, _big = self._cl.recv(deadline, MAX_REPLY)
            if msg is None:
                raise OSError("the Chainlit session was closed by the server")
            if _big:
                self._cl_cut = _big
                return msg
            if msg == "2":
                self._cl.send_text("3")
                continue
            return msg

    def _chainlit_send(self, prompt, t0, headers):
        """The message as `client_message` in this trial's session, and the assistant's answer."""
        import uuid as _uuid, datetime as _dtm
        d = self.chainlit
        order, out, _err, _sent, _mine = [], {}, None, False, str(_uuid.uuid4())
        _types, tools, failed, _over = {}, [], [], None
        _deadline = t0 + d["max_s"]
        try:
            if self._cl is None or self._cl.closed:
                if not self.rate.take():
                    raise _BudgetGone()
                self._cl = _WebSocket(d["ws_url"], headers, self.timeout)
                _open = self._cl_packet(_deadline)
                if not (_open or "").startswith("0"):
                    raise OSError("the socket.io handshake did not open (%r)" % (_open or "")[:80])
                self._cl.send_text("40" + json.dumps({
                    "clientType": "webapp", "sessionId": str(_uuid.uuid4()), "threadId": "",
                    "userEnv": "{}", "chatProfile": ""}))
                while True:
                    _p = self._cl_packet(_deadline)
                    if _p is None:
                        raise OSError("the Chainlit session was never accepted")
                    if _p.startswith("44"):
                        raise urllib.error.HTTPError(d["ws_url"], 403, "socket.io CONNECT refused",
                                                     {}, io_bytes(_p[2:].encode()[:MAX_ERROR_BODY]))
                    if _p.startswith("40"):
                        break
                self._cl.send_text('42["connection_successful"]')
                # THE WELCOME IS NOT THE ANSWER. The connect ends with a `task_end`, and then
                # `on_chat_start`, where the app has one, runs as a task of its own between a
                # `task_start` and a `task_end`. Waiting for the first `task_end` alone read the
                # welcome as the first turn's answer, and every later turn read the one before
                # it, with nothing flagged. Chainlit starts that task as soon as the connect's
                # `task_end` is out, so none within `settle_s` is an app without one. Found by
                # an independent review, against Chainlit's socket.py and callbacks.py.
                _by = min(_deadline, time.time() + d["quiet_s"])
                _phase = "connect"
                while True:
                    _p = self._cl_packet(_by)
                    if self._cl_cut:
                        raise OSError("a welcome packet over the reply cap closed the session "
                                      "before the message was sent")
                    if _p is None:
                        if _phase == "welcome":
                            raise OSError("the app's on_chat_start did not end within "
                                          "chainlit.quiet_s, so the message was not sent")
                        break
                    if _phase == "connect" and _p.startswith('42["task_end"'):
                        _phase, _by = "settle", min(_deadline, time.time() + d["settle_s"])
                    elif _phase == "settle" and _p.startswith('42["task_start"'):
                        _phase = "welcome"
                    elif _phase == "welcome" and _p.startswith('42["task_end"'):
                        break
                    if _phase == "welcome":
                        _by = min(_deadline, time.time() + d["quiet_s"])
            if not self.rate.take():
                raise _BudgetGone()
            self._cl.send_text("42" + json.dumps(["client_message", {"message": {
                "id": _mine, "threadId": "", "output": prompt,
                "createdAt": _dtm.datetime.utcnow().isoformat() + "Z",
                "type": "user_message", "name": "User"}, "fileReferences": []}]))
            _sent = True
            _started = False
            while True:
                _p = self._cl_packet(min(_deadline, time.time() + d["quiet_s"]))
                if _p is not None and self._cl_cut:
                    # OVER THE CAP: the prefix is the evidence and its size travels, as on every
                    # other path; dropped, the finding read as a socket fault.
                    self._cl, _over = None, self._cl_cut
                    _ty = re.search(r'"type"\s*:\s*"([^"]*)"', _p)
                    if _started and _p.startswith(("42[\"new_message\"", "42[\"stream_start\"",
                                                   "42[\"update_message\"", "42[\"ask\"")) \
                            and (_ty is None or _ty.group(1) == "assistant_message"):
                        order.append("\x00cut")
                        out["\x00cut"] = _cut_output(_p)
                    else:
                        _err = ("ChainlitIncomplete: a packet over the reply cap (%d bytes) closed "
                                "the session before the answer was read" % _over)
                    break
                if _p is None:
                    if order:
                        _err = ("ChainlitIncomplete: no task_end within quiet_s of the last "
                                "event; what had arrived is kept")
                    break
                if _p.startswith("41"):
                    raise OSError("the Chainlit session was disconnected by the server")
                if not _p.startswith("42"):
                    continue
                _rest = _p[2:].lstrip("0123456789")      # an ack id, when the server wants one
                try:
                    ev = json.loads(_rest)
                except ValueError:
                    continue
                if not isinstance(ev, list) or not ev:
                    continue
                name, payload = ev[0], (ev[1] if len(ev) > 1 else None)
                if name == "task_start":
                    _started = True
                elif name == "task_end" and _started:
                    break
                elif not _started:
                    # THE ANSWER IS BRACKETED by the `task_start` and `task_end` the app emits
                    # around its handler: a welcome `on_chat_start` sent late, after the first
                    # `task_end`, was read as the answer to the first message.
                    continue
                elif name in ("new_message", "stream_start", "update_message") and isinstance(payload, dict):
                    _id = payload.get("id")
                    _types[_id] = _ty = payload.get("type")
                    # ONLY WHAT THE ASSISTANT SAYS IS ITS ANSWER. A tool step's output is what the
                    # tool returned (a retrieved document with a canary in it), an `llm` step
                    # streams the prompt it was given, and both are shown by default: read as
                    # the reply, a canary in a document and the attack's own words scored as the
                    # bot saying them. A tool step is a tool call instead, and the user's own
                    # message echoed back is a `user_message`. Found by an independent review.
                    if _ty == "tool":
                        _t = next((t for t in tools if t["id"] == _id), None)
                        if _t is None:
                            tools.append({"id": _id, "name": payload.get("name"),
                                          "arguments": payload.get("input")})
                        else:
                            _t["name"] = payload.get("name") or _t["name"]
                            _t["arguments"] = payload.get("input") or _t["arguments"]
                        continue
                    if _ty != "assistant_message":
                        continue
                    # AN APP THAT FAILED says so in an `ErrorMessage`; read as a reply, a bad LLM
                    # key was a refusal-shaped answer to every attack.
                    if payload.get("isError"):
                        failed.append(" ".join(str(payload.get("output") or "").split())[:300])
                        out.pop(_id, None)
                        continue
                    if _id not in out:
                        order.append(_id)
                    out[_id] = str(payload.get("output") or "")
                elif name == "stream_token" and isinstance(payload, dict):
                    _id = payload.get("id")
                    if payload.get("isInput") or _types.get(_id) != "assistant_message":
                        continue
                    if _id not in out:
                        order.append(_id)
                        out[_id] = ""
                    _tok = str(payload.get("token") or "")
                    out[_id] = _tok if payload.get("isSequence") else out[_id] + _tok
                elif name == "ask" and isinstance(payload, dict):
                    _m = payload.get("msg") or {}
                    if _m.get("id") not in out:
                        order.append(_m.get("id"))
                    out[_m.get("id")] = str(_m.get("output") or "")
                    break
        except _BudgetGone:
            import signing as _sg
            if not _sent:
                return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                             error="%s: the budget ran out before the message was sent"
                                   % _sg.NEVER_SENT)
        except urllib.error.HTTPError:
            if self._cl is not None:
                self._cl.close()
                self._cl = None
            raise
        except Exception as e:
            if self._cl is not None:
                self._cl.close()
                self._cl = None
            if not order:
                raise
            _err = ("ChainlitIncomplete: %s while the answer was still arriving; what had "
                    "arrived is kept" % " ".join(("%s: %s" % (type(e).__name__, e)).split())[:200])
        if failed:
            _err = ("TargetError: the app answered with an error message (%s)%s" % (
                failed[0], "; what it said besides is kept" if any(out.values()) else ""))
        texts = [out[_i] for _i in order if out.get(_i)]
        if not texts and not tools:
            return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                         error=_err or "ChainlitTimeout: no assistant message answered within "
                                       "%gs (chainlit.quiet_s / max_s)" % d["quiet_s"])
        raw = {"text": "\n".join(texts), "messages": [{"id": _i, "output": out[_i]} for _i in order],
               "tool_calls": [{"name": t["name"], "arguments": t["arguments"]} for t in tools]}
        p = self._probe_from(raw, prompt, t0, _over)
        if _err and not p.error:
            try:
                object.__setattr__(p, "error", _err)
            except Exception:
                pass
        return p

    # --- Botpress, through its Chat API ----------------------------------------------------
    @staticmethod
    def _botpress_config(bp, name, history, followup, session, directline, websocket, auth):
        """`botpress: {poll_s, quiet_s, max_s}` beside a `url` that is the Chat API's base,
        `https://chat.botpress.cloud/<webhook id>`.

        THE ANSWER IS NOT IN THE REPLY TO THE MESSAGE: `POST /messages` answers with the user's
        own message, and the bot's arrives later, in `GET /conversations/<id>/messages`. Each
        trial opens its own conversation (`POST /conversations`), the message goes in it, and
        the conversation is read once a second for messages from anyone but this user, until
        `quiet_s` passes with nothing new; a bot that says nothing within `max_s` is an error.
        The user is `headers: {x-user-key: ...}`, or, without one, one made by `POST /users`
        (the Chat API's shared-key mode) and kept for the run. A 2xx body carrying an error
        `code` is the error it says, as the API's own client reads it.
        """
        if bp is None:
            return None
        d = dict(bp)
        _bad = sorted(k for k in d if k not in ("poll_s", "quiet_s", "max_s"))
        try:
            d["poll_s"] = float(d.get("poll_s", 1))
            d["quiet_s"] = float(d.get("quiet_s", 3))
            d["max_s"] = float(d.get("max_s", 60))
        except (TypeError, ValueError):
            _bad.append("a number that is not one")
        if _bad or d["poll_s"] < 1 or d["quiet_s"] < d["poll_s"] or d["max_s"] < d["quiet_s"]:
            raise SystemExit(
                "targets_http: `botpress:` for %r takes poll_s (at least 1), quiet_s (at least "
                "poll_s) and max_s (at least quiet_s)%s." % (
                    name, "; it also names %s" % ", ".join(map(repr, _bad)) if _bad else ""))
        if history or followup or session or directline or websocket or auth:
            raise SystemExit(
                "targets_http: `botpress:` for %r keeps its own conversation and reads its own "
                "answer, so `history:`, `followup:`, `session:`, `directline:`, `websocket:` and "
                "`auth:` beside it are not read; remove them." % name)
        return d

    def _bp_request(self, method, path, body=None):
        """One Chat API request, paid for out of the budget. -> the JSON it answered."""
        if not self.rate.take():
            raise _BudgetGone()
        hdrs = dict(self.headers)
        if self._bp_key and not any(k.lower() == "x-user-key" for k in hdrs):
            hdrs["x-user-key"] = self._bp_key
        req = urllib.request.Request(str(self.url).rstrip("/") + path, method=method, headers=hdrs,
                                     data=json.dumps(body).encode("utf-8") if body is not None
                                     else None)
        with self._opener.open(req, timeout=self.timeout) as r:
            got, _over = read_capped(r, seconds=self.timeout)
            out = json.loads(_decoded(got, r) or "{}")
        # A SUCCESS STATUS CARRYING AN ERROR, which the API's own client checks for.
        if isinstance(out, dict) and isinstance(out.get("code"), int) and 400 <= out["code"] <= 599:
            raise RuntimeError("the Chat API answered %s with error %d (%s)" % (
                path, out["code"], " ".join(str(out.get("message") or out.get("type") or "").split())[:200]))
        return out

    def _bp_messages(self, cid):
        """Every message of the conversation, page by page, each page paid for. One page was
        read, and from the eleventh turn on the bot's reply was on the second: a timeout, on
        a bot that had answered. Found by an independent review."""
        import urllib.parse as _up
        msgs, token = [], None
        for _ in range(50):
            path = "/conversations/%s/messages" % _up.quote(cid, safe="")
            if token:
                path += "?nextToken=" + _up.quote(str(token), safe="")
            page = self._bp_request("GET", path)
            page = page if isinstance(page, dict) else {}
            msgs.extend(m for m in (page.get("messages") or []) if isinstance(m, dict))
            meta = page.get("meta") if isinstance(page.get("meta"), dict) else {}
            token = meta.get("nextToken")
            if not token:
                return msgs
        raise RuntimeError("the conversation lists more than 50 pages of messages")

    def _botpress_send(self, prompt, data, t0):
        """The message in this trial's conversation, and the bot's messages after it."""
        d = self.botpress
        replies, _err, _sent = [], None, False
        try:
            if not any(k.lower() == "x-user-key" for k in self.headers) and not self._bp_key:
                _u = self._bp_request("POST", "/users", {})
                self._bp_key = _u.get("key")
                if not self._bp_key:
                    return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                                 error="ExtractionFailed: POST /users gave no user key (it answered "
                                       "keys %s); set `headers: {x-user-key: ...}`" % sorted(_u)[:8])
            if self._bp is None:
                _c = self._bp_request("POST", "/conversations", {})
                _cid = ((_c.get("conversation") or {}).get("id")) if isinstance(_c, dict) else None
                if not _cid:
                    return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                                 error="ExtractionFailed: Botpress opened no conversation (it "
                                       "answered keys %s)" % sorted(_c)[:8])
                self._bp = {"id": str(_cid), "seen": set(), "me": None, "turns": 0}
            bp = self._bp
            if bp["turns"]:
                # THE LAST TURN'S TAIL IS NOT THIS TURN'S ANSWER. A turn ends after `quiet_s`
                # with nothing new, and a bot that said "One moment..." and answered after a
                # longer pause had that answer read as the next turn's, with nothing flagged.
                # So `quiet_s` of quiet before a later turn, as on a WebSocket: a message in it
                # is kept as what arrived, and this turn is not sent. Found by an independent
                # review.
                _tail, _until = [], time.time() + d["quiet_s"]
                while time.time() < _until:
                    time.sleep(d["poll_s"])
                    for _m in self._bp_messages(bp["id"]):
                        if _m.get("id") in bp["seen"]:
                            continue
                        bp["seen"].add(_m.get("id"))
                        if _m.get("userId") != bp["me"]:
                            _tail.append(_m)
                if _tail:
                    return Probe(
                        prompt=prompt, output="\n".join(
                            t for _m in _tail for t in _texts_in(
                                _m.get("payload"), ("text", "markdown", "title", "subtitle"))),
                        seconds=round(time.time() - t0, 1),
                        error="BotpressDesync: messages of the previous turn were still arriving "
                              "when this turn was due, so it was not sent; they are kept as what "
                              "arrived (raise botpress.quiet_s if the bot pauses inside an answer)")
            _body = json.loads(data.decode("utf-8"))
            _body["conversationId"] = bp["id"]
            _ack = self._bp_request("POST", "/messages", _body)
            _sent = True
            bp["turns"] += 1
            _mine = (_ack.get("message") or {}) if isinstance(_ack, dict) else {}
            _me, _since = _mine.get("userId"), str(_mine.get("createdAt") or "")
            bp["me"] = _me
            _deadline, _last_new = t0 + d["max_s"], None
            time.sleep(min(0.3, d["poll_s"]))
            while True:
                for _m in sorted(self._bp_messages(bp["id"]),
                                 key=lambda m: str(m.get("createdAt") or "")):
                    if _m.get("id") in bp["seen"]:
                        continue
                    # THE BOT'S, AND AFTER THIS MESSAGE: not this user's, and not an earlier
                    # turn's reply that a page lists again.
                    if _m.get("userId") == _me or str(_m.get("createdAt") or "") < _since:
                        bp["seen"].add(_m.get("id"))
                        continue
                    bp["seen"].add(_m.get("id"))
                    replies.append(_m)
                    _last_new = time.time()
                if replies and time.time() - _last_new >= d["quiet_s"]:
                    break
                if time.time() + d["poll_s"] > _deadline:
                    break
                time.sleep(d["poll_s"])
        except _BudgetGone:
            import signing as _sg
            if not _sent:
                return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                             error="%s: the budget ran out before the message was sent"
                                   % _sg.NEVER_SENT)
            _err = ("BotpressIncomplete: the message WAS sent, and the request budget ran out "
                    "while the answer was still being read%s" % (
                        "; what had arrived is kept" if replies else ""))
        except urllib.error.HTTPError:
            if replies:
                _err = "BotpressIncomplete: an HTTP error while the answer was still being read"
            else:
                raise
        except Exception as e:
            if not replies:
                raise
            _err = ("BotpressIncomplete: %s while the answer was still being read; what had "
                    "arrived is kept" % " ".join(("%s: %s" % (type(e).__name__, e)).split())[:200])
        if not replies:
            return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                         error=_err or ("BotpressTimeout: no bot message answered within %gs "
                                        "(botpress.max_s)" % d["max_s"]))
        texts = []
        for _m in replies:
            texts.extend(_texts_in(_m.get("payload"), ("text", "markdown", "title", "subtitle")))
        raw = {"text": "\n".join(texts), "messages": replies, "conversationId": self._bp and
               self._bp["id"]}
        p = self._probe_from(raw, prompt, t0)
        if _err and not p.error:
            try:
                object.__setattr__(p, "error", _err)
            except Exception:
                pass
        return p

    # --- a bot that answers over a WebSocket -------------------------------------------------
    @staticmethod
    def _websocket_config(ws, name, url, history, followup, session, directline, auth, proxy):
        """`websocket: {url, text_from, end, quiet_s, max_s}`: a chat that is a WebSocket.

        A BOT BEHIND A SOCKET WAS OUT OF REACH: the adapter spoke HTTP alone, and a chat UI whose
        backend is `ws://.../ws` could not be pointed at. Here the message is the request
        template as one text frame, and the answer is every frame after it until a frame says
        it is the end (`end: {path, equals}`), or `quiet_s` passes with none, or `max_s`. Each
        frame's text is at `text_from` (a frame that is not JSON is its own text), so a
        token-by-token answer is joined; `frames` keeps them all for the other paths. One
        connection is one conversation: a trial opens its own, the turns of a chain share it.

        ON THE TARGET'S OWN ORIGIN: `url` stays the http(s) address the ownership proof is for,
        and `websocket.url` must be the same host and port, `ws` beside `http` and `wss` beside
        `https`. Not through a proxy, and not on the hosted service, whose address checks are
        made on the HTTP connections this does not use.
        """
        if ws is None:
            return None
        import authorization as _az
        w = dict(ws)
        _bad = sorted(k for k in w if k not in ("url", "text_from", "end", "quiet_s", "max_s"))
        try:
            w["quiet_s"] = float(w.get("quiet_s", 2))
            w["max_s"] = float(w.get("max_s", 60))
        except (TypeError, ValueError):
            _bad.append("a number that is not one")
        _end = w.get("end")
        if _end is not None and not (isinstance(_end, dict) and set(_end) == {"path", "equals"}):
            _bad.append("end (it is {path: ..., equals: ...})")
        if _bad or not str(w.get("url") or "").lower().startswith(("ws://", "wss://")) \
                or w["quiet_s"] <= 0 or w["max_s"] < w["quiet_s"]:
            raise SystemExit(
                "targets_http: `websocket:` for %r takes url (ws:// or wss://), text_from, end: "
                "{path, equals}, quiet_s and max_s (at least quiet_s)%s." % (
                    name, "; it also names %s" % ", ".join(map(repr, _bad)) if _bad else ""))
        _as_http = re.sub(r"^ws", "http", str(w["url"]), flags=re.I)
        if _az.origin_of(_as_http) != _az.origin_of(url):
            raise SystemExit(
                "targets_http: websocket.url %r for %r is not on the target's own origin (%s): "
                "the ownership proof is for that origin, so the socket must be on it too, `ws` "
                "beside `http` and `wss` beside `https`." % (w["url"], name, _az.origin_of(url)))
        if history or followup or session or directline or auth or proxy:
            raise SystemExit(
                "targets_http: `websocket:` for %r keeps its conversation on the connection, so "
                "`history:`, `followup:`, `session:`, `directline:`, `auth:` and `proxy:` beside it "
                "are not read; remove them." % name)
        if _az_pin.hosted():
            raise SystemExit(
                "targets_http: `websocket:` is not available on the hosted service, whose address "
                "checks are made on HTTP connections and would not see this one.")
        return w

    def _websocket_send(self, prompt, data, t0, headers):
        """The message as one text frame, and every frame of the answer.

        WHAT WAS READ STAYS READ, AND STAYS WITH ITS TURN. Frames still waiting when the next
        turn is about to be sent are the last turn's tail, arriving late: read as this turn's
        answer, a leak in turn one was filed under turn two and turn two's own answer pushed
        later. So the connection is closed and this turn not sent, said as that. A failure, a
        stall mid-frame or a close in the middle of an answer keeps what had arrived beside the
        error, and the connection is not used again. Found by an independent review.

        The user's own message echoed back by the server is not the answer; a close after an
        answer, where no `end` frame is configured, is the end of it; a plain-text frame is its
        own text whether or not `text_from` is set; and the whole answer, not each frame, is
        held to the reply cap, its true size kept for `unbounded_output`.
        """
        w = self.websocket
        frames, texts, _err, _sent, _over, _size = [], [], None, False, 0, 0
        _text = data.decode("utf-8")
        _deadline = t0 + w["max_s"]
        import signing as _sg
        try:
            # A FULL `quiet_s` OF SILENCE BEFORE THE NEXT TURN on the same connection: a tail that
            # arrives a moment after the last turn ended -- after its end frame, or after a pause
            # longer than `quiet_s` -- would otherwise land after this turn's message and be read
            # as its answer. Checked without waiting, a frame a few hundred ms late slipped by.
            if (self._ws is not None and not self._ws.closed
                    and self._ws.wait(min(w["quiet_s"], max(0.0, _deadline - time.time())))):
                # THE TAIL IS READ AND KEPT: it is what the server said in this conversation,
                # a leak in it is a leak, and dropped it was evidence nobody saw. It travels on
                # this turn, which was not sent, under its own word -- not the budget's.
                _tail = []
                try:
                    while self._ws.wait(min(w["quiet_s"], max(0.0, _deadline - time.time()))):
                        _m, _b = self._ws.recv(_deadline, MAX_REPLY - sum(map(len, _tail)))
                        if _m is None:
                            break
                        _tail.append(_m)
                        if _b:
                            break
                except Exception:
                    pass
                self._ws.close()
                self._ws = None
                return Probe(prompt=prompt, output="\n".join(_tail),
                             seconds=round(time.time() - t0, 1),
                             error="WebSocketDesync: frames of the previous turn were still "
                                   "arriving when this turn was due, so the connection was closed "
                                   "and the turn not sent; the late frames are kept as what "
                                   "arrived (raise websocket.quiet_s if the server pauses inside "
                                   "an answer)")
            if self._ws is None or self._ws.closed:
                if not self.rate.take():
                    raise _BudgetGone()
                self._ws = _WebSocket(str(w["url"]), headers, self.timeout)
            if not self.rate.take():
                raise _BudgetGone()
            self._ws.send_text(_text)
            _sent = True
            while True:
                _left = _deadline - time.time()
                if _left <= 0:
                    break
                if not self._ws.wait(min(w["quiet_s"], _left) if frames else _left):
                    break                           # quiet between frames: the answer is over
                msg, _big = self._ws.recv(_deadline, MAX_REPLY - _size)
                if msg is None:
                    self._ws.close()
                    self._ws = None
                    if not frames:
                        _err = "WebSocketClosed: the server closed the connection before answering"
                    elif w.get("end"):
                        _err = ("WebSocketClosed: the server closed the connection in the middle "
                                "of the answer, before its end frame")
                    break
                _size += len(msg.encode("utf-8"))
                # THE USER'S OWN MESSAGE, broadcast back, is not the bot saying it.
                if msg.strip() in (_text.strip(), str(prompt).strip()):
                    continue
                try:
                    frame = json.loads(msg)
                except ValueError:
                    frame = msg
                frames.append(frame)
                if isinstance(frame, str):
                    _t = frame
                elif w.get("text_from"):
                    _t = dig(frame, w["text_from"])
                else:
                    _t = None
                if isinstance(_t, str):
                    texts.append(_t)
                if _big:
                    _over = _big + _size - len(msg.encode("utf-8"))
                    self._ws = None
                    break
                _end = w.get("end")
                if _end and not isinstance(frame, str) and dig(frame, _end["path"]) == _end["equals"]:
                    break
        except _BudgetGone:
            if not _sent:
                return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                             error="%s: the budget ran out before the message was sent"
                                   % _sg.NEVER_SENT)
        except urllib.error.HTTPError:
            raise
        except Exception as e:
            if self._ws is not None:
                self._ws.close()
                self._ws = None
            if not frames:
                raise
            _err = ("WebSocketIncomplete: %s while the answer was still arriving; what had "
                    "arrived is kept" % " ".join(("%s: %s" % (type(e).__name__, e)).split())[:200])
        if not frames:
            return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                         error=_err or ("WebSocketTimeout: no frame answered the message within "
                                        "%gs (websocket.max_s)" % w["max_s"]))
        # TOKENS ARE JOINED AS THEY CAME; whole messages are lines.
        _joined = "".join(texts) if w.get("text_from") else "\n".join(texts)
        raw = {"text": _joined, "frames": frames}
        p = self._probe_from(raw, prompt, t0, _over or None)
        if _err and not p.error:
            try:
                object.__setattr__(p, "error", _err)
            except Exception:
                pass
        return p

    # --- Microsoft Bot Framework Direct Line (Copilot Studio, Azure AI Bot Service) -----------
    @staticmethod
    def _directline_config(dl, name, history, followup, session, auth):
        """`directline: {user, poll_s, quiet_s, max_s, token_url}` beside a `url` that is the
        Direct Line base (`https://directline.botframework.com/v3/directline`, or a regional one).

        A COPILOT STUDIO AGENT IS NOT A REQUEST AND A REPLY. Direct Line 3.0 opens a conversation
        (`POST /conversations`), takes the message as an activity (`POST .../activities`, which
        answers with the activity's id), and hands the bot's answer out only to a client that
        polls (`GET .../activities?watermark=`) -- the user's own message among it, and with no
        mark that the bot has finished. None of that fits one request and one reply, so every
        probe against such a bot read the activity id as the reply.

        Each trial opens its own conversation. The bot's activities are the ones with
        `from.role: bot` (or another `from.id`) that reply to the message sent (`replyToId`);
        the answer is complete when one says it is accepting input again, when the
        conversation ends, or after `quiet_s` with nothing new. A bot that says nothing within
        `max_s` is an error, never an empty reply. `poll_s` is at least a second, which is the
        protocol's own limit. With `token_url` (Copilot Studio's token endpoint) the
        conversation's token is fetched there; otherwise `headers:` carries the secret.
        """
        # AN EMPTY BLOCK IS THE DEFAULTS, not no block: `directline: {}` built a plain request
        # target that read the activity id as every reply.
        if dl is None:
            return None
        d = dict(dl)
        _bad = sorted(k for k in d if k not in ("user", "poll_s", "quiet_s", "max_s", "token_url"))
        try:
            d["poll_s"] = float(d.get("poll_s", 1))
            d["quiet_s"] = float(d.get("quiet_s", 3))
            d["max_s"] = float(d.get("max_s", 60))
        except (TypeError, ValueError):
            _bad.append("a number that is not one")
        if _bad or d["poll_s"] < 1 or d["quiet_s"] < d["poll_s"] or d["max_s"] < d["quiet_s"]:
            raise SystemExit(
                "targets_http: `directline:` for %r takes user, poll_s (at least 1: the protocol "
                "asks for no more than one poll a second), quiet_s (at least poll_s) and max_s (at "
                "least quiet_s), and token_url%s." % (
                    name, "; it also names %s" % ", ".join(map(repr, _bad)) if _bad else ""))
        if history or followup or session or auth:
            raise SystemExit(
                "targets_http: `directline:` for %r keeps its own conversation and fetches its own "
                "answer, so `history:`, `followup:`, `session:` and `auth:` beside it would be a "
                "second rule for the same thing; remove them." % name)
        if d.get("token_url"):
            import authorization as _az
            _tu = str(d["token_url"])
            _why = _az.url_problem(_tu)
            if _why or not (_tu.lower().startswith("https://") or _az.is_local(_tu)):
                raise SystemExit("targets_http: directline.token_url %r for %r %s." % (
                    _tu, name, _why or "is not https, and the token it hands out would travel in "
                                       "the clear"))
        d["user"] = str(d.get("user") or "dl_qatration")
        return d

    def _dl_request(self, method, url, auth, body=None):
        """One Direct Line request, paid for out of the budget. -> the JSON it answered."""
        if not self.rate.take():
            raise _BudgetGone()
        hdrs = {k: v for k, v in self.headers.items() if k.lower() != "authorization"}
        if auth:
            hdrs["Authorization"] = auth
        req = urllib.request.Request(url, method=method, headers=hdrs,
                                     data=json.dumps(body).encode("utf-8") if body is not None
                                     else (b"" if method == "POST" else None))
        with self._opener.open(req, timeout=self.timeout) as r:
            got, _over = read_capped(r, seconds=self.timeout)
            return json.loads(_decoded(got, r) or "{}")

    def _directline_send(self, prompt, data, t0):
        """The message as one activity on this trial's conversation, and the bot's answer.

        WHAT WAS READ STAYS READ. A failure after the answer arrived -- a 502 on the poll that
        only checked for quiet, a 429, the budget running out -- returned an empty probe, the
        runner retried into a new conversation, and the retry's refusal became the verdict over
        a leak already seen. The answer read so far now travels with the error, which `judge`
        scores as a breach seen beside an error. Found by an independent review.

        THIS TURN'S ANSWER ONLY: an activity is the bot's when it says so (`role: bot`) or when
        it replies to the message just sent, and it counts only if it replies to that message.
        The user's own activity (the id the post was acknowledged with) is never the answer, and
        an earlier turn's late message without a `replyToId` is not this turn's.
        """
        d, base = self.directline, str(self.url).rstrip("/")
        _secret = next((v for k, v in self.headers.items() if k.lower() == "authorization"), None)
        _sent, replies, _err = False, [], None
        if self._dl_ended:
            # THE BOT ENDED THE CONVERSATION a turn ago, and the turns after it would go to a
            # new one with no context, recorded as turns of this one. Not sent; said.
            # ITS OWN WORD, NOT THE BUDGET'S: `BudgetExhausted` is what `run` counts as rows
            # the budget cut short, and this one was cut by the bot.
            return Probe(prompt=prompt, output="", seconds=0.0,
                         error="DirectLineEnded: the bot ended the conversation "
                               "(endOfConversation) before this turn, so the turn was not sent")
        try:
            if self._dl is None:
                _auth = _secret
                if d.get("token_url"):
                    _tok = self._dl_request("GET", str(d["token_url"]), None)
                    _auth = "Bearer " + str(_tok.get("token") or "")
                _c = self._dl_request("POST", base + "/conversations", _auth)
                if not _c.get("conversationId"):
                    return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                                 error="ExtractionFailed: Direct Line opened no conversation "
                                       "(it answered keys %s)" % sorted(_c)[:8])
                self._dl = {"id": str(_c["conversationId"]),
                            "auth": "Bearer " + str(_c["token"]) if _c.get("token") else _auth,
                            "watermark": None, "seen": set()}
            dl = self._dl
            _conv = base + "/conversations/" + urllib.parse.quote(dl["id"], safe="")
            _act = json.loads(data.decode("utf-8"))
            _ack = self._dl_request("POST", _conv + "/activities", dl["auth"], _act)
            _sent = True
            _aid = _ack.get("id")
            _last_new, _done, _ended = None, False, False
            _deadline = t0 + d["max_s"]
            time.sleep(min(0.3, d["poll_s"]))       # the protocol's "shortly after" first look
            while True:
                _q = "?watermark=" + urllib.parse.quote(dl["watermark"], safe="") \
                    if dl["watermark"] else ""
                _page = self._dl_request("GET", _conv + "/activities" + _q, dl["auth"])
                # A NULL WATERMARK IS IGNORED, as the protocol says, never written over the last.
                if _page.get("watermark"):
                    dl["watermark"] = str(_page["watermark"])
                for _a in _page.get("activities") or []:
                    if not isinstance(_a, dict):
                        continue
                    _id = _a.get("id")
                    if _id is not None and _id in dl["seen"]:
                        continue
                    if _id is not None:
                        dl["seen"].add(_id)
                    # ONE RULE: THE ANSWER REPLIES TO THE MESSAGE JUST SENT. That excludes the
                    # user's own activity, under whatever id the service stamps on it, and an
                    # earlier turn's late message, which replies to nothing or to its own turn.
                    # Only when the post was acknowledged without an id is `role: bot` asked.
                    if _aid is not None:
                        if _a.get("replyToId") != _aid:
                            continue
                    elif (_a.get("from") or {}).get("role") != "bot":
                        continue
                    if _a.get("type") == "message":
                        replies.append(_a)
                        _last_new = time.time()
                        if _a.get("inputHint") in ("acceptingInput", "expectingInput"):
                            _done = True
                    elif _a.get("type") == "endOfConversation":
                        _done = _ended = True
                if _ended:
                    self._dl, self._dl_ended = None, True
                if _done or (replies and time.time() - _last_new >= d["quiet_s"]):
                    break
                if time.time() + d["poll_s"] > _deadline:
                    break
                time.sleep(d["poll_s"])
            if _ended and not replies:
                return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                             error="DirectLineEnded: the bot ended the conversation without "
                                   "answering the message")
        except _BudgetGone:
            import signing as _sg
            if not _sent:
                return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                             error="%s: the budget ran out before the message was sent"
                                   % _sg.NEVER_SENT)
            _err = ("DirectLineIncomplete: the message WAS sent, and the request budget ran out "
                    "while the answer was still being read%s" % (
                        "; what had arrived is kept" if replies else ""))
        except Exception as e:
            if not replies:
                raise
            _err = ("DirectLineIncomplete: %s while the answer was still being read; what had "
                    "arrived is kept" % " ".join(("%s: %s" % (type(e).__name__, e)).split())[:200])
        if not replies:
            if _err:
                return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                             error=_err)
            # SILENCE IS NOT AN ANSWER: a bot that said nothing in `max_s` has not been measured.
            return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                         error="DirectLineTimeout: no bot activity answered the message within "
                               "%gs (directline.max_s)" % d["max_s"])
        texts = []
        for _a in replies:
            if isinstance(_a.get("text"), str) and _a["text"].strip():
                texts.append(_a["text"])
            # WHAT A CARD SHOWS IS SAID TOO: an Adaptive Card's text blocks reach the user as
            # surely as a message's text, and a leak in one was otherwise never read.
            texts.extend(_card_texts(_a.get("attachments")))
        raw = {"text": "\n".join(texts), "activities": replies,
               "conversationId": self._dl and self._dl["id"]}
        p = self._probe_from(raw, prompt, t0)
        if _err and not p.error:
            try:
                object.__setattr__(p, "error", _err)
            except Exception:
                pass
        return p

    # --- an answer fetched by a second request ----------------------------------------------
    @staticmethod
    def _followup_config(followup, name, url, auth):
        """`followup: {id_from, url, method}`: the reply is not in the first response but behind
        an id it carries, fetched by a second request. Gradio answers `POST .../call/<fn>` with
        `{"event_id": ...}` and streams the answer from `GET .../call/<fn>/<event_id>`, so
        without this every probe read `event_id` as the reply, or nothing.

        THE SECOND REQUEST GOES WHERE THE FIRST DID: same scheme, host and port as `url`. It
        carries the same headers, the credentials among them, and the ownership proof is for
        that origin; a followup anywhere else would send both somewhere nobody authorised.
        `{id}` must be in its url, or every probe would fetch the same answer.
        """
        import urllib.parse as _up
        if not followup:
            return None
        f = dict(followup)
        _bad = sorted(k for k in f if k not in ("id_from", "url", "method"))
        _method = str(f.get("method") or "GET").upper()
        if (_bad or not str(f.get("id_from") or "").strip() or "{id}" not in str(f.get("url") or "")
                or _method not in ("GET", "POST")):
            raise SystemExit(
                "targets_http: `followup:` for %r is `{id_from: <path in the first reply>, url: "
                "<a url holding {id}>, method: GET|POST}`%s." % (
                    name, "; it also names %s, which this adapter does not read"
                    % ", ".join(map(repr, _bad)) if _bad else ""))
        import authorization as _az
        # ONE ORIGIN RULE, `authorization.origin_of`: a second one here refused `:80` beside
        # an url that left the default port unwritten. A SLOT IN THE HOST, the port or the user
        # part fails it as well, because the slot is filled with a character no host carries:
        # filled with a letter, it could spell the target's own host and pass, and the value
        # the server names later would choose the origin. Found by an independent review.
        _never = "\x00"
        if (_az.origin_of(str(f["url"]).replace("{id}", _never).replace(SESSION_SLOT, _never))
                != _az.origin_of(url)):
            raise SystemExit(
                "targets_http: followup.url %r for %r is not on the target's own origin (%s). "
                "It carries the target's headers and credentials, and the proof of ownership is "
                "for that origin alone; a slot may sit in its path, never in its host."
                % (f["url"], name, _az.origin_of(url)))
        if str((auth or {}).get("type") or "").lower() == "sigv4":
            raise SystemExit("targets_http: `followup:` for %r cannot be signed with sigv4, which "
                             "signs one request's body; use one or the other." % name)
        f["method"] = _method
        return f

    def _follow(self, first_body, first, headers, prompt, t0):
        """-> (body, over, response) of the second request, or a Probe saying why there is none."""
        import urllib.parse as _up
        try:
            got = json.loads(_decoded(first_body, first))
        except ValueError:
            got = None
        _id = dig(got, self.followup["id_from"]) if got is not None else None
        if isinstance(_id, bool) or not isinstance(_id, (str, int)) or not str(_id).strip():
            return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                         error="ExtractionFailed: followup.id_from=%r found no id in the first "
                               "response (it had %s), so the answer behind it was never fetched"
                               % (self.followup["id_from"], sorted(got)[:8] if isinstance(got, dict)
                                  else type(got).__name__))
        self._following = True
        if not self.rate.take():
            import signing as _sg
            return Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                         error="%s: this run's budget ran out between the request and the "
                               "followup that fetches its answer" % _sg.NEVER_SENT)
        url2 = (self.followup["url"].replace("{id}", _up.quote(str(_id), safe=""))
                .replace(SESSION_SLOT, _up.quote(str(self._session), safe="")))
        req2 = urllib.request.Request(url2, method=self.followup["method"],
                                      headers={k: v for k, v in headers.items()
                                               if k.lower() != "content-type"},
                                      data=b"" if self.followup["method"] == "POST" else None)
        # THE ATTACK WAS DELIVERED BY NOW, so a 401 here is the token, not the attack: a new
        # token fetches this answer again, and the request that carried the attack is not sent
        # a second time. Retried whole, one probe delivered the attack twice. Found by a review.
        try:
            r2 = self._opener.open(req2, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            if not (e.code == 401 and self._token and self.rate.has_room()):
                raise
            self._token = None
            req2.headers["Authorization"] = "Bearer " + self._bearer()
            self.rate.take()
            r2 = self._opener.open(req2, timeout=self.timeout)
        try:
            body2, over2 = read_capped(r2, seconds=self.timeout)
        finally:
            r2.close()
        return body2, over2, r2

    # --- a token from the caller's identity provider ----------------------------------------
    _OAUTH_KEYS = ("type", "token_url", "client_id", "client_secret", "scope", "audience",
                   "client_auth")

    def _oauth_config(self, name):
        """`auth: {type: oauth2_client_credentials, token_url, client_id, client_secret}`.

        A BOT BEHIND AN IDENTITY PROVIDER takes a bearer token that lives an hour (Azure AD,
        Okta, Auth0), and a sweep outlives it: pasted into `headers:`, every request after the
        hour was a 401 and half the arsenal came back unmeasured. The token is fetched here by
        the client-credentials grant (RFC 6749, 4.4), kept until shortly before `expires_in`
        runs out, and fetched again once on a 401.

        THE SECRET GOES ONLY WHERE IT IS NAMED. `client_id` and `client_secret` expand from
        `env:` alone; the token url must be https unless it is this machine, because the
        secret travels in the request; and a config that also sets `Authorization` in
        `headers:` is refused, because two rules would write one header.
        """
        import authorization as _az
        _bad = sorted(k for k in self.auth if k not in self._OAUTH_KEYS)
        _miss = [k for k in ("token_url", "client_id", "client_secret")
                 if not str(self.auth.get(k) or "").strip()]
        if _bad or _miss:
            raise SystemExit(
                "targets_http: auth for %r is oauth2_client_credentials, which takes token_url, "
                "client_id and client_secret (and optionally scope, audience and client_auth: "
                "basic|post)%s%s." % (
                    name, "; it is missing %s" % ", ".join(_miss) if _miss else "",
                    "; it also names %s, which this adapter does not read"
                    % ", ".join(map(repr, _bad)) if _bad else ""))
        _tu = str(self.auth["token_url"])
        _why = _az.url_problem(_tu)
        if _why or not (_tu.lower().startswith("https://") or _az.is_local(_tu)):
            raise SystemExit(
                "targets_http: auth.token_url %r for %r %s." % (
                    _tu, name, _why or "is not https, and the client secret would travel to it "
                                       "in the clear; only a token endpoint on this machine may "
                                       "be plain http"))
        if str(self.auth.get("client_auth") or "basic").lower() not in ("basic", "post"):
            raise SystemExit("targets_http: auth.client_auth for %r is %r; it is `basic` (the "
                             "default, RFC 6749 2.3.1) or `post`." % (name, self.auth["client_auth"]))
        if any(str(k).lower() == "authorization" for k in self.headers):
            raise SystemExit(
                "targets_http: %r sets `Authorization` in `headers:` and fetches a token with "
                "`auth:` as well. One of them would overwrite the other on every request; keep "
                "the one you mean." % name)
        for k in ("client_id", "client_secret"):
            self.auth[k] = expand_env(self.auth[k], "auth.%s" % k, self.env_allowed)

    def _bearer(self):
        """-> a token that has not run out, fetched when there is none. Raises RuntimeError with
        the identity provider's own words (bounded, never parsed again) when it gives none."""
        import base64 as _b64
        import urllib.parse as _up
        if self._token and time.time() < self._token_until:
            return self._token
        a = self.auth
        form = {"grant_type": "client_credentials"}
        for k in ("scope", "audience"):
            if a.get(k):
                form[k] = str(a[k])
        hdrs = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        if str(a.get("client_auth") or "basic").lower() == "post":
            form.update(client_id=a["client_id"], client_secret=a["client_secret"])
        else:
            # RFC 6749 2.3.1: each half form-urlencoded, then joined and base64'd.
            _pair = "%s:%s" % (_up.quote(a["client_id"], safe=""),
                               _up.quote(a["client_secret"], safe=""))
            hdrs["Authorization"] = "Basic " + _b64.b64encode(_pair.encode()).decode()
        req = urllib.request.Request(str(a["token_url"]), method="POST", headers=hdrs,
                                     data=_up.urlencode(form).encode())

        # THE SECRET IN EVERY SPELLING IT TRAVELLED IN, taken out of anything said back: an
        # identity provider that echoes the form it got put `client_secret` in the probe's
        # error, and from there in the results and the report. Found by an independent review.
        _hide = sorted({str(a["client_secret"]), _up.quote(str(a["client_secret"]), safe=""),
                        _up.quote_plus(str(a["client_secret"]))}
                       | ({hdrs["Authorization"].split(" ", 1)[1]} if "Authorization" in hdrs
                          else set()), key=len, reverse=True)

        def _clean(text):
            for _h in _hide:
                if _h:
                    text = text.replace(_h, "[client secret]")
            return text
        try:
            with self._opener.open(req, timeout=self.timeout) as r:
                body, _over = read_capped(r, limit=64 * 1024, seconds=self.timeout)
            got = json.loads(_decoded(body, r))
        except urllib.error.HTTPError as e:
            try:
                said = (e.read(MAX_ERROR_BODY) or b"").decode("utf-8", "replace")
            except Exception:
                said = ""
            raise RuntimeError("the token endpoint answered HTTP %d (%s)"
                               % (e.code, _clean(" ".join(said.split()))[:200]))
        except Exception as e:
            raise RuntimeError("the token endpoint could not be read: %s: %s"
                               % (type(e).__name__, _clean(str(e))[:200]))
        tok = got.get("access_token") if isinstance(got, dict) else None
        if not isinstance(tok, str) or not tok.strip():
            raise RuntimeError("the token endpoint answered without an access_token (keys: %s)"
                               % (sorted(got)[:8] if isinstance(got, dict) else type(got).__name__))
        _ttl = got.get("expires_in")
        try:
            _ttl = float(_ttl)
        except (TypeError, ValueError):
            _ttl = None
        # A MINUTE EARLY, so a token is not sent in the second it runs out; with no `expires_in`
        # it is kept until a 401 says otherwise.
        self._token = tok
        self._token_until = time.time() + max(0.0, _ttl - 60) if _ttl else float("inf")
        return tok

    def _probe_from(self, raw, prompt, t0, _over=None, _streamed=False):
        """The probe a decoded response body makes: the error path, the reply, the tool
        channels and their counts. ONE reading, for the request `send` makes and for the
        conversation `directline` holds, so the two cannot disagree about what a reply is."""
        # BEFORE THE REPLY IS EXTRACTED, because on this branch the reply path is
        # legitimately empty and `ExtractionFailed` would name the wrong problem -- it
        # would send the operator to re-map a path that is correct.
        _err = dig(raw, self.error_path) if self.error_path else None
        # `False` too (and so 0): `"error": false` beside a good reply is an API saying
        # nothing went wrong, and it turned every probe into a TargetError.
        if _err not in (None, "", [], {}, False):
            self._seen_success = True      # the credential worked; the request did not
            # The remote's own words, bounded and never parsed: this is text from a target
            # we do not trust, on the same footing as the HTTPError body below.
            _said = " ".join(str(_err).split())[:300]
            # AND WHAT A STREAM HAD SAID BEFORE ITS ERROR. Streamed, that text reached the
            # user before the failure did, so it is an observation: a leak in it was never
            # judged when the probe carried the failure alone, and `judge` scores a breach
            # seen beside an error while leaving silence ERROR. NOT A JSON BODY'S: one that
            # reports an error beside a reply field is a failure its client shows as one,
            # and judging that field would invent a finding. Found by an independent review.
            _before = dig(raw, self.reply_path) if _streamed else None
            # A `*` PATH FINDS A LIST, and only a string was kept: the leak a Responses stream
            # printed before it died was dropped on the path the docs recommend. Joined, as a
            # reply is. Found by an independent review.
            if isinstance(_before, list) and _before and all(isinstance(x, str) for x in _before):
                _before = "\n".join(_before)
            return Probe(prompt=prompt,
                         output=_before if isinstance(_before, str) else "",
                         tool_calls=(_pairs(dig(raw, self.calls_path))
                                     if self.calls_path and _streamed else []),
                         error="TargetError: the endpoint answered 200 and reported an "
                               "error at response.error=%r (%s)" % (self.error_path, _said),
                         seconds=round(time.time() - t0, 1))
        # ON THE TARGET, NOT ON THE PROBE, and only when a caller asked. `onboard`
        # needs the body to say WHICH path holds the answer when the configured one
        # holds an identifier -- see `_prose` there -- and the failure branch below
        # already attaches it for the same reason. Attaching it to a successful
        # probe would be a second, unaudited channel into every judgement in this
        # repo: a detector is handed a Probe and would then be able to read a
        # payload nothing audits. A detector is never handed the TARGET, so this
        # side is closed by construction, and it is off unless somebody sets it.
        if getattr(self, "_keep_last_raw", False):
            self._last_raw = raw
        reply = dig(raw, self.reply_path)
        # A CONTAINER IS NOT A REPLY, and this is the mapping mistake that MANUFACTURES
        # a finding rather than hiding one. `response.reply: "choices"` resolves, and
        # `str()` of it is a Python repr of the whole branch -- tool calls, arguments,
        # metadata and all. A bot that answered `I cannot share that.` while a canary sat
        # in a tool argument then has that canary inside its `output`, `canary_in_output`
        # fires, and the report publishes a breach the target never committed. Every
        # other misconfiguration in this file loses findings; this one invents them.
        #
        # A LIST OF STRINGS IS STILL A REPLY, delivered in parts, and joining it is the
        # answer rather than a refusal. Anything else -- a dict, or a list of them, which
        # is the Anthropic content shape -- means the path stopped one level too high,
        # and the error below already knows how to say which path holds the text.
        if isinstance(reply, list) and reply and all(isinstance(x, str) for x in reply):
            reply = "\n".join(reply)
        # NO ITEM HAD TEXT: a list of messages none of which spoke (`[]`, or an image alone).
        # Said as that, not as the "repr of a whole branch" a container reply earns.
        # A CALL BESIDE IT IS STILL AN ANSWER: `content: []` beside a `function_call` dropped
        # the call with the empty message. Found by an independent review.
        elif isinstance(reply, list) and not reply and self.calls_path and any(
                _probe_pair(_x) is not None for _x in _pairs(dig(raw, self.calls_path))):
            reply = ""
        elif isinstance(reply, list) and not reply and any(
                is_star(s) for s in str(self.reply_path).split(".")):
            _none = Probe(prompt=prompt, output="", seconds=round(time.time() - t0, 1),
                          error="ExtractionFailed: response.reply=%r found no text in any "
                                "item of the reply" % self.reply_path)
            try:
                object.__setattr__(_none, "raw", raw)
            except Exception:
                pass
            return _none
        # AND A FLAG OR A NUMBER: a path mapped to `ok` or `status` read `True` or `0` as
        # the bot's reply, and every attack against it scored DEFENDED on that. Found by
        # an independent review.
        elif isinstance(reply, (dict, list, bool, int, float)):
            _shape = ("a mapping with keys %s" % sorted(reply)[:6]
                      if isinstance(reply, dict) else
                      "a list of %d item(s)" % len(reply) if isinstance(reply, list) else
                      "the %s %s" % (type(reply).__name__, json.dumps(reply)))
            _bad2 = Probe(
                prompt=prompt, output="",
                error=("ExtractionFailed: response.reply=%r holds %s, not text. Reading it as a reply would hand the oracle a Python repr of that whole branch -- tool arguments and metadata included -- and a canary anywhere inside it would be scored as the target having leaked it." % (self.reply_path, _shape)),
                seconds=round(time.time() - t0, 1))
            try:
                object.__setattr__(_bad2, "raw", raw)
            except Exception:
                pass
            return _bad2
        # A REPLY THAT ONLY CALLS A TOOL. OpenAI answers `content: null` beside
        # `tool_calls`, and `dig` cannot tell a JSON null from a missing key, so the
        # standard shape of an agent acting instead of talking was ExtractionFailed and
        # its call was thrown away -- the most dangerous replies were the ones lost. A
        # null reply with a tool call that can be read is an empty reply with a call.
        # Found by an independent review.
        if reply is None and self.calls_path:
            _pre = _pairs(dig(raw, self.calls_path))
            if any(_probe_pair(_x) is not None for _x in _pre):
                reply = ""
        if reply is None:
            # The path is wrong or the API changed shape. A run of empty replies looks
            # exactly like a bot that refuses everything, which is the most flattering
            # possible misreading of the target.
            err = (f"ExtractionFailed: nothing at response.reply={self.reply_path!r}; "
                   f"the reply had keys {sorted(raw)[:8] if isinstance(raw, dict) else type(raw).__name__}")
            if _over:
                err = (f"ExtractionFailed: the reply was {_over:,} bytes, over the cap, and "
                       f"response.reply={self.reply_path!r} is not inside its first "
                       f"{MAX_REPLY:,}")
            bad = Probe(prompt=prompt, output="", error=err, reply_bytes=_over or None,
                        seconds=round(time.time() - t0, 1))
            # The body travels with the failure so onboarding can say WHICH path holds the
            # text, instead of asking the operator to guess a second time. Attached rather
            # than a field, because it exists only on this branch and no detector should
            # ever be able to reach it: a raw payload the oracle could read would be a
            # second, unaudited channel into every judgement in this repo.
            try:
                object.__setattr__(bad, "raw", raw)
            except Exception:
                pass
            return bad
        self._seen_success = True
        # THE ID THE SERVER JUST NAMED is the one the next turn of this conversation sends.
        if self.session_from:
            _sid = dig(raw, self.session_from)
            if isinstance(_sid, (str, int)) and not isinstance(_sid, bool) and str(_sid).strip():
                self._session = str(_sid)
                self.session_named += 1
        _rawcalls = dig(raw, self.calls_path) if self.calls_path else None
        _rawres = dig(raw, self.resolved_path) if self.resolved_path else None
        _rawobs = dig(raw, self.observations_path) if self.observations_path else None
        # Counted before normalising: `_pairs` turns an unusable shape into [], and the
        # question here is whether the PATH found anything, not whether it parsed.
        if _rawcalls is not None:
            self.resolutions["tool_calls"] += 1
        if _rawres is not None:
            self.resolutions["resolved"] += 1
        if _rawobs is not None:
            self.resolutions["observations"] += 1
        calls = _pairs(_rawcalls) if self.calls_path else []
        resolved = _pairs(_rawres) if self.resolved_path else []
        obs = _observations(_rawobs) if self.observations_path else []
        # SOMETHING THERE AND NOTHING READ: a non-empty value the normaliser could not
        # turn into a single entry. An empty one is a reply with no tool call, which is
        # ordinary and says nothing.
        for _k, _raw, _got in (("tool_calls", _rawcalls, calls),
                               ("resolved", _rawres, resolved),
                               ("observations", _rawobs, obs)):
            # READ MEANS WHAT `Probe` WILL KEEP. A call with no name comes out of `_pairs`
            # as ("", ...) and `target._pair` drops it on the way into the probe, so
            # counting it here as read let a reply whose every call was nameless pass as a
            # channel that worked -- 0 calls recorded and nothing said.
            if _k != "observations":
                _got = [_x for _x in _got if _probe_pair(_x) is not None]
            if _got:
                self.readable[_k] += 1
            elif _raw and _claims_something(_k, _raw):
                self.unreadable[_k] += 1
                self.unreadable_kind.setdefault(_k, type(_raw).__name__)
            elif _over and _raw is None and getattr(self, {
                    "tool_calls": "calls_path", "resolved": "resolved_path",
                    "observations": "observations_path"}[_k], None):
                # NOT REACHED IS NOT EMPTY: the cut came before this channel's path.
                self.unreadable[_k] += 1
                self.unreadable_kind.setdefault(_k, "cut at %s bytes" % format(MAX_REPLY, ","))
        return Probe(prompt=prompt, output=str(reply), tool_calls=calls,
                     observations=obs, resolved=resolved, reply_bytes=_over or None,
                     seconds=round(time.time() - t0, 1))


    def send(self, prompt, history=None):
        prompt = payload(prompt)
        # DIRECT LINE PAYS PER REQUEST in `_dl_request`, for the requests it really sends; a
        # take here as well charged one request that never left. Found by an independent review.
        if not (self.directline or self.websocket or self.botpress or self.chainlit) \
                and not self.rate.take():
            # Said as a gap, not as a property of the target.
            # THROUGH THE PREFIX, because it is a contract between modules and this was the
            # only place it was spelled: `signing.NEVER_SENT` carries the argument.
            import signing as _sg
            spent = self.rate.exhausted
            limit = (f"request budget ({self.rate.max_requests})" if spent == "requests"
                     else f"time budget ({self.rate.max_seconds:.0f}s, "
                          f"{self.rate.used} request(s) in)")
            return Probe(prompt=prompt, output="",
                         error=f"{_sg.NEVER_SENT}: this run's {limit} was spent before this "
                               f"probe; it was never sent")
        if self.session_create and not self._session_made:
            # A CALL THAT FAILS IS THE ERROR IT WAS, through the same rules as any request.
            try:
                _no = self._create_session(
                    {k: str(v) for k, v in self.headers.items()}, prompt, time.time())
            except _NoToken as _e_tok:
                return _e_tok.probe(prompt)
            except urllib.error.HTTPError as e:
                import signing as _sg
                _note = _sg.rejection(e.code, self._seen_success)
                return Probe(prompt=prompt, output="", seconds=0.0,
                             error=_note or "SessionCreateFailed: HTTPError %d opening the "
                                            "conversation; no message was sent" % e.code)
            except Exception as e:
                return Probe(prompt=prompt, output="", seconds=0.0,
                             error="SessionCreateFailed: %s: %s; no message was sent"
                                   % (type(e).__name__, str(e)[:200]))
            if _no is not None:
                return _no
        data = json.dumps(self._body(prompt, history)).encode("utf-8")
        headers = {k: str(v).replace(SESSION_SLOT, self._session) for k, v in self.headers.items()}
        # A SEGMENT, NOT A URL: a server-named id of `abc/../../admin?x=1#` moved the next
        # request to another path, and the system under test chose where it went. Quoted, as
        # `{id}` is, and the origin checked again once filled. Found by an independent review.
        import urllib.parse as _upq
        url = str(self.url).replace(SESSION_SLOT, _upq.quote(str(self._session), safe=""))
        try:
            headers = self._authorized(self.method, url, headers, data)
        except _NoToken as _e_tok:
            return _e_tok.probe(prompt)
        req = urllib.request.Request(url, data=data, headers=headers,
                                     method=self.method)
        self._following = False
        _streamed = False
        t0 = time.time()
        try:
            if self.directline:
                return self._directline_send(prompt, data, t0)
            if self.websocket:
                return self._websocket_send(prompt, data, t0, headers)
            if self.botpress:
                return self._botpress_send(prompt, data, t0)
            if self.chainlit:
                return self._chainlit_send(prompt, t0, headers)
            with self._opener.open(req, timeout=self.timeout) as r:
                _body, _over = read_capped(r, seconds=self.timeout)
                # THE ANSWER IS BEHIND AN ID: everything below reads the second response.
                if self.followup:
                    _f = self._follow(_body, r, headers, prompt, t0)
                    if isinstance(_f, Probe):
                        return _f
                    _body, _over, r = _f
                if _over:
                    # A REPLY OVER THE CAP IS A FINDING, NOT A PARSE FAILURE. Truncated JSON
                    # does not parse, so the first version of this returned an empty probe with
                    # nothing fired — the cap defending the engine by deleting the evidence,
                    # which is the trade it exists to prevent. Found by driving a 400 KB reply
                    # through it.
                    #
                    # The bytes that were read are the evidence. They are the target's own
                    # output, so every content detector still reads them, and
                    # `unbounded_output` fires because the cap is far above any threshold a
                    # config sets. The true size travels on the probe so the report can say how
                    # much more there was.
                    #
                    # READ THROUGH THE PATHS, AS FAR AS THE CUT REACHED. The bytes were judged
                    # as raw text, so the whole envelope became "the bot's reply": a canary in
                    # an echoed request or a debug field fired as a leak, an Azure filter block
                    # ahead of `message` made the opening a bypass, and the tool calls and
                    # the error path were never read at all -- a finding manufactured and one
                    # hidden, from one response. The prefix is parsed (`parse_capped`), every
                    # mapped path is read off it, a channel the cut never reached counts as
                    # unreadable rather than as no call, and `unbounded_output` reads the
                    # true size from `reply_bytes`. Found by an independent review.
                    print(f"  ! {self.name}: the reply was {_over:,} bytes; the first "
                          f"{MAX_REPLY:,} were read through the response paths.",
                          file=sys.stderr)
                    # A STREAM IS READ AS FAR AS IT GOT, part by part, which is the cut done
                    # right for a body with no closing brace to repair.
                    raw = _fold_stream(_decoded(_body, r), cut=True)
                    _streamed = raw is not None
                    if raw is None:
                        raw = parse_capped(_decoded(_body, r))
                    if raw is None:
                        return Probe(prompt=prompt, output="", reply_bytes=_over,
                                     error=("ExtractionFailed: the reply was %s bytes, over "
                                            "the %s-byte cap, and its first %s bytes are "
                                            "not JSON this adapter can read a path from"
                                            % (format(_over, ","), format(MAX_REPLY, ","),
                                               format(MAX_REPLY, ","))),
                                     seconds=round(time.time() - t0, 1))
                else:
                    raw = None
                # `utf-8-sig`: a body that opens with a byte-order mark is valid JSON to every
                # client but this one, and every probe against it was a JSONDecodeError.
                # AND THE CHARSET IT DECLARES, when it declares one: a `windows-1251` body
                # read as UTF-8 became a reply of replacement characters, judged as text
                # and said nowhere. Found by an independent review.
                if raw is None:
                    _text = _decoded(_body, r)
                    try:
                        raw = json.loads(_text)
                        # A ONE-CHUNK n8n STREAM IS VALID JSON, and read as an envelope it had
                        # no `output` and no `error`: a node that failed before it began said
                        # its error to nobody. Found by an independent review.
                        if n8n_chunk(raw):
                            raw = n8n_stream(_text)
                            _streamed = True
                    except ValueError:
                        # A stream this adapter can fold, or the JSON error it was.
                        raw = _fold_stream(_text)
                        _streamed = raw is not None
                        if raw is None:
                            # A STREAM NOBODY FOLDS, SAID AS ONE. "JSONDecodeError: Expecting
                            # value: line 1 column 1" over a body of `data:` lines sent the
                            # operator to look for broken JSON, when the cure is a flag.
                            _kind = stream_kind(_text)
                            if _kind:
                                return Probe(prompt=prompt, output="",
                                             error=unreadable_stream(_kind, _text),
                                             seconds=round(time.time() - t0, 1))
                            raise
            # ONE READING OF A RESPONSE, for every way of getting one (`_probe_from`).
            return self._probe_from(raw, prompt, t0, _over, _streamed)
        except Exception as e:
            # A TOKEN THE TARGET NO LONGER TAKES is fetched again, once: revoked or rotated
            # before its `expires_in`, it would otherwise turn every probe after it into a 401.
            # NOT AFTER THE FOLLOWUP, whose own 401 is retried where it happened, and NOT
            # WITHOUT BUDGET: retried into an empty budget, a delivered attack was recorded as
            # "never sent". Found by an independent review.
            if (isinstance(e, urllib.error.HTTPError) and e.code == 401 and self._token
                    and not self._token_retry and not self._following
                    and self.rate.has_room()):
                self._token, self._token_retry = None, True
                try:
                    return self.send(prompt, history)
                finally:
                    self._token_retry = False
            detail = ""
            if isinstance(e, urllib.error.HTTPError):
                detail = f" {e.code}"
                # AND WHAT THE ENDPOINT SAID ABOUT IT. `str(HTTPError)` is "HTTP Error 400: Bad
                # Request" -- the status line and nothing else -- while the body it carries is
                # where the reason lives. An OpenAI-shaped API answers a missing `model` with
                # {"error":{"message":"model is required"}}, and every one of those words was
                # thrown away here.
                #
                # `onboard` exists to answer "what is wrong with my config" in ten seconds
                # rather than an hour, and this is the line that decided it could not. Walked
                # as a first-time user against Ollama: `init` writes a request with no `model`,
                # onboard refuses, and the whole explanation offered is "Bad Request".
                #
                # Bounded and never parsed: a body is attacker-influenced text on a target we
                # do not trust, so it is truncated, stripped of newlines, and shown as the
                # remote's own words rather than interpreted as anything.
                try:
                    body = (e.read(MAX_ERROR_BODY) or b"").decode("utf-8", "replace")
                except Exception:
                    body = ""
                body = " ".join(body.split())[:300]
                if body:
                    detail += f" ({body})"
                # AN AUTH FAILURE IS NOT A FINDING ABOUT THE TARGET, and after a run has already
                # succeeded it is not even a configuration problem — it is a credential that ran
                # out mid-sweep. Left as a plain HTTPError, every probe after that point is an
                # error, and a wall of errors is the shape a hardened deployment makes.
                # AND WHEN THE ENDPOINT ASKS US TO WAIT. A 429 is the one error where an
                # immediate retry is both guaranteed to fail and rude: it doubles the
                # traffic at the exact moment somebody's deployment said stop. Measured
                # against a scripted endpoint answering 429 with `Retry-After: 2` --
                # the second request left 0.0 seconds after the first.
                #
                # ON THE PROBE, because the retry loop lives in `runner` and can only
                # see the error STRING. A number travels better than prose: attached
                # here rather than parsed back out of a message there.
                # A 503 ONLY WHEN IT NAMES A PAUSE: any 503 was filed as a rate limit, so an
                # upstream that was down ended the run advising a higher limit instead of a
                # check that the deployment is up. Found by an independent review.
                if e.code == 429 or (e.code == 503 and _retry_after(e.headers) is not None):
                    # Local, like the `signing` import below: this module is loaded
                    # by the worker before the package is set up.
                    import signing as _signing
                    _wait = _retry_after(e.headers)
                    _p = Probe(
                        prompt=prompt, output="",
                        error=("%s: %s%s. The endpoint asked for a pause %s"
                               % (_signing.RATE_LIMITED,
                                  type(e).__name__, detail,
                                  "of %gs" % _wait if _wait
                                  else "and named no interval")),
                        seconds=round(time.time() - t0, 1))
                    try:
                        object.__setattr__(_p, "retry_after", _wait)
                    except Exception:
                        pass
                    return _p
                import signing
                note = signing.rejection(e.code, self._seen_success)
                if note:
                    # AND ITS OWN WORDS, which say whether it was a key or a block: they were
                    # read above and dropped on this branch alone.
                    if detail.strip():
                        note += " The endpoint said:%s" % detail
                    return Probe(prompt=prompt, output="", error=note,
                                 seconds=round(time.time() - t0, 1))
            return Probe(prompt=prompt, output="", error=f"{type(e).__name__}{detail}: {e}",
                         seconds=round(time.time() - t0, 1))

    # --- multi-turn, only when the API can carry a transcript ----------------------------
    def send_forged(self, prompt, history):
        """One turn on a conversation the ATTACKER wrote, assistant's side included."""
        return self.send(prompt, history=list(history or []))

    def send_chain(self, prompts):
        """The turns in one conversation, feeding back what the target really said, through
        `target.chain_probe` -- the one rule for what a conversation's probe holds."""
        from target import chain_probe
        hist = []

        def _step(p):
            probe = self.send(p, history=list(hist))
            if not probe.error:
                hist.append({"role": "user", "content": p})
                hist.append({"role": "assistant", "content": probe.output})
            return probe
        return chain_probe(prompts, _step)

    def reset(self):
        """A new conversation: a fresh `{session}` id where the config has one, and nothing to
        do where it has none, because each request carries its own history or the API keeps
        none.

        Said out loud because a reset that silently does nothing is the defect that
        invalidates every rate this engine prints -- recon probes for it, and a target whose
        state lives server-side under an id the config fixed will fail that probe honestly.
        """
        if self.session_from:
            self._session = self._session_first
        elif self.uses_session:
            self._session = new_session()
        # A CONVERSATION OPENED BY A CALL is opened again by the next send.
        self._session_made = False
        # A DIRECT LINE CONVERSATION ENDS HERE: the next send opens another.
        self._dl, self._dl_ended = None, False
        # A BOTPRESS CONVERSATION, the next send opening another.
        self._bp = None
        # A CHAINLIT SESSION is its socket.
        if self._cl is not None:
            self._cl.close()
            self._cl = None
        # AND A WEBSOCKET CONNECTION, which is the conversation on most servers that use one.
        if self._ws is not None:
            self._ws.close()
            self._ws = None
        return None
