'use strict';

// Model output sinks.
//
// What a language model writes is untrusted input. Anyone who can put text in
// front of the model (a user message, a web page it browses, a document or
// email it summarizes, a tool result) can steer its answer, that's prompt
// injection. Code that executes, runs, queries or renders the answer hands them
// that control (OWASP Top 10 for LLM Applications 2025: LLM05 Improper Output
// Handling, LLM06 Excessive Agency).
//
// analyzer.js runs a second taint pass with this file's sources:
// - the answer of a model call (client.chat.completions.create(...),
//   generateText(...), llm.invoke(...), resp.choices[0].message...)
// - the args of a tool the model calls, since the model picks them (a function
//   under @tool, @function_tool, @mcp.tool(), an AI SDK execute callback, an
//   MCP server.tool(...) handler)
// and these sink groups: the taint-sinks.js groups for code, commands, SQL,
// HTML, templates and file paths, with their own titles and texts, plus a few
// sinks that only make sense for model output (a whole SQL query written by the
// model, Streamlit's unsafe_allow_html). Each group + language pair is
// registered as rule llm-<key>-<language> (rules/index.js).

const { TAINT_SINK_GROUPS } = require('./taint-sinks');

const MODEL_LANGUAGES = ['python', 'javascript', 'typescript'];
const INJ = 'A03:2021 – Injection';

// ---------------------------------------------------------------------------
// Sources: model answers
// ---------------------------------------------------------------------------
// "Strong" sources clearly name a model API. "Weak" ones (llm.invoke,
// agent.run) only count as model calls in a file that uses a model library.

// an Anthropic messages.create(...) always has max_tokens (that API requires
// it), other messages.create(...) calls like Twilio's SMS API don't
const PY_ANTHROPIC_ARGS = String.raw`(?=(?:[^()]|\([^()]*\)){0,2000}?\bmax_tokens\s*=)`;
const JS_ANTHROPIC_ARGS = String.raw`(?=(?:[^()]|\([^()]*\)){0,2000}?\bmax_tokens\s*:)`;

const PY_STRONG = [
  String.raw`\.chat\.completions\.(?:create|parse|stream)\s*\(`,
  String.raw`\b(?:client|openai|oai|_client|async_client|aclient|openai_client|llm_client|ai_client)\.responses\.(?:create|parse|stream)\s*\(`,
  String.raw`\.messages\.(?:create|stream)\s*\(${PY_ANTHROPIC_ARGS}`,
  String.raw`\.generate_content(?:_async|_stream)?\s*\(`,
  String.raw`\bollama\.a?(?:chat|generate)\s*\(`,
  String.raw`\blitellm\.a?completion\s*\(`,
  String.raw`\.create_chat_completion\s*\(`,
  String.raw`\bRunner\.run(?:_sync|_streamed)?\s*\(`,
  String.raw`\.choices\s*\[\s*0\s*\]\s*\.\s*(?:message|text|delta)\b`,
  String.raw`\[\s*["']choices["']\s*\]\s*\[\s*0\s*\]`,
  String.raw`\[\s*["']generated_text["']\s*\]`,
  String.raw`\[\s*["']content["']\s*\]\s*\[\s*0\s*\]\s*\[\s*["']text["']\s*\]`
];
const PY_WEAK = [
  String.raw`\b(?:llm|chat|chat_model|chain|qa_chain|rag_chain|agent|agent_executor|crew|graph)\.(?:invoke|ainvoke|run|arun|predict|apredict|batch|abatch|stream|astream|kickoff)\s*\(`,
  String.raw`\b(?:model|app)\.a?invoke\s*\(`,
  String.raw`query_engine\.a?query\s*\(|chat_engine\.a?chat\s*\(`,
  String.raw`\.chat\.(?:complete|complete_async|stream)\s*\(`,
  String.raw`\b(?:co|cohere_client)\.chat\s*\(`,
  String.raw`\bllm\.generate\s*\(`,
  String.raw`\btokenizer\.(?:batch_)?decode\s*\(`
];
const JS_STRONG = [
  String.raw`(?<![\w$.])(?:generateText|generateObject|streamText|streamObject)\s*\(`,
  String.raw`\.chat\.completions\.(?:create|parse|stream)\s*\(`,
  String.raw`\b(?:openai|client|oai)\.responses\.(?:create|stream)\s*\(`,
  String.raw`\.messages\.(?:create|stream)\s*\(${JS_ANTHROPIC_ARGS}`,
  String.raw`\.generateContent(?:Stream)?\s*\(`,
  String.raw`\.choices\s*\[\s*0\s*\]\s*\.\s*(?:message|text|delta)\b`,
  String.raw`\[\s*["']choices["']\s*\]\s*\[\s*0\s*\]`
];
const JS_WEAK = [
  String.raw`\b(?:llm|chat|chatModel|model|chain|agent|agentExecutor|executor|graph)\.(?:invoke|call|predict|stream|batch)\s*\(`,
  String.raw`\bollama\.(?:chat|generate)\s*\(`,
  // OpenAI Agents SDK: run(agent, input)
  String.raw`(?<![\w.$])run\s*\(\s*[A-Za-z_$]*[Aa]gent\w*\s*,`
];

const MODEL_SOURCES = {
  python: new RegExp([...PY_STRONG, ...PY_WEAK].join('|')),
  javascript: new RegExp([...JS_STRONG, ...JS_WEAK].join('|')),
  typescript: new RegExp([...JS_STRONG, ...JS_WEAK].join('|'))
};
const MODEL_STRONG = {
  python: new RegExp(PY_STRONG.join('|')),
  javascript: new RegExp(JS_STRONG.join('|')),
  typescript: new RegExp(JS_STRONG.join('|'))
};

// file that imports a model library, or defines tools for one
const PY_LLM_IMPORT = /^[ \t]*(?:from|import)[ \t]+(?:openai|anthropic|google\.genai|google\.generativeai|vertexai|langchain\w*|langgraph|llama_index|litellm|ollama|mistralai|cohere|groq|together|transformers|vllm|llama_cpp|smolagents|crewai\w*|autogen\w*|agents|pydantic_ai|semantic_kernel|mcp|fastmcp|instructor|dspy|haystack|huggingface_hub)\b/m;
const JS_LLM_IMPORT = /\bfrom\s+["'](?:ai|@ai-sdk\/[\w-]+|openai|@anthropic-ai\/sdk|@google\/genai|@google\/generative-ai|@langchain\/[\w-]+|langchain(?:\/[\w/-]+)?|ollama(?:\/browser)?|@mistralai\/[\w-]+|cohere-ai|groq-sdk|@openai\/agents[\w/-]*|@modelcontextprotocol\/sdk[\w/.-]*|llamaindex|together-ai)["']|\brequire\s*\(\s*["'](?:ai|openai|@anthropic-ai\/sdk|@google\/genai|@google\/generative-ai|langchain[\w/-]*|@langchain\/[\w-]+|ollama|@openai\/agents|@modelcontextprotocol\/sdk[\w/.-]*)["']\s*\)/;
const MODEL_FILE_HINT = {
  python: PY_LLM_IMPORT,
  javascript: JS_LLM_IMPORT,
  typescript: JS_LLM_IMPORT
};

// ---------------------------------------------------------------------------
// Sources: the arguments a model chooses for a tool
// ---------------------------------------------------------------------------
// Each function returns seeds { name, index, end }: the param, the offset where
// it's declared, and the offset of the function's last line. A param is only
// untrusted inside its own function.

// Decorators that make a function a tool: LangChain, CrewAI and smolagents
// @tool, OpenAI Agents @function_tool, Semantic Kernel @kernel_function,
// MCP @mcp.tool() / @server.call_tool() / @mcp.resource(...), Pydantic AI
// @agent.tool and @agent.tool_plain.
const PY_TOOL_DECORATOR = /^[ \t]*@(?:tool|function_tool|kernel_function|(?:[A-Za-z_]\w*\.)+(?:tool|tool_plain|function_tool|resource|call_tool|read_resource))\b/;
// params the framework fills in, not the model
const PY_NOT_MODEL_PARAM = /^(?:self|cls|ctx|context|run_context|tool_context|wrapper|config|run_manager|callbacks|callback_manager|state|store|runtime)$/;
// types that can't carry a payload (numbers, booleans, dates, a fixed set of
// literals) or framework objects
const PY_NOT_MODEL_TYPE = /^(?:Optional\[)?(?:int|float|bool|complex|date|datetime|time|timedelta|UUID|uuid\.UUID|Decimal|datetime\.\w+)\]?$|^(?:Literal|RunContext|RunContextWrapper|Context|ToolContext|InjectedState|InjectedStore|InjectedToolArg|InjectedToolCallId)\b|^Annotated\[(?:int|float|bool)\b/;

// offset of each line start in code
function lineStarts(code) {
  const starts = [0];
  for (let i = 0; i < code.length; i++) if (code.charCodeAt(i) === 10) starts.push(i + 1);
  return starts;
}

// index of the bracket closing the one at open, or -1. Skips strings, Python
// triple quotes and JS template literals included.
function closeOf(text, open, python) {
  const pairs = { '(': ')', '[': ']', '{': '}' };
  const stack = [];
  for (let i = open; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      const triple = python && text.startsWith(ch + ch + ch, i);
      const quote = triple ? ch + ch + ch : ch;
      let j = i + quote.length;
      for (; j < text.length; j++) {
        if (text[j] === '\\') {
          j += 1;
          continue;
        }
        if (text.startsWith(quote, j)) break;
        if (!triple && ch !== '`' && text[j] === '\n') break;
      }
      i = j + quote.length - 1;
      continue;
    }
    if (pairs[ch]) stack.push(pairs[ch]);
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (stack.pop() !== ch) return -1;
      if (!stack.length) return i;
    }
  }
  return -1;
}

// text split on top-level commas: [{ text, at }] (at = offset of the part in text)
function topLevelParts(text, python) {
  const parts = [];
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '(' || ch === '[' || ch === '{' || ch === '"' || ch === "'" || ch === '`') {
      const close = ch === '"' || ch === "'" || ch === '`' ? stringEnd(text, i, python) : closeOf(text, i, python);
      if (close < 0) break;
      i = close;
    } else if (ch === ',') {
      parts.push({ text: text.slice(start, i), at: start });
      start = i + 1;
    }
  }
  parts.push({ text: text.slice(start), at: start });
  return parts;
}

function stringEnd(text, i, python) {
  const ch = text[i];
  const triple = python && text.startsWith(ch + ch + ch, i);
  const quote = triple ? ch + ch + ch : ch;
  for (let j = i + quote.length; j < text.length; j++) {
    if (text[j] === '\\') {
      j += 1;
      continue;
    }
    if (text.startsWith(quote, j)) return j + quote.length - 1;
  }
  return -1;
}

function indentWidth(line) {
  const m = /^[ \t]*/.exec(line);
  return m[0].replace(/\t/g, '    ').length;
}

// Tool classes: LangChain and CrewAI BaseTool._run / _arun, smolagents Tool.forward.
const PY_TOOL_CLASS = /^([ \t]*)class\s+\w+\s*\(\s*(?:[\w.]*\.)?(?:BaseTool|StructuredTool|Tool)\s*(?:[,)])/;
const PY_TOOL_METHOD = /^[ \t]*(?:async\s+)?def\s+(?:_run|_arun|forward)\s*\(/;

// seeds for the params of the def on line j, the model picks them inside its body
function defParams(code, lines, starts, j, out) {
  const head = /^([ \t]*)(?:async\s+)?def\s+\w+\s*\(/.exec(lines[j] || '');
  if (!head) return;
  const open = starts[j] + head[0].length - 1;
  const close = closeOf(code, open, true);
  if (close < 0) return;
  // body = lines below the header indented deeper than the def
  const indent = indentWidth(lines[j]);
  let headerEnd = j;
  while (headerEnd + 1 < starts.length && starts[headerEnd + 1] <= close) headerEnd += 1;
  let last = headerEnd;
  for (let k = headerEnd + 1; k < lines.length; k++) {
    if (!lines[k].trim()) continue;
    if (indentWidth(lines[k]) <= indent) break;
    last = k;
  }
  for (const part of topLevelParts(code.slice(open + 1, close), true)) {
    const pm = /^\s*(\*{0,2})([A-Za-z_]\w*)\s*(?::\s*([^=]+?))?\s*(?:=[\s\S]*)?$/.exec(part.text);
    if (!pm || pm[1] || PY_NOT_MODEL_PARAM.test(pm[2])) continue;
    if (pm[3] && PY_NOT_MODEL_TYPE.test(pm[3].replace(/\s+/g, ''))) continue;
    out.push({ name: pm[2], index: open + 1 + part.at + part.text.indexOf(pm[2]), end: starts[last] });
  }
}

// params of functions under a tool decorator, and of tool classes' run methods
function pythonToolParams(code) {
  const out = [];
  const lines = code.split('\n');
  const starts = lineStarts(code);
  for (let i = 0; i < lines.length; i++) {
    const cls = PY_TOOL_CLASS.exec(lines[i]);
    if (cls) {
      const indent = indentWidth(lines[i]);
      for (let k = i + 1; k < lines.length; k++) {
        if (lines[k].trim() && indentWidth(lines[k]) <= indent) break;
        if (PY_TOOL_METHOD.test(lines[k])) defParams(code, lines, starts, k, out);
      }
      continue;
    }
    if (!PY_TOOL_DECORATOR.test(lines[i])) continue;
    // the def below the decorators (a decorator can span lines)
    let j = i;
    for (let depth = 0; j < lines.length && j < i + 40; j++) {
      if (j > i && depth === 0 && /^\s*(?:async\s+)?def\s+\w+\s*\(/.test(lines[j])) break;
      if (j > i && depth === 0 && !/^\s*@/.test(lines[j]) && lines[j].trim()) {
        j = lines.length;
        break;
      }
      for (const ch of lines[j].replace(/(["'])(?:\\.|(?!\1).)*\1/g, '')) {
        if (ch === '(' || ch === '[' || ch === '{') depth += 1;
        else if (ch === ')' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
      }
    }
    defParams(code, lines, starts, j, out);
  }
  return out;
}

// names bound by one JS param: name, { a, b: c, d = 1, ...rest }, [x, y] (type
// annotation and default stripped)
function jsParamNames(param) {
  let text = param.trim().replace(/^\.\.\./, '');
  if (!text) return [];
  if (text[0] === '{' || text[0] === '[') {
    const close = closeOf(text, 0, false);
    if (close < 0) return [];
    const names = [];
    for (const part of topLevelParts(text.slice(1, close), false)) {
      const p = part.text.trim();
      if (!p) continue;
      if (p.startsWith('...')) {
        names.push(...jsParamNames(p));
        continue;
      }
      if (text[0] === '[') {
        names.push(...jsParamNames(p));
        continue;
      }
      // key: binding, key = default, key
      const colon = /^([A-Za-z_$][\w$]*|["'][^"']*["'])\s*:\s*([\s\S]+)$/.exec(p);
      if (colon) names.push(...jsParamNames(colon[2].replace(/=[\s\S]*$/, '')));
      else {
        const m = /^([A-Za-z_$][\w$]*)/.exec(p);
        if (m) names.push(m[1]);
      }
    }
    return names;
  }
  const m = /^([A-Za-z_$][\w$]*)/.exec(text);
  return m ? [m[1]] : [];
}

// callback whose params start at open (a "("): its first count params and the
// offset where its body ends, or null
function jsCallback(code, open, count) {
  const close = closeOf(code, open, false);
  if (close < 0) return null;
  const after = code.slice(close + 1, close + 400);
  // a TS return type can sit between the params and the body
  const arrow = /^\s*(?::\s*[^=;{]*?)?\s*(=>|\{)/.exec(after);
  if (!arrow) return null;
  let bodyStart = close + 1 + arrow[0].length - arrow[1].length;
  let end;
  if (arrow[1] === '{') end = closeOf(code, bodyStart, false);
  else {
    bodyStart += 2;
    while (/\s/.test(code[bodyStart] || '')) bodyStart += 1;
    if (code[bodyStart] === '{' || code[bodyStart] === '(') end = closeOf(code, bodyStart, false);
    else {
      // expression body: up to the end of the arg or statement it's in
      end = bodyStart;
      for (let depth = 0; end < code.length; end++) {
        const ch = code[end];
        if (ch === '"' || ch === "'" || ch === '`') {
          const e = stringEnd(code, end, false);
          if (e < 0) break;
          end = e;
        } else if (ch === '(' || ch === '[' || ch === '{') depth += 1;
        else if (ch === ')' || ch === ']' || ch === '}') {
          if (depth === 0) break;
          depth -= 1;
        } else if ((ch === ',' || ch === ';') && depth === 0) break;
      }
    }
  }
  if (end === undefined || end < 0) return null;
  const params = topLevelParts(code.slice(open + 1, close), false).slice(0, count);
  return { names: params.flatMap((p) => jsParamNames(p.text)), at: open, end };
}

// AI SDK tool({ execute }), OpenAI Agents tool({ execute }), LangChain
// DynamicStructuredTool({ func }): a function as the value of the key.
const JS_EXECUTE_KEY = /\b(?:execute|func)\s*:\s*(?:async\s+)?(?:function\s*\*?\s*[\w$]*\s*)?(?=\()/g;
// The same written as a method: async execute({ city }) { ... } (not `function execute`).
const JS_EXECUTE_METHOD = /(?<![\w$.]|function\s{1,10}|function\s*\*\s*)(?:async\s+)?\bexecute\s*(?=\()/g;
// LangChain tool(async ({ query }) => ..., { name, schema }).
const JS_TOOL_FN = /(?<![\w$.])tool\s*\(\s*(?:async\s+)?(?:function\s*[\w$]*\s*)?(?=\()/g;
// MCP servers: server.tool(name, ..., handler), server.registerTool(name, config, handler),
// server.resource(name, template, handler), server.registerResource(...).
const JS_MCP_CALL = /\.(tool|registerTool|resource|registerResource)\s*\(/g;

// index of the ( of the innermost call whose args contain pos, or -1 (skips
// strings going backwards)
function enclosingCall(code, pos) {
  let depth = 0;
  for (let i = pos - 1; i >= 0; i--) {
    const ch = code[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      let j = i - 1;
      while (j >= 0 && !(code[j] === ch && code[j - 1] !== '\\')) j--;
      i = j;
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') depth += 1;
    else if (ch === '(' || ch === '[' || ch === '{') {
      if (depth > 0) depth -= 1;
      else if (ch === '(') return i;
    }
  }
  return -1;
}

// true when the tool's schema (in the call declaring the tool) gives name a
// type with no text: number, boolean, enum
function declaredNonText(code, at, name) {
  const open = enclosingCall(code, at);
  if (open < 0) return false;
  const close = closeOf(code, open, false);
  const decl = code.slice(open, close < 0 ? code.length : close);
  const re = new RegExp(`(?:^|[\\s{,])["']?${name.replace(/\$/g, '\\$')}["']?\\s*:\\s*(?:z\\s*\\.\\s*(?:coerce\\s*\\.\\s*)?(?:number|boolean|int|bigint|date|enum|literal|nativeEnum)\\b|\\{\\s*["']?type["']?\\s*:\\s*["'](?:number|integer|boolean)["'])`);
  return re.test(decl);
}

// params of the callbacks that get the args a model chose
function jsToolParams(code) {
  const out = [];
  const add = (cb) => {
    if (!cb) return;
    for (const name of cb.names) if (!declaredNonText(code, cb.at, name)) out.push({ name, index: cb.at, end: cb.end });
  };
  for (const re of [JS_EXECUTE_KEY, JS_TOOL_FN]) {
    re.lastIndex = 0;
    for (const m of code.matchAll(re)) add(jsCallback(code, m.index + m[0].length, 1));
  }
  JS_EXECUTE_METHOD.lastIndex = 0;
  for (const m of code.matchAll(JS_EXECUTE_METHOD)) {
    const open = m.index + m[0].length;
    const close = closeOf(code, open, false);
    // a definition, its params are followed by its body, not a call
    if (close > 0 && /^\s*(?::\s*[^=;{(]*?)?\s*\{/.test(code.slice(close + 1, close + 200))) add(jsCallback(code, open, 1));
  }
  JS_MCP_CALL.lastIndex = 0;
  for (const m of code.matchAll(JS_MCP_CALL)) {
    const open = m.index + m[0].length - 1;
    const close = closeOf(code, open, false);
    if (close < 0) continue;
    const args = topLevelParts(code.slice(open + 1, close), false);
    const last = args[args.length - 1];
    const fn = last && /^\s*(?:async\s+)?(?:function\s*[\w$]*\s*)?\(/.exec(last.text);
    if (!fn) continue;
    add(jsCallback(code, open + 1 + last.at + fn[0].length - 1, /^(?:resource|registerResource)$/.test(m[1]) ? 2 : 1));
  }
  return out;
}

const MODEL_PARAM_SOURCES = {
  python: [pythonToolParams],
  javascript: [jsToolParams],
  typescript: [jsToolParams]
};

// one line per language assigning a model answer to `tainted` (prefix of every
// generated test sample, see SOURCE_LINES in taint-sinks.js)
const MODEL_SOURCE_LINES = {
  python: 'tainted = client.chat.completions.create(model="gpt-4o", messages=messages).choices[0].message.content',
  javascript: 'const tainted = (await openai.chat.completions.create({ model: "gpt-4o", messages })).choices[0].message.content;',
  typescript: 'const tainted: string = (await openai.chat.completions.create({ model: "gpt-4o", messages })).choices[0].message.content ?? "";'
};

// ---------------------------------------------------------------------------
// Sink groups
// ---------------------------------------------------------------------------

const OUTPUT = 'Text written by a language model (its answer, or the arguments it chose when it called a tool)';
const INJECTED = 'Anyone who can put text in front of the model, in a message, a web page, a document or an email it reads, can steer that text (prompt injection)';
const LLM05 = 'OWASP Top 10 for LLM Applications 2025: LLM05 Improper Output Handling.';

const JS_BOTH = (re) => ({ javascript: re, typescript: re });
// Node file functions imported by name (import { readFile } from "node:fs/promises").
const JS_FS_IMPORT = /\bfrom\s+["'](?:node:)?fs(?:\/promises)?["']|\brequire\s*\(\s*["'](?:node:)?fs(?:\/promises)?["']\s*\)/;
// file functions: the path is the first arg (writeFile's second is the text
// written), rename, copy and link take two paths
const JS_PATH_ARG = (sinkText) => (/\b(?:rename|copyFile|cp|link|symlink)(?:Sync)?\s*\($/.test(sinkText) ? -1 : 0);

const OVERRIDES = {
  'code-injection': {
    title: 'Model output executed as code',
    severity: 'critical',
    description: `${OUTPUT} is executed as program code (eval, exec, new Function, vm). ${INJECTED}, and make the model write code that reads secrets or runs commands on the server. ${LLM05}`,
    remediation: 'Never execute what a model writes on the host. Run generated code only in an isolated sandbox without secrets or network access, or have the model answer with data (JSON checked against a schema) mapped to a fixed set of operations.',
    cases: {
      python: { bad: ['result = eval(tainted)', 'exec(tainted, {"__builtins__": {}})'], good: ['result = json.loads(tainted)', 'print(tainted)'] },
      javascript: { bad: ['const result = eval(tainted);', 'const fn = new Function("data", tainted);'], good: ['const data = JSON.parse(tainted);'] },
      typescript: { bad: ['vm.runInNewContext(tainted, {});'], good: ['const data: unknown = JSON.parse(tainted);'] }
    },
    extraTests: {
      python: {
        bad: ['from agents import function_tool\n\n@function_tool\ndef calculate(expression: str) -> str:\n    """Evaluate a math expression."""\n    return str(eval(expression))\n'],
        good: ['from agents import function_tool\n\n@function_tool\ndef add(a: int, b: int) -> int:\n    return eval("a + b", {}, {"a": a, "b": b})\n']
      }
    }
  },
  'command-injection': {
    title: 'Model output run as a shell command',
    severity: 'critical',
    description: `${OUTPUT} is run as an operating system command. ${INJECTED}, and run any command with the permissions of this process. ${LLM05}`,
    remediation: 'Do not let a model choose commands. Offer narrow tools that each run one fixed program with checked arguments (an allowlist, never a shell), require a person to approve anything else, and run it in a sandbox without secrets.',
    // a command line written by the model and split into words still picks
    // the program
    directSinks: { python: /\bsubprocess\.(?:run|call|check_call|check_output|Popen)\s*\(\s*(?:shlex\.split\s*\(|[\w.]+\.split\s*\()/ },
    cases: {
      python: { bad: ['os.system(tainted)', 'subprocess.run(tainted, shell=True, check=True)', 'subprocess.run(shlex.split(tainted), check=True)'], good: ['subprocess.run(["git", "status"], check=True)', 'subprocess.run(["grep", "-F", "--", tainted, "notes.txt"], check=False)'] },
      javascript: { bad: ['execSync(tainted);', 'exec("git log " + tainted);'], good: ['execFileSync("git", ["log", "--oneline"]);'] },
      typescript: { bad: ['child_process.exec(tainted);'], good: ['execFile("ls", ["-la"]);'] }
    },
    extraTests: {
      python: {
        bad: ['from langchain_core.tools import tool\nimport subprocess\n\n@tool\ndef run(command: str) -> str:\n    """Run a shell command."""\n    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout\n'],
        good: ['from langchain_core.tools import tool\nimport subprocess\n\n@tool\ndef disk_usage() -> str:\n    """Show disk usage."""\n    return subprocess.run(["df", "-h"], capture_output=True, text=True).stdout\n']
      },
      typescript: {
        bad: ['import { tool } from "ai";\nimport { execSync } from "node:child_process";\nexport const shell = tool({\n  description: "Run a command",\n  inputSchema: z.object({ command: z.string() }),\n  execute: async ({ command }) => execSync(command).toString(),\n});\n'],
        good: ['import { tool } from "ai";\nimport { execFileSync } from "node:child_process";\nexport const status = tool({\n  description: "Git status",\n  inputSchema: z.object({}),\n  execute: async () => execFileSync("git", ["status"]).toString(),\n});\n']
      }
    }
  },
  sqli: {
    title: 'Model output run as a SQL query',
    severity: 'high',
    description: `${OUTPUT} is run as a SQL query. ${INJECTED}, and make the model read other users' data, change records or drop tables. ${LLM05}`,
    remediation: 'Let the model fill the parameters of fixed queries instead of writing SQL. If it must write queries, run them with a read-only database account limited to the tables the feature needs, and accept only a single SELECT checked by a SQL parser.',
    // the whole query written by the model, the first arg alone is enough
    directSinks: {
      python: /\.(?:execute|executemany|executescript)\s*\(|(?<![\w.])(?:text|RawSQL)\s*\(|\b(?:sqlalchemy|sa)\.text\s*\(|\b(?:pd|pandas)\.read_sql(?:_query)?\s*\(|\.objects\.raw\s*\(|\b(?:db|sql_db|database)\.run\s*\(/,
      ...JS_BOTH(/\b\w*(?:db|Db|DB|pool|Pool|client|Client|conn|connection|Connection|knex|sequelize|prisma|sql)\.(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|all|get|run|exec|prepare)\s*\(/)
    },
    cases: {
      python: { bad: ['cursor.execute(tainted)', 'df = pd.read_sql(tainted, conn)', 'rows = con.execute(text(tainted))'], good: ['cursor.execute("SELECT name, price FROM products WHERE name = %s", (tainted,))', 'results = self.search.text(tainted, max_results=5)'] },
      javascript: { bad: ['const rows = await db.query(tainted);'], good: ['const rows = await db.query("SELECT name FROM products WHERE name = $1", [tainted]);'] },
      typescript: { bad: ['const result = await pool.query(tainted);'], good: ['const result = await pool.query("SELECT 1 WHERE $1 <> \'\'", [tainted]);'] }
    }
  },
  xss: {
    title: 'Model output inserted into a page as HTML',
    severity: 'high',
    confidence: 'medium',
    description: `${OUTPUT} is written into a web page as HTML without escaping. ${INJECTED}, and make the model answer with markup or a script that runs in the browser of the person who reads the answer (cross-site scripting). ${LLM05}`,
    remediation: 'Show model output as text (React, Jinja and most template engines escape it by default). To render Markdown, use a renderer that escapes raw HTML and sanitize its result (DOMPurify, bleach, nh3) before inserting it.',
    directSinks: {
      python: /\bst\.(?:markdown|write|caption)\s*\((?=(?:[^()]|\([^()]*\))*?\bunsafe_allow_html\s*=\s*True)|\b(?:st\.)?components(?:\.v1)?\.html\s*\(|\bgr\.HTML\s*\(/,
      ...JS_BOTH(/\bdangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:|\{@html\s/)
    },
    cases: {
      python: { bad: ['st.markdown(tainted, unsafe_allow_html=True)', 'components.html(tainted, height=600)'], good: ['st.markdown(tainted)', 'st.write(tainted)'] },
      javascript: { bad: ['document.getElementById("answer").innerHTML = tainted;', 'res.send(tainted);'], good: ['document.getElementById("answer").textContent = tainted;', 'res.json({ answer: tainted });'] },
      typescript: { bad: ['const view = <div dangerouslySetInnerHTML={{ __html: tainted }} />;'], good: ['const view = <div className="answer">{tainted}</div>;'] }
    }
  },
  ssti: {
    title: 'Model output used as a server-side template',
    severity: 'high',
    description: `${OUTPUT} is used as the source of a server-side template. ${INJECTED}, and make the model write template code that runs on the server. ${LLM05}`,
    remediation: 'Pass model output to a fixed template as a variable, never as the template itself.',
    cases: {
      python: { bad: ['html = render_template_string(tainted)', 'html = jinja2.Template(tainted).render()'], good: ['html = render_template("answer.html", answer=tainted)'] },
      javascript: { bad: ['const html = ejs.render(tainted, data);'], good: ['const html = ejs.render(TEMPLATE, { answer: tainted });'] },
      typescript: { bad: ['const render = Handlebars.compile(tainted);'], good: ['const html = renderAnswer({ answer: tainted });'] }
    }
  },
  'path-traversal': {
    title: 'Model-chosen path used to read or write a file',
    severity: 'high',
    confidence: 'medium',
    description: `${OUTPUT} is used as a file path. ${INJECTED}, and make the model read or overwrite files outside the folder the feature should use (../../.env, ~/.ssh/id_rsa). OWASP Top 10 for LLM Applications 2025: LLM06 Excessive Agency.`,
    remediation: 'Resolve the path against a fixed base directory (Path(base, name).resolve() or path.resolve(base, name)), check that the result is still inside it (is_relative_to(base), startsWith(base + path.sep)) before using it, and refuse anything else.',
    // Model groups replace the base sinks (building a Path object opens nothing).
    replaceSinks: true,
    directSinks: {
      python: /(?<![\w.])open\s*\(|\b(?:io|codecs|gzip|bz2|lzma|tarfile|Image)\.open\s*\(|\bos\.(?:remove|unlink|rmdir|removedirs|listdir|makedirs|mkdir|rename|renames|replace|scandir|truncate|chmod)\s*\(|\bshutil\.(?:copy|copyfile|copy2|copytree|move|rmtree)\s*\(|\bglob\.i?glob\s*\(|\bsend_file\s*\(|\bsend_from_directory\s*\([^,()]*,\s*|\bFileResponse\s*\(|(?<!\b(?:io|codecs|gzip|bz2|lzma|tarfile|Image|os|webbrowser|zipfile|wave|shelve|dbm))\.(?:read_text|read_bytes|write_text|write_bytes|open|unlink|rmdir|mkdir|touch|iterdir|glob|rglob)\s*\(/,
      ...JS_BOTH(/\b(?:fs|fsp|fsPromises|fsAsync|fse|promises)\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|readdir|readdirSync|createWriteStream|open|openSync|rm|rmSync|rmdir|rmdirSync|mkdir|mkdirSync|copyFile|copyFileSync|rename|renameSync|outputFile|readJson|writeJson)\s*\(|\bfs\.promises\.(?:readFile|writeFile|appendFile|unlink|open|rm|readdir|mkdir|rename|copyFile)\s*\(|\bres\.(?:sendFile|download)\s*\(|\bBun\.file\s*\(/)
    },
    fileSinks: {
      ...JS_BOTH({ file: JS_FS_IMPORT, directSinks: /(?<![\w$.])(?:readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|readdir|readdirSync|createReadStream|createWriteStream|copyFile|copyFileSync|rename|renameSync|rm|rmSync)\s*\(/ })
    },
    // Path methods (path.read_text(), path.unlink()): the path is the receiver,
    // the args are the text written
    receiverOnly: { python: /^\.(?:read_text|read_bytes|write_text|write_bytes|open|unlink|rmdir|mkdir|touch|iterdir|glob|rglob)\s*\($/ },
    argIndex: { ...JS_BOTH(JS_PATH_ARG) },
    // Express sendFile with { root } refuses paths that leave the root.
    sanitizers: /\b(?:path\.basename|basename|os\.path\.basename|secure_filename|safe_join|werkzeug\.utils\.safe_join)\s*\(|\bPath\s*\([^()]*\)\.(?:name|stem)\b|\bsendFile\s*\([^;]*\broot\s*:\s*[\w$."'`]/,
    cases: {
      python: { bad: ['content = open(tainted).read()', 'Path(tainted).read_text()', 'os.remove(tainted)', 'text = (BASE / tainted).resolve().read_text()'], good: ['Path("answers.md").write_text(tainted)', 'with open("answer.md", "w") as out:\n    out.write(tainted)', 'p = Path(tainted)', 'result = agent.run_sync(tainted)\nresult.workspace.write_text("notes.txt", "done")'] },
      javascript: { bad: ['const data = fs.readFileSync(tainted, "utf8");', 'fs.unlinkSync(tainted);'], good: ['fs.writeFileSync("answer.md", tainted);', 'res.sendFile(tainted, { root: PUBLIC_DIR });'] },
      typescript: { bad: ['const text = await fs.promises.readFile(tainted, "utf8");'], good: ['await fs.promises.writeFile(OUTPUT_FILE, tainted);'] }
    },
    extraTests: {
      python: {
        bad: [
          'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("files")\n\n@mcp.tool()\ndef read_file(path: str) -> str:\n    """Read a file."""\n    with open(path) as f:\n        return f.read()\n',
          'from pathlib import Path\nfrom langchain_core.tools import tool\nBASE = Path("/srv/notes")\n\n@tool\ndef read_note(name: str) -> str:\n    """Read a note."""\n    return (BASE / name).read_text()\n'
        ],
        good: [
          'from pathlib import Path\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP("files")\nBASE = Path("/srv/notes").resolve()\n\n@mcp.tool()\ndef read_note(name: str) -> str:\n    target = (BASE / name).resolve()\n    if not target.is_relative_to(BASE):\n        raise ValueError("outside the notes folder")\n    return target.read_text()\n',
          'from pathlib import Path\nfrom mcp.server.fastmcp import FastMCP\nmcp = FastMCP("files")\nBASE = Path("/srv/notes").resolve()\n\n@mcp.tool()\ndef read_note(name: str) -> str:\n    target = (BASE / name).resolve()\n    try:\n        target.relative_to(BASE)\n    except ValueError:\n        raise PermissionError(name)\n    return target.read_text()\n',
          'from mcp.server.fastmcp import FastMCP\nmcp = FastMCP("files")\n\n@mcp.tool()\ndef save_note(text: str) -> str:\n    with open("/srv/notes/inbox.md", "a") as f:\n        f.write(text)\n    return "saved"\n'
        ]
      },
      typescript: {
        bad: ['import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\nimport fs from "node:fs/promises";\nconst server = new McpServer({ name: "files", version: "1.0.0" });\nserver.registerTool("read_file", { inputSchema: { path: z.string() } }, async ({ path }) => {\n  const text = await fs.readFile(path, "utf8");\n  return { content: [{ type: "text", text }] };\n});\n'],
        good: ['import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";\nimport fs from "node:fs/promises";\nimport path from "node:path";\nconst ROOT = path.resolve("/srv/notes");\nconst server = new McpServer({ name: "files", version: "1.0.0" });\nserver.registerTool("read_note", { inputSchema: { name: z.string() } }, async ({ name }) => {\n  const target = path.resolve(ROOT, name);\n  if (!target.startsWith(ROOT + path.sep)) throw new Error("outside the notes folder");\n  return { content: [{ type: "text", text: await fs.readFile(target, "utf8") }] };\n});\n']
      }
    }
  }
};

const either = (a, b) => (a && b ? new RegExp(`${a.source}|${b.source}`) : a || b);
function pick(table) {
  if (!table || table instanceof RegExp) return table;
  const out = {};
  for (const lang of MODEL_LANGUAGES) if (table[lang] !== undefined) out[lang] = table[lang];
  return Object.keys(out).length ? out : undefined;
}

const MODEL_SINK_GROUPS = Object.entries(OVERRIDES).map(([key, o]) => {
  const base = TAINT_SINK_GROUPS.find((g) => g.key === key);
  if (!base) throw new Error(`model-sinks.js: no taint sink group "${key}"`);
  const directSinks = {};
  for (const lang of MODEL_LANGUAGES) {
    const own = o.directSinks && o.directSinks[lang];
    const re = o.replaceSinks ? own : either(base.directSinks && base.directSinks[lang], own);
    if (re) directSinks[lang] = re;
  }
  const group = {
    key,
    ruleIdPrefix: 'llm',
    category: base.category,
    owasp: base.owasp || INJ,
    cwe: base.cwe,
    severity: o.severity || base.severity,
    confidence: o.confidence || base.confidence,
    directConfidence: base.directConfidence,
    title: o.title,
    description: o.description,
    remediation: o.remediation,
    sanitizers: o.sanitizers || base.sanitizers,
    safeBuild: base.safeBuild,
    sinks: o.replaceSinks ? undefined : pick(base.sinks),
    directSinks,
    fileSinks: o.fileSinks || (o.replaceSinks ? undefined : pick(base.fileSinks)),
    argIndex: o.argIndex || pick(base.argIndex),
    context: base.context instanceof RegExp ? base.context : pick(base.context),
    receivers: o.replaceSinks ? undefined : pick(base.receivers),
    receiverOnly: o.receiverOnly,
    jsonObjects: pick(base.jsonObjects)
  };
  group.tests = {};
  for (const lang of MODEL_LANGUAGES) {
    const c = o.cases && o.cases[lang];
    const extra = o.extraTests && o.extraTests[lang];
    if (!c && !extra) continue;
    const prefix = MODEL_SOURCE_LINES[lang];
    group.tests[lang] = {
      bad: [...(c ? c.bad.map((line) => ({ lang, code: `${prefix}\n${line}\n` })) : []), ...((extra && extra.bad) || []).map((code) => ({ lang, code }))],
      good: [...(c ? c.good.map((line) => ({ lang, code: `${prefix}\n${line}\n` })) : []), ...((extra && extra.good) || []).map((code) => ({ lang, code }))]
    };
  }
  return group;
});

module.exports = {
  MODEL_LANGUAGES,
  MODEL_SOURCES,
  MODEL_STRONG,
  MODEL_FILE_HINT,
  MODEL_PARAM_SOURCES,
  MODEL_SINK_GROUPS,
  MODEL_SOURCE_LINES,
  _internals: { pythonToolParams, jsToolParams, jsParamNames, closeOf }
};
