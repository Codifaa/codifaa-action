'use strict';

// AI apps: code that calls LLMs or builds agents. Our own rules and texts,
// based on the OWASP Top 10 for LLM Applications (2025):
//   LLM02 Sensitive Information Disclosure  provider keys sent to the browser
//   LLM03 Supply Chain                      trust_remote_code, unpinned model code
//   LLM05 Improper Output Handling          model-written code that gets executed
//   LLM06 Excessive Agency                  agents with a shell, code execution
//                                           or unrestricted file access
//   LLM10 Unbounded Consumption             model calls without an output limit
// Data flows (a request value in the system prompt, a model answer reaching
// eval, a shell, SQL or HTML) are traced by the taint pass:
// taint-prompt-injection-* and llm-* rules (taint-sinks.js, model-sinks.js).
const { makeRuleSet, r } = require('../_builder');

const BAC = 'A01:2021 – Broken Access Control';
const DESIGN = 'A04:2021 – Insecure Design';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const SSRF = 'A10:2021 – Server-Side Request Forgery (SSRF)';

const PY = { languages: ['python'] };
const JS = { languages: ['javascript', 'typescript'] };

// ---- The arguments of a call ------------------------------------------------
// Rules about "a call with (or without) option X" read the call's args as a
// whole: string literals are skipped as units (a ")" inside one doesn't close
// the call), parens are balanced to four levels, and args can span lines
// (multi-line rules read several lines at once). A call whose closing paren
// isn't in the text read (a statement too long to join, see logical-lines.js)
// isn't reported, the option may be further down. Each literal has only one
// reading (a triple-quoted string is never also "" followed by "...) so text
// that doesn't match fails fast instead of trying every way to cut it.
const STR = String.raw`"""[\s\S]*?"""|'''[\s\S]*?'''|"(?!"")(?:[^"\\\n]|\\.)*"|'(?!'')(?:[^'\\\n]|\\.)*'|\x60(?:[^\x60\\]|\\.)*\x60`;
const PLAIN = String.raw`[^()"'\x60]`;
const UNIT0 = `(?:${STR}|${PLAIN})`;
const UNIT1 = `(?:${STR}|${PLAIN}|\\(${UNIT0}*\\))`;
const UNIT2 = `(?:${STR}|${PLAIN}|\\(${UNIT1}*\\))`;
const UNIT3 = `(?:${STR}|${PLAIN}|\\(${UNIT2}*\\))`;
const UNIT4 = `(?:${STR}|${PLAIN}|\\(${UNIT3}*\\))`;
/** after a call's (: its args close within the text read */
const CLOSES = `(?=${UNIT4}*\\))`;
/** after a call's (: re shows up in its args (any depth, never past its )) */
const inArgs = (re) =>
  `${UNIT4}*?(?:${re}|\\(${UNIT3}*?(?:${re}|\\(${UNIT2}*?(?:${re}|\\(${UNIT1}*?(?:${re}|\\(${UNIT0}*?(?:${re})))))`;
// same with every bracket kind balanced, ( [ and {, to tell the top level of a
// call or object literal (**settings passed to the call) from what's nested in
// an arg (messages=[{**base, ...}])
const BPLAIN = String.raw`[^()[\]{}"'\x60]`;
const BRACKETS0 = `(?:${STR}|${BPLAIN})`;
const BRACKETS1 = `(?:${STR}|${BPLAIN}|[([{]${BRACKETS0}*[)\\]}])`;
const BRACKETS2 = `(?:${STR}|${BPLAIN}|[([{]${BRACKETS1}*[)\\]}])`;
const BRACKETS3 = `(?:${STR}|${BPLAIN}|[([{]${BRACKETS2}*[)\\]}])`;
const BRACKETS4 = `(?:${STR}|${BPLAIN}|[([{]${BRACKETS3}*[)\\]}])`;
/** after an opening bracket: re at its top level, before it closes */
const atTop = (re) => `${BRACKETS4}*?(?:${re})`;
// a name that's called, not a class definition with that name
const CALLED = String.raw`(?<!\w|\bclass\s{1,20})`;

// ---- Files that serve users -------------------------------------------------
// Web routes, chat UIs and bots: the code answers other people's requests, so
// they get to trigger the cost of each model call.
const SERVES_USERS_PY = new RegExp([
  String.raw`@\w+(?:\.\w+)*\.(?:route|get|post|put|patch|delete|websocket|api_route)\s*\(`,
  String.raw`\b(?:FastAPI|Flask|Quart|Sanic|APIRouter|Blueprint)\s*\(`,
  String.raw`\bst\.(?:chat_input|text_input|text_area|file_uploader)\s*\(`,
  String.raw`\bgr\.(?:Interface|ChatInterface|Blocks)\b`,
  String.raw`@cl\.on_message\b`,
  String.raw`\bfrom\s+(?:django\.(?:http|shortcuts|views)|rest_framework|ninja)\b`,
  String.raw`@(?:api_view|csrf_exempt|require_POST|require_http_methods)\b`,
  String.raw`\(\s*(?:APIView|View|GenericAPIView|ViewSet|ModelViewSet|AsyncWebsocketConsumer|WebsocketConsumer)\s*\)`,
  String.raw`@\w+\.(?:message|command|event|message_handler|slash_command)\s*\(`,
  String.raw`\bApplicationBuilder\s*\(\s*\)`,
  String.raw`\b(?:discord\.(?:Client|Bot)|commands\.Bot)\s*\(`
].join('|'));
const SERVES_USERS_JS = new RegExp([
  String.raw`\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE|action|loader)\b`,
  String.raw`\bexport\s+const\s+(?:GET|POST|PUT|PATCH|DELETE|action|loader)\b`,
  String.raw`["']use server["']`,
  String.raw`\b(?:app|router|server|api|fastify|hono|route)\.(?:get|post|put|patch|all|route|handle|ws)\s*\(`,
  String.raw`\bexport\s+default\s+(?:async\s+)?function\s+handler\b`,
  String.raw`\b(?:defineEventHandler|createServer|createServerFn)\s*\(`,
  String.raw`\bexpress\s*\(\s*\)`,
  String.raw`\bnew\s+Hono\b`,
  String.raw`\b(?:client|bot)\.on\s*\(\s*["'](?:messageCreate|message|interactionCreate|text)["']`
].join('|'));
// a cap on the answer's length anywhere in the file (also through a settings
// object or a variable)
const OUTPUT_LIMIT = /\b(?:max_tokens|max_completion_tokens|max_output_tokens|max_tokens_to_sample|max_new_tokens|num_predict|maxTokens|maxOutputTokens|maxCompletionTokens)\b/;

// ---- AI providers -------------------------------------------------------------
const PROVIDERS = [
  'OPENAI', 'AZURE_OPENAI', 'ANTHROPIC', 'CLAUDE', 'GEMINI', 'GOOGLE_GENERATIVE_AI', 'GOOGLE_GENAI', 'GOOGLE_AI',
  'GROQ', 'MISTRAL', 'COHERE', 'DEEPSEEK', 'OPENROUTER', 'TOGETHER', 'TOGETHER_AI', 'FIREWORKS', 'FIREWORKS_AI',
  'PERPLEXITY', 'PPLX', 'XAI', 'GROK', 'REPLICATE', 'HUGGINGFACE', 'HUGGING_FACE', 'HF', 'AI21', 'CEREBRAS',
  'VOYAGE', 'DASHSCOPE', 'MOONSHOT', 'ZHIPU', 'QWEN', 'ELEVENLABS'
].join('|');
const PUBLIC_PREFIXES = 'NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|VUE_APP|GATSBY|PUBLIC';

// a literal local path as the model location (the code is already on this machine)
const LOCAL_LITERAL = String.raw`[rRbBuU]?["'](?:\.{1,2}[\\/]|[\\/]|~[\\/]|[A-Za-z]:[\\/])`;
const LOCAL_MODEL = String.raw`(?:\(\s*|[(,]\s*(?:model|model_id|model_name|model_name_or_path|pretrained_model_name_or_path|path|repo_id)\s*=\s*)${LOCAL_LITERAL}`;

module.exports = [
  // ---------------------------------------------------------------- LLM03 supply chain
  ...makeRuleSet({ category: 'Software Supply Chain', owasp: INTEG, cwe: 'CWE-494' }, [
    r('ai-py-trust-remote-code', 'Model loaded with trust_remote_code=True and no pinned revision', 'CWE-494', 'high', 'high',
      new RegExp(String.raw`^(?![^\n]*\b(?:code_)?revision\s*=\s*[rRbBuU]?["'][0-9a-fA-F]{40}["'])` +
        String.raw`(?![^\n]*\blocal_files_only\s*=\s*True\b)(?![^\n]*\bfrom_mcp\s*\()` +
        `(?![^\\n]*${LOCAL_MODEL}[^\\n]*trust_remote_code)` +
        String.raw`[^\n]*?(?:\btrust_remote_code(?<=[(,]\s{0,40}trust_remote_code)\s*=\s*True\b|["']trust_remote_code["'](?<=[{,]\s{0,40}["']trust_remote_code["'])(?<![=!]=\s{0,10}\{\s{0,40}["']trust_remote_code["'])\s*:\s*True\b|\[\s*["']trust_remote_code["']\s*\]\s*=\s*True\b)`),
      'trust_remote_code=True lets the library download Python code from the model repository (on the Hugging Face Hub) and run it in this process when the model, tokenizer or dataset is loaded. Without a pinned commit, whoever controls that repository, its owner or anyone who takes over the account, can change the code at any time and the next load runs it with the permissions of this application. OWASP Top 10 for LLM Applications 2025: LLM03 Supply Chain.',
      'Prefer a model that works without custom code. If the code is needed, read it, then pin the exact commit with revision="<40-character commit hash>" (and code_revision= when the code comes from another repository), or load a reviewed copy kept in your own storage.',
      [
        'model = AutoModelForCausalLM.from_pretrained("acme/chat-7b", trust_remote_code=True)',
        'pipe = pipeline("text-generation", model="acme/chat-7b", revision="main", trust_remote_code=True)',
        'embedder = SentenceTransformer(model_name, trust_remote_code=True)',
        'llm = HuggingFacePipeline.from_model_id(\n    model_id="acme/chat-7b",\n    task="text-generation",\n    model_kwargs={"trust_remote_code": True},\n)',
        'load_kwargs["trust_remote_code"] = True',
        'ds = load_dataset("someone/dataset", trust_remote_code=True)'
      ],
      [
        'model = AutoModelForCausalLM.from_pretrained("acme/chat-7b", trust_remote_code=True, revision="3f1c2e9a7b4d5c6e8f9a0b1c2d3e4f5a6b7c8d9e")',
        'model = AutoModelForCausalLM.from_pretrained("/opt/models/chat-7b", trust_remote_code=True)',
        'pipe = pipeline("text-generation", model="./checkpoints/chat", trust_remote_code=True)',
        'tok = AutoTokenizer.from_pretrained("acme/chat-7b", local_files_only=True, trust_remote_code=True)',
        'model = AutoModel.from_pretrained("acme/chat-7b", trust_remote_code=args.trust_remote_code)',
        'raise ValueError("Loading this tool runs its code: pass `trust_remote_code=True`.")',
        'with ToolCollection.from_mcp(server_parameters, trust_remote_code=True) as tools:',
        'assert loader.call_args.kwargs == {"trust_remote_code": True}',
        'model = AutoModel.from_pretrained("bert-base-uncased")'
      ],
      PY),
    r('ai-cfg-trust-remote-code', 'Model server started with remote code allowed (trust-remote-code)', 'CWE-494', 'high', 'medium',
      /^(?![^\n]*--(?:code-)?revision(?:[ \t]*=[ \t]*|[ \t]+)["']?[0-9a-fA-F]{40}\b)[^\n]*?(?:(?<![\w-])--trust[-_]remote[-_]code(?![-\w])(?![ \t]*=[ \t]*["']?(?:false|False|0)\b)|(?<![\w-])["']?trust_remote_code["']?[ \t]*[:=][ \t]*["']?(?:true|True|yes)\b|\bTRUST_REMOTE_CODE[ \t]*[=:][ \t]*["']?(?:true|True|1)\b)/,
      'The model server (vLLM, Text Generation Inference, SGLang or a training tool) is allowed to download Python code from the model repository and run it. Unless the revision is pinned to a commit, any change pushed to that repository runs new code on the server at its next start. OWASP Top 10 for LLM Applications 2025: LLM03 Supply Chain.',
      'Remove the option if the model works without custom code. Otherwise review that code and pin the revision to a 40-character commit hash (--revision, --code-revision), or serve a reviewed copy of the model from your own storage.',
      [
        { lang: 'shell', code: 'vllm serve acme/chat-7b --trust-remote-code --port 8000' },
        { lang: 'dockerfile', code: 'CMD ["--model", "acme/chat-7b", "--trust-remote-code"]' },
        { lang: 'yaml', code: 'args:\n  - --model=acme/chat-7b\n  - --trust-remote-code' },
        { lang: 'yaml', code: 'base_model: acme/chat-7b\ntrust_remote_code: true' },
        { lang: 'json', code: '{\n  "model": "acme/chat-7b",\n  "trust_remote_code": true\n}' },
        { lang: 'config', code: 'MODEL_ID=acme/chat-7b\nTRUST_REMOTE_CODE=true' },
        { lang: 'shell', code: 'lm_eval --model hf --model_args pretrained=acme/chat-7b,trust_remote_code=True --tasks hellaswag' }
      ],
      [
        { lang: 'shell', code: 'vllm serve acme/chat-7b --trust-remote-code --revision 3f1c2e9a7b4d5c6e8f9a0b1c2d3e4f5a6b7c8d9e' },
        { lang: 'shell', code: 'vllm serve acme/chat-7b --no-trust-remote-code' },
        { lang: 'yaml', code: 'trust_remote_code: false' },
        { lang: 'shell', code: 'vllm serve acme/chat-7b --max-model-len 8192' },
        { lang: 'config', code: 'TRUST_REMOTE_CODE=false' },
        { lang: 'shell', code: 'lm_eval --model hf --model_args pretrained=acme/chat-7b,trust_remote_code=False' }
      ],
      { languages: ['shell', 'dockerfile', 'yaml', 'json', 'config'] })
  ]),

  // ---------------------------------------------------------------- LLM02 keys sent to the browser
  ...makeRuleSet({ category: 'Sensitive Data Exposure', owasp: DESIGN, cwe: 'CWE-522' }, [
    r('ai-js-dangerously-allow-browser', 'AI SDK client allowed to run in the browser (dangerouslyAllowBrowser)', 'CWE-522', 'high', 'medium',
      /^(?![^\n]*\bapiKey\s*:\s*(?:window\.)?(?:localStorage|sessionStorage)\.getItem\b)[^\n]*?\bdangerouslyAllowBrowser\s*:\s*true\b/,
      'dangerouslyAllowBrowser: true turns off the refusal of the OpenAI, Anthropic or Groq SDK to run in a web page. In a browser the API key has to be in the code sent to every visitor, who can read it with the developer tools and send requests billed to your account or read data stored in it. OWASP Top 10 for LLM Applications 2025: LLM02 Sensitive Information Disclosure.',
      'Call the model from your server (an API route, a server action or a backend) and keep the key in a server-side environment variable. If each user enters their own key, keep it in memory only and tell users where it is sent.',
      [
        'const openai = new OpenAI({\n  apiKey: import.meta.env.VITE_OPENAI_API_KEY,\n  dangerouslyAllowBrowser: true,\n});',
        { lang: 'typescript', code: '"use client";\nimport Anthropic from "@anthropic-ai/sdk";\nconst client = new Anthropic({ apiKey: key, dangerouslyAllowBrowser: true });' }
      ],
      [
        'const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });',
        'const openai = new OpenAI({ apiKey: import.meta.env.VITE_PROXY_TOKEN, dangerouslyAllowBrowser: false });',
        { lang: 'typescript', code: '"use client";\nconst client = new OpenAI({ apiKey: localStorage.getItem("my_openai_key"), dangerouslyAllowBrowser: true });' },
        { lang: 'typescript', code: 'import OpenAI from "openai";\nthis.client = new OpenAI({ ...params, dangerouslyAllowBrowser: true });' }
      ],
      {
        ...JS,
        // code that runs in a page: a client component, a front-end
        // framework, browser APIs
        requireFileMatches: /["']use client["']|\bfrom\s+["'](?:react|react-dom(?:\/client)?|vue|svelte|solid-js|preact|@angular\/core|next\/navigation|next\/router|@remix-run\/react|react-native|expo)["']|\bimport\.meta\.env\b|\b(?:NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|VUE_APP|GATSBY|NUXT_PUBLIC)_\w|\b(?:window|document|localStorage|sessionStorage|navigator)\.\w|\bchrome\.(?:runtime|storage|tabs)\./
      }),
    r('ai-public-env-llm-key', 'AI provider API key in a public (browser) environment variable', 'CWE-522', 'high', 'high',
      new RegExp(`(?<![\\w$])(?:${PUBLIC_PREFIXES})_(?:[A-Z0-9]{1,20}_){0,3}(?:${PROVIDERS})(?:_[A-Z0-9]{1,20}){0,2}_(?:API_?KEY|KEY|TOKEN|SECRET(?:_KEY)?|ACCESS_TOKEN)\\b`),
      'Variables whose names start with NEXT_PUBLIC_, VITE_, REACT_APP_, EXPO_PUBLIC_, NUXT_PUBLIC_, VUE_APP_, GATSBY_ or PUBLIC_ are written into the JavaScript sent to the browser. An AI provider key stored in one can be read by any visitor and used to send requests billed to your account. OWASP Top 10 for LLM Applications 2025: LLM02 Sensitive Information Disclosure.',
      'Rename the variable without the public prefix and read it only in server code (an API route, a server action, a backend). Revoke the key that was exposed and create a new one.',
      [
        'const openai = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY });',
        { lang: 'typescript', code: 'const key = import.meta.env.VITE_ANTHROPIC_API_KEY;' },
        { lang: 'typescript', code: "import { PUBLIC_GEMINI_API_KEY } from '$env/static/public';" },
        { lang: 'config', code: 'REACT_APP_OPENAI_API_KEY=changeme' },
        { lang: 'yaml', code: 'env:\n  VITE_GROQ_API_KEY: ${{ secrets.GROQ_KEY }}' },
        { lang: 'dockerfile', code: 'ARG NEXT_PUBLIC_OPENROUTER_API_KEY' }
      ],
      [
        'const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });',
        'const mapsKey = process.env.NEXT_PUBLIC_GOOGLE_MAPS_API_KEY;',
        'const model = import.meta.env.VITE_OPENAI_MODEL;',
        { lang: 'config', code: 'NEXT_PUBLIC_POSTHOG_KEY=phc_placeholder\nOPENAI_API_KEY=changeme' }
      ],
      { languages: ['javascript', 'typescript', 'config', 'yaml', 'dockerfile', 'json'] })
  ]),

  // ---------------------------------------------------------------- LLM10 unbounded consumption
  ...makeRuleSet({ category: 'Denial of Service', owasp: DESIGN, cwe: 'CWE-770' }, [
    r('ai-py-llm-no-max-tokens', 'Model call in a user-facing app without an output token limit', 'CWE-770', 'low', 'medium',
      new RegExp(String.raw`(?:\.chat\.completions\.(?:create|parse|stream)|\.responses\.(?:create|parse|stream)(?=\s*\(${inArgs(String.raw`\binput\s*=`)})` +
        String.raw`|\blitellm\.a?completion|\.chat\.(?:complete|stream)(?:_async)?(?=\s*\(${inArgs(String.raw`\bmessages\s*=`)})` +
        String.raw`|\.models\.generate_content(?:_stream)?|${CALLED}(?:Azure)?ChatOpenAI)\s*\(` +
        // settings passed as a whole (**options, config=SETTINGS) may hold
        // the limit
        `(?!${atTop(String.raw`(?<=[(,]\s{0,40})(?:\*\*\s*[\w(]|(?:generation_)?config\s*=\s*(?![\[{(]|types\.GenerateContentConfig\b)[A-Za-z_]|model_kwargs\s*=)`)})`),
      'This model call sets no limit on the length of the answer (max_tokens, max_completion_tokens or max_output_tokens), in a file that answers users. Each request can then produce the longest answer the model allows, so anyone who can send messages can make every call as slow and as costly as possible. OWASP Top 10 for LLM Applications 2025: LLM10 Unbounded Consumption.',
      'Pass an explicit limit suited to the feature (max_completion_tokens for chat completions, max_output_tokens for the Responses API and Gemini, max_tokens for LangChain models), and also cap the size of the input and the number of requests per user.',
      [
        'from flask import Flask\napp = Flask(__name__)\n@app.route("/chat", methods=["POST"])\ndef chat():\n    resp = client.chat.completions.create(model="gpt-4o-mini", messages=history)\n    return resp.choices[0].message.content',
        'import streamlit as st\nif prompt := st.chat_input():\n    response = client.responses.create(model="gpt-4.1", input=prompt)',
        'from fastapi import FastAPI\napp = FastAPI()\nllm = ChatOpenAI(model="gpt-4o", temperature=0)',
        'from fastapi import FastAPI\napp = FastAPI()\ndef answer(history):\n    return client.chat.completions.create(model="gpt-4o-mini", messages=[{**SYSTEM, "role": "system"}, *history])',
        'from fastapi import FastAPI\napp = FastAPI()\n\ndef stream_text(messages):\n    stream = client.chat.completions.create(\n        messages=messages,\n        model="gpt-4o",\n        stream=True,\n        tools=[{\n            "type": "function",\n            "function": {\n                "name": "get_weather",\n                "description": "Weather in a city",\n                "parameters": {\n                    "type": "object",\n                    "properties": {\n                        "city": {\n                            "type": "string",\n                            "description": "The city, e.g. Paris (France)",\n                        },\n                    },\n                    "required": ["city"],\n                },\n            },\n        }]\n    )\n    return stream'
      ],
      [
        'from flask import Flask\napp = Flask(__name__)\n@app.route("/chat", methods=["POST"])\ndef chat():\n    resp = client.chat.completions.create(model="gpt-4o-mini", messages=history, max_completion_tokens=600)\n    return resp.choices[0].message.content',
        'def summarize(text):\n    return client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": text}])',
        'from fastapi import FastAPI\napp = FastAPI()\nresp = client.chat.completions.create(**request_options)',
        'from flask import Flask\napp = Flask(__name__)\nanswers = survey.responses.create(text=answer)',
        'from fastapi import FastAPI\napp = FastAPI()\nresult = client.models.generate_content(model="gemini-2.5-flash", contents=prompt, config=GENERATION_CONFIG)'
      ],
      { ...PY, requireFileMatches: SERVES_USERS_PY, skipIfFileMatches: OUTPUT_LIMIT, spansLines: true, windowSize: 30 }),
    r('ai-js-llm-no-max-tokens', 'Model call in a user-facing route without an output token limit', 'CWE-770', 'low', 'medium',
      new RegExp(String.raw`(?:\.chat\.completions\.(?:create|parse|stream)|\.responses\.(?:create|stream)(?=\s*\(\s*\{${inArgs(String.raw`\binput\b`)})` +
        String.raw`|(?<![\w$.])(?:generateText|streamText|generateObject|streamObject)(?=\s*\(\s*\{${inArgs(String.raw`\bmodel\b`)})` +
        // settings spread into the options object ({ ...options }) may hold
        // the limit
        String.raw`|\bnew\s+(?:Azure)?ChatOpenAI)\s*\(\s*\{(?!${atTop(String.raw`(?<=[{,]\s{0,40})\.\.\.`)})`),
      'This model call sets no limit on the length of the answer (maxOutputTokens, max_tokens, max_completion_tokens or max_output_tokens) in a route that answers users. Each request can then produce the longest answer the model allows, so anyone who can send messages can make every call as slow and as costly as possible. OWASP Top 10 for LLM Applications 2025: LLM10 Unbounded Consumption.',
      'Pass an explicit limit suited to the feature (maxOutputTokens with the AI SDK, max_completion_tokens or max_output_tokens with the OpenAI SDK, maxTokens with LangChain), and also cap the size of the input and the number of requests per user.',
      [
        { lang: 'typescript', code: 'import { streamText } from "ai";\nexport async function POST(req: Request) {\n  const { messages } = await req.json();\n  const result = streamText({\n    model: openai("gpt-4o"),\n    messages,\n  });\n  return result.toUIMessageStreamResponse();\n}' },
        'const app = express();\napp.post("/api/chat", async (req, res) => {\n  const completion = await openai.chat.completions.create({ model: "gpt-4o-mini", messages: req.body.messages });\n  res.json(completion.choices[0].message);\n});',
        { lang: 'typescript', code: 'export async function POST(req: Request) {\n  const { prompt } = await req.json();\n  const result = streamText({\n    model: openai("gpt-4o"),\n    tools: {\n      ...staticTools,\n      weather: tool({\n        inputSchema: z.object({ city: z.string().describe("City") }),\n        execute: async ({ city }) => ({ city, temperature: 20 + Math.floor(Math.random() * 10) }),\n      }),\n    },\n    prompt,\n  });\n  return result.toUIMessageStreamResponse();\n}' }
      ],
      [
        { lang: 'typescript', code: 'import { streamText } from "ai";\nexport async function POST(req: Request) {\n  const { messages } = await req.json();\n  const result = streamText({ model: openai("gpt-4o"), messages, maxOutputTokens: 800 });\n  return result.toUIMessageStreamResponse();\n}' },
        'async function summarize(text) {\n  return openai.chat.completions.create({ model: "gpt-4o-mini", messages: [{ role: "user", content: text }] });\n}',
        'const app = express();\napp.post("/api/chat", async (req, res) => {\n  const completion = await openai.chat.completions.create({ ...defaults, messages: req.body.messages });\n  res.json(completion);\n});',
        'const app = express();\napp.post("/api/text", async (req, res) => {\n  res.send(generateText(req.body.template));\n});'
      ],
      { ...JS, requireFileMatches: SERVES_USERS_JS, skipIfFileMatches: OUTPUT_LIMIT, spansLines: true, windowSize: 30 })
  ]),

  // ---------------------------------------------------------------- LLM06 excessive agency
  ...makeRuleSet({ ...PY, category: 'Excessive Privileges', owasp: BAC, cwe: 'CWE-250' }, [
    r('ai-py-agent-shell-tool', 'AI agent can run shell commands without human approval', 'CWE-250', 'high', 'medium',
      new RegExp(`${CALLED}(?:(?:Local)?ShellTool\\s*\\(${CLOSES}(?!${inArgs(String.raw`\bask_human_input\s*=\s*True\b|\bneeds_approval\s*=\s*(?!False\b|None\b)[\w(]|["']type["']\s*:\s*["']container_(?:auto|reference)["']|\btype\s*=\s*["']container_(?:auto|reference)["']`)})` +
        String.raw`|LLMBashChain\.from_llm\s*\(|load_tools\s*\(\s*\[[^\]\n]*["']terminal["'])`),
      'The agent receives a tool that runs any shell command the model writes, and no person approves the command first. Text the model reads (a web page, a document, an email, a user message) can carry instructions that make it run commands on this machine: a prompt injection becomes remote code execution. OWASP Top 10 for LLM Applications 2025: LLM06 Excessive Agency.',
      'Run the commands in a disposable sandbox (a container without secrets or network access, or a hosted container environment), require approval for each command (needs_approval=True, ask_human_input=True), or replace the shell with narrow tools that each do one fixed task.',
      [
        'tools = [ShellTool()]',
        'agent = Agent(name="Ops", tools=[ShellTool(executor=run_locally)])',
        'tools = [LocalShellTool(executor=shell_executor)]',
        'tools = load_tools(["terminal", "llm-math"], llm=llm, allow_dangerous_tools=True)',
        'tools=[\n    ShellTool(\n        executor=ShellExecutor(),\n        on_approval=log_command,\n    )\n],'
      ],
      [
        'tools = [ShellTool(ask_human_input=True)]',
        'tools=[\n    ShellTool(\n        executor=ShellExecutor(),\n        needs_approval=True,\n    )\n],',
        'tools=[ShellTool(environment={"type": "container_auto", "network_policy": {"type": "disabled"}})]',
        'class ShellTool(BaseTool):',
        'if isinstance(tool, ShellTool):',
        'tools = load_tools(["llm-math", "wikipedia"], llm=llm)'
      ]),
    r('ai-py-agent-python-repl', 'AI agent runs the Python code it writes on the host', 'CWE-250', 'high', 'medium',
      new RegExp(`${CALLED}(?:PythonREPLTool|PythonAstREPLTool|PythonREPL|CodeInterpreterToolSpec)\\s*\\(|\\bcreate_python_agent\\s*\\(`),
      'The agent receives a Python REPL: the code the model writes runs in this process or on this machine, with access to its files, environment variables and network. Instructions hidden in content the model reads can make it run any code. OWASP Top 10 for LLM Applications 2025: LLM05 Improper Output Handling and LLM06 Excessive Agency.',
      'Run generated code only in an isolated sandbox (a container, a microVM or a hosted code interpreter) that holds no secrets, and keep a person in the loop for anything that leaves the sandbox.',
      [
        'tools = [PythonREPLTool()]',
        'repl = PythonREPL()\ntool = Tool(name="python", func=repl.run, description="Runs Python")',
        'agent = create_python_agent(llm=llm, tool=PythonREPLTool(), verbose=True)',
        'tool_spec = CodeInterpreterToolSpec()'
      ],
      [
        'class PythonREPLTool(BaseTool):',
        'from langchain_experimental.tools import PythonREPLTool',
        'tools = [WikipediaQueryRun(api_wrapper=wrapper)]'
      ]),
    r('ai-py-langchain-dangerous-code', 'LangChain allowed to run code written by the model (allow_dangerous_code)', 'CWE-250', 'high', 'high',
      /\ballow_dangerous_code(?<=[(,]\s{0,40}allow_dangerous_code)\s*=\s*True\b|["']allow_dangerous_code["']\s*:\s*True\b/,
      'allow_dangerous_code=True lets a LangChain agent or chain (pandas, CSV or Spark agents, PAL chains) execute the Python code that the model writes. Anyone who can influence the question or the data, a cell value or a column name, can make the model write code that reads secrets or runs commands on the server. OWASP Top 10 for LLM Applications 2025: LLM05 Improper Output Handling.',
      'Use this agent only inside a sandbox (a container without credentials or network access) and never on questions or data from untrusted users, or replace it with a tool that queries the data without executing code.',
      [
        'agent = create_pandas_dataframe_agent(llm, df, verbose=True, allow_dangerous_code=True)',
        'chain = PALChain.from_math_prompt(llm, allow_dangerous_code=True)',
        'agent = create_csv_agent(\n    llm,\n    "sales.csv",\n    allow_dangerous_code=True,\n)'
      ],
      [
        'agent = create_pandas_dataframe_agent(llm, df, verbose=True)',
        'allow_dangerous_code = settings.ALLOW_CODE',
        'print("Set allow_dangerous_code=True to enable this agent")'
      ]),
    r('ai-py-autogen-local-executor', 'AutoGen runs the code written by the agents on the local machine', 'CWE-250', 'high', 'medium',
      new RegExp(String.raw`^(?![^\n]*\bhuman_input_mode\s*=\s*["']ALWAYS["'])[^\n]*?(?:${CALLED}LocalCommandLineCodeExecutor\s*\(|["']use_docker["']\s*:\s*False\b)`),
      'LocalCommandLineCodeExecutor, or code_execution_config with use_docker set to False, runs the code blocks the agents write directly on this machine, and no approval function is set. A prompt injection in any message the agents read becomes code execution with the permissions of this process. OWASP Top 10 for LLM Applications 2025: LLM06 Excessive Agency.',
      'Use DockerCommandLineCodeExecutor (or another sandboxed executor), and pass approval_func to CodeExecutorAgent or set human_input_mode="ALWAYS" so a person reviews each code block before it runs.',
      [
        'executor = LocalCommandLineCodeExecutor(work_dir="coding")',
        'user_proxy = UserProxyAgent("user", human_input_mode="NEVER", code_execution_config={"work_dir": "coding", "use_docker": False})'
      ],
      [
        'executor = DockerCommandLineCodeExecutor(work_dir="coding")',
        'user_proxy = UserProxyAgent("user", human_input_mode="ALWAYS", code_execution_config={"work_dir": "coding", "use_docker": False})',
        'executor = LocalCommandLineCodeExecutor(work_dir="coding")\nagent = CodeExecutorAgent("coder", code_executor=executor, approval_func=ask_reviewer)'
      ],
      { skipIfFileMatches: /\bapproval_func\s*=\s*(?!None\b)\w/ }),
    r('ai-py-crewai-unsafe-code', 'CrewAI runs agent code outside the Docker sandbox', 'CWE-250', 'high', 'high',
      new RegExp(`\\bcode_execution_mode\\s*=\\s*["']unsafe["']|${CALLED}CodeInterpreterTool\\s*\\(${CLOSES}(?=${inArgs(String.raw`\bunsafe_mode\s*=\s*True\b`)})`),
      'code_execution_mode="unsafe", or CodeInterpreterTool with unsafe_mode=True, makes CrewAI run the code an agent writes directly on the host instead of inside a Docker container. Content the agent reads can steer it into running harmful code with the permissions of this process. OWASP Top 10 for LLM Applications 2025: LLM06 Excessive Agency.',
      'Keep the default safe mode, which runs code in Docker, and give code execution only to the agents whose task needs it.',
      [
        'analyst = Agent(role="Analyst", goal=goal, backstory=story, allow_code_execution=True, code_execution_mode="unsafe")',
        'tools = [CodeInterpreterTool(unsafe_mode=True)]'
      ],
      [
        'analyst = Agent(role="Analyst", goal=goal, backstory=story, allow_code_execution=True, code_execution_mode="safe")',
        'tools = [CodeInterpreterTool()]'
      ]),
    r('ai-py-open-interpreter-auto-run', 'Open Interpreter runs generated code without confirmation (auto_run)', 'CWE-250', 'high', 'high',
      new RegExp(`\\b[A-Za-z_]*[Ii]nterpreter\\w*\\.auto_run\\s*=\\s*True\\b|${CALLED}OpenInterpreter\\s*\\(${CLOSES}(?=${inArgs(String.raw`\bauto_run\s*=\s*True\b`)})`),
      'With auto_run set to True, Open Interpreter executes the code the model writes without asking first, on the machine where it runs. An instruction the model picks up from a file, a web page or a message can turn into commands. OWASP Top 10 for LLM Applications 2025: LLM06 Excessive Agency.',
      'Leave auto_run off so each code block is shown and confirmed, or run the interpreter in a container or virtual machine that has no access to your files and credentials.',
      ['interpreter.auto_run = True', 'agent = OpenInterpreter(auto_run=True)'],
      ['interpreter.auto_run = False', 'interpreter.chat("Plot the sales data")']),
    r('ai-py-smolagents-dangerous-imports', 'smolagents code agent allowed to import dangerous modules', 'CWE-250', 'high', 'high',
      /^(?![^\n]*\bexecutor_type\s*=\s*["'](?:docker|e2b|modal|wasm|blaxel)["'])[^\n]*?\b\w*authorized_imports\s*=\s*\[(?:[^\]\n]*?,)?\s*[rbu]?["'](?:\*|(?:builtins|io|multiprocessing|os|pathlib|posix|pty|shutil|socket|subprocess|sys)(?:\.\*)?)["']/i,
      'The local Python executor of smolagents only allows the modules it is given. Authorizing "*" or modules such as os, subprocess, sys, shutil, socket, io or pathlib gives the code the model writes the shell, the file system and the network of this machine. OWASP Top 10 for LLM Applications 2025: LLM06 Excessive Agency.',
      'Authorize only the libraries the task needs (numpy, pandas...), or run the agent in a remote sandbox (executor_type="e2b", "docker", "modal" or "wasm") when it needs broader imports.',
      [
        'agent = CodeAgent(tools=[], model=model, additional_authorized_imports=["*"])',
        'agent = CodeAgent(tools=tools, model=model, additional_authorized_imports=["pandas", "subprocess"])',
        'AUTHORIZED_IMPORTS = ["requests", "os", "json"]'
      ],
      [
        'agent = CodeAgent(tools=[], model=model, additional_authorized_imports=["numpy", "pandas"])',
        'agent = CodeAgent(tools=[], model=model, executor_type="e2b", additional_authorized_imports=["*"])',
        'agent = CodeAgent(tools=[], model=model, additional_authorized_imports=["osmnx"])'
      ]),
    r('ai-py-agent-file-tool-no-root', 'AI agent file tool not limited to a directory', 'CWE-250', 'medium', 'medium',
      new RegExp(`${CALLED}(?:(?:FileManagementToolkit|ReadFileTool|WriteFileTool|CopyFileTool|DeleteFileTool|MoveFileTool|ListDirectoryTool)\\s*\\(${CLOSES}(?!${inArgs(String.raw`\broot_dir\s*=|\*\*\s*\w`)})` +
        String.raw`|(?:FileReadTool|DirectoryReadTool)\s*\(\s*\))`),
      'The file tools given to the agent accept any path the model chooses. Without root_dir (LangChain) or a fixed file or directory (crewai_tools), the agent can read or write every file this process can reach, such as .env files, SSH keys or the application code, and an instruction hidden in the content it reads can make it do so. OWASP Top 10 for LLM Applications 2025: LLM06 Excessive Agency.',
      'Set root_dir to a dedicated working directory (FileManagementToolkit, ReadFileTool, WriteFileTool...) or pass the exact file_path or directory to the crewai_tools file tools, and give read-only tools when the agent does not need to write.',
      [
        'from langchain_community.agent_toolkits import FileManagementToolkit\ntools = FileManagementToolkit().get_tools()',
        'from langchain_community.tools import ReadFileTool, WriteFileTool\ntools = [ReadFileTool(), WriteFileTool()]',
        'from crewai_tools import FileReadTool\nreader = Agent(role="Reader", goal=goal, backstory=story, tools=[FileReadTool()])'
      ],
      [
        'from langchain_community.agent_toolkits import FileManagementToolkit\ntools = FileManagementToolkit(root_dir=str(workdir), selected_tools=["read_file"]).get_tools()',
        'from crewai_tools import FileReadTool\nreader = Agent(role="Reader", goal=goal, backstory=story, tools=[FileReadTool(file_path="cv.md")])',
        'def ReadFileTool():\n    pass'
      ],
      { requireFileMatches: /\b(?:langchain\w*|crewai_tools)\b/ })
  ]),
  r('ai-py-langchain-dangerous-requests', 'LangChain agent can send HTTP requests to any address', 'CWE-918', 'medium', 'high',
    /\ballow_dangerous_requests(?<=[(,]\s{0,40}allow_dangerous_requests)\s*=\s*True\b|\bload_tools\s*\(\s*\[[^\]\n]*["']requests_(?:all|get|post|put|patch|delete)["']/,
    'allow_dangerous_requests=True, or the requests_* tools, lets the agent send requests to any URL the model chooses, including internal services and cloud metadata addresses that are not reachable from outside. A prompt injection can use it to read internal data or act on internal APIs (server-side request forgery). OWASP Top 10 for LLM Applications 2025: LLM06 Excessive Agency.',
    'Give the agent narrow tools that call fixed APIs, or check every URL against an allowlist of hosts before the request is sent and refuse private and link-local addresses.',
    [
      'toolkit = RequestsToolkit(requests_wrapper=TextRequestsWrapper(headers={}), allow_dangerous_requests=True)',
      'tools = load_tools(["requests_all"], llm=llm, allow_dangerous_tools=True)'
    ],
    [
      'toolkit = RequestsToolkit(requests_wrapper=TextRequestsWrapper(headers={}))',
      'tools = load_tools(["wikipedia"], llm=llm)'
    ],
    { ...PY, category: 'Server-Side Request Forgery', owasp: SSRF }),
  r('ai-py-langchain-dangerous-deserialization', 'LangChain loads pickled data (allow_dangerous_deserialization)', 'CWE-502', 'high', 'high',
    /\ballow_dangerous_deserialization(?<=[(,]\s{0,40}allow_dangerous_deserialization)\s*=\s*True\b|["']allow_dangerous_deserialization["']\s*:\s*True\b/,
    'allow_dangerous_deserialization=True lets LangChain load files with pickle, for example a FAISS index saved with save_local(). Loading a pickle runs code: anyone who can replace the index files (an upload, a shared folder, a storage bucket) can run commands on the server when they are loaded.',
    'Load only index files your application created and stores where no one else can write, or keep the vectors in a store that does not use pickle (a database server, or a format such as JSON or Parquet).',
    [
      'db = FAISS.load_local("faiss_index", embeddings, allow_dangerous_deserialization=True)',
      'store = FAISS.load_local(\n    folder_path=index_dir,\n    embeddings=embeddings,\n    allow_dangerous_deserialization=True,\n)'
    ],
    [
      'db = FAISS.load_local("faiss_index", embeddings)',
      'db = FAISS.from_documents(docs, embeddings)'
    ],
    { ...PY, category: 'Insecure Deserialization', owasp: INTEG }),
  r('ai-mcp-filesystem-broad-root', 'MCP file system server given the whole disk or a home directory', 'CWE-250', 'medium', 'high',
    /@modelcontextprotocol\/server-filesystem["'](?:\s*,\s*["'][^"'\n]*["'])*?\s*,\s*["'](?:\/|~\/?|\$HOME\/?|\$\{HOME\}\/?|%USERPROFILE%\\{0,2}|[A-Za-z]:\\{0,2}|\/(?:Users|home)\/[^\/"'\n]+\/?|[A-Za-z]:\\{1,2}Users\\{1,2}[^\\"'\n]+\\{0,2})["']/,
    'The MCP file system server lets the AI assistant read and write every file under the directories it is given. The root of the disk or a home directory exposes SSH keys, cloud credentials, browser profiles and every project, and an instruction hidden in a file or page the assistant reads can make it use that access. OWASP Top 10 for LLM Applications 2025: LLM06 Excessive Agency.',
    'Give the server only the project directories the assistant needs, never / or ~.',
    [
      { lang: 'json', code: '{\n  "mcpServers": {\n    "files": {\n      "command": "npx",\n      "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]\n    }\n  }\n}' },
      { lang: 'json', code: '"args": [\n  "-y",\n  "@modelcontextprotocol/server-filesystem",\n  "/Users/alex"\n]' },
      { lang: 'config', code: 'args = ["-y", "@modelcontextprotocol/server-filesystem", "~"]' }
    ],
    [
      { lang: 'json', code: '"args": ["-y", "@modelcontextprotocol/server-filesystem", "/Users/alex/projects/site"]' },
      { lang: 'json', code: '"args": ["-y", "@modelcontextprotocol/server-filesystem", "./docs", "./src"]' }
    ],
    { languages: ['json', 'config', 'yaml'], category: 'Excessive Privileges', owasp: BAC, spansLines: true, windowSize: 8 })
];
