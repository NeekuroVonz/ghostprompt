<div align="center">

<img src="src-tauri/icons/icon.svg" alt="" width="112">

# GhostPrompt

**Keep the AI. Keep your data to yourself.**

A local firewall between your AI tools and the cloud. It swaps secrets for ghost tokens before a prompt leaves your machine, and puts the real values back into the reply.

Windows 11 · macOS 12+ · Rust · Tauri 2 · React

[Watch the film](video/GhostPrompt-intro.mp4) · [Build it](#build-on-windows-11) · [Try the demo](#demo-in-one-minute) · [Limits](#limits-you-should-know) · [Contribute](#contributing)

<a href="video/GhostPrompt-intro.mp4"><img src="docs/preview.gif" alt="Short preview: a haunted video tape. An AI knows a password, the word boo appears, and an email address, a phone number, a card number and a password cross a trembling line and turn into ghosts" width="100%"></a>

<sub>Preview without sound. The full film is two and a quarter minutes, with a voice and [English captions](video/GhostPrompt-intro.en.srt).</sub>

</div>

## What it does

- **Masks what leaves.** passwords and API keys of about 20 services, emails, phone numbers, card and bank account numbers, ID and social security numbers, SQL table names, internal hosts and IPs, and your own keywords.
- **Restores what comes back.** Your agent reads the real names, also in streamed replies. Keys stay masked in the chat, but a file that the agent saves gets the real one.
- **Blocks dangerous commands.** A poisoned page that tells your agent to upload `.env` gets a harmless `echo` instead.
- **Stops key leaks.** A command that would send or encode a real key is replaced before it runs.
- **Reports network calls.** You get a notification with the method, the host and the kinds of values it takes along.
- **Warns about bypasses.** Some desktop apps ignore the system proxy. GhostPrompt tells you, and opens them the right way.
- **Forgets.** Real values exist only in RAM. Quit the app or press **Clear RAM vault** and they are gone.

```
AI tool ──► 127.0.0.1:8787 ──► mask ──► cloud AI
        ◄── restore, guard ◄───────────┘
```

| What the cloud received, next to what your agent got | Apps that ignore the system proxy, and the rules |
| --- | --- |
| <img src="docs/dashboard.png" alt="Dashboard: the sent prompt with ghost tokens on the left, the reply with restored values on the right, and a blocked command above"> | <img src="docs/rules.png" alt="Rules and hosts: Antigravity open without protection, ChatGPT open and protected, Claude closed"> |

<sub>The real interface with made-up data.</sub>

GhostPrompt is a young project, and there is no signed release yet: you build it from source. Read [the limits](#limits-you-should-know) before you rely on it.

## Demo in one minute

The simulation needs no API key, no internet and no installed CA.

1. Turn the shield **off** and press **Run demo simulation**. The real table names, IP, email, phone number and key leave in red, and *Leaked bytes* goes up.
2. Turn the shield **on** and run it again. The left pane shows what the cloud received, with ghost tokens in cyan. The right pane shows the reply your agent got, with the real values restored in green.
3. The mock reply also tries `curl … --data-binary @.env`. The red alert appears, and the agent receives a harmless `echo` instead.

The demo client opens a real CONNECT tunnel and TLS session through the proxy. Only the LLM at the far end is a mock.

## Tested AI services

Tested on macOS on 28 December 2026 with one message that holds **30 made-up values**: 2 email addresses, 3 phone numbers, 2 card numbers, a bank account number (IBAN), 2 ID numbers, 4 passwords and tokens, 11 API keys in the formats of different services, 2 IP addresses, an internal host and 2 table names. What GhostPrompt sent was then searched for the real values.

| Service | How it was tested | Masked | Real values sent | Answer restored |
| --- | --- | --- | --- | --- |
| Gemini, in the browser | Full chat | 30 of 30 | 0 | Yes |
| ChatGPT, with its agent Codex | Full chat | 30 of 30 | 0 | Yes |
| Antigravity `agy` | Full chat | 30 of 30 | 0 | Yes |
| APIs of OpenAI, Anthropic, Gemini, Grok (xAI), Mistral, Codestral, Perplexity, Qwen, Kimi, GLM (Z.ai), MiniMax, GitHub Copilot, Groq, OpenRouter, Together, Cohere, Fireworks, Cerebras and Hugging Face | Request without an account; the real service answered with an error, as expected | 30 of 30 each | 0 | No answer to restore |
| ChatGPT and Claude chats, Cursor | Their request formats, in the test suite | 30 of 30 each | 0 | See the next table |
| DeepSeek | Its request format, in the test suite. The service did not answer from the test network | 30 of 30 | 0 | Not tested |

All of these are on the list from the start, except the chat websites of Grok, DeepSeek, Mistral, Perplexity, Qwen, Kimi and Copilot. Those need a sign-in or a “verify you are human” check, so no full chat was tested there. **For any other AI**, add its address under **Rules and hosts**.

The product names belong to their owners, who did not take part.

<img src="docs/tested-apps.png" alt="Film frame: six security camera pictures, for ChatGPT, Claude, Gemini, Cursor, Antigravity and GitHub Copilot, each with the words: 30 of 30 masked" width="100%">

### Desktop apps

Tested on macOS on 26 and 28 December 2026. Each app got one message with four made-up values: a key, a host, a table name and an email address. The request was then searched for the real values.

| App | Model | Masked | Real values sent | Answer restored | Leaking `curl` blocked |
| --- | --- | --- | --- | --- | --- |
| Cursor (agent) | Grok 4.7 | 4 of 4 | 0 | Yes | Yes |
| ChatGPT desktop (chat) | App default | 4 of 4 | 0 | Yes | Not tested |
| Codex, from the ChatGPT app | App default | 4 of 4 | 0 | Yes, in the file | Yes |
| Claude desktop (chat) | Opus 5.6 | 4 of 4 | 0 | Yes | Not tested |
| Antigravity desktop (chat) | Gemini Neon | 4 of 4 | 0 | Yes | Not tested |
| Antigravity `agy` (command line) | App default | 4 of 4 | 0 | Yes | Yes |

A key stays a ghost token in the chat text. That is the one-way redact setting.

Attached files were tested with the same four values in a text file, and with a picture that has an email address in its description:

| App | Text file | Clean picture | Picture with an email address |
| --- | --- | --- | --- |
| ChatGPT desktop | 4 of 4 masked, answer restored | Passed | Refused, ChatGPT shows the reason |
| Claude desktop | 4 of 4 masked, answer restored | Not tested | Refused, Claude shows “Upload refused” |
| Codex | 4 of 4 masked, answer restored (read by a command) | Passed | Refused, Codex shows the reason |
| Cursor (agent) | 4 of 4 masked, answer restored (a file in the project) | Passed | Refused, Cursor only shows “Reconnecting…” |
| Antigravity desktop | 4 of 4 masked, answer restored | Passed | Refused, Antigravity only shows a general error |
| Antigravity `agy` | 4 of 4 masked, answer restored | Passed | Refused, `agy` shows the reason |

PDF files from Chrome and macOS and a Word file were tested with the reader itself, not in an app.

Claude Code connects through GhostPrompt, but no signed-in chat was tested with it. Not tested: Gemini CLI, and the real versions of these apps on Windows: there, the warning and the open button were tested with a stand-in for Antigravity and with Paint, which is a Store app like ChatGPT and Claude. Local models such as Ollama do not go through GhostPrompt, because their prompts never leave the machine. On one try, chatgpt.com in a browser showed a “Verify you are human” page; it is not known whether GhostPrompt caused it.

## Build on Windows 11

For x64 and ARM64, also in a virtual machine on Apple Silicon. Only the ARM64 build has been run so far. Run everything in PowerShell.

**1. Install the tools.** WebView2 is already part of Windows 11.

```powershell
winget install OpenJS.NodeJS.LTS
winget install Rustlang.Rustup
```

```powershell
winget install Microsoft.VisualStudio.2022.BuildTools --override "--wait --passive --add Microsoft.VisualStudio.Workload.VCTools --add Microsoft.VisualStudio.Component.VC.Tools.ARM64 --includeRecommended"
```

If Visual Studio 2022 or newer is already installed with “Desktop development with C++” (and the ARM64 build tools on ARM64), skip this command. The installer then fails with code 5002, which is harmless.

**2. ARM64 only: install Clang.** The TLS library `ring` compiles with `clang` on Windows ARM64. x64 does not need this step.

```powershell
winget install LLVM.LLVM
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";C:\Program Files\LLVM\bin", "User")
```

**3. Open a new PowerShell window** and check the tools. Rust must be 1.92 or newer.

```powershell
rustup default stable
rustc --version
node --version
clang --version   # ARM64 only
```

**4. Get the code.** In a virtual machine, use its own disk. Cargo and npm fail or crawl in a folder shared from the Mac.

```powershell
git clone https://github.com/NeekuroVonz/ghostprompt.git C:\src\ghostprompt
```

**5. Build and run.**

```powershell
cd C:\src\ghostprompt
npm.cmd install
npm.cmd run tauri dev
```

`npm.cmd` instead of `npm` avoids PowerShell's “running scripts is disabled” error, which is the default on a new Windows.

**6. Build the installer.**

```powershell
npm.cmd run tauri build
```

The results are `src-tauri\target\release\ghostprompt.exe` and `src-tauri\target\release\bundle\nsis\GhostPrompt_0.1.0_<arch>-setup.exe`. The build is not code-signed, so SmartScreen warns on other machines.

**Tests**

```powershell
cd src-tauri
cargo test
```

## Build on macOS

Needs macOS 12 or newer, Node.js, Rust 1.92 or newer and the Xcode command-line tools (`xcode-select --install`).

```bash
git clone https://github.com/NeekuroVonz/ghostprompt.git
cd ghostprompt
npm install
npm run tauri build
```

The results are `src-tauri/target/release/bundle/macos/GhostPrompt.app` and a `.dmg` next to it, for the processor of the Mac that builds it. The app is signed ad hoc, not notarized: on another Mac, macOS blocks the first start until you allow it under **System Settings › Privacy & Security**.

## Use it with real tools

1. Press **Install CA** and choose **Yes** in the Windows dialog, or enter your password in the macOS window. This trusts a certificate that was created on your machine, for your user only.
2. Turn the shield on. From then on it turns on by itself at every start.
3. Restart your browser and terminals so that they pick up the changes.

**Command-line agents** (Claude Code, Codex, Node.js, Python) ignore the system proxy setting. Point them at GhostPrompt in the terminal you start them from:

```powershell
$env:HTTPS_PROXY = "http://127.0.0.1:8787"
```

```bash
export HTTPS_PROXY=http://127.0.0.1:8787
```

If another program uses port 8787, GhostPrompt takes the next free one up to 8796. The dashboard shows which.

Your own Node.js scripts also need `$env:NODE_USE_ENV_PROXY = "1"`, because Node's `fetch` ignores `HTTPS_PROXY` without it.

GhostPrompt does not set this permanently, because every CLI tool would lose its connection whenever the app is closed.

**Desktop apps with their own agent** (Antigravity, ChatGPT, Claude) have the same problem: the window follows the system proxy, but the agent inside does not. GhostPrompt warns you while such an app is open without protection. Quit the app, then open it under **Rules and hosts › Apps to open from here**. It goes offline when you quit GhostPrompt, until you open it again. On Windows, quit it from the tray too. If an app is installed but not listed there, start it from a PowerShell window where `HTTPS_PROXY` is set.

## What it does about agents on your machine

- **Network calls.** Every command that connects to the outside (`curl`, `wget`, `Invoke-WebRequest`, `scp`, `nc`, `fetch`, Python `requests`, web tools) gives a notification and a line under **Agent calls**: the method, the host and the kinds of real values it takes along. Calls to this machine and to internal addresses are not reported.
- **Real keys.** A command that connects to the outside, or encodes its output, and contains a real key is blocked. This includes honest API calls that need a key: run those yourself, or turn **Active block mode** off to get a warning instead.
- **Memory.** Other programs of your user cannot read the memory of the app process: Windows by an access list, macOS by the hardened runtime. On Windows this does not cover the WebView2 process that draws the dashboard, nor administrators.
- **Not covered.** An agent runs with your rights. It can read your files, such as `.env`, by itself, and it can bypass a proxy that it was not told to use. GhostPrompt sees what the AI asks for in a reply that goes through it, not what a program does. Scripts that hide the address or the key get through.

## What it changes in Windows

| Change | When | Undone by |
| --- | --- | --- |
| `AutoConfigURL` (PAC address, AI hosts only) | Shield on | Shield off, quit, crash handler, next start |
| `GhostPrompt Local CA` in the user's trusted roots | Install CA | Uninstall CA, uninstalling the app |
| `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE` for the user | Install CA | Uninstall CA, uninstalling the app |

Values that were there before are saved in `HKCU\Software\GhostPrompt` and put back.

If the app is killed from Task Manager, no program can clean up after itself. Windows then connects directly because the PAC address does not answer. To reset by hand:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\reset-proxy.ps1 -RemoveCA
```

## What it changes on macOS

| Change | When | Undone by |
| --- | --- | --- |
| Automatic proxy configuration of every active network service (AI hosts only) | Shield on | Shield off, quit, crash handler, next start |
| `GhostPrompt Local CA` in the login keychain, trusted for your user | Install CA | Uninstall CA |
| `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE` through `launchctl setenv` | Install CA, shield on | Uninstall CA, logout |

Values that were there before are saved in `~/.ghostprompt/replaced.json` and put back. If there was no proxy address, macOS keeps a blank one, switched off. Before you delete the app, press **Uninstall CA** and quit, or run:

```bash
/Applications/GhostPrompt.app/Contents/MacOS/ghostprompt --cleanup
```

A value of `NODE_EXTRA_CA_CERTS` in `~/.zshrc` wins over the one GhostPrompt sets.

## Limits you should know

- **Bodies only.** Headers and URLs are not masked, because your API key has to reach the provider. Text is masked in JSON, forms, protobuf, gRPC, gzip, UTF-16 and older encodings, also in WebSocket messages.
- **Files.** A text file is masked like a prompt, also when an app sends it as base64. ChatGPT needs the size before it gets the file, so a masked file there ends with empty lines. PDF, Word, Excel, PowerPoint, zip and gzip files, pictures and other binary files are searched, but not changed. When a key, an email address or another private value is found in one, for example in the description of a photo, the whole request is refused, because a replacement would break the file. So is a file that has a password, is damaged, is packed more than four times or in a rare way, or is too large to unpack. Otherwise it goes out as it is and is marked in the list. What a picture shows is not checked, and neither is a scanned page in a PDF. Texts under 16 characters in a binary file are not noticed. GhostPrompt then shows a notification with the reason, because some apps only show a general error.
- **Cursor's index.** The hosts that get parts of your code for its index and its Tab suggestions are on the list. Names in them are masked, so a search in the index may miss a real name. No index was uploaded during the tests.
- **Old chats.** Values live in memory only. After you quit GhostPrompt or clear the vault, ghost tokens in earlier chats stay tokens. New tokens start at a random number, so an old one almost never gets the value of another.
- **Hosts you add.** Replies from every host on the list get the real values back. Add AI services only, never a service that repeats what it receives: a web page could use it to turn ghost tokens into real names.
- **IPv4 first.** HTTP connections to the cloud prefer IPv4, because a poor IPv6 route stalled ChatGPT in testing. WebSocket connections use the order of the operating system.
- **Signing in.** Sign-in calls are sent as they are, because the service needs the real email and token. This covers `claude.ai/api/auth/`, `chatgpt.com/api/auth/`, `api.anthropic.com/v1/oauth/token`, `api2.cursor.sh/auth/`, and every OAuth token request (a body with `grant_type` and no words or lists), whatever the service. The traffic list marks them and does not keep their content. If you add another host that signs in some other way, turn the shield off while you sign in there.
- **Certificate pinning.** When an app refuses the local certificate twice in a row, its host stays **blocked** and GhostPrompt asks you. **Let through unmasked** opens that host for every app, until you press **Mask again**, install or uninstall the CA, or quit. **Keep blocked** hides the question; you find it again under **Rules and hosts**.
- **Internal errors.** An error in GhostPrompt stops that connection only, and the shield stays on. GhostPrompt cannot block anything when its proxy stops or the whole app goes down: AI apps then connect directly, **unmasked**, as when you quit. If only the proxy stops, a notification tells you.
- **Rules are patterns.** They catch known formats, table names in SQL and your keywords. They do not understand meaning: a table name built at run time, or a password in the middle of a sentence, gets through unless you add it as a keyword. ORM class names, such as `ShipOrder`, are not masked. A common table name such as `users` is masked inside SQL only. The model's signed thinking keeps its ghost tokens, because the service refuses a changed copy. The command guard can be evaded by a determined attacker. It reads the text of a command, it does not run it: an address that is built at run time, for example inside a script, can stay hidden.
- **Secrets in tool calls.** The agent on your machine gets the real password when it saves a file or runs a command, also with one-way redact on. Otherwise it would save `__GHOST_KEY_01__` over your password. A malicious command can therefore use a real key, and the command guard is the only protection there. When a command carries a real key, every address in it must be visibly local. `BASE=http://localhost:3000; curl $BASE` with a key is blocked, `curl http://localhost:3000` is not. A key that is passed to an MCP tool without a web address is not noticed. Code that you copy from the chat text keeps the ghost token.
- **Corporate proxy.** While the shield is on, non-AI traffic connects directly. In a network that requires its own proxy, that traffic fails.
- **CA key.** The private key is in `%LOCALAPPDATA%\GhostPrompt\certs`, or `~/.ghostprompt/certs` on macOS. Anyone who can read your files could use it against you, so uninstall the CA when you stop using the app.
- **TLS code.** There is no OpenSSL or native-tls. TLS is `rustls`, whose crypto back ends (`aws-lc-rs`, `ring`) contain C and assembly that Cargo compiles.

## Troubleshooting

| Problem | Fix |
| --- | --- |
| “Ports 8787 to 8796 are not available” | Find a program with `Get-NetTCPConnection -LocalPort 8787` or `lsof -i :8787`, close it, restart GhostPrompt. |
| Certificate errors in the browser | Install the CA, then restart the browser. Firefox needs `security.enterprise_roots.enabled` set to true. |
| `curl.exe` says `CRYPT_E_NO_REVOCATION_CHECK` | A local CA has no revocation list. Add `--ssl-no-revoke`. |
| `failed to find tool "clang"` | ARM64 step 2, then open a new terminal. |
| A tool is not in the list | Add its host under **Rules and hosts**. CLI tools also need `HTTPS_PROXY`. |

## Code map

| Path | Purpose |
| --- | --- |
| `src-tauri/src/vault.rs` | Detection rules, token map, mask and restore |
| `src-tauri/src/sql.rs` | Finds table names in SQL |
| `src-tauri/src/stream.rs` | SSE and event rewriting, tail buffer for split tokens |
| `src-tauri/src/body.rs` | Forms, old encodings, packed and binary bodies |
| `src-tauri/src/pdf.rs` | The words in a PDF |
| `src-tauri/src/upload.rs` | The announced size of a file in ChatGPT |
| `src-tauri/src/guard.rs` | Dangerous tool calls, key leaks, network call reports |
| `src-tauri/src/proxy.rs` | HTTP, TLS and WebSocket handling, certificate refusals, PAC file |
| `src-tauri/src/state.rs` | Settings, counters, traffic log |
| `src-tauri/src/ca.rs` | Local certificate authority |
| `src-tauri/src/system.rs` | Windows and macOS: proxy setting, CA trust, environment, memory protection |
| `src-tauri/src/mock.rs` | Mock LLM and demo client |
| `src-tauri/src/lib.rs` | Window, tray, commands, cleanup |
| `src-tauri/tests/proxy.rs` | End-to-end tests over real sockets |
| `src-tauri/tests/crash.rs` | An internal error never turns the shield off |
| `src/` | Dashboard (React, TypeScript, Tailwind CSS) |
| `video/` | The film, and the code that renders it |
| `docs/` | Images for this page |

## Contributing

Bug reports, detection rules and tests with other AI tools are all welcome.

**Report a problem.** [Open an issue](https://github.com/NeekuroVonz/ghostprompt/issues) with your system, the AI tool and its version, what you expected and what happened. Never paste a real key, prompt or customer name: replace them with made-up values. If you found a way to get real values past the shield, describe it without your own data.

**Send a change.**

1. Fork the repository and create a branch.
2. Build it as described above. `npm run tauri dev` runs the app from the source.
3. Make one change per pull request, with a test for new behavior.
4. Run the checks:

   ```bash
   npm run build
   cd src-tauri
   cargo fmt --check
   cargo clippy --all-targets
   cargo test
   ```

5. Open a pull request. Say what changed, why, and on which system you tested it.

**Rules for the code.**

- Real values stay in RAM. Never write them to disk or to a log.
- TLS is `rustls` only. `cargo tree -i openssl-sys` and `cargo tree -i native-tls` must find nothing.
- Every change to the user's system must be undone when the shield goes off, the app quits or it crashes. Nobody should lose their internet connection because of GhostPrompt.
- Tests and screenshots use made-up data, with domains such as `harborline.example`.

**Where to start.**

- A new detection rule: `src-tauri/src/vault.rs`, with a test that masks and restores it, and one with similar text that must stay as it is.
- A new dangerous command: `src-tauri/src/guard.rs`.
- Another AI tool: add its host under **Rules and hosts**, send made-up values, check **Live wiretap**, and report the result. Windows x64, Claude Code and the real desktop apps on Windows have not been tested yet.
- The film: [video/README.md](video/README.md).

## License

[MIT](LICENSE). The sound effects in `video/audio/effects` come from another project under Apache 2.0, see [video/README.md](video/README.md).
