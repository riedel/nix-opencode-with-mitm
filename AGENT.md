The idea is to implement a agent jail for github:numtide/llm-agents.nix#opencode using jail.nix (https://alexdavid.id/projects/jail-nix/) that only mounts the current directory and needed config files like https://github.com/andersonjoseph/jailed-agents/blob/main/flake.nix . 

In addition to jailed-agents flake, the network access should also be completely blocked. 

Instead it should connect to mitmproxy via socket. mitmproxy should be configured with --allow-hosts to add hosts if needed 

both the agent and mitmproxy are wrapped into ip2unix (https://github.com/nixcloud/ip2unix) for that purpose and communicate with a shared socket (inside a temporary directory)

You should use jail.nix compositions and not call bwrap directly

Use nix abstractions and create derivations

You can define the jailed open code and the mitmproxy as seperate derivations that are started from a combined derivation that e.g. also passes the common tmp directory for the socket.


AGENT Jailing & Proxying Overview
=================================

Effectively this gives you a confined `opencode` with:

- Read‑only access to `/nix/store`.
- An isolated in‑memory `HOME` and `/tmp` per invocation.
- No network (all namespaces unshared, including `net`).

Design Constraints
------------------

Keep these constraints in mind:

1. **Do not run opencode on the host (only in the jail).**
   - Avoid patterns like:
     - `exec ip2unix ... opencode` **before** calling the jails
     - Multiple `exec` calls in the wrapper.

2. **ip2unix must be applied inside the jail.**
   From a security perspective, you want something like:
     ```bash
     SOCK_PATH="/tmp/<mktmp>/proxy.sock"  
     exec ip2unix -r "out,tcp,path=$SOCK_PATH" -- opencode "$@"
     ```
3. **Keep mount surface small.**
   - Only mount what `opencode` truly needs:
     - `/nix/store` (read‑only).
     - tmpfs `HOME` and `/tmp`.
     - A **single** socket path if needed (e.g. `/tmp/<mktmp>/proxy.sock`).
   - Do not bind host project directories rw unless you intentionally want the
     agent to see them.

4. **Mitmproxy should enforce an allow‑list.**
   - Use `--allow-hosts` patterns for each allowed endpoint (e.g. `models.dev`),
     and let everything else be blocked.
   - This is orthogonal to the jail, but important for network policy.

5. **tinyproxy + ip2unix** - Wrap tinyproxy with ip2unix to forward HTTP_PROXY traffic to the Unix socket that mitmproxy listens on.

6. **DNS resolution in jail** - Bind-mount /etc/hosts into the jail with allowed hosts pre-resolved (the jail has no network access, so DNS won't work otherwise).

What To Watch Out For
---------------------

- **`${...}` vs `''${...}` in `flake.nix`.**
  - Inside Nix strings, `${...}` is Nix interpolation.
  - To reference shell variables (like `$HOME`, `$AGENT_CONFIG_DIRS`) inside the
    script, you must use raw `$VAR` or `''${VAR}` when you need interpolation via
    Nix's `''` escaping rules.
  - Avoid complex bash array expansions like `${RUNTIME_ARGS[@]}` inside the
    flake string; they are error‑prone with Nix's parser.

- **ShellCheck in jail.nix.**
  - If you rely on `jail-nix` generated wrappers (via `wrap-entry`), ShellCheck
    errors can cause builds to fail. Keeping your own wrapper minimal and
    explicit (as above) is often easier.

- **LD_PRELOAD doesn't work with Node.js**.
  - ip2unix's LD_PRELOAD approach doesn't work with opencode's Node.js runtime
    because Node.js makes its own network calls that bypass the intercepted libc
    functions.
  - Use HTTP_PROXY env var instead, or wrap tinyproxy with ip2unix.

Current Implementation
----------------------

The flake (`flake.nix`) defines these derivations:

1. **jailed-opencode-nonet** - opencode in a jail with no network access
2. **jailed-opencode-ip2unix** - opencode with ip2unix proxying
3. **mitmproxy-wrapped** - mitmproxy in transparent mode with allow-list
4. **tinyproxy-wrapped** - tinyproxy wrapped with ip2unix to forward to Unix socket
5. **opencode-with-mitm** (default) - Combined derivation that:
   - Starts mitmproxy on the host (transparent mode, TLS termination)
   - Starts tinyproxy (wrapped with ip2unix) to funnel HTTP_PROXY through Unix socket
   - Runs opencode in a jail with no direct network

Assertion Tests (run before opencode starts):
---------------------------------------------

1. Verify config exists at `$HOME/.config/opencode/opencode.json`
2. Verify no direct network access (without proxy)
3. Verify www.example.com is blocked with proxy (allow-list enforcement)
4a. Verify models.dev reachable via ip2unix directly
4b. Verify models.dev reachable via HTTP_PROXY (tinyproxy)

Known Issues:
-------------

- Test 4a runs before tinyproxy is started - needs reordering
- DNS resolution in jail needs /etc/hosts with allowed hosts
- The full proxy chain (ip2unix → tinyproxy → mitmproxy → destination) needs verification