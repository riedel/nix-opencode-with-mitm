The idea is to implement a agent jail for github:numtide/llm-agents.nix#opencode using jail.nix (https://alexdav.id/projects/jail-nix/) that only mounts the current directory and needed config files like https://github.com/andersonjoseph/jailed-agents/blob/main/flake.nix . 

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

What To Watch Out For
---------------------

- **`${...}` vs `''${...}` in `flake.nix`.**
  - Inside Nix strings, `${...}` is Nix interpolation.
  - To reference shell variables (like `$HOME`, `$AGENT_CONFIG_DIRS`) inside the
    script, you must use raw `$VAR` or `''${VAR}` when you need interpolation via
    Nix’s `''` escaping rules.
  - Avoid complex bash array expansions like `${RUNTIME_ARGS[@]}` inside the
    flake string; they are error‑prone with Nix’s parser.

- **ShellCheck in jail.nix.**
  - If you rely on `jail-nix` generated wrappers (via `wrap-entry`), ShellCheck
    errors can cause builds to fail. Keeping your own wrapper minimal and
    explicit (as above) is often easier.

