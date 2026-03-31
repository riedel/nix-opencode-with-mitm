AGENT Jailing & Proxying Overview
=================================

Effectively this gives you a confined `opencode` with:

- Read‑only access to `/nix/store`.
- An isolated in‑memory `HOME` and `/tmp` per invocation.
- No network (all namespaces unshared, including `net`).
- whitelisting of domains using a hostfile (no dns) + tinyproxy via ip2unix -> transparent mitmproxy via ip2unix with allow-host specified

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

- **LD_PRELOAD doesn't seem to work with Node.js**.
  - ip2unix's LD_PRELOAD approach doesn't work with opencode's Node.js runtime
    because Node.js probably makes its own network calls that bypass the intercepted libc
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
3. Verify models.dev reachable via HTTP_PROXY (tinyproxy)
4. Verify www.example.com is blocked with proxy (allow-list enforcement)

All tests pass and the full proxy chain is verified working.

Testing
-------
By default, mitmproxy and tinyproxy output is suppressed. Use `DEBUG=1` to see all proxy logs:

```bash
DEBUG=1 MITM_ALLOW_HOSTS="models.dev ki-toolbox.scc.kit.edu" timeout 60 nix run .#opencode-with-mitm run hello world
```
(kit-toolbox.scc.kit.edu may be replaced with your local model router)
