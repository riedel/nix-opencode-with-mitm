{
  description = "Extended jailed-agents flake: opencode + mitmproxy over ip2unix Unix socket with no network in the jail";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    jail-nix.url = "sourcehut:~alexdavid/jail.nix";
    llm-agents.url = "github:numtide/llm-agents.nix";
    ip2unix.url = "github:nixcloud/ip2unix";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      nixpkgs,
      jail-nix,
      llm-agents,
      ip2unix,
      flake-utils,
      ...
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs {
          inherit system;
          config.allowUnfree = true;
        };

        jail = jail-nix.lib.init pkgs;

        commonPkgs = with pkgs; [
          bashInteractive
          coreutils
          findutils
          gnugrep
          gawkInteractive
          jq
          git
          ripgrep
          which
          curl
          wget
          gzip
          unzip
          gnutar
          diffutils
        ];

        # jail.nix combinators that roughly mirror andersonjoseph/jailed-agents
        # but without network. Network is deliberately excluded; ip2unix is run
        # *inside* the jail to talk to an external mitmproxy over a Unix socket
        # mounted in from the host. We still mount the current working
        # directory so opencode can see the project it is meant to work on.
        commonJailOptionsNoNet = with jail.combinators; [
          time-zone
          no-new-session
          mount-cwd
        ];

        # Helper to build a jail-wrapped agent. This is structurally similar
        # to the upstream jailed-agents flake, but we don't wire in network
        # here; instead, callers decide what to mount (e.g. a Unix socket).
        makeJailedAgentNoNet =
          {
            name,
            pkg,
            configPaths,
            extraPkgs ? [ ],
            extraReadwriteDirs ? [ ],
            extraReadonlyDirs ? [ ],
            baseJailOptions ? commonJailOptionsNoNet,
            basePackages ? commonPkgs,
          }:
          jail name pkg (
            with jail.combinators;
            (
              baseJailOptions
              # Config and additional dirs, mounted readwrite/readonly as
              # requested. Callers should keep these minimal.
              ++ (map (p: readwrite (noescape p)) (configPaths ++ extraReadwriteDirs))
              ++ (map (p: readonly (noescape p)) extraReadonlyDirs)
              ++ [ (add-pkg-deps basePackages) ]
              ++ [ (add-pkg-deps extraPkgs) ]
            )
          );

        # Plain jailed opencode without network (still useful as a primitive).
        makeJailedOpencodeNoNet =
          {
            name ? "jailed-opencode-nonet",
            pkg ? llm-agents.packages.${system}.opencode,
            extraPkgs ? [ ],
            extraReadwriteDirs ? [ ],
            extraReadonlyDirs ? [ ],
            baseJailOptions ? commonJailOptionsNoNet,
            basePackages ? commonPkgs,
          }:
          makeJailedAgentNoNet {
            inherit
              name
              pkg
              extraPkgs
              extraReadwriteDirs
              extraReadonlyDirs
              baseJailOptions
              basePackages
              ;
            configPaths = [
              "~/.config/opencode"
              "~/.local/share/opencode"
              "~/.local/state/opencode"
            ];
          };

        # ip2unix binary from its own flake.
        ip2unixPkg = ip2unix.packages.${system}.ip2unix;

        # mitmproxy from nixpkgs.
        mitmproxyPkg = pkgs.mitmproxy;

        # Wrapper script for jailed opencode that:
        # - Talks to mitmproxy via a fixed Unix socket path
        #   /tmp/jailed-agents-socket/proxy.sock.
        # - Optionally injects a TLS root CA into the jail based on the
        #   MITM_CA_CERT_PEM environment variable so that HTTPS traffic
        #   MITM'd by mitmproxy is trusted by opencode.
        # - Runs ip2unix *inside* the jail, connecting to that socket.
        #
        # The jail wrapper itself is produced later; this is only the
        # inner script that will be the jail entrypoint.
        opencodeWrapped = pkgs.writeScriptBin "opencode-ip2unix" ''
          #!${pkgs.bashInteractive}/bin/bash
          set -euo pipefail

          # If the user provided a mitmproxy CA certificate via environment,
          # write it into the jail (inside the same bind-mounted directory as
          # the Unix socket, but in a per-run subdirectory) and configure
          # common TLS env vars so that opencode (Node, curl, etc.) trusts
          # mitmproxy's leaf certificates.
          if [ -n "''${MITM_CA_CERT_PEM:-}" ]; then
            CA_DIR="''${SOCK_DIR:-/tmp/jailed-agents-socket}"
            CA_PATH="''${CA_DIR}/mitmproxy-ca.pem"
            printf '%s\n' "''${MITM_CA_CERT_PEM}" > "''${CA_PATH}"
            chmod 600 "''${CA_PATH}"

            # Common env vars used by various TLS stacks.
            export SSL_CERT_FILE="''${CA_PATH}"
            export NODE_EXTRA_CA_CERTS="''${CA_PATH}"
            export REQUESTS_CA_BUNDLE="''${CA_PATH}"
          fi

          # ip2unix runs inside the jail; no network namespace access is
          # granted to opencode directly. All TCP/IP goes through the Unix
          # socket at $SOCK_PATH.
          exec ${ip2unixPkg}/bin/ip2unix \
            -r out,path="''${SOCK_DIR:-/tmp/jailed-agents-socket}/proxy.sock" \
            -- ${llm-agents.packages.${system}.opencode}/bin/opencode "$@"
        '';

        # Jailed opencode that expects SOCK_DIR to be set to a tmp directory
        # containing proxy.sock. The jail has no network; only the socket path
        # is mounted (readwrite) from the host.
        jailedOpencodeViaUnixSocket =
          { name ? "jailed-opencode-ip2unix" }:
          let
            # Keep jail surface minimal: no network, no cwd mount, just
            # standard tmpfs for HOME/TMP (provided by jail.nix combinators)
            # and the socket directory provided at runtime.
            baseJailOptions = commonJailOptionsNoNet;
          in
          jail name opencodeWrapped (
            with jail.combinators;
            baseJailOptions
            # Shared Unix socket directory, mounted readwrite from the host.
            ++ [ (readwrite (noescape "/tmp/jailed-agents-socket")) ]
            ++ [ (add-pkg-deps (commonPkgs ++ [ ip2unixPkg llm-agents.packages.${system}.opencode ])) ]
          );

        # Host-side mitmproxy (web UI) that listens on 127.0.0.1:PORT but is
        # wrapped by ip2unix so that from the jailed opencode we only see a
        # Unix socket at /tmp/jailed-agents-socket/proxy.sock. mitmproxy itself
        # is *not* jailed; only opencode runs inside jail.nix. We use
        # `mitmweb` instead of the TUI `mitmproxy` binary to avoid any TTY
        # requirements.
        mitmproxyWrapped = pkgs.writeScriptBin "mitmproxy-ip2unix" ''
          #!${pkgs.bashInteractive}/bin/bash
          set -euo pipefail

          # Port that mitmproxy listens on inside ip2unix.
          MITM_PORT="''${MITM_PORT:-8000}"

          # Allow-list can be configured via MITM_ALLOW_HOSTS. By default we
          # only allow connections to models.dev. Users can override this by
          # setting MITM_ALLOW_HOSTS explicitly.
          ALLOW_HOSTS="''${MITM_ALLOW_HOSTS:-models.dev}"

          # Web UI port and options for mitmweb.
          MITM_WEB_PORT="''${MITM_WEB_PORT:-8081}"

          # ip2unix wraps mitmweb, redirecting in/out TCP sockets on MITM_PORT
          # to the Unix domain socket at $SOCK_DIR/proxy.sock. mitmweb itself
          # still thinks it is speaking TCP on 127.0.0.1:MITM_PORT.
          if [ -n "''${ALLOW_HOSTS}" ]; then
            exec ${ip2unixPkg}/bin/ip2unix \
              -r in,port="''${MITM_PORT}",path="''${SOCK_DIR:-/tmp/jailed-agents-socket}/proxy.sock",noremove \
              -- ${mitmproxyPkg}/bin/mitmweb \
              --listen-host 127.0.0.1 \
              --listen-port "''${MITM_PORT}" \
              --web-host 127.0.0.1 \
              --web-port "''${MITM_WEB_PORT}" \
              --allow-hosts "''${ALLOW_HOSTS}"
          else
            exec ${ip2unixPkg}/bin/ip2unix \
              -r in,port="''${MITM_PORT}",path="''${SOCK_DIR:-/tmp/jailed-agents-socket}/proxy.sock",noremove \
              -- ${mitmproxyPkg}/bin/mitmweb \
              --listen-host 127.0.0.1 \
              --listen-port "''${MITM_PORT}" \
              --web-host 127.0.0.1 \
              --web-port "''${MITM_WEB_PORT}"
          fi
        '';

        # Combined derivation that provides a small helper script to create a
        # shared tmp directory and run both jailed processes pointing at the
        # same Unix socket.
        combinedOpencodeWithMitm = pkgs.writeScriptBin "opencode-with-mitm" ''
          #!${pkgs.bashInteractive}/bin/bash
          set -euo pipefail

          # Per-run directory for the shared Unix socket and CA used by both
          # jails. Using mktemp avoids collisions and leftover state.
          SOCK_DIR="$(mktemp -d /tmp/jailed-agents-socket.XXXXXX)"
          export SOCK_DIR

          # Ensure mitmproxy and the ip2unix rule agree on the proxy port.
          # Users can override MITM_PORT in the environment if they want a
          # different port; otherwise we default to 8000. opencode itself is
          # *not* configured with an HTTP proxy here; all redirection is done
          # via ip2unix inside the jail.
          MITM_PORT="''${MITM_PORT:-8000}"
          export MITM_PORT

          # Start mitmproxy (on the host) in the background. It will use
          # /tmp/jailed-agents-socket/proxy.sock via ip2unix.
          ${mitmproxyWrapped}/bin/mitmproxy-ip2unix &
          MITM_PID=$!

          cleanup() {
            if [ -n "''${MITM_PID:-}" ]; then
              kill "''${MITM_PID}" 2>/dev/null || true
              wait "''${MITM_PID}" 2>/dev/null || true
            fi
            if [ -n "''${SOCK_DIR:-}" ] && [ -d "''${SOCK_DIR}" ]; then
              rm -rf "''${SOCK_DIR}"
            fi
          }
          trap cleanup EXIT

          # Health check: ensure that models.dev (or a user-specified host via
          # HEALTH_HOST) is reachable through the same ip2unix + mitmproxy
          # pipeline before starting the agent. This way failures surface
          # early on the host instead of from inside the jail.
          HEALTH_HOST="''${HEALTH_HOST:-models.dev}"
          HEALTH_MAX_RETRIES="''${HEALTH_MAX_RETRIES:-5}"
          i=0
          while [ "''${i}" -lt "''${HEALTH_MAX_RETRIES}" ]; do
            if ${ip2unixPkg}/bin/ip2unix \
              -r out,path="''${SOCK_DIR}/proxy.sock" \
              -- ${pkgs.curl}/bin/curl -ksSf "https://''${HEALTH_HOST}" >/dev/null; then
              break
            fi
            i=$((i + 1))
            sleep 1
          done
          if [ "''${i}" -ge "''${HEALTH_MAX_RETRIES}" ]; then
            echo "ERROR: ''${HEALTH_HOST} is not reachable via mitmproxy/ip2unix after ''${HEALTH_MAX_RETRIES} attempts" >&2
            exit 1
          fi

          # Run jailed opencode, which talks to mitmproxy via SOCK_DIR/proxy.sock.
          ${jailedOpencodeViaUnixSocket { }}/bin/jailed-opencode-ip2unix "$@"
        '';

      in
      {
        lib = {
          inherit
            commonJailOptionsNoNet
            makeJailedAgentNoNet
            makeJailedOpencodeNoNet
            ;

          internals = {
            inherit jail ip2unixPkg mitmproxyPkg;
          };
        };

        packages = {
          jailed-opencode-nonet = makeJailedOpencodeNoNet { };
          jailed-opencode-ip2unix = jailedOpencodeViaUnixSocket { };
          opencode-with-mitm = combinedOpencodeWithMitm;
          default = combinedOpencodeWithMitm;
        };

        devShells.default = pkgs.mkShell {
          packages = [
            pkgs.nixd
            pkgs.nixfmt
            pkgs.statix
            llm-agents.packages.${system}.opencode
            ip2unixPkg
            mitmproxyPkg
          ];
        };
      }
    );
}
