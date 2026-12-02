{ self, inputs, ... }:
{
  perSystem =
    {
      config,
      pkgs,
      lib,
      system,
      ...
    }:
    let
      pkgsWithOverlay = import inputs.nixpkgs {
        inherit system;
        overlays = [ self.overlays.default ];
      };

      mkTestNixos =
        module:
        inputs.nixpkgs.lib.nixosSystem {
          inherit system;
          modules = [
            self.nixosModules.default
            {
              boot.isContainer = true;
              networking.hostName = "osmium-gw-1";
              system.stateVersion = "25.11";
            }
            module
          ];
        };

      examplePolicy = builtins.fromJSON (builtins.readFile ../examples/policy.example.json);
      testPubKey = builtins.head (builtins.head examplePolicy.hosts).ssh_host_keys;

      fullSys = mkTestNixos {
        users.users.ops = {
          isNormalUser = true;
          openssh.authorizedKeys.keys = [
            "${testPubKey} emergency-ops"
          ];
          openssh.authorizedPrincipals = [ "emergency-breakglass" ];
        };

        services.openssh.ports = [ 2222 ];

        services.osmium = {
          server = {
            enable = true;
            openAgentFirewall = true;
            enableSysctlTuning = true;
            credentials = {
              "oidc-secret" = "/run/secrets/oidc-secret";
              "ca-jwk" = "/run/secrets/ca.jwk";
              "ca-pass" = "/run/secrets/ca.pass";
            };
            policy = {
              scope = "t1";
              admins = [ { group = "ssh-admins"; } ];
              hosts = [
                {
                  id = "host-123";
                  display_name = "prod-web-1";
                  connection_mode = "tunnel";
                  policy_labels = {
                    env = "prod";
                    role = "web";
                  };
                  allowed_login_users = [ "ops" ];
                  ssh_host_keys = [
                    testPubKey
                  ];
                  agent = {
                    id = "agent-123";
                    client_cert_cn = "agent-123";
                  };
                }
              ];
              grants = [
                {
                  id = "ops-prod";
                  subjects = [ { group = "ops"; } ];
                  hosts = {
                    ids = [ "host-123" ];
                  };
                  logins = [ "ops" ];
                }
              ];
              cert_roles = [
                {
                  id = "prod-ops-direct";
                  subjects = [ { group = "ops"; } ];
                  principals = [ "role:prod-ops" ];
                  max_ttl = "4h";
                  extensions = [ "permit-pty" ];
                }
              ];
            };
            settings = {
              listen = ":443";
              tls_cert = "/run/secrets/web.crt";
              tls_key = "/run/secrets/web.key";
              public_url = "https://ssh.example.com";
              agent_tls_cert = "/run/secrets/agent-srv.crt";
              agent_tls_key = "/run/secrets/agent-srv.key";
              agent_client_ca = "/run/secrets/agent-ca.crt";
              oidc = {
                issuer = "https://idp.example.com";
                client_id = "osmium";
                client_secret_file = "/run/credentials/osmium-server.service/oidc-secret";
                redirect_url = "https://ssh.example.com/auth/callback";
                scopes = [
                  "openid"
                  "profile"
                  "email"
                  "groups"
                ];
                groups_claim = "groups";
              };
              ca = {
                url = "https://ca.example.com";
                root_ca_file = "/etc/osmium/step-root.pem";
                provisioner_name = "web-ssh";
                jwk_file = "/run/credentials/osmium-server.service/ca-jwk";
                jwk_password_file = "/run/credentials/osmium-server.service/ca-pass";
                user_ca_public_key_file = "/etc/ssh/osmium_user_ca.pub";
              };
            };
          };

          agent = {
            enable = true;
            goMemLimit = "24MiB";
            settings = {
              server_url = "wss://ssh.example.com:8443";
              server_ca = "/etc/osmium-agent/ca.crt";
              dns_server = "127.0.0.1:5353";
              client_cert = "/run/secrets/agent.crt";
              client_key = "/run/secrets/agent.key";
              node_labels_file = "/run/osmium-agent/labels";
            };
          };

          openssh = {
            enable = true;
            scope = "t1";
            hostId = "host-123";
            userCaPublicKeys = [
              "${testPubKey} osmium-user-ca"
            ];
            allowedUsers = [ "ops" ];
            rolePrincipals.ops = [ "role:prod-ops" ];
          };
        };
      };

      hasFailedAssertions =
        mod:
        let
          evaluated = mkTestNixos mod;
          failed = builtins.filter (x: !x.assertion) evaluated.config.assertions;
        in
        failed != [ ];

      storeSecretSys = mkTestNixos {
        services.osmium.agent = {
          enable = true;
          settings = {
            server_url = "wss://ssh.example.com:8443";
            client_cert = "/run/secrets/agent.crt";
            client_key = "${builtins.storeDir}/00000000000000000000000000000000-fake.key";
          };
        };
      };

      serverJsonFile = builtins.head fullSys.config.systemd.services.osmium-server.restartTriggers;
      agentJsonFile = builtins.head fullSys.config.systemd.services.osmium-agent.restartTriggers;
      policyJsonFile = fullSys.config.environment.etc."osmium/policy.json".source;
      sshdConfigFile = fullSys.config.environment.etc."ssh/sshd_config".source;
      userCaPubFile = fullSys.config.environment.etc."ssh/osmium_user_ca.pub".source;
      opsPrincipalsFile = fullSys.config.environment.etc."ssh/authorized_principals.d/ops".source;
      opsAuthKeysFile = fullSys.config.environment.etc."ssh/authorized_keys.d/ops".source;

      common = import ./packages/common.nix { inherit lib; };
    in
    {
      checks = {
        osmium = config.packages.osmium;
        osmium-agent = config.packages.osmium-agent;
        osmium-web = config.packages.osmium-web;

        overlay-eval = pkgs.runCommand "osmium-overlay-check" { } ''
          test "${pkgsWithOverlay.osmium.version}" = "${common.version}"
          test "${pkgsWithOverlay.osmium-agent.version}" = "${common.version}"
          test "${pkgsWithOverlay.osmium-web.version}" = "${common.version}"
          touch $out
        '';

        agent-size-and-deps =
          pkgs.runCommand "osmium-agent-constraints"
            {
              nativeBuildInputs = [ pkgs.go ];
            }
            ''
              export HOME="$TMPDIR/home"
              export GOCACHE="$TMPDIR/gocache"
              mkdir -p "$HOME" "$GOCACHE"
              bin="${config.packages.osmium-agent}/bin/osmium-agent"
              size=$(stat -c%s "$bin" 2>/dev/null || stat -f%z "$bin")
              echo "osmium-agent binary size: $size bytes"
              if [ "$size" -gt 12582912 ]; then
                echo "osmium-agent exceeded 12 MiB budget: $size" >&2
                exit 1
              fi
              mods=$(go version -m "$bin")
              echo "$mods"
              for forbidden in "modernc.org/sqlite" "github.com/spf13/cobra" "github.com/coreos/go-oidc" "github.com/go-jose/go-jose" "golang.org/x/oauth2"; do
                if echo "$mods" | grep -Fq "$forbidden"; then
                  echo "forbidden dependency found in osmium-agent symbols: $forbidden" >&2
                  exit 1
                fi
              done
              touch $out
            '';
      }
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        nixos-modules =
          let
            failedFull = builtins.filter (x: !x.assertion) fullSys.config.assertions;
          in
          assert lib.assertMsg (failedFull == [ ])
            "Expected zero failed assertions on valid fullSys, got: ${
              builtins.toJSON (map (x: x.message) failedFull)
            }";
          assert lib.assertMsg (
            fullSys.config.warnings == [ ]
          ) "Expected zero warnings on valid fullSys, got: ${builtins.toJSON fullSys.config.warnings}";
          assert lib.assertMsg (builtins.elem 8443 fullSys.config.networking.firewall.allowedTCPPorts)
            "openAgentFirewall should open port 8443";
          assert lib.assertMsg (
            fullSys.config.systemd.services.osmium-server.serviceConfig.AmbientCapabilities
            == [ "CAP_NET_BIND_SERVICE" ]
          ) "Port 443 should automatically grant CAP_NET_BIND_SERVICE";
          assert lib.assertMsg (
            fullSys.config.systemd.services.osmium-server.reloadTriggers == [ policyJsonFile ]
          ) "Declarative policy should wire reloadTriggers for SIGHUP";
          assert lib.assertMsg (
            (fullSys.config.systemd.services.osmium-agent.environment.GOMEMLIMIT or "") == "24MiB"
          ) "goMemLimit should set GOMEMLIMIT=24MiB";
          assert lib.assertMsg (hasFailedAssertions {
            services.osmium.server = {
              enable = true;
              policy = {
                scope = "t1";
              };
              settings = {
                public_url = "https://ssh.example.com";
                agent_tls_cert = "/run/secrets/srv.crt";
                agent_tls_key = "/run/secrets/srv.key";
                agent_client_ca = "/run/secrets/ca.crt";
              };
            };
          }) "Server without oidc and without dev_login must fail assertions";
          assert lib.assertMsg (hasFailedAssertions {
            services.osmium.server = {
              enable = true;
              settings = {
                public_url = "https://ssh.example.com";
                dev_login = true;
              };
            };
          }) "Server without agent mTLS files must fail assertions";
          assert lib.assertMsg (hasFailedAssertions {
            services.osmium.agent = {
              enable = true;
              settings = {
                server_url = "wss://ssh.example.com:8443";
                client_cert = "/run/secrets/c.crt";
              };
            };
          }) "Agent without client_key must fail assertions";
          assert lib.assertMsg (hasFailedAssertions {
            services.osmium.agent = {
              enable = true;
              settings = {
                server_url = "wss://ssh.example.com:8443";
                token_file = "/run/secrets/token";
                auth_key_file = "/run/secrets/auth.key";
              };
            };
          }) "Agent with both token_file and auth_key_file must fail assertions";
          assert lib.assertMsg (
            !hasFailedAssertions {
              services.osmium.agent = {
                enable = true;
                settings = {
                  server_url = "wss://ssh.example.com:8443";
                  token_file = "/run/secrets/token";
                  node_labels_file = "/run/osmium-agent/labels";
                };
              };
            }
          ) "Agent with token_file and node_labels_file must pass assertions";
          assert lib.assertMsg (hasFailedAssertions {
            users.users.ops.isNormalUser = true;
            services.osmium.openssh = {
              enable = true;
              userCaPublicKeys = [ "ssh-ed25519 AAAA..." ];
              userCaPublicKeyFile = "/etc/ssh/ca.pub";
              allowedUsers = [ "ops" ];
            };
          }) "Setting both userCaPublicKeys and userCaPublicKeyFile must fail assertions";
          assert lib.assertMsg (hasFailedAssertions {
            users.users.ops.isNormalUser = true;
            services.osmium.openssh = {
              enable = true;
              userCaPublicKeys = [ "ssh-ed25519 AAAA..." ];
              rolePrincipals.ops = [ "role:*" ];
            };
          }) "Wildcard principal in rolePrincipals must fail assertions";
          assert lib.assertMsg (hasFailedAssertions {
            services.osmium.openssh = {
              enable = true;
              userCaPublicKeys = [ "ssh-ed25519 AAAA..." ];
              allowedUsers = [ "undeclared_account" ];
            };
          }) "Undeclared Linux account in allowedUsers must fail assertions cleanly";
          assert lib.assertMsg (
            storeSecretSys.config.warnings != [ ]
          ) "Store path private key must emit a NixOS warning";
          pkgs.runCommand "osmium-nixos-modules-check"
            {
              nativeBuildInputs = [
                pkgs.go
                pkgs.jq
                pkgs.openssh
              ];
            }
            ''
              set -euo pipefail

              echo "1. Checking generated JSON files contain no null values..."
              test -z "$(jq '.. | nulls' ${serverJsonFile})"
              test -z "$(jq '.. | nulls' ${agentJsonFile})"
              test -z "$(jq '.. | nulls' ${policyJsonFile})"

              echo "2. Checking derived agent ssh_target and labels..."
              test "$(jq -r '.ssh_target' ${agentJsonFile})" = "127.0.0.1:2222"
              test "$(jq -r '.dns_server' ${agentJsonFile})" = "127.0.0.1:5353"
              test "$(jq -r '.reported_labels.os' ${agentJsonFile})" = "nixos"
              test "$(jq -r '.policy_file' ${serverJsonFile})" = "/etc/osmium/policy.json"
              test "$(jq -r '.policy_file_reload' ${serverJsonFile})" = "declarative"

              echo "3. Validating generated server.json, agent.json, and policy.json with Go parsers..."
              export HOME="$TMPDIR/home"
              export GOCACHE="$TMPDIR/gocache"
              mkdir -p "$HOME" "$GOCACHE" "$TMPDIR/src"
              cp -r ${common.goSrc}/. "$TMPDIR/src/"
              chmod -R u+w "$TMPDIR/src"
              cp -r ${config.packages.osmium.goModules} "$TMPDIR/src/vendor"
              cat > "$TMPDIR/src/internal/config/nixos_gen_test.go" <<'EOF'
              package config_test

              import (
                "os"
                "testing"

                "github.com/indexyz/osmium/internal/authz"
                "github.com/indexyz/osmium/internal/config"
              )

              func TestNixOSGeneratedConfigs(t *testing.T) {
                if _, err := config.LoadServer(os.Getenv("SERVER_JSON")); err != nil {
                  t.Fatalf("LoadServer failed: %v", err)
                }
                if _, err := config.LoadAgent(os.Getenv("AGENT_JSON")); err != nil {
                  t.Fatalf("LoadAgent failed: %v", err)
                }
                if _, err := authz.LoadFile(os.Getenv("POLICY_JSON")); err != nil {
                  t.Fatalf("LoadFile(policy) failed: %v", err)
                }
              }
              EOF
              CGO_ENABLED=0 \
              SERVER_JSON="${serverJsonFile}" \
              AGENT_JSON="${agentJsonFile}" \
              POLICY_JSON="${policyJsonFile}" \
                go test -C "$TMPDIR/src" -mod=vendor -run TestNixOSGeneratedConfigs -v ./internal/config

              echo "4. Validating generated NixOS sshd_config with sshd -t and sshd -T..."
              mkdir -p "$TMPDIR/ssh"
              ssh-keygen -q -t ed25519 -f "$TMPDIR/ssh/ssh_host_ed25519_key" -N ""
              sed \
                -e "s|/etc/ssh/osmium_user_ca.pub|${userCaPubFile}|g" \
                -e "/^HostKey /d" \
                "${sshdConfigFile}" > "$TMPDIR/ssh/sshd_config"
              echo "HostKey $TMPDIR/ssh/ssh_host_ed25519_key" >> "$TMPDIR/ssh/sshd_config"

              "${pkgs.openssh}/bin/sshd" -t -f "$TMPDIR/ssh/sshd_config"
              effective=$("${pkgs.openssh}/bin/sshd" -T -f "$TMPDIR/ssh/sshd_config")
              echo "$effective" | grep -Fixq "pubkeyauthentication yes"
              echo "$effective" | grep -Fixq "trustedusercakeys ${userCaPubFile}"
              echo "$effective" | grep -Fixq "authorizedprincipalsfile /etc/ssh/authorized_principals.d/%u"
              echo "$effective" | grep -Fixq "passwordauthentication yes"

              echo "4b. Checking NixOS module options documentation generation..."
              test -s "${(pkgs.nixosOptionsDoc { options = fullSys.options.services.osmium; }).optionsCommonMark}"

              echo "5. Checking authorizedPrincipals and emergency authorizedKeys preservation..."
              grep -Fxq "emergency-breakglass" "${opsPrincipalsFile}"
              grep -Fxq "tenant:t1:host:host-123:login:ops" "${opsPrincipalsFile}"
              grep -Fxq "role:prod-ops" "${opsPrincipalsFile}"
              grep -Fq "emergency-ops" "${opsAuthKeysFile}"

              touch $out
            '';
      };
    };
}
