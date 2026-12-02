{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.osmium.server;
  osmiumLib = import ./lib.nix { inherit lib; };
  jsonFormat = pkgs.formats.json { };

  generatedPolicyFile =
    if cfg.policy != null then
      jsonFormat.generate "osmium-policy.json" (osmiumLib.filterNulls cfg.policy)
    else
      null;

  cleanedSettings = osmiumLib.filterNulls cfg.settings;
  generatedConfigFile = jsonFormat.generate "osmium-server.json" cleanedSettings;
  effectiveConfigFile = if cfg.configFile != null then cfg.configFile else generatedConfigFile;

  webPort = if cfg.configFile == null then osmiumLib.extractPort cfg.settings.listen else null;
  agentPort =
    if cfg.configFile == null then osmiumLib.extractPort cfg.settings.agent_listen else null;
  needsNetBindService =
    (webPort != null && webPort < 1024) || (agentPort != null && agentPort < 1024);

  usesDefaultStateDir = cfg.stateDir == "/var/lib/osmium";
  auditDir = if cfg.configFile == null then (cfg.settings.audit.dir or null) else null;
  stateDbDir =
    if cfg.configFile == null && cfg.settings.state_db != null && cfg.settings.state_db != "" then
      builtins.dirOf cfg.settings.state_db
    else
      null;

  extraWritableDirs = lib.unique (
    (lib.optional (!usesDefaultStateDir) cfg.stateDir)
    ++ (lib.optional (
      auditDir != null
      && auditDir != ""
      && !(lib.hasPrefix "${cfg.stateDir}/" auditDir)
      && auditDir != cfg.stateDir
    ) auditDir)
    ++ (lib.optional (
      stateDbDir != null && !(lib.hasPrefix "${cfg.stateDir}/" stateDbDir) && stateDbDir != cfg.stateDir
    ) stateDbDir)
  );

  secretPathsToWarn =
    if cfg.configFile != null then
      [ ]
    else
      lib.filter (item: osmiumLib.isStorePathStr item.path) [
        {
          name = "settings.tls_key";
          path = cfg.settings.tls_key;
        }
        {
          name = "settings.agent_tls_key";
          path = cfg.settings.agent_tls_key;
        }
        {
          name = "settings.oidc.client_secret_file";
          path = lib.attrByPath [ "oidc" "client_secret_file" ] null cfg.settings;
        }
        {
          name = "settings.ca.jwk_file";
          path = lib.attrByPath [ "ca" "jwk_file" ] null cfg.settings;
        }
        {
          name = "settings.ca.jwk_password_file";
          path = lib.attrByPath [ "ca" "jwk_password_file" ] null cfg.settings;
        }
        {
          name = "settings.direct_ca.jwk_file";
          path = lib.attrByPath [ "direct_ca" "jwk_file" ] null cfg.settings;
        }
        {
          name = "settings.direct_ca.jwk_password_file";
          path = lib.attrByPath [ "direct_ca" "jwk_password_file" ] null cfg.settings;
        }
        {
          name = "settings.audit.s3.secret_access_key_file";
          path = lib.attrByPath [ "audit" "s3" "secret_access_key_file" ] null cfg.settings;
        }
      ];
in
{
  options.services.osmium.server = {
    enable = lib.mkEnableOption "Osmium Zero Trust Web & Native SSH access server";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ../packages/osmium.nix {
        osmium-web = pkgs.callPackage ../packages/osmium-web.nix { };
      };
      defaultText = lib.literalExpression "inputs.osmium.packages.\${system}.osmium";
      description = "The osmium package to run.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "osmium";
      description = "System user under which osmium-server runs.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "osmium";
      description = "Primary group under which osmium-server runs.";
    };

    extraGroups = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "keys" ];
      description = "Additional groups for osmium-server (useful for reading sops-nix / agenix secrets).";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/osmium";
      description = "State directory holding embedded SQLite WAL state_db and local audit segments.";
    };

    configFile = lib.mkOption {
      type = lib.types.nullOr osmiumLib.pathStrType;
      default = null;
      description = ''
        Path to an externally managed server.json file. When set,
        `services.osmium.server.settings` is ignored.
      '';
    };

    policy = lib.mkOption {
      type = lib.types.nullOr jsonFormat.type;
      default = null;
      example = lib.literalExpression ''
        {
          scope = "prod";
          admins = [ { group = "ssh-admins"; } ];
          hosts = [ ];
          grants = [ ];
        }
      '';
      description = ''
        Declarative Osmium policy document written to `/etc/osmium/policy.json`.
        Updates trigger `SIGHUP` reload (`ExecReload`) without dropping active SSH sessions.
        With `settings.state_db` set (the default) this document is a declarative layer on
        top of the database (`settings.policy_file_reload = "declarative"`): what it declares
        is applied on every start and reload, objects removed from it are removed, and
        objects created through the admin API or by Auth Key enrollment stay in effect.
      '';
    };

    credentials = lib.mkOption {
      type = lib.types.attrsOf osmiumLib.pathStrType;
      default = { };
      example = {
        "oidc-secret" = "/run/secrets/osmium-oidc-secret";
        "ca-jwk" = "/run/secrets/osmium-ca.jwk";
        "ca-jwk-pass" = "/run/secrets/osmium-ca.pass";
      };
      description = ''
        Systemd `LoadCredential` mappings (`name = "/path/to/secret"`), exposed to the service at
        `/run/credentials/osmium-server.service/<name>`.
      '';
    };

    openAgentFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Whether to open the TCP port of `settings.agent_listen` in the firewall.";
    };

    openWebFirewall = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Whether to open the TCP port of `settings.listen` in the firewall.";
    };

    enableSysctlTuning = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Whether to apply kernel socket backlog sysctl tuning recommended for 50,000+ Agent deployments.";
    };

    settings = lib.mkOption {
      description = ''
        Configuration written to `osmium-server.json` (see `examples/server.example.json`).
        Secret values are referenced by runtime file paths (`*_file`, `*_key`, `*_cert`) so no
        plaintext secret needs to enter `/nix/store`. Setting an optional attribute to `null`
        omits it from the generated JSON.
      '';
      default = { };
      type = lib.types.submodule {
        freeformType = jsonFormat.type;

        options = {
          server_id = lib.mkOption {
            type = lib.types.str;
            default = config.networking.hostName;
            defaultText = lib.literalExpression "config.networking.hostName";
            description = "Unique server instance identifier embedded in audit segment filenames.";
          };

          listen = lib.mkOption {
            type = lib.types.str;
            default = "127.0.0.1:8080";
            description = "Listen address for the Web UI / API HTTP(S) server.";
          };

          public_url = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            example = "https://ssh.example.com";
            description = "Browser-facing public URL used for Origin validation and OIDC callbacks.";
          };

          tls_cert = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = null;
            description = "Optional TLS certificate file for the Web listener (omit when behind a reverse proxy).";
          };

          tls_key = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = null;
            description = "Optional TLS private key file for the Web listener.";
          };

          policy_file = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = if cfg.policy != null then "/etc/osmium/policy.json" else null;
            defaultText = lib.literalExpression ''if config.services.osmium.server.policy != null then "/etc/osmium/policy.json" else null'';
            description = "Path to policy.json (bootstraps an empty state_db; see `policy_file_reload` for what it contributes afterwards).";
          };

          policy_file_reload = lib.mkOption {
            type = lib.types.enum [
              "admins"
              "declarative"
            ];
            default = if cfg.policy != null then "declarative" else "admins";
            defaultText = lib.literalExpression ''if config.services.osmium.server.policy != null then "declarative" else "admins"'';
            description = ''
              What `policy_file` contributes when `state_db` is set.
              `declarative`: hosts, grants, cert roles and Host CAs declared in the file are
              applied at every start and on `SIGHUP`, on top of the objects kept in the
              database (created through the admin API or enrolled with an Auth Key); an object
              removed from the file is removed, and the file wins over an API edit of an object
              it declares. `admins`: only `admins` and `disabled_users` are synced on `SIGHUP`.
            '';
          };

          state_db = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = "${cfg.stateDir}/osmium.db";
            defaultText = lib.literalExpression "\"\${config.services.osmium.server.stateDir}/osmium.db\"";
            description = "Path to embedded pure-Go SQLite (WAL) database file; set to null to disable.";
          };

          agent_listen = lib.mkOption {
            type = lib.types.str;
            default = ":8443";
            description = "Listen address for mTLS Agent WebSocket connections.";
          };

          agent_tls_cert = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = null;
            description = "Server TLS certificate file presented on `agent_listen`.";
          };

          agent_tls_key = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = null;
            description = "Server TLS private key file for `agent_listen`.";
          };

          agent_client_ca = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = null;
            description = "Client CA bundle file used to verify connecting Agent mTLS certificates.";
          };

          dev_login = lib.mkOption {
            type = lib.types.nullOr lib.types.bool;
            default = null;
            description = "Development-only unauthenticated login endpoint; never enable in production.";
          };

          audit = lib.mkOption {
            default = { };
            description = "Audit log configuration.";
            type = lib.types.submodule {
              freeformType = jsonFormat.type;
              options = {
                dir = lib.mkOption {
                  type = lib.types.str;
                  default = "${cfg.stateDir}/audit";
                  defaultText = lib.literalExpression "\"\${config.services.osmium.server.stateDir}/audit\"";
                  description = "Dedicated directory for local JSONL audit segments (created with mode 0700).";
                };
              };
            };
          };
        };
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      (lib.optionals (cfg.configFile == null) [
        {
          assertion = cfg.settings.public_url != null && cfg.settings.public_url != "";
          message = "services.osmium.server.settings.public_url must be set.";
        }
        {
          assertion =
            (cfg.settings.policy_file != null && cfg.settings.policy_file != "")
            || (cfg.settings.state_db != null && cfg.settings.state_db != "");
          message = "services.osmium.server: at least one of settings.policy_file (or policy) or settings.state_db must be set.";
        }
        {
          assertion =
            cfg.settings.agent_tls_cert != null
            && cfg.settings.agent_tls_cert != ""
            && cfg.settings.agent_tls_key != null
            && cfg.settings.agent_tls_key != ""
            && cfg.settings.agent_client_ca != null
            && cfg.settings.agent_client_ca != "";
          message = "services.osmium.server: settings.agent_tls_cert, settings.agent_tls_key, and settings.agent_client_ca are required for Agent mTLS.";
        }
        {
          assertion = (cfg.settings.audit.dir or "") != "";
          message = "services.osmium.server.settings.audit.dir must not be empty.";
        }
        {
          assertion = (cfg.settings ? oidc && cfg.settings.oidc != null) || (cfg.settings.dev_login == true);
          message = "services.osmium.server: settings.oidc must be configured (settings.dev_login is for local development only).";
        }
      ])
      ++ [
        {
          assertion = !cfg.openAgentFirewall || agentPort != null;
          message = "services.osmium.server.openAgentFirewall requires settings.agent_listen to contain a numeric port (and configFile == null).";
        }
        {
          assertion = !cfg.openWebFirewall || webPort != null;
          message = "services.osmium.server.openWebFirewall requires settings.listen to contain a numeric port (and configFile == null).";
        }
      ];

    warnings =
      (lib.optional (cfg.configFile == null && (cfg.settings.dev_login == true))
        "services.osmium.server.settings.dev_login is enabled; anyone reaching the Web listener can log in as any user. Never enable this in production."
      )
      ++ map (
        item:
        "services.osmium.server.${item.name} points to the world-readable Nix store (${item.path}). Use a runtime secret path (e.g. sops-nix, agenix, or services.osmium.server.credentials) in production."
      ) secretPathsToWarn;

    users.users = lib.mkIf (cfg.user == "osmium") {
      osmium = {
        isSystemUser = true;
        group = cfg.group;
        extraGroups = cfg.extraGroups;
        home = cfg.stateDir;
        description = "Osmium SSH access server user";
      };
    };

    users.groups = lib.mkIf (cfg.group == "osmium") {
      osmium = { };
    };

    environment.etc = lib.mkIf (generatedPolicyFile != null) {
      "osmium/policy.json".source = generatedPolicyFile;
    };

    systemd.tmpfiles.rules = map (dir: "d ${dir} 0750 ${cfg.user} ${cfg.group} -") extraWritableDirs;

    networking.firewall.allowedTCPPorts =
      (lib.optional (cfg.openAgentFirewall && agentPort != null) agentPort)
      ++ (lib.optional (cfg.openWebFirewall && webPort != null) webPort);

    boot.kernel.sysctl = lib.mkIf cfg.enableSysctlTuning {
      "net.core.somaxconn" = lib.mkDefault 65535;
      "net.ipv4.tcp_max_syn_backlog" = lib.mkDefault 65535;
    };

    systemd.services.osmium-server = {
      description = "Osmium Zero Trust Web & Native SSH Access Server";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      restartTriggers = [ effectiveConfigFile ];
      reloadTriggers = lib.optional (generatedPolicyFile != null) generatedPolicyFile;

      serviceConfig = {
        Type = "simple";
        User = cfg.user;
        Group = cfg.group;
        SupplementaryGroups = lib.mkIf (cfg.user != "osmium" && cfg.extraGroups != [ ]) cfg.extraGroups;
        ExecStart = "${lib.getExe cfg.package} server -c ${effectiveConfigFile}";
        ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
        Restart = "on-failure";
        RestartSec = "2s";
        LimitNOFILE = lib.mkDefault 200000;

        StateDirectory = lib.mkIf usesDefaultStateDir "osmium";
        StateDirectoryMode = lib.mkIf usesDefaultStateDir "0750";
        ReadWritePaths = lib.mkIf (extraWritableDirs != [ ]) extraWritableDirs;
        LoadCredential = lib.mapAttrsToList (name: path: "${name}:${path}") cfg.credentials;

        AmbientCapabilities = if needsNetBindService then [ "CAP_NET_BIND_SERVICE" ] else [ ];
        CapabilityBoundingSet = if needsNetBindService then [ "CAP_NET_BIND_SERVICE" ] else [ ];
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        ProtectClock = true;
        ProtectHostname = true;
        RestrictSUIDSGID = true;
        RestrictRealtime = true;
        LockPersonality = true;
        SystemCallArchitectures = "native";
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
      };
    };
  };
}
