{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.osmium.agent;
  osmiumLib = import ./lib.nix { inherit lib; };
  jsonFormat = pkgs.formats.json { };

  defaultSshPort =
    if config.services.openssh.enable && config.services.openssh.ports != [ ] then
      builtins.head config.services.openssh.ports
    else
      22;

  cleanedSettings = osmiumLib.filterNulls cfg.settings;
  generatedConfigFile = jsonFormat.generate "osmium-agent.json" cleanedSettings;
  effectiveConfigFile = if cfg.configFile != null then cfg.configFile else generatedConfigFile;
in
{
  options.services.osmium.agent = {
    enable = lib.mkEnableOption "Osmium reverse-tunnel SSH host agent";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.callPackage ../packages/osmium-agent.nix { };
      defaultText = lib.literalExpression "inputs.osmium.packages.\${system}.osmium-agent";
      description = "The standalone osmium-agent package to run.";
    };

    user = lib.mkOption {
      type = lib.types.str;
      default = "osmium-agent";
      description = "System user under which osmium-agent runs.";
    };

    group = lib.mkOption {
      type = lib.types.str;
      default = "osmium-agent";
      description = "Primary group under which osmium-agent runs.";
    };

    extraGroups = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "keys" ];
      description = "Additional groups for osmium-agent (useful for reading rotated mTLS certificates).";
    };

    configFile = lib.mkOption {
      type = lib.types.nullOr osmiumLib.pathStrType;
      default = null;
      description = "Path to an externally managed agent.json file. Overrides `settings` when set.";
    };

    credentials = lib.mkOption {
      type = lib.types.attrsOf osmiumLib.pathStrType;
      default = { };
      example = {
        "client.crt" = "/run/secrets/osmium-agent.crt";
        "client.key" = "/run/secrets/osmium-agent.key";
      };
      description = ''
        Optional systemd `LoadCredential` mappings (`name = "/path/to/secret"`), exposed at
        `/run/credentials/osmium-agent.service/<name>`. Note: direct runtime paths (e.g. sops-nix /
        agenix readable via `user` or `extraGroups`) allow zero-restart mTLS hot-reload on file mtime
        changes, whereas `LoadCredential` snapshots credentials on service start/restart.
      '';
    };

    goMemLimit = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "24MiB";
      description = "Optional `GOMEMLIMIT` value for memory-constrained edge hosts.";
    };

    settings = lib.mkOption {
      description = ''
        Configuration written to `osmium-agent.json` (see `examples/agent.example.json`).
        Setting an optional attribute to `null` omits it from the generated JSON.
      '';
      default = { };
      type = lib.types.submodule {
        freeformType = jsonFormat.type;

        options = {
          server_url = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            example = "wss://ssh.example.com:8443";
            description = "mTLS WebSocket URL of the Osmium server.";
          };

          server_ca = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = null;
            description = "Optional CA bundle file used to verify the Osmium server's TLS certificate.";
          };

          server_name = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            description = "Optional TLS SNI / server name override.";
          };

          dns_server = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            example = "127.0.0.1:5353";
            description = "Optional custom DNS resolver (`IP` or `IP:port`) used by osmium-agent when resolving `server_url`.";
          };

          client_cert = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = null;
            description = "Agent mTLS client certificate file (reloaded automatically on mtime change).";
          };

          client_key = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = null;
            description = "Agent mTLS client private key file (reloaded automatically on mtime change).";
          };

          token_file = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = null;
            description = "Runtime secret file containing an Osmium Auth Key (`osm_ak_...`) or enrolled Node Token (`osm_nt_...`).";
          };

          auth_key_file = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = null;
            description = "Runtime secret file containing an Osmium Auth Key (`osm_ak_...`) for self-registration.";
          };

          state_file = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = null;
            example = "/var/lib/osmium-agent/state.json";
            description = "Persistent state file storing the enrolled per-node credential (`0600`).";
          };

          host_id = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            description = "Optional requested host ID during Auth Key enrollment (defaults to hostname).";
          };

          display_name = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            description = "Optional display name reported during Auth Key enrollment.";
          };

          ssh_host_key_files = lib.mkOption {
            type = lib.types.nullOr (lib.types.listOf osmiumLib.pathStrType);
            default = null;
            example = [ "/etc/ssh/ssh_host_ed25519_key.pub" ];
            description = "Optional OpenSSH host public key files sent during Auth Key enrollment.";
          };

          ssh_target = lib.mkOption {
            type = lib.types.str;
            default = "127.0.0.1:${toString defaultSshPort}";
            defaultText = lib.literalExpression "\"127.0.0.1:\${toString (builtins.head config.services.openssh.ports or [ 22 ])}\"";
            description = "Loopback target `sshd` address (`127.0.0.1:<port>` or `[::1]:<port>`).";
          };

          node_labels = lib.mkOption {
            type = lib.types.nullOr (lib.types.attrsOf lib.types.str);
            default = null;
            example = {
              az = "ap-east-1a";
              role = "worker";
            };
            description = "Optional node policy labels sent to the Server (merged below Server/Auth Key pinned policy_labels).";
          };

          node_labels_file = lib.mkOption {
            type = lib.types.nullOr osmiumLib.pathStrType;
            default = null;
            example = "/run/osmium-agent/labels";
            description = "Optional runtime file (JSON object or `key=value` lines, re-read on each connect/reconnect) providing node policy labels.";
          };

          reported_labels = lib.mkOption {
            type = lib.types.attrsOf lib.types.str;
            default = {
              os = "nixos";
            };
            description = "Informational labels reported to Server for display only (never used for authorization).";
          };
        };
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = lib.optionals (cfg.configFile == null) [
      {
        assertion = cfg.settings.server_url != null && cfg.settings.server_url != "";
        message = "services.osmium.agent.settings.server_url must be set.";
      }
      {
        assertion =
          let
            hasCert = cfg.settings.client_cert != null && cfg.settings.client_cert != "";
            hasKey = cfg.settings.client_key != null && cfg.settings.client_key != "";
            hasTokenFile = cfg.settings.token_file != null && cfg.settings.token_file != "";
            hasAuthKeyFile = cfg.settings.auth_key_file != null && cfg.settings.auth_key_file != "";
            hasStateFile = cfg.settings.state_file != null && cfg.settings.state_file != "";
          in
          (hasCert == hasKey)
          && !(hasTokenFile && hasAuthKeyFile)
          && (hasCert || hasTokenFile || hasAuthKeyFile || hasStateFile);
        message = "services.osmium.agent: set either settings.client_cert + settings.client_key, or at most one of settings.token_file / settings.auth_key_file.";
      }
    ];

    warnings =
      lib.optional (cfg.configFile == null && osmiumLib.isStorePathStr cfg.settings.client_key)
        "services.osmium.agent.settings.client_key points to the world-readable Nix store (${cfg.settings.client_key}). Use a runtime secret path in production."
      ++
        lib.optional (cfg.configFile == null && osmiumLib.isStorePathStr cfg.settings.token_file)
          "services.osmium.agent.settings.token_file points to the world-readable Nix store (${cfg.settings.token_file}). Use a runtime secret path in production."
      ++
        lib.optional (cfg.configFile == null && osmiumLib.isStorePathStr cfg.settings.auth_key_file)
          "services.osmium.agent.settings.auth_key_file points to the world-readable Nix store (${cfg.settings.auth_key_file}). Use a runtime secret path in production.";

    users.users = lib.mkIf (cfg.user == "osmium-agent") {
      osmium-agent = {
        isSystemUser = true;
        group = cfg.group;
        extraGroups = cfg.extraGroups;
        description = "Osmium reverse-tunnel SSH host agent user";
      };
    };

    users.groups = lib.mkIf (cfg.group == "osmium-agent") {
      osmium-agent = { };
    };

    systemd.services.osmium-agent = {
      description = "Osmium Reverse-Tunnel SSH Host Agent";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ] ++ lib.optional config.services.openssh.enable "sshd.service";
      wants = [ "network-online.target" ];
      restartTriggers = [ effectiveConfigFile ];

      environment = lib.optionalAttrs (cfg.goMemLimit != null) {
        GOMEMLIMIT = cfg.goMemLimit;
      };

      serviceConfig = {
        Type = "simple";
        User = cfg.user;
        Group = cfg.group;
        SupplementaryGroups = lib.mkIf (
          cfg.user != "osmium-agent" && cfg.extraGroups != [ ]
        ) cfg.extraGroups;
        ExecStart = "${lib.getExe cfg.package} -c ${effectiveConfigFile}";
        Restart = "always";
        RestartSec = "2s";
        StateDirectory = "osmium-agent";
        StateDirectoryMode = "0700";
        LoadCredential = lib.mapAttrsToList (name: path: "${name}:${path}") cfg.credentials;

        AmbientCapabilities = [ ];
        CapabilityBoundingSet = [ ];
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
        ];
      };
    };
  };
}
