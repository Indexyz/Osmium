{
  config,
  lib,
  ...
}:
let
  cfg = config.services.osmium.openssh;
  osmiumLib = import ./lib.nix { inherit lib; };

  managedUsers = lib.unique (cfg.allowedUsers ++ builtins.attrNames cfg.rolePrincipals);
  allRolePrincipals = lib.concatLists (builtins.attrValues cfg.rolePrincipals);

  undeclaredUsers = builtins.filter (
    u:
    u != "root"
    && !(config.users.users.${u}.isNormalUser or false)
    && !(config.users.users.${u}.isSystemUser or false)
  ) managedUsers;

  effectiveCaFile =
    if cfg.userCaPublicKeyFile != null then cfg.userCaPublicKeyFile else "/etc/ssh/osmium_user_ca.pub";
in
{
  options.services.osmium.openssh = {
    enable = lib.mkEnableOption "Osmium SSH User CA and AuthorizedPrincipals integration for OpenSSH";

    scope = lib.mkOption {
      type = lib.types.str;
      default = "default";
      example = "t1";
      description = ''
        Policy scope matching the Osmium server policy `scope`, used when constructing
        host-bound principals `tenant:<scope>:host:<hostId>:login:<user>`.
      '';
    };

    hostId = lib.mkOption {
      type = lib.types.str;
      default = config.networking.hostName;
      defaultText = lib.literalExpression "config.networking.hostName";
      example = "host-123";
      description = "Host ID matching `hosts[].id` in the Osmium server policy.";
    };

    userCaPublicKeys = lib.mkOption {
      type = lib.types.listOf lib.types.singleLineStr;
      default = [ ];
      example = [
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... osmium-user-ca"
      ];
      description = ''
        SSH User CA public key lines trusted by `sshd` (`TrustedUserCAKeys`).
        Written to `/etc/ssh/osmium_user_ca.pub`. These are public trust roots, not private keys.
      '';
    };

    userCaPublicKeyFile = lib.mkOption {
      type = lib.types.nullOr osmiumLib.pathStrType;
      default = null;
      example = "/etc/ssh/user_ca.pub";
      description = "Path to an existing SSH User CA public key file (mutually exclusive with `userCaPublicKeys`).";
    };

    allowedUsers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "ops"
        "deploy"
      ];
      description = ''
        Linux login accounts that accept host-bound Osmium SSH certificates
        (`tenant:<scope>:host:<hostId>:login:<user>`). Merged into NixOS's native
        `users.users.<user>.openssh.authorizedPrincipals` (`/etc/ssh/authorized_principals.d/%u`)
        without disabling existing emergency SSH keys or authentication methods.
      '';
    };

    rolePrincipals = lib.mkOption {
      type = lib.types.attrsOf (lib.types.listOf lib.types.singleLineStr);
      default = { };
      example = {
        ops = [ "role:prod-ops" ];
      };
      description = ''
        Additional role/group principals per Linux login account for agentless direct-SSH
        certificates (`cert_roles`), merged into `users.users.<user>.openssh.authorizedPrincipals`.
      '';
    };

    hostCertificates = lib.mkOption {
      type = lib.types.listOf osmiumLib.pathStrType;
      default = [ ];
      example = [ "/etc/ssh/ssh_host_ed25519_key-cert.pub" ];
      description = "Optional `HostCertificate` files signed by Osmium's trusted SSH Host CA.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = (cfg.userCaPublicKeys != [ ]) != (cfg.userCaPublicKeyFile != null);
        message = "services.osmium.openssh: set exactly one of userCaPublicKeys or userCaPublicKeyFile.";
      }
      {
        assertion = osmiumLib.isValidId cfg.scope;
        message = "services.osmium.openssh.scope '${cfg.scope}' is invalid (expected 1-128 chars of [A-Za-z0-9._-]).";
      }
      {
        assertion = osmiumLib.isValidId cfg.hostId;
        message = "services.osmium.openssh.hostId '${cfg.hostId}' is invalid (expected 1-128 chars of [A-Za-z0-9._-]).";
      }
      {
        assertion = lib.all osmiumLib.isValidLogin managedUsers;
        message = "services.osmium.openssh: all Linux account names in allowedUsers and rolePrincipals must match ^[a-z_][a-z0-9_-]{0,31}$.";
      }
      {
        assertion = lib.all osmiumLib.isValidPrincipal allRolePrincipals;
        message = "services.osmium.openssh.rolePrincipals contains an invalid principal (expected 1-128 chars of [A-Za-z0-9._:@-], no wildcards or spaces).";
      }
      {
        assertion = undeclaredUsers == [ ];
        message = "services.osmium.openssh: all accounts in allowedUsers and rolePrincipals must be declared in users.users with isNormalUser or isSystemUser (missing or incomplete: ${lib.concatStringsSep ", " undeclaredUsers}).";
      }
    ];

    environment.etc = lib.mkIf (cfg.userCaPublicKeys != [ ]) {
      "ssh/osmium_user_ca.pub" = {
        mode = "0644";
        text = lib.concatStringsSep "\n" cfg.userCaPublicKeys + "\n";
      };
    };

    services.openssh = {
      enable = lib.mkDefault true;
      settings = {
        PubkeyAuthentication = lib.mkDefault true;
        TrustedUserCAKeys = effectiveCaFile;
      };
      extraConfig = lib.mkIf (cfg.hostCertificates != [ ]) (
        lib.concatMapStringsSep "\n" (cert: "HostCertificate ${cert}") cfg.hostCertificates
      );
    };

    users.users = lib.genAttrs managedUsers (u: {
      openssh.authorizedPrincipals =
        (lib.optional (builtins.elem u cfg.allowedUsers) "tenant:${cfg.scope}:host:${cfg.hostId}:login:${u}")
        ++ (cfg.rolePrincipals.${u} or [ ]);
    });
  };
}
