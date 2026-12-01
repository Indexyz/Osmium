{ moduleWithSystem, ... }:
let
  serverModule = moduleWithSystem (
    { config }:
    { lib, ... }:
    {
      imports = [ ./modules/server.nix ];
      services.osmium.server.package = lib.mkDefault config.packages.osmium;
    }
  );

  agentModule = moduleWithSystem (
    { config }:
    { lib, ... }:
    {
      imports = [ ./modules/agent.nix ];
      services.osmium.agent.package = lib.mkDefault config.packages.osmium-agent;
    }
  );

  opensshModule = ./modules/openssh.nix;

  defaultModule = {
    imports = [
      serverModule
      agentModule
      opensshModule
    ];
  };
in
{
  flake.nixosModules = {
    default = defaultModule;
    server = serverModule;
    agent = agentModule;
    openssh = opensshModule;
  };
}
