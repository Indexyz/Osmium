{ ... }:
{
  perSystem =
    { config, pkgs, ... }:
    let
      osmium-web = pkgs.callPackage ./packages/osmium-web.nix { };
      osmium = pkgs.callPackage ./packages/osmium.nix { inherit osmium-web; };
      osmium-agent = pkgs.callPackage ./packages/osmium-agent.nix { };
    in
    {
      packages = {
        default = osmium;
        inherit osmium osmium-agent osmium-web;
      };

      formatter = pkgs.nixfmt;
    };
}
