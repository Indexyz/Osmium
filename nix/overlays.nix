{ ... }:
{
  flake.overlays.default = final: _prev: {
    osmium-web = final.callPackage ./packages/osmium-web.nix { };
    osmium = final.callPackage ./packages/osmium.nix {
      osmium-web = final.osmium-web;
    };
    osmium-agent = final.callPackage ./packages/osmium-agent.nix { };
  };
}
