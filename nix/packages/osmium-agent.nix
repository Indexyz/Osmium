{
  lib,
  buildGoModule,
}:
let
  common = import ./common.nix { inherit lib; };
in
buildGoModule {
  pname = "osmium-agent";
  inherit (common) version vendorHash;
  src = common.goSrc;

  subPackages = [ "cmd/osmium-agent" ];

  env.CGO_ENABLED = "0";

  ldflags = [
    "-s"
    "-w"
    "-X main.version=${common.version}"
  ];

  doCheck = true;

  meta = {
    description = "Lightweight standalone reverse-tunnel SSH host agent for Osmium";
    homepage = "https://github.com/Indexyz/Osmium";
    mainProgram = "osmium-agent";
    platforms = lib.platforms.unix;
  };
}
