{
  lib,
  buildNpmPackage,
}:
let
  common = import ./common.nix { inherit lib; };
in
buildNpmPackage {
  pname = "osmium-web";
  inherit (common) version npmDepsHash;

  src = lib.fileset.toSource {
    root = ../../web;
    fileset = lib.fileset.unions [
      ../../web/package.json
      ../../web/package-lock.json
      ../../web/index.html
      ../../web/tsconfig.json
      ../../web/tsconfig.node.json
      ../../web/vite.config.ts
      ../../web/vitest.setup.ts
      ../../web/src
    ];
  };

  doCheck = true;
  checkPhase = ''
    runHook preCheck
    npm test
    runHook postCheck
  '';

  installPhase = ''
    runHook preInstall
    cp -r dist $out
    runHook postInstall
  '';

  meta = {
    description = "Web terminal frontend (React + ghostty-web WASM) for Osmium";
    homepage = "https://github.com/Indexyz/Osmium";
  };
}
