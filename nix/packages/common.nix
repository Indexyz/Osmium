{ lib }:
let
  packageJson = builtins.fromJSON (builtins.readFile ../../package.json);
in
{
  inherit (packageJson) version;
  npmDepsHash = "sha256-Z4iexy+Jlno8S2Qn3sYvW5x2LApVy863EI7XYDL2oZ4=";
  vendorHash = "sha256-6RBvz4SkirI9CO3sauEJ1TA0yoHkONKGW3t8k15Fgtk=";

  goSrc = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [
      ../../go.mod
      ../../go.sum
      ../../cmd
      ../../internal
      ../../web/web.go
      ../../web/web_test.go
      ../../examples
    ];
  };
}
