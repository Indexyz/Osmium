{ lib }:
let
  packageJson = builtins.fromJSON (builtins.readFile ../../package.json);
in
{
  inherit (packageJson) version;
  npmDepsHash = "sha256-mHlJuM36nobzeHlS31U4HdyJFjJC9Zo7fk36BXLulpU=";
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
