{ ... }:
{
  perSystem =
    { config, pkgs, ... }:
    {
      devShells.default = pkgs.mkShell {
        inputsFrom = [
          config.packages.osmium
          config.packages.osmium-web
        ];

        packages = with pkgs; [
          gnumake
          goreleaser
          openssh
          rustfs
          step-ca
          step-cli
        ];
      };
    };
}
