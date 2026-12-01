{
  lib,
  stdenv,
  buildGoModule,
  installShellFiles,
  osmium-web,
}:
let
  common = import ./common.nix { inherit lib; };
in
buildGoModule {
  pname = "osmium";
  inherit (common) version vendorHash;
  src = common.goSrc;

  subPackages = [ "cmd/osmium" ];

  nativeBuildInputs = [ installShellFiles ];

  env.CGO_ENABLED = "0";

  ldflags = [
    "-s"
    "-w"
    "-X main.version=${common.version}"
  ];

  preBuild = ''
    rm -rf web/dist
    mkdir -p web/dist
    cp -r ${osmium-web}/. web/dist/
    chmod -R u+w web/dist
  '';

  doCheck = true;
  checkPhase = ''
    runHook preCheck
    go test -short ./...
    runHook postCheck
  '';

  postInstall = lib.optionalString (stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
    installShellCompletion --cmd osmium \
      --bash <($out/bin/osmium completion bash) \
      --fish <($out/bin/osmium completion fish) \
      --zsh <($out/bin/osmium completion zsh)
  '';

  meta = {
    description = "Zero Trust Web & Native SSH access server, CLI, and read-only SSH agent";
    homepage = "https://github.com/Indexyz/Osmium";
    mainProgram = "osmium";
    platforms = lib.platforms.unix;
  };
}
