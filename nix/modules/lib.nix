{ lib }:
let
  filterNulls =
    v:
    if builtins.isAttrs v && !(lib.isDerivation v) then
      lib.pipe v [
        (lib.filterAttrs (_: val: val != null))
        (lib.mapAttrs (_: filterNulls))
      ]
    else if builtins.isList v then
      map filterNulls (builtins.filter (x: x != null) v)
    else
      v;

  pathStrType = lib.types.coercedTo lib.types.path toString lib.types.str;

  extractPort =
    addr:
    if addr == null then
      null
    else
      let
        m = builtins.match "^.*:([0-9]+)$" addr;
      in
      if m == null then null else lib.toInt (builtins.head m);

  isStorePathStr = p: p != null && p != "" && lib.hasPrefix builtins.storeDir (toString p);

  isValidId = s: builtins.match "^[A-Za-z0-9._-]{1,128}$" s != null;
  isValidLogin = s: builtins.match "^[a-z_][a-z0-9_-]{0,31}$" s != null;
  isValidPrincipal = s: builtins.match "^[A-Za-z0-9._:@-]{1,128}$" s != null;
in
{
  inherit
    filterNulls
    pathStrType
    extractPort
    isStorePathStr
    isValidId
    isValidLogin
    isValidPrincipal
    ;
}
