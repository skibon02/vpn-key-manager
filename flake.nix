{
  description = "AmneziaVPN key manager - decode, edit, and re-encode VPN connection keys";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
      in
      {
        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [
            nodejs_22
          ];
          shellHook = ''
            echo "VPN Key Manager dev shell"
            echo "  npm start  - start the server"
            echo "  npm test   - run tests"
          '';
        };
      });
}