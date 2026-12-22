{
  description = "lan_mesh — a Loam bearer over the local network (UDP multicast discovery + TCP frames between your own devices on the same LAN).";

  inputs = {
    # builder 0.3.1 (Basecamp 0.3.x). No module dependencies.
    logos-module-builder.url = "github:logos-co/logos-module-builder/0.3.1";
    nixpkgs.follows = "logos-module-builder/nixpkgs";
  };

  outputs = inputs@{ logos-module-builder, ... }:
    logos-module-builder.lib.mkLogosModule {
      src = ./.;
      configFile = ./metadata.json;
      flakeInputs = inputs;
    };
}
