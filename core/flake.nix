{
  description = "loam_core — the Loam transport FACADE core module: a stable, bearer-agnostic API over delivery_module with fan-out + dedup. ADR 0015.";

  inputs = {
    # port/0.4: delivery_module v0.4.0 (logos-delivery v0.41 line, RLN on the v0.4 testnet registry).
    logos-module-builder.url = "github:logos-co/logos-module-builder/0.3.1";
    delivery_module.url = "github:logos-co/logos-delivery-module/v0.4.0";
    # rln_module (0.20, required by delivery_module 0.4.0): a hard dependency so installing loam_core brings the RLN stack, and
    # with it a membership (rln_module asks the network's allocators by itself). Same rev as delivery.
    rln_module.follows = "delivery_module/rln_module";
    # membership_allocation_client_module (optional): rlnSponsor asks the network's allocator for a phone's
    # membership (loam-transport ADR 0025). The same rev rln_module uses.
    membership_allocation_client_module.follows = "delivery_module/rln_module/membership_allocation_client_module";
    # keycard: universal-interface port of Alisher's module (vpavlin/keycard-basecamp port/0.3).
    keycard.url = "github:vpavlin/keycard-basecamp/5e89fdf6ad226d3b0710d057b840f19f6d0b80e7";
    # shrooms_mesh: sibling module (a Loam bearer over the Shrooms mesh), optional like keycard.
    shrooms_mesh.url = "github:vpavlin/loam-basecamp/714bf06e92c2d72e3084f63a7210caf3afb6bf6a?dir=shrooms_mesh";
    # lan_mesh: sibling module (a Loam bearer over the local network), optional like shrooms_mesh.
    # Pinned to the contributor's fork for review; repin to vpavlin/loam-basecamp after merge.
    lan_mesh.url = "github:chaitanyaprem/loam-basecamp/5281d84ab62a59e372582e00c6e82937c30c2999?dir=lan_mesh";
  };

  # mkLogosModule (not mkLogosQmlModule): a headless CORE module — no QML view. The
  # plugin glue is generated from src/loam_core_impl.h (universal authoring). The
  # metrics + control panel lives in a separate loam_ui QML view module (Phase 2).
  outputs = inputs@{ logos-module-builder, ... }:
    logos-module-builder.lib.mkLogosModule {
      src = ./.;
      configFile = ./metadata.json;
      flakeInputs = inputs;
    };
}
