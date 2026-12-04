{
  description = "A Linux-compatible kernel for aarch64, with a pure core proven correct with Verus";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    # The configuration files and justfile recipes shared by larry0x's
    # repositories; see projects/tools/README.md there.
    tools = {
      url = "github:larry0x/monorepo";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # Official Rust release binaries. nixpkgs' rustc cannot serve here: it
    # ships no standard library for bare-metal aarch64, and no rustc-dev,
    # which Verus links against. rust-overlay keeps every release's manifest
    # in its own repository, so a toolchain needs no hash of its own.
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # Verus's source. Verus works only with the Rust release it pins, so the
    # toolchain below takes its version from here, and bumping this input
    # moves the toolchain with it.
    verus = {
      url = "github:verus-lang/verus";
      flake = false;
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      tools,
      rust-overlay,
      verus,
    }:
    let
      # CI runs on x86_64-linux; development happens on an Apple Silicon Mac.
      systems = [
        "aarch64-darwin"
        "x86_64-linux"
      ];

      forEachSystem = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # The files this repository takes from the tools input. The justfile
      # comes in as base.just, because this repository has recipes of its own.
      toolsFiles = [
        ".editorconfig"
        ".gitignore"
        ".markdownlint-cli2.yaml"
        ".yamlfmt.yaml"
        ".yamllint.yaml"
        "clippy.toml"
        {
          from = "justfile";
          to = "base.just";
        }
        "rustfmt.toml"
        "tombi.toml"
      ];

      # The one Rust toolchain: the release Verus pins, plus the bare-metal
      # target the kernel is built for. The target is the softfloat one, so
      # kernel code never touches the floating-point registers, which then
      # hold only user state.
      rustVersion = (fromTOML (builtins.readFile "${verus}/rust-toolchain.toml")).toolchain.channel;
      rustToolchain =
        pkgs:
        (rust-overlay.lib.mkRustBin { } pkgs).stable.${rustVersion}.minimal.override {
          extensions = [
            "clippy"
            "rustfmt"
          ];
          targets = [ "aarch64-unknown-none-softfloat" ];
        };
    in
    {
      checks = forEachSystem (pkgs: {
        tools = tools.lib.check {
          inherit pkgs;
          src = self;
          files = toolsFiles;
        };
      });

      apps = forEachSystem (pkgs: {
        sync-tools = tools.lib.sync {
          inherit pkgs;
          files = toolsFiles;
        };
      });

      devShells = forEachSystem (pkgs: {
        default = pkgs.mkShell {
          packages = tools.lib.packages pkgs ++ [
            (rustToolchain pkgs)
          ];
        };
      });
    };
}
