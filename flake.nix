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
  };

  outputs =
    {
      self,
      nixpkgs,
      tools,
      rust-overlay,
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

      # The Verus release, from https://github.com/verus-lang/verus/releases.
      # Its rust_verify links against one Rust release's compiler library,
      # whose file name carries a hash, so `rust` must be the release named
      # under "toolchain" in the zip's version.json. Bump all of these
      # together, and the vstd version in Cargo.toml, to the crates.io
      # release of the same date.
      verusRelease = {
        version = "0.2026.11.29.f823b28";
        rust = "1.100.0";
        zips = {
          aarch64-darwin = {
            platform = "arm64-macos";
            hash = "sha256-uh8kFK0xCyROXOadkjRszmn2PQOj67dORS9eBkM15F0=";
          };
          x86_64-linux = {
            platform = "x86-linux";
            hash = "sha256-HLnsRrtoZ0pGaX8au1CyRx7ae9kWBMxfymFoIWeKyxY=";
          };
        };
      };

      # The formatter for code inside verus! blocks, which rustfmt leaves
      # alone, from https://github.com/verus-lang/verusfmt/releases.
      verusfmtRelease = {
        version = "0.7.4";
        tarballs = {
          aarch64-darwin = {
            platform = "aarch64-apple-darwin";
            hash = "sha256-7HYmBSrsqZ1IsW5dRcD7mSALRe2eYd3Un6ON3F3bTdI=";
          };
          x86_64-linux = {
            platform = "x86_64-unknown-linux-gnu";
            hash = "sha256-u8XLAsAe/q+eZsk0Q654KxHF2P2Ixn1VjCMhYiKXH08=";
          };
        };
      };

      # The one Rust toolchain: the release Verus was built with, plus the
      # bare-metal target the kernel is built for. The target is the softfloat
      # one, so kernel code never touches the floating-point registers, which
      # then hold only user state.
      rustToolchain =
        pkgs:
        (rust-overlay.lib.mkRustBin { } pkgs).stable.${verusRelease.rust}.minimal.override {
          extensions = [
            "clippy"
            "rustfmt"
          ];
          targets = [ "aarch64-unknown-none-softfloat" ];
        };

      # Verus from its release zip, which carries verus, cargo-verus,
      # rust_verify, a prebuilt vstd, and the Z3 version Verus needs. The
      # wrappers tell verus to run rust_verify directly, not through rustup,
      # and let rust_verify find the toolchain's compiler library. They also
      # set VERUS_Z3_PATH: with it unset, verus fills it in itself and
      # records that value as an input of each crate it checks, so Cargo,
      # which finds the variable unset, sees it as changed and verifies
      # every crate again on every run.
      verus =
        pkgs:
        let
          zip = verusRelease.zips.${pkgs.stdenv.hostPlatform.system};
          toolchain = rustToolchain pkgs;
          libraryPath =
            if pkgs.stdenv.hostPlatform.isDarwin then "DYLD_FALLBACK_LIBRARY_PATH" else "LD_LIBRARY_PATH";
        in
        pkgs.stdenv.mkDerivation {
          pname = "verus";
          inherit (verusRelease) version;
          src = pkgs.fetchurl {
            url = "https://github.com/verus-lang/verus/releases/download/release%2F${verusRelease.version}/verus-${verusRelease.version}-${zip.platform}.zip";
            inherit (zip) hash;
          };
          nativeBuildInputs = [
            pkgs.makeWrapper
            pkgs.unzip
          ]
          ++ pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.autoPatchelfHook;
          buildInputs = pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
            toolchain
            pkgs.stdenv.cc.cc.lib
            pkgs.zlib
          ];
          dontConfigure = true;
          dontBuild = true;
          installPhase = ''
            mkdir -p $out/libexec $out/bin
            cp -r . $out/libexec/verus
            for exe in verus cargo-verus; do
              makeWrapper $out/libexec/verus/$exe $out/bin/$exe \
                --set VERUS_USE_RUSTUP 0 \
                --set VERUS_Z3_PATH $out/libexec/verus/z3 \
                --prefix ${libraryPath} : ${toolchain}/lib
            done
          '';
        };

      # verusfmt from its release tarball, a single binary.
      verusfmt =
        pkgs:
        let
          tarball = verusfmtRelease.tarballs.${pkgs.stdenv.hostPlatform.system};
        in
        pkgs.stdenv.mkDerivation {
          pname = "verusfmt";
          inherit (verusfmtRelease) version;
          src = pkgs.fetchurl {
            url = "https://github.com/verus-lang/verusfmt/releases/download/v${verusfmtRelease.version}/verusfmt-${tarball.platform}.tar.xz";
            inherit (tarball) hash;
          };
          nativeBuildInputs = pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.autoPatchelfHook;
          buildInputs = pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.stdenv.cc.cc.lib;
          dontConfigure = true;
          dontBuild = true;
          installPhase = ''
            install -D -m 755 verusfmt $out/bin/verusfmt
          '';
        };

      # BusyBox for aarch64, statically linked against musl: the user space
      # the kernel embeds. The binary cache serves it for every system, so no
      # aarch64 Linux builder is needed.
      busybox = nixpkgs.legacyPackages.aarch64-linux.pkgsStatic.busybox;

      # nixpkgs' Linux for aarch64, which the differential tests boot with
      # the same initramfs, to compare its output with the kernel's. The
      # binary cache serves it too.
      linux = nixpkgs.legacyPackages.aarch64-linux.linux;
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

      # Two dev shells. The shared CI jobs (format, lint, test) run in the
      # default one, which holds only what they need, verusfmt included. The kernel recipes and
      # the kernel CI job run in `kernel`, which adds Verus, QEMU, BusyBox's
      # path, and Linux's image; its TOYKERNEL_SHELL variable tells the
      # recipes they already run in it.
      devShells = forEachSystem (
        pkgs:
        let
          packages = tools.lib.packages pkgs ++ [
            (rustToolchain pkgs)
            (verusfmt pkgs)
          ];
        in
        {
          default = pkgs.mkShell { inherit packages; };
          kernel = pkgs.mkShell {
            packages = packages ++ [
              (verus pkgs)
              pkgs.qemu
            ];
            env = {
              TOYKERNEL_SHELL = "kernel";
              TOYKERNEL_BUSYBOX = "${busybox}/bin/busybox";
              TOYKERNEL_LINUX = "${linux}/Image";
            };
          };
        }
      );
    };
}
