{
  description = "veil-warden reproducible sandbox and M1 counter";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/4feb8eb8bf30f323a8a5d285f14ee51d6a7197b1";

  inputs.rust-overlay.url = "github:oxalica/rust-overlay/368fee9beaab04ca6fe7af28db63caa9badb22fa";
  inputs.rust-overlay.inputs.nixpkgs.follows = "nixpkgs";

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
    }:
    let
      systems = [
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];
      eachSystem = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      bpfToolchain =
        system:
        (import nixpkgs {
          inherit system;
          overlays = [ rust-overlay.overlays.default ];
        }).rust-bin.nightly."2025-12-01".minimal.override
          { extensions = [ "rust-src" ]; };
      sandbox = builtins.fromTOML (builtins.readFile ./config/sandbox.toml);
      mkVm =
        hostSystem:
        nixpkgs.lib.nixosSystem {
          system = "aarch64-linux";
          specialArgs = {
            inherit sandbox;
            wardenVmQa = self.packages.aarch64-linux.warden-vm-qa;
          };
          modules = [
            ./infra/nixos/vm.nix
            { virtualisation.host.pkgs = nixpkgs.legacyPackages.${hostSystem}; }
          ];
        };
      vm = mkVm "aarch64-darwin";
      linuxVm = mkVm "aarch64-linux";
      guestPkgs = nixpkgs.legacyPackages.aarch64-linux;
      registration = guestPkgs.closureInfo {
        rootPaths = [ linuxVm.config.system.build.toplevel ];
      };
      closure = guestPkgs.closureInfo {
        rootPaths = [
          linuxVm.config.system.build.toplevel
          registration
        ];
      };
      bundle =
        guestPkgs.runCommand "veil-warden-sandbox-bundle"
          {
            nativeBuildInputs = [
              guestPkgs.gnutar
              guestPkgs.erofs-utils
            ];
          }
          ''
            mkdir -p "$out"
            cp -L ${linuxVm.config.system.build.toplevel}/kernel "$out/kernel"
            cp -L ${linuxVm.config.system.build.initialRamdisk}/initrd "$out/initrd"
            tar --create --absolute-names --verbatim-files-from \
              --transform 'flags=rSh;s|/nix/store/||' --files-from ${closure}/store-paths \
              | mkfs.erofs --quiet --force-uid=0 --force-gid=0 -L nix-store \
                -U eb176051-bd15-49b7-9e6b-462e0b467019 -T 0 --hard-dereference \
                --tar=f "$out/store.img"
            echo 'root=fstab init=${linuxVm.config.system.build.toplevel}/init regInfo=${registration}/registration console=ttyAMA0,115200n8 ${builtins.concatStringsSep " " linuxVm.config.boot.kernelParams}' > "$out/kernel-params"
          '';

      cleanSource = nixpkgs.lib.cleanSourceWith {
        src = self;
        filter =
          path: type:
          let
            base = builtins.baseNameOf path;
          in
          !(builtins.elem base [
            ".git"
            "target"
            "artifacts"
            "result"
          ]);
      };
    in
    {
      nixosConfigurations.sandbox = vm;
      packages = eachSystem (
        pkgs:
        {
          sandbox-vm = (mkVm pkgs.stdenv.hostPlatform.system).config.system.build.vm;
          sandbox-bundle = bundle;
          default = pkgs.rustPlatform.buildRustPackage {
            pname = "veil-warden-architecture-guard";
            version = "0.0.0";
            src = cleanSource;
            cargoLock = {
              lockFile = ./Cargo.lock;
              outputHashes."veil-config-0.22.2" = "sha256-K81NbPJYPsxBsbz6B+sueMAmm86+yEhrQqwIgBO2k4U=";
            };
            cargoBuildFlags = [
              "-p"
              "architecture-guard"
            ];
            cargoTestFlags = [
              "-p"
              "architecture-guard"
            ];
            doCheck = true;
          };
        }
        // import ./infra/nix/package.nix {
          inherit pkgs;
          src = cleanSource;
          bpfToolchain = bpfToolchain pkgs.stdenv.hostPlatform.system;
        }
      );
      devShells = eachSystem (pkgs: {
        bpf = pkgs.mkShell {
          packages = [
            (bpfToolchain pkgs.stdenv.hostPlatform.system)
            pkgs.bpf-linker
          ];
        };
        default = pkgs.mkShell {
          packages = with pkgs; [
            pkg-config
            openssl
            rustc
            cargo
            rustfmt
            clippy
            markdownlint-cli2
            nixfmt
            openssh
            jq
            git
            nix
            shellcheck
          ];
          shellHook = ''
            export RUST_BACKTRACE=1
            echo "veil-warden: Rust ${pkgs.rustc.version}; loading only in the dedicated Linux VM"
          '';
        };
      });
      checks = eachSystem (pkgs: {
        architecture = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        markdown =
          pkgs.runCommand "veil-warden-markdown"
            {
              nativeBuildInputs = [ pkgs.markdownlint-cli2 ];
            }
            ''
              cd ${cleanSource}
              markdownlint-cli2
              touch "$out"
            '';
        sandbox-policy =
          assert builtins.all (a: a.assertion) vm.config.assertions;
          pkgs.writeText "veil-warden-sandbox-policy" (builtins.toJSON self.sandboxFacts);
      });
      sandboxFacts = {
        nixpkgsRevision = nixpkgs.rev;
        nixosVersion = vm.config.system.nixos.release;
        kernelVersion = vm.config.boot.kernelPackages.kernel.version;
        rustVersion = nixpkgs.legacyPackages.aarch64-darwin.rustc.version;
        nixVersion = nixpkgs.legacyPackages.aarch64-darwin.nix.version;
        bpfToolsVersion = guestPkgs.bpftools.version;
        markdownlintVersion = nixpkgs.legacyPackages.aarch64-darwin.markdownlint-cli2.version;
        qemuVersion = vm.config.virtualisation.qemu.package.version;
        inherit (sandbox.m0) mode attach_enabled scope;
        inherit (vm.config.virtualisation)
          cores
          memorySize
          sharedDirectories
          ;
        ephemeralRoot = vm.config.virtualisation.diskImage == null;
        bootstrap = sandbox.bootstrap;
        ssh = {
          bind = sandbox.m0.ssh_bind;
          port = sandbox.m0.ssh_port;
          permitRootLogin = vm.config.services.openssh.settings.PermitRootLogin;
          passwordAuthentication = vm.config.services.openssh.settings.PasswordAuthentication;
        };
      };
    };
}
