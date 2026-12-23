# 変更履歴

[README](README.md) / [文書一覧](docs/README.md)

公開リリースの履歴と、未リリースの変更をここに記録します。crateのversionやローカルビルド成功を、公開リリースの証拠として扱いません。

## Unreleased（`v0.1.0` ソースリリース準備中）

`v0.1.0` ソースリリース候補として、手元ビルド〜実行に必要な整備と実測範囲を整理しています。

### 実装済みの機能

- 同梱 eBPF オブジェクトの自動検出：`--object` 省略時に、実行ファイルと同一ディレクトリ（`artifacts/build/` 等）の `veil-warden-ebpf` または Nix パッケージ構成の `../lib/veil-warden/veil-warden-ebpf` を検出。非 symlink・通常ファイル確認を維持し、明示 `--object` を優先。
- 一般 Linux ホスト向けの明示 opt-in 実行：`connect --cgroup /slice/app.service --allow-any-host`、`policy --allow-any-host`、`--log-format json`（ゼロ依存 JSON Lines 出力、`u128` 統計は文字列出力）。`openat(..., O_NOFOLLOW)` による cgroup オープン時の symlink 抑止を含む。
- Linux 一時 scope でのループバック受入試験 `test-loopback`（IPv4/IPv6 の観測・拒否・解除・再拒否・終了後 fail-open 復帰）。
- Nix の名前付き Linux パッケージに CLI と対応 BPF を同梱し、CPU/ABI/SHA-256 の manifest と整合性検証を追加。
- `diagnose (--cgroup PATH | --service UNIT) --lang ja|en` で BPF をロードせずに事前診断。設定変更なし、`-h`/`--help` 対応、不適合と未確認を区別。
- Linux ビルドの中間成果物をソース外の共通キャッシュに集約し、完了した成果物だけを世代別に保存。並行ビルドはロックで拒否。
- Mac 用の模擬 TUI：コマンド省略時と `tui --dry-run` で架空イベントを表示し、拒否・解除・再試行を体験。実通信・VM 起動なし。実監視は `tui` で起動。
- M0〜M5：専用 NixOS VM 基盤、M1 送信 SKB カウンタ、M2 TCP IPv4/IPv6 接続試行監視、M3 明示宛先ルール拒否・解除（最大 16 件）、M3A デモ、M4 TUI、M5 明示 1 プロセスの単発 `argv` 警告。

各段階の条件と実測は[マイルストーン一覧](milestones/README.md)を参照してください。

### 検証済み範囲と未検証制約

- **検証済み**:
  - Apple Silicon Mac 上の専用 NixOS VM（ARM64）での M0〜M5、TUI、M5 `--scan-argv` 受入試験、および Mac ホスト側 `dry-run` / `diagnose` 試験。
  - 隔離 Linux `aarch64` コンテナ（Ubuntu 24.04.3 LTS / kernel `6.8.0-90-generic` / cgroup v2、`cd1f0aa`）での `nix build .#veil-warden`、Linux 単体テスト（`34 passed; 0 failed; 2 ignored`）、`diagnose` / `--allow-any-host` ガード、純 Rust ループバック 10 段階 E2E（M5 警告、IPv4/IPv6 拒否・解除、`SIGTERM` 統計・`detached`、fail-open 復帰）。
  - Linux CI での `scripts/check.sh`、`nix flake check`、`build-counter.sh`、`osv-scanner`（脆弱性例外 0 件）。
- **未検証・制約**:
  - `x86_64` Linux 実機での eBPF ロード・監視・拒否実行は未実測（`aarch64` Linux・macOS のみ検証済み）。
  - 短命プロセスでは非同期スレッドが `/proc/<tgid>/comm` を読む前に終了し、`comm="unknown"` となる場合がある（K03）。
  - フック対象は新規 TCP 接続（`connect4`/`connect6`）、送信 SKB カウンタ、明示した 1 プロセスの単発 `argv` 評価のみ（ファイル `openat` や `execve`/`fork` 親子追跡は未実装）。
  - 最小コンテナ等 `/run` が存在しない環境ではロックファイル用の `/run` が事前に必要。

### 文書

- `README.md` / `README.en.md` 冒頭に、Mac（模擬 TUI / 専用 VM）と一般 Linux（Nix ビルド → `diagnose` → `connect --allow-any-host`）の最短 3 ステップを整理。
- 利用場面・代替手段・模擬 TUI の操作例、操作・安全性・設計・貢献・検証記録を[文書一覧](docs/README.md)から案内。
- 既知の課題、研究テーマ、サポート範囲を明文化。

### 保留・対象外（`v0.1.0` 範囲外）

- M6 後半の systemd 常駐ユニット化、常時保護、ルール永続化、全プロセス監視。
- W2 の事前ビルド済み配布バイナリ、SBOM、配布物署名・検証。

## 公開時の記録方法

実際に公開した時点で、バージョン・日付・対象commit/tag・変更内容・検証条件を追記します。公開していない版の見出しやリリース日を先に作らないでください。
