# veil-warden

[English](README.en.md)

Rust と Aya で Linux VM 内の通信を観測し、事前ルールで新規接続を拒否する実験プロジェクトです。指定した合成テストプロセスだけを対象にします。

**M5まで完了し、専用NixOS VMで検証済みです。** M1は送信SKB数、M2はTCP IPv4/IPv6の接続試行とPID/TID・宛先を表示します。M3は明示した宛先ルールに一致する新規TCP接続を拒否・解除します。既定は監視のみです。既定では引数を取得せず、ペイロード・環境変数も取得しません。M5では明示した合成プロセス1件のargvだけを一度評価し、秘密値なしで警告します。

## 何に使うものか

指定したLinuxプロセスの「新しいTCP接続」を観測し、宛先を選んで拒否・解除する仕組みを試します。最初はMacの模擬TUIで操作を体験し、必要なら専用VMで実通信を確認します。Macの全通信監視やクラウド全体の保護は実装していません。

パケットの内容やプロトコルを調べる用途にはWiresharkが適しています。このプロジェクトでは接続時点の宛先判断を扱います。[利用場面とTUIの操作体験](docs/USE_CASES.md)に、使う場面・代替手段・終了条件をまとめました。

## 読みたい内容から探す

| 目的 | 入口 |
| --- | --- |
| 何に使うか・画面操作を体験する | [利用場面と模擬TUI](docs/USE_CASES.md) |
| まず動かす・停止する | [実行ガイド](docs/GUIDE.md) / [短いデモ](docs/DEMO.md) |
| 設計と安全性を理解する | [アーキテクチャ](docs/ARCHITECTURE.md) / [安全性](docs/SAFETY.md) |
| 制約や未解決事項を知る | [既知の課題](docs/KNOWN_ISSUES.md) / [M5の限界](docs/SECRET_WARNING.md) |
| 質問する・開発に参加する | [サポート](SUPPORT.md) / [貢献ガイド](CONTRIBUTING.md) |
| 進捗と今後の候補を確認する | [ロードマップ](docs/ROADMAP.md) / [研究テーマ](docs/RESEARCH.md) |
| すべての文書と実測記録を探す | **[ドキュメント一覧](docs/README.md)** |

Cloudflareへの登録・組織参加・デプロイは不要です。NixとローカルLinux VMで実行します。依存の取得にはインターネット接続を使います。

## クイックスタート

用途に合わせて、**Mac（模擬 TUI / 専用 VM）** または **一般 Linux（Nix 手元ビルド）** の最短 3 ステップから始められます。

### Mac（Apple Silicon）で始める（3 ステップ）

1. **CLI をインストール（初回のみ）**:

   ```sh
   ./scripts/install-cli.sh
   ```

2. **模擬 TUI で操作を体験（VM 起動・実通信なし）**:

   ```sh
   veil-warden
   ```

3. **専用 Linux VM で実 eBPF 監視を起動**:

   ```sh
   veil-warden tui
   ```

Mac 用コマンドは `~/.local/bin/veil-warden`（と模擬画面用実行ファイル）を配置し、`.zshrc`（`ZDOTDIR` 設定時はその配下）へ PATH を追記します。模擬 TUI では 3 件の架空イベントが表示され、`b → Enter → n` で拒否、`Tab → d → Enter → n` で解除を体験できます。模擬データであり、Mac のアプリは監視しません。画面は日本語です。

**`veil-warden tui` は専用 Linux VM 内で実通信を監視します。** VM の起動・SSH 待機・不足する成果物のビルド・preflight を自動で実行します。初回の依存取得は数 GiB になる場合があります。専用 cgroup で通信が発生しなければ履歴は空です。ビルド結果は次回も再利用します。ソース更新後は `./scripts/install-cli.sh` で Mac 用コマンドと模擬画面を更新し、VM 実行ファイルは `veil-warden stop`、`veil-warden build` で更新します。

VMはmacOSのlaunchdでバックグラウンド実行します。ターミナルを閉じてもVMは動作しますが、ログイン時の自動起動は行いません。監視本体は専用Linux VM内で動き、TUIの終了で監視を解除します。常時監視・ルール永続化を行うM6とは別の、起動手順の簡略化です。

| 操作 | コマンド |
| --- | --- |
| VMだけ準備・起動 | `veil-warden start` |
| Macの模擬TUI（実通信なし） | `veil-warden` または `veil-warden tui --dry-run` |
| VM内の実監視画面 | `veil-warden tui` |
| 明示した宛先の拒否・解除 | `veil-warden tui --enforce` |
| 合成通信のデモ | `veil-warden demo` |
| VMの状態 | `veil-warden status` |
| 管理するVMを停止 | `veil-warden stop` |

ヘルプは `veil-warden -h` で表示します。`veil-warden tui -h` のようにコマンド別の説明も確認できます。`--lang ja` または `--lang en` で言語を指定でき、省略時はロケールに合わせます（日本語以外は英語）。例: `veil-warden --lang en -h`。

既存の手動起動VMは再利用し、`stop`では停止しません。元のターミナルで停止してください。VMログは状態ディレクトリの `host-cli/builder.log` と `host-cli/sandbox.log` です。VMごとのメモリ上限は4 GiBです。リポジトリを移動した場合は再インストールします。既存のCLIはバックアップしてから更新し、ログ・ディスクは削除しません。

### 一般 Linux（Nix）で手元ビルド・実行する（3 ステップ）

1. **CLI と対応 eBPF オブジェクトをビルド**:

   ```sh
   nix --extra-experimental-features 'nix-command flakes' build .#veil-warden --option builders ''
   ```

2. **読み取り専用の事前診断（BPF ロード・設定変更なし）**:

   ```sh
   ./result/bin/veil-warden diagnose --cgroup /system.slice/app.service --lang ja
   ```

3. **明示 opt-in で対象 cgroup を監視・拒否（同梱 eBPF を自動検出）**:

   ```sh
   sudo ./result/bin/veil-warden connect --cgroup /system.slice/app.service --allow-any-host --log-format json
   ```

`bin/veil-warden` と同構成の `../lib/veil-warden/veil-warden-ebpf` または同一ディレクトリの `veil-warden-ebpf`（いずれも非 symlink の通常ファイル）を自動検出するため、`--object` は省略できます（明示 `--object PATH` を指定した場合はそちらを優先します）。Linux `aarch64` 隔離コンテナでは 10 段階 E2E まで実測済みですが、`x86_64` 実機実行・systemd 常駐（M6 後半）・署名付き配布（W2）は未実施です。詳細は[自宅・オンデマンド Linux での実行と実測記録](#自宅オンデマンド-linux-での実行と実測記録)を参照してください。

## Nixパッケージと導入前診断（BPFロードなし）

CLIと対応するeBPFオブジェクトを一組にするNixパッケージを追加しました。
**ARM64 Linuxでビルド・整合性検証・非ロード診断を確認済み**です。
これは開発用パッケージであり、一般サーバーへの監視開始・systemd登録・署名付き配布はまだ提供しません。

既存のLinux環境にNixがある場合、リポジトリのルートで次を実行します。

```sh
nix --extra-experimental-features 'nix-command flakes' build .#veil-warden --option builders ''
./result/bin/veil-warden diagnose --service example.service --lang ja
# パス指定だけを調べる場合（--serviceとは同時指定しない）
./result/bin/veil-warden diagnose --cgroup /system.slice/example.service --lang ja
```

`--service`には稼働中のsystemdサービス名、`--cgroup`にはcgroupパスを指定します。
サービス名指定ではPID・cgroup・起動世代を取得前後で照合し、取得不能・変化は`unknown`にします。
Macでは`service_identity=unknown`、`platform=blocked`となり、サービス同定は行いません。
診断は設定を変更せず、BPFもロードしません。一般サーバーでは専用VM制限による`blocked`と終了コード1が期待されます。
部分的な`candidate`を全体の適合判定にせず、`apply_supported=false`と`deployment_ready=false`を維持します。
`diagnose --lang en`、`diagnose --help`、`diagnose -h`にも対応します。
既存のMac用ランチャーとは別のCLIなので、上記のパスを明示してください。Mac上では`cargo run --locked -p veil-warden -- diagnose --help`でヘルプを確認できます。

[サービス名による読み取り診断](docs/SERVICE_IDENTITY.md)（ARM64の隔離VM1台で非ロード同定を確認） / [パッケージと診断の手順](docs/NIX_PREFLIGHT.md) / [ARM64 Linux検証記録と限界](docs/validation/nix-preflight-20261022/README.md)
を参照してください。[サービス同定の検証記録](docs/SERVICE_IDENTITY_VALIDATION.md)はArenaの既存policy試験と別の記録です。
今回のサービス同定について、x86_64実行・実サービスへの適用・BPFロード・監視の追加検証は未実施です。

## クラウド導入・稼働中サーバーでの更新

単体Linuxサーバーへのsystemd導入、将来のDaemonSet配置、リンクとMapの保持、更新失敗時の復帰を[設計候補](docs/DEPLOYMENT.md)として整理しています。いずれも未実装・未検証です。無停止更新、ログ欠落ゼロ、本番保護を保証する機能ではありません。具体的な対象サービスと既存手段の不足が確認できるまで、実装は広げません。

企業での限定試用に向けた候補は、[実装との照合・設計](docs/ENTERPRISE_READINESS.md)、[タスク](docs/ENTERPRISE_TASKS.md)、[段階W0〜W5](milestones/enterprise/README.md)に整理しています。JSON/observeサービスと検証付き配布を先に評価し、metrics・DaemonSet・保持更新は必要性に応じて選びます。Nixパッケージと非ロード診断の先行実装は追加しましたが、M6のサービス化は保留のままです。

## 手動でVMを準備する場合（開発者向け）

Apple Silicon Mac と Nix を使います。mise は不要です。初回は数 GiB のダウンロードがあり、インターネット接続が必要です。

次の2ステップで専用VMを準備して起動できます。1つ目のターミナルは構築用VMとして開いたままにし、2つ目で専用VMのビルド・起動・preflightをまとめて実行します。ホストのNix権限やシステム設定は変更しません。

```sh
# 1. ターミナル1
nix develop "path:$PWD" -c ./scripts/bootstrap-builder.sh
```

```sh
# 2. ターミナル2
nix develop "path:$PWD" -c ./scripts/start-vm.sh
```

起動後のVMはバックグラウンドで動き、preflight結果を表示します。VMの出力は `$XDG_CACHE_HOME/veil-warden-m0/sandbox/quickstart-vm.log`（未設定なら `~/.cache/veil-warden-m0/sandbox/quickstart-vm.log`）に保存します。停止は `./scripts/ssh-vm.sh 'sudo poweroff'` です。詳しい復帰・トラブル対応は[実行ガイド](docs/GUIDE.md)を参照してください。

各VMのメモリ上限は4 GiBです。実測した導入結果は [M0](milestones/00-sandbox/README.md) を参照してください。

## M1 パケットカウンタ

構築用・専用VMを起動した状態で、次を実行します。

```sh
./scripts/build-counter-vm.sh
./scripts/test-counter-vm.sh
```

[実行ガイド](docs/GUIDE.md#m1-のビルドと実行)にCLIの起動方法を記載しています。カウントはcgroup_skbが処理するSKB単位で、物理NICのフレーム数とは限りません。

## M2 接続監視

両VMが起動した状態で実行します。M1と共通のビルドスクリプトを使います。

```sh
./scripts/build-counter-vm.sh
./scripts/test-connect-vm.sh
```

CLIの `connect` モードは接続試行を表示します。接続成功や通信の安全を意味しません。RingBufと表示キューの欠落数も表示します。[実行ガイド](docs/GUIDE.md#m2-接続監視の実行)と[M2の検証結果](milestones/02-connect-monitor/README.md)を参照してください。

## M3 接続拒否・解除

```sh
./scripts/build-counter-vm.sh
./scripts/test-policy-vm.sh
```

`connect --enforce --deny IP PORT` で事前ルールを指定します。稼働中は `policy add IP PORT`、`policy remove IP PORT`、`policy list` で操作します。すべて専用VM内のroot操作です。ルールは最大16件、IPv4-mapped IPv6も同じIPv4ルールに照合します。

IPv4/IPv6の拒否・解除、対象外通信、容量超過、既存接続の継続、3種類の終了後の復帰を実測しました。ログ欠落時も拒否判断は変わりません。既存接続・UDP/QUIC・秘密の流出防止は保証対象外です。[操作ガイド](docs/GUIDE.md#m3-接続拒否と解除の実行)と[M3記録](milestones/03-connect-policy/README.md)を参照してください。

## M3A デモとM4 TUI

[短いデモ](docs/DEMO.md)は監視・拒否・解除・終了後の復帰を5段階で確認します。

```sh
./scripts/demo-policy-vm.sh
./scripts/tui-vm.sh             # 監視のみ
./scripts/tui-vm.sh --enforce   # 明示した宛先の拒否・解除
```

TUIは接続履歴、拒否ルール、モード、欠落数を表示します。Tabと↑↓/j/kで選択し、bで拒否、dで解除を準備、宛先を確認してEnterで実行します。Escで取消、q/Ctrl+Cで終了します。履歴は128件に制限し、拒否状態を文字でも表示します。実端末から起動してください。[操作ガイド](docs/GUIDE.md#m4-tuiの実行)と[M4検証記録](milestones/04-tui/README.md)を参照してください。

## M5 シークレット警告

`connect --scan-argv PID:START_TICKS`で、専用cgroup内の指定プロセスだけを評価します。TUIでも評価状態・rule ID・件数を表示します。検知は送信の証拠ではなく、自動で拒否ルールを登録しません。未評価を検知なしと扱いません。最大16 KiB、1件、親の待機上限2秒です。

```sh
./scripts/test-secret-vm.sh
```

[仕様・安全性・制約](docs/SECRET_WARNING.md)と[M5検証記録](milestones/05-secret-warning/README.md)を参照してください。今回の研究はM5で区切り、M6の常駐化は保留します。

## Linux実機でのループバック試験（開発者向け）

`test-loopback` はsystemdとcgroup v2があるLinuxで、試験コマンド自身だけが入った一時scopeに接続フックを付けます。通常の `connect` / `policy` は専用VM用です。信頼できる同じソースからビルドしたCLIとBPFオブジェクトを使ってください。

```sh
nix develop --command bash ./scripts/build-counter.sh
sudo bpftool -j link show
sudo systemd-run --scope --collect --slice=warden-test.slice \
  --unit="veil-warden-loopback-$(printf '%x' "$$").scope" -- \
  "$PWD/artifacts/build/veil-warden" test-loopback \
  --object "$PWD/artifacts/build/veil-warden-ebpf"
sudo bpftool -j link show
```

接続先は `127.0.0.1` と `::1` の試験用ポートです。両方で観測・拒否・ルール解除・再拒否・フック解除後の疎通を試し、errno、受信数とイベントを出力します。試験プロセスが保持するリンクはファイル記述子で管理します。前後のリンク一覧を比較し、試験用のリンクが残っていないことを確認してください。

## 自宅・オンデマンド Linux での実行と実測記録

クラウド・共有環境では特権（`CAP_BPF` / `CAP_NET_ADMIN` 等）やホスト cgroup 操作が制限されるため、自宅サーバーやオンデマンドの隔離 Linux 環境での利用を前提とします。既定の動作は引き続き専用 VM（`veil-warden-sandbox` + `/warden.slice/warden-test.slice`）に制限されており、一般 Linux では対象サービスと明示フラグを指定します。

```sh
# 1. 読み取り専用の事前確認（BPFロード・変更なし）
./result/bin/veil-warden diagnose --cgroup /system.slice/app.service --lang ja

# 2. 明示 opt-in で監視・拒否（同梱の ../lib/veil-warden/veil-warden-ebpf を自動検出）
sudo ./result/bin/veil-warden connect \
  --cgroup /system.slice/app.service \
  --allow-any-host \
  --log-format json \
  --enforce --deny 127.0.0.1 19999

# 3. 稼働中のルール操作（別ターミナル・root）
sudo ./result/bin/veil-warden policy --allow-any-host list
sudo ./result/bin/veil-warden policy --allow-any-host add ::1 19999
sudo ./result/bin/veil-warden policy --allow-any-host remove 127.0.0.1 19999
```

別の場所の eBPF オブジェクトを指定する場合は `--object /path/to/veil-warden-ebpf` を明示します（明示指定を優先し、非 symlink の通常ファイルのみ受け付けます）。`--allow-any-host` 単独指定、root cgroup、親 slice、`ssh.service` / `sshd.service` / `init.scope` / `veil-warden*`、symlink は拒否します。`--log-format json` は `--tui` と併用できず、`u128` 統計カウンタは精度欠損を避けるため JSON 文字列で出力します。停止時はリンクを解放し、拒否ルールは残りません（fail-open）。

### 実測記録（隔離 Linux aarch64 コンテナ、`cd1f0aa`）

- 環境: `nixos/nix:2.33.1` on Colima `default`（Ubuntu 24.04.3 LTS / `aarch64` / kernel `6.8.0-90-generic` / cgroup v2、`--privileged --cgroupns=private --network=none`）
- ビルド・単体検証: `nix build 'path:/src#veil-warden'` 成功（CLI + `bpfel-unknown-none` v3 + パッケージ整合性検証）、Linux 単体テスト `34 passed; 0 failed; 2 ignored`
- 事前診断・ガード: `diagnose --cgroup /veil-test.slice/app.service` 終了 `1`（`loader_scope=blocked`、`bpf_loaded=false`）、`--allow-any-host` なしの `connect` と `policy list` はともに終了 `1` で拒否
- 10 段階 E2E（純 Rust loopback server/client + 合成 `--scan-argv` トークン）:
  - M5 `--scan-argv`: `status="evaluated"`, `count=1`, `rules={"creds.github.pat.ghp":1}`, `warning="possible_secret"`, 合成トークン本文の非露出を確認
  - IPv4 初期拒否 `127.0.0.1:19999`: `errno=1 (PermissionDenied)`、受信 `0`、JSON `decision="deny"`, `policy_id=1`
  - 未登録宛先 `127.0.0.1:19998`: 成功、受信 `1`、JSON `decision="allow"`, `policy_id=0`
  - 対象外 cgroup `127.0.0.1:19999`: 成功、受信 `1`（対象 cgroup 外には非干渉）
  - 実行時ルール追加 IPv6 `[::1]:19999`: `errno=1 (PermissionDenied)`、受信 `0`、JSON `family=6`, `decision="deny"`, `policy_id=2`
  - 実行時ルール解除 `127.0.0.1:19999`: 再試行成功、受信 `1`、JSON `decision="allow"`, `policy_id=0`
  - `SIGTERM` 終了: 終了 `0`、`stats`（`final=true`, `attempted="4"`, `denied="2"`, `emitted="4"`, `ring_dropped="0"`, `decoded=4`, `decode_errors=0`, `queue_dropped=0`, `displayed=4`）、`detached` を出力
  - 終了後の復帰（IPv6 `[::1]:19999`）: 成功、受信 `1`（fail-open）
  - 標準エラー出力: 空

```json
{"schema_version":"veil-warden-events-v1","event_type":"scan","pid":111,"start_ticks":34870,"status":"evaluated","count":1,"rules":{"creds.github.pat.ghp":1},"warning":"possible_secret","transmission":"unknown","auto_deny":false}
{"schema_version":"veil-warden-events-v1","event_type":"attached","mode":"connect","scope":"/veil-test.slice/app.service","links":2,"observation":"attempt_only","policy_mode":"enforce","allow_any_host":true}
{"schema_version":"veil-warden-events-v1","event_type":"attempt","family":4,"tgid":21158,"tid":21158,"cgroup_id":6360,"timestamp_ns":349018840876,"destination":"127.0.0.1:19999","protocol":"tcp","decision":"deny","policy_id":1,"connection_result":"unknown","comm":"unknown","comm_status":"unavailable"}
{"schema_version":"veil-warden-events-v1","event_type":"stats","final":true,"attempted":"4","denied":"2","emitted":"4","ring_dropped":"0","decoded":4,"decode_errors":0,"queue_dropped":0,"displayed":4,"queue_capacity":128,"ring_bytes":16384}
{"schema_version":"veil-warden-events-v1","event_type":"detached","mode":"connect"}
```

- 観察された制約・未検証事項:
  - 短命プロセスでは非同期出力スレッドが `/proc/<tgid>/comm` を読む前に終了するため、`comm="unknown"`, `comm_status="unavailable"` となることがあります（K03 の設計上の制約どおり）。
  - 現行のフックは新規 TCP 接続（`connect4` / `connect6`）と送信 SKB カウンタ、および明示した 1 プロセスの単発 `argv` 評価のみです。ファイル読み取り（`openat` 等）や子プロセス親子追跡（`execve` / `fork`）は未実装です。
  - 最小コンテナには `/run` がなくロックファイル作成に事前ディレクトリが必要でした（一般の Linux では通常存在します）。
  - 本ブランチでの Linux `x86_64` 実機検証、systemd 常駐（M6 後半）、配布署名・SBOM（W2）は未実施です。
  - cgroup の open 経路は `rustix::fs::openat`（`O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`）で各階層を辿り、返った FD をそのまま attach に渡して symlink 競合（TOCTOU）を抑止します。

## LAN 横展開ガード（`lan-guard eval` / `lsm enforce`）

RFC 1918 IPv4（`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`）・IPv4 リンクローカル（`169.254.0.0/16`）・IPv4 CGNAT（`100.64.0.0/10`）・IPv6 ULA（`fc00::/7`）・IPv6 リンクローカル（`fe80::/10`、IPv4-mapped IPv6 正規化対応）の管理ポート（`22` SSH / `445` SMB / `2049` NFS / `6443` K3s API、TCP/UDP）に対する未許可の横展開通信を検知・拒否します。

- **オフライン評価（非特権・BPF ロードなし）**:

  ```sh
  veil-warden lan-guard eval \
    --mode enforce \
    --ports 22,445,2049,6443 \
    --allow 10.0.0.1:6443/tcp \
    --probe 10.0.0.2:22/tcp \
    --probe-file probes.txt \
    --json
  ```

- **カーネル eBPF LSM 強制適用（Linux `CONFIG_BPF_LSM=y`）**:

  ```sh
  sudo veil-warden lsm enforce \
    --object /path/to/veil-warden-ebpf \
    --cgroup /sys/fs/cgroup/agent.slice \
    --lan-lateral-guard \
    --lan-allow 10.0.0.1:6443/tcp
  ```

`--lan-allow` で明示した管理ハブ宛先は許可し、`--net-mode allowlist` 時はネットワーク許可リストにも自動同期します。

## 文書とOSSの案内

[ドキュメント一覧](docs/README.md)に全資料を目的別にまとめています。[変更履歴](CHANGELOG.md)、[セキュリティ報告](SECURITY.md)、[ライセンス](LICENSE.md)、[補足と第三者の扱い](NOTICE.md)、[第三者の帰属](docs/third-party/veil-rs-MIT.txt)もこちらから辿れます。

## 開発時の検証

Markdown リント、Rust の整形・Clippy・アーキテクチャガード、Nix の設定評価を一括実行します。ガードは禁止した依存方向、カーネル/common の `std`/`alloc` 参照、M0 の対象・モード・資源制限を確認します。M1のフックが常に許可を返すこと、M3の両フックが共通の判断関数を使うこと、ユーザー側のproc参照がcomm等の承認した範囲であることも検査します。ガードだけで実動作を保証しません。

VM の実動作は `warden-preflight` で別途確認します。静的チェックだけでは M0 の完成になりません。
