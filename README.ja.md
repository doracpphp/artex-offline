<div align="center">

<img src="web/public/logo.svg" width="84" alt="ARTEX Offline logo" />

# ARTEX Offline

**証跡を残す自律型ペネトレーションテスト — エアギャップ・オフライン環境向け。**


セルフホスト型のマルチエージェント攻撃的セキュリティ。プランナーが探索し、ワーカーが実際のツールを実行し、
すべての検出結果はそれを証明するアセットと HTTP トラフィックに紐付けられたまま残ります。

> **ARTEX Offline** は [ARTEX](https://github.com/BaaRai/ARTEX) のフォークで、閉域・エアギャップ環境での
> 運用に特化しています。ローカル LLM のみを使い、第三者への外向き通信は行わず、Web 検索の代わりに
> ローカルのナレッジベース(ExploitDB / NVD / 手法ドキュメント)を使います。ライセンスはアップストリームと
> 同じ AGPL-3.0 です。帰属表示は [`NOTICE`](NOTICE) を参照してください。

[![Release](https://img.shields.io/github/v/release/doracpphp/artex-offline?label=release&color=6b34db)](https://github.com/doracpphp/artex-offline/releases)
[![License](https://img.shields.io/github/license/doracpphp/artex-offline?color=6b34db)](LICENSE)
[![CI](https://github.com/doracpphp/artex-offline/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/doracpphp/artex-offline/actions/workflows/ci.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/doracpphp/artex-offline?color=6b34db)](go.mod)

[クイックスタート](#クイックスタート) · [スクリーンショット](#スクリーンショット) · [仕組み](#仕組み) · [インストール](#インストール) · [設定](#設定) · [セキュリティ](SECURITY.md)

[English](README.md) | 日本語

📖 [利用ガイド(ステップバイステップ)](docs/user-guide.ja.md) · [画面リファレンス](docs/screen-reference.ja.md)

</div>

---

ARTEX はセルフホスト型の LLM 駆動ペネトレーションテストプラットフォームです。スキャナーにチャットを
被せただけのものではありません。プランナーが目標を意図(intent)に分解し、ワーカーが実際のツールで
それを実行し、結果は**相互に紐付いた 2 つのグラフ**に書き戻されます。1 つはターゲットについて分かっている
こと、もう 1 つはテストの進捗です。すべての検出結果は、その根拠となるキャプチャ済みのリクエストと
レスポンスを保持でき、すべての自律的なアクションはスコープ規則・承認ゲート・予算を通過します。

- **チャットではなく探索する。** 目標の分解、意図の投入、ワーカーの実行、書き戻しが閉ループを形成し、
  目標が証明されるまで前進し続けます。
- **2 つのグラフ、1 つの監査証跡。** 共有アセットグラフは*何が存在するか*を、タスクごとの探索グラフは
  *何を試し、何が得られ、なぜそうしたか*を示します。アンカーが両者をつなぎます。
- **エビデンス付きの検出結果。** 記録用 MITM プロキシとブラウザ拡張が実際のトラフィックをキャプチャし、
  検出結果・エビデンスの引用・再検証は正確なリクエスト/レスポンスに紐付けられます。
- **ブレーキ付きの自律性。** 人間による承認、argv プレフィックス規則、スコープ/拒否ゲート、トークンと
  ターンの予算、ターゲットへのリクエスト強度の制御、ツール出力に対するプロンプトインジェクション対策の
  区切りを備えます。
- **既定でセルフホスト・オフライン。** Next.js の UI を埋め込んだ 1 つの Go バイナリ、PostgreSQL、
  そして**ローカル LLM** — Ollama、ローカルの [Strata](https://github.com/Niko1221/Strata)
  ゲートウェイ、または任意のローカル OpenAI/Anthropic 互換サーバー。オフラインモード(既定でオン)は
  第三者へのすべての外向き接続を遮断します。クラウドプロバイダを許可するには `ARTEX_OFFLINE=0` を
  設定してください。

---

## クイックスタート

```bash
git clone https://github.com/doracpphp/artex-offline.git
cd artex-offline
cp .env.example .env            # POSTGRES_PASSWORD、ARTEX_RUNNER_TOKEN (openssl rand -hex 32)、ローカル LLM (ARTEX_LLM_*) を設定
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d            # PostgreSQL、パネル、runner を起動
```

`artex-worker` と `artex-egress-proxy` は、runner がタスクごとに起動するイメージです。
`docker compose up -d --build` だけではビルドされず、最初のタスクが
`No such image: artex-egress-proxy:local` で失敗します。

> **Windows / macOS の Docker Desktop** では、上の 2 つのビルドのあと、
> `docker compose -f docker-compose.yml -f docker-compose.desktop.yml up -d` で起動してください。
> 指定しないと、`artex` コンテナが分離の自己診断で起動に失敗し、再起動を繰り返します。
> 既存の `./data` と `./keys` の移し方は、[README.md](README.md#docker-desktop-on-windows-and-macos)(英語)を
> 参照してください。

**http://localhost:8787** を開きます。初回アクセス時、`/setup` で起動時に表示される 1 回限りの
セットアップトークンを求められます:

```bash
docker compose logs artex | grep "Setup token"
```

> マルチアーキテクチャのリリースイメージ(`linux/amd64`、`linux/arm64`)は、このフォークの最初のタグ付き
> リリース以降、GitHub Container Registry の `ghcr.io/doracpphp/artex-offline` に公開されます。
> ビルド済みイメージの取得や、その他すべてのインストール方法(スクリプト、バイナリ、ソース、
> リリースアーカイブ)は [インストール](#インストール) を参照してください。

---

## マルチプロバイダのワーカー

**System → LLM** で使用するプロファイルを設定します。タスクを開始する前に、**System → Settings** で
同時実行ワーカー数を **2** 以上に設定してください(この数は以後に開始されるタスクに適用されます)。
**System → Agents → Worker** では、モデルを「タスクに従う」のままにしてください。Worker のモデルを
固定すると、ローテーションより優先されます。

タスク作成時に **LLM config chain** で両方のプロファイルを選択して順序を並べ、
**Enable multi-LLM worker rotation** を有効にします。既存のタスクでは、LLM 設定のコントロールを開き、
スイッチまたはプロファイル順序を変更して保存します。

ローテーションは、完了順に関係なく、連続するワーカー意図に A, B, A, B と割り当てます。別々の意図は
異なるプロバイダで同時に実行でき、各意図はフェイルオーバーしない限り選択されたプロバイダを使い続けます。
プランナーやその他の未バインドのロールは、タスクの現在のプロファイルを使い続けます。ローテーションを
オフにすると、順序付きのタスク単位フェイルオーバーに戻ります。除外されたプロバイダはスキップされるため、
枯渇したプロファイルに固定された意図は、そのプロファイルを再試行せずタスクの現在のプロファイルへ
フォールバックします。ローテーションはリスト全体を巡回し続け、停止したプロバイダを避けて再配分する
ことはありません。チェーンを保存すると、それらの失敗状態がリセットされます。変更は実行中の呼び出しを
中断しません。ローテーションのカーソルはサーバー再起動後に最初から始まり、チェーンを保存してもリセット
されません。プロファイル順序とスイッチは永続化されたままです。

タスク作成 API と `PUT /api/tasks/{id}/llm` API は、順序付きの `llm_profile_ids` とあわせて
`llm_rotate: true` を受け付けます。更新時に `llm_rotate` を省略すると、その値は維持されます。

## スクリーンショット

| タスク | 検出結果 |
| :---: | :---: |
| ![Tasks](screenshots/tasks.png) | ![Findings](screenshots/findings.png) |

| タスク実行: セッションとツール呼び出し | 探索グラフ |
| :---: | :---: |
| ![Execution](screenshots/sessions.png) | ![Exploration graph](screenshots/graph.png) |

| アセットカバレッジグラフ | トラフィック記録 |
| :---: | :---: |
| ![Asset coverage graph](screenshots/assets_test.png) | ![Traffic](screenshots/traffic.png) |

| 人間が介在するチャット | インターセプト承認 |
| :---: | :---: |
| ![Chat](screenshots/chat.png) | ![Interception](screenshots/intercept.png) |

<details>
<summary>その他のスクリーンショット(アセット、エージェント、LLM、ログ)</summary>

| アセット | エージェント管理 |
| :---: | :---: |
| ![Assets](screenshots/assets.png) | ![Agent](screenshots/agents.png) |

| LLM 設定 | バックエンドログ |
| :---: | :---: |
| ![LLM](screenshots/llm.png) | ![Logs](screenshots/logs.png) |

</details>

---

## 仕組み

### 二重グラフ構成: 探索グラフ + アセットグラフ

ARTEX は、*目標が何か*と*テストがどこまで進んだか*を、アンカーで紐付けられた 2 つの独立した
グラフに分けます:

- **アセットグラフ(タスク間で共有)。** `root_domain / subdomain / ip / service / app / endpoint` の
  唯一の正となる情報源で、企業に所有されます。親子関係と重複排除キーはプログラムが計算し、エージェントは
  生の観測結果を送るだけです。
- **探索グラフ(タスクごと)。** タスクの推論と進捗です。`goal / intent / fact / finding / hint` の
  ノードが `spawns / derived_from / yields / proves` のエッジでつながり、系譜のチェーンを形成します。
- **アンカーが両者をつなぐ。** `exploration_anchors(node_id, asset_id)` は意図・ファクト・検出結果を
  具体的なアセットに結び付けます。ある方向性がどのアセットに触れたか、あるアセットをどの意図がテストしたか
  が分かります。これは**アセットテストカバレッジ**とカバレッジグラフの基盤にもなっています。

```mermaid
flowchart LR
  subgraph EG["Exploration graph (per-task · advance chain)"]
    direction TB
    G["goal"]
    I1["intent A"]
    F1["fact"]
    I2["intent B"]
    FD["finding (vulnerability)"]
    G -->|spawns| I1
    I1 -->|yields| F1
    F1 -->|derived_from| I2
    I2 -->|proves| FD
  end
  subgraph AG["Asset graph (globally shared · source of truth)"]
    direction TB
    RD["root_domain"]
    SD["subdomain"]
    SV["service"]
    EP["endpoint"]
    RD --> SD --> SV --> EP
  end
  I1 -. anchor .-> SD
  F1 -. anchor .-> SV
  I2 -. anchor .-> EP
  FD -. anchor .-> EP
```

**プランナー**は探索グラフを読み、目標を判定し、未着手の方向性がある場合にのみ意図を投入します。
**ワーカー**は意図を 1 つ取得して実行し、アセット/ファクト/検出結果を両方のグラフに書き戻してから
停止します。

### エンジンループ

エンジンはイベント駆動です。グラフが変化するとプランナーが起動し、ワーカーが意図を取得して実行し、
書き戻しが次のラウンドを引き起こします。これが `prove_goal` でタスクが閉じられるまで続きます。

```mermaid
sequenceDiagram
  autonumber
  participant EV as graph-change debounce
  participant P as planner
  participant FR as frontier intent queue
  participant W as worker
  participant PX as recording proxy
  participant DB as dual graphs + activity

  EV-->>P: wake up
  P->>DB: read situation (graph_overview prefetch + coverage/scope)
  P->>FR: dispatch 0..N intents (with asset_ids)
  Note over P,FR: most wake-ups dispatch 0 (no new direction means done)
  W->>FR: claimNext claims one intent
  W->>DB: fetch the raw assets of the intent's asset_ids
  W->>PX: real tool execution (Kali / Bash / HTTP)
  PX-->>W: response (fully traced + CA verified)
  W->>DB: write back fact / asset / finding + per-step activity
  DB-->>EV: graph change
  EV-->>P: wake again (closed loop)
```

### 永続的な攻撃チェーンと共有されるワーカーの記憶

実際の攻撃チェーンは複数ステップで順序があります(インジェクションを見つける → 資格情報を得る →
横展開する)。プランナーは**起動をまたいでタスクごとに保持される todolist** を持ち、チェーンを一度記録
したら、前提条件がファクトで満たされたときにのみ次のステップを投入します。

ワーカーは**互いの実行トレースを検索**することもできます(`search_all_worker_traces`、
`list_worker_traces`、`get_worker_trace`)。正式なファクトにならなかった観測(エラーメッセージ、
レスポンスの断片、隠しパラメータ)も次のワーカーが再利用でき、各ワーカーは自分が取得した意図の範囲に
留まります。

---

## 機能

### チャットログではなくエビデンス

- **記録用 MITM プロキシ**(`:8788`)と生成された CA: すべての Bash/HTTP ツール呼び出しがトレースされ、
  リクエスト/レスポンスのエビデンスを検出結果に紐付けられます。
- **ブラウザ拡張**(`extension/`)で認証が必要なターゲットに対応: 一度ログインすれば(CAPTCHA、メール
  OTP、2FA を含む)セッションをキャプチャし、リクエスト/レスポンスは同じトラフィックストアに入ります。

  <details>
  <summary>トラフィックキャプチャ拡張の使い方</summary>

  - `extension/` から展開済みの拡張を読み込みます(Chrome/Edge: デベロッパーモード → パッケージ化されて
    いない拡張機能を読み込む)。
  - ポップアップで ARTEX の URL とトークンを設定し、閲覧中のタブで **Start capture** を押します。
  - サイトを普段どおり使います。テキストのリクエスト/レスポンスはまとめて `POST /api/traffic/ingest`
    (認証あり)に送られます。バイナリのボディ(画像、フォント)はスキップされ、ボディは 256 KiB で
    切り詰められ、1 バッチは最大 50 件です。
  - 終わったら **Stop** を押します。すべてローカルのトラフィックストアに残ります。

  </details>
- **検証済みの検出結果**: 検出結果は POE レベル、検証ステータス、メモを持ちます。紐付けられた証明/
  レスポンスと逐語的なエビデンスの引用がそれを裏付ける場合にのみ `verified` になります。gzip/deflate の
  ボディは引用チェックの前にデコードされます。検出結果テーブルは一括ステータス更新に対応し、レポートと
  エクスポートでは各検出結果のステータスの横に証明の強さが表示されます。
- **トラフィックのリプレイ**: キャプチャしたやり取りを開き、トラフィック詳細から記録済みのリクエスト
  (メソッド、URL、ヘッダー、保存済みボディ)をリプレイできます。ボディのプレビューしか読み込まれていない
  間はリプレイは無効です。
- **脆弱性の再検証ループ**: 専用の `retester` エージェントが、任意で修正バージョンや条件を指定して検出結果を
  再実行し、`Still reproducible / Fixed / Cannot confirm` を記録し、検出結果を自動的に `Fixed` に移せます。
  元のエビデンスとレポートは保持されます。
- **レポートとエクスポート**: 検出結果、エビデンス、タスクアーカイブ。トラフィックのスナップショットは
  保存時に暗号化されます。

### 速度を落とさない制御

- **インターセプトゲート**: すべてのツール呼び出しに人間の承認を必須にでき、規則は `string`、`regex`、
  **argv プレフィックス**で指定できます。argv 規則は 1〜8 個のトークンからなる JSON 配列です(Bash のみ。
  例: `["git","push"]`)。解析したプレフィックスがパターンと完全に一致する単一の単純コマンドにのみ
  マッチします。パイプ、リスト、リダイレクト、前置の代入、サブシェル、バックグラウンドジョブ、ラッパー
  プログラム、コマンド/パラメータ置換はマッチしません。フラグは構造上無視されます(`["git","push"]` は
  `git push --force` を対象にしますが、`git -C /repo push` は何にもマッチしません)。各承認には判断者
  (`human`、`rule`、`model`、`system`)が記録されます。
- **スコープとターゲットゲート**: スコープ行がカバレッジの分母を定義し、宣言されたスコープ外のアセットは
  探索されません。ターゲットゲート(既定でオフ、API のみ)は承認されていない宛先を拒否できます。
- **予算**: `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` はタスク全体(プランナーとワーカー)の
  上限を、`ARTEX_INTENT_BUDGET_TOKENS` / `ARTEX_INTENT_BUDGET_TURNS` はワーカー 1 回の実行の上限を
  設定します。上限に近づくとタスクは強制的な仕上げに入り、残りの予算で賄えないときはワーカーを起動しません。
  `llm_usage` に記録済みの消費は再起動後に復元されます。既に仕上げ用の予備枠に入っているタスクにはその
  予備枠しか残っていないため、再開された実行は別のワーカーを起動せずに仕上げを行います。ワーカーあたりの
  コスト見積もりは、このプロセスでワーカーが 1 つ完了するまで既定値(50,000 トークン、10 ターン)から
  始まります。
- **リクエスト強度の制御**: `ARTEX_NOISE_PROFILE=quiet|balanced|aggressive` は ARTEX がターゲットへ送る
  リクエストのペースを制御します(ホストごとのレート、バースト、同時実行の上限、ジッター、429/503 での
  バックオフ、短時間の GET キャッシュ)。プロファイルを設定すると、エージェントはインストール済みスキャナー
  用の低速・慎重なフラグも受け取ります。
- **信頼できない出力の境界(既定でオン)**: ツールの結果はノンス付きのマーカーで囲まれ、モデルはそれを
  指示ではなくデータとして扱います。`ARTEX_UNTRUSTED_BOUNDARY=0` で無効にできます。

### アセットとカバレッジ

- **カバレッジ台帳とフォース指向のカバレッジグラフ**: スコープ内のアセットがテスト済み/未テストで
  強調表示され、ノードごとに紐付いた意図・ファクト・検出結果が表示されます。
- **企業単位のアセットグラフ**: タスク間で共有され、プログラムが重複排除し、ドメイン → サブドメイン →
  サービス → エンドポイントの包含関係を持ちます。
- **ScopeSentry 同期**: [ScopeSentry](https://github.com/Autumn-27/ScopeSentry) インスタンスから
  プロジェクト単位またはタスク単位でアセットデータを取り込み、企業スコープによってアセットグラフに統合し、
  エージェントが探索できるようにします。

  <details>
  <summary>ScopeSentry からの同期</summary>

  - **Asset Sync** ページで ScopeSentry のアドレスと API キーを入力します。
  - **プロジェクト**または**タスク**単位で対象とアセットタイプを選びます(ドメイン / サブドメイン / IP /
    ポート / サイト / エンドポイント…)。
  - インポート: 行は企業のアセットスコープによって統合され、アセットグラフの一部になります。

  </details>
- **タスクのカテゴリ、テンプレート、関連付け、アーカイブ**で繰り返しの案件に対応します。

### プラットフォーム

- **フェイルオーバー付きの LLM プロファイル**: Anthropic、OpenAI、OpenAI 互換リレー、キー不要の Ollama。
  タスクごとに複数のプロファイルを設定でき、自動でフェイルオーバーします。
- **トークンの集計**: タスク単位・セッション単位の使用量、キャッシュの読み書き、すべての呼び出しの LLM
  記録ビュー。
- **MCP サーバー、スキル、メモリ、ワークスペース**: リモートツールや再利用可能なプロンプト/プレイブックで
  エージェントを拡張できます。
- **Web 検索**: エージェントの検索ツールは Brave、Tavily、またはオプトインの Keenable バックエンドを使い、
  **System → Settings** で設定します(キーは保存時に暗号化)。検索は専用のプロキシ経由で外に出すことも
  できます。
- **単一バイナリ**: Next.js の UI は `go:embed` で埋め込まれ、外部依存は PostgreSQL のみです。

---

## インストール

> **PostgreSQL** が必要です。探索には **LLM** が必要です(`ANTHROPIC_API_KEY` または
> `OPENAI_API_KEY`。UI からも設定できます)。

### 方法 1: ワンクリックインストールスクリプト(推奨)

```bash
git clone https://github.com/doracpphp/artex-offline.git
cd artex-offline
./install.sh
```

スクリプトは Docker を検出またはインストールし、**① すべて Docker**(`.env` を書き出し、
`docker compose up -d --build` を実行)か **② ローカルでビルドして実行**(`config.json` を生成し、
埋め込みバイナリをビルドして起動)を選べます。

**http://localhost:8787** を開きます。`/setup` で起動時に表示される 1 回限りのセットアップトークンを
求められます(`docker compose logs artex | grep "Setup token"`)。

UI は既定で `127.0.0.1` で待ち受けます。別のマシンから(または ARTEX を WSL 内で動かしているときに
Windows から)アクセスするには、`.env` に `ARTEX_BIND_ADDR=0.0.0.0` を設定するか(初回の権利取得は引き続き
セットアップトークンで保護されます)、ループバックのままリバースプロキシや SSH トンネルを使ってください。

### 方法 2: Docker(Compose でチェックアウトからビルド、またはビルド済み GHCR イメージ)

Docker Compose でチェックアウトからビルドします:

```bash
git clone https://github.com/doracpphp/artex-offline.git
cd artex-offline
cp .env.example .env            # POSTGRES_PASSWORD、ARTEX_RUNNER_TOKEN (openssl rand -hex 32)、ローカル LLM (ARTEX_LLM_*) を設定
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
# → http://localhost:8787
```

チェックアウトからのビルドには Docker の **buildx** プラグイン(BuildKit)が必要です。Docker Desktop と
get.docker.com には含まれていますが、ディストリビューションのパッケージや Homebrew の docker CLI(Colima)
には含まれていないことがあります。`docker buildx version` が失敗する場合は `docker-buildx-plugin` または
`docker-buildx` をインストールするか、macOS では `brew install docker-buildx` を実行してください。
これがないと、ビルドは最初のステージで `failed to parse platform` となって止まります。

リリースワークフローは、`v*` タグごとにマルチアーキテクチャイメージ(`linux/amd64`、`linux/arm64`)を
GitHub Container Registry に `:latest`、`:v<version>`、`:<version>` のタグで公開します。v0.7.0 はこの
ステップより前のため、まだ `artex` パッケージはありません。次のタグ付きリリースまでは上記のチェックアウト
ビルドを使ってください。`docker-compose.ghcr.yml` や下記の `docker pull` は `denied` で失敗します。
GHCR のパッケージは最初は非公開です。初回公開後にパッケージの公開範囲を Public に設定する必要があり、
リリースワークフローはイメージを匿名で pull できることを検証し、できなければジョブを失敗させます。

イメージが公開された後、単体のコンテナには、コンテナから到達できる既存の PostgreSQL データベースが
必要です。下記の `ARTEX_PG_*` 変数を設定してください。例では、ホスト上の PostgreSQL へ到達するために
Docker Desktop の `host.docker.internal` を使っています。ネイティブ Linux の Docker Engine では、ホストの
データベースを使う場合は `docker run` に `--add-host=host.docker.internal:host-gateway` を追加するか、
データベースサーバーの到達可能なホスト名を使ってください。

```bash
docker pull ghcr.io/doracpphp/artex-offline:latest

mkdir -p data keys
docker run -d --name artex \
  --security-opt no-new-privileges:true \
  -p 127.0.0.1:8787:8787 \
  -p 127.0.0.1:8788:8788 \
  -e ARTEX_PG_HOST=host.docker.internal \
  -e ARTEX_PG_PORT=5432 \
  -e ARTEX_PG_USER=artex \
  -e ARTEX_PG_PASSWORD='yourpass' \
  -e ARTEX_PG_DBNAME=artex \
  -e ARTEX_PG_SSLMODE=disable \
  -e ARTEX_JWT_KEY_DIR=/app/keys \
  -v "$PWD/data:/app/data" \
  -v "$PWD/keys:/app/keys" \
  ghcr.io/doracpphp/artex-offline:latest
# → http://localhost:8787  (docker logs artex | grep "Setup token")
```

`docker-compose.yml` と `docker-compose.ghcr.yml` では、`POSTGRES_PASSWORD` は独立した変数として ARTEX に
渡されます。サーバーはそれをパーセントエンコードして接続 URL に組み込むため、パスワードに `/`、`?`、`%`、
`@`、`:`、空白を含めても構いません。`.env` では、`#` を含む値は引用符で囲み、`$` そのものは `$$` と
書いてください。`ARTEX_PG_*` 変数はパスワードをそのまま受け取るので、シェルでは引用符で囲んでください。

イメージにはスキャナーのツールチェーン(`nmap`、`nuclei`、`httpx`、`katana`、`ffuf`、`dalfox`、
`sqlmap`、`ripgrep`、`curl`、`npm` など)と組み込みの `/app/skills` が含まれています。下記の GHCR 用
Compose ファイルは `./keys` と `./data` を永続化しますが、ホストの `skills/` ディレクトリはマウントしない
ため、イメージ組み込みのスキルが使われます。

#### ビルド済みイメージによる Compose スタック

`docker-compose.ghcr.yml` は、チェックアウトのビルドなしで、リリース済みイメージから同じ ARTEX +
PostgreSQL のスタックを動かします。イメージはまだ公開されていません。v0.7.0 は GHCR 公開ステップより前の
ため、次のタグ付きリリースまでは上記のチェックアウトビルドを使ってください。最初のイメージが公開されたら、
このファイルと `.env.example` を一度ダウンロードします:

```bash
curl -fsSLO https://raw.githubusercontent.com/doracpphp/artex-offline/main/docker-compose.ghcr.yml
curl -fsSLO https://raw.githubusercontent.com/doracpphp/artex-offline/main/.env.example
cp .env.example .env            # POSTGRES_PASSWORD、ARTEX_RUNNER_TOKEN (openssl rand -hex 32)、ローカル LLM (ARTEX_LLM_*) を設定
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
# → http://localhost:8787  (docker compose -f docker-compose.ghcr.yml logs artex | grep "Setup token")
```

git のチェックアウトなしでスタックを更新します:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

バージョンを固定するには `.env` に `ARTEX_IMAGE_TAG=v0.7.1`(または `0.7.1`)を設定します。未設定の場合は
`latest` が使われます。カスタムスキルを使うには、ホストのディレクトリにコピーして `artex` の volumes に
`- ./skills:/app/skills` を追加します。これで組み込みの `/app/skills` が上書きされます。

リモート MCP では、システム設定で `http`(Streamable HTTP)または `sse`(旧来の SSE)を選べます。旧来の
SSE サーバーは通常 `GET /sse` でイベントストリームを確立し、`/message?sessionId=...` で JSON-RPC を
受け取ります。URL は `/sse` に設定し、`Authorization: Bearer <token>` を送ってください。

### 方法 3: ビルド済みバイナリ(Releases)

[Releases](https://github.com/doracpphp/artex-offline/releases) から使用するプラットフォームの zip を
ダウンロードします。`artex`、`start.sh`(Windows では `start.bat`)、`skills/`、`config.example.json` が
含まれています:

```bash
cp config.example.json config.json   # データベース接続を記入
./start.sh                           # → http://localhost:8787
```

起動は `./artex` ではなく `start.sh` / `start.bat` で行ってください。これはバックオフ後にプロセスを再起動する
デーモンスクリプトです。バックグラウンドで動かし続けるには: `nohup ./start.sh >artex.log 2>&1 &`。

#### リリースの検証

各リリースには、zip と並んで `SHA256SUMS` と CycloneDX SBOM の `artex-<tag>.cdx.json`(linux/amd64 バイナリ
内の Go モジュール、フロントエンドの `package-lock.json`、`go.mod`/`go.sum`)が添付されます。zip には
GitHub のビルド来歴証明(attestation)も付いています。これが追加される前に公開されたリリースには
どちらもありません。

```bash
sha256sum -c SHA256SUMS                           # 一部の zip だけダウンロードした場合は --ignore-missing を追加
gh attestation verify <zip> --repo doracpphp/artex-offline   # このリポジトリのリリースワークフローでビルドされたことを確認
```

### 方法 4: ソースから単一バイナリをビルド

```bash
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh
```

フロントエンドをバイナリに埋め込むのは `-tags embedui` を付けたときだけです。

### 方法 5: クロスプラットフォームのリリースアーカイブ

`build.sh` はフロントエンドをビルドして埋め込み、デバッグ情報を取り除き、既定で Linux amd64/arm64、
macOS amd64/arm64、Windows amd64 の zip を書き出します:

```bash
./build.sh --release
# 出力: dist/artex-<version>-*.zip

ARTEX_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
./build.sh --target linux/amd64 --upx
```

UPX は既定で無効です。自己展開バイナリは一部のカーネル、仮想化環境、セキュリティポリシーと互換性がない
ことがあります。対象の実行環境が対応していることを確認してから `--upx` を指定してください。

---

## 設定

**データベース**(`config.json`、`ARTEX_PG_DSN`、または `ARTEX_PG_*` 環境変数 — [外部 PostgreSQL](#外部-postgresql) を参照):

```json
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "yourpass",
    "dbname": "artex", "sslmode": "disable"
  }
}
```

**オフライン / ローカル LLM モード**(`ARTEX_OFFLINE`、**既定でオン**): ARTEX はローカル LLM のみで
動作します。ARTEX 自身の第三者への接続 — クラウド LLM API、GitHub の更新チェック、外部の通知チャネル
(メール/Telegram/DingTalk/Feishu/WeCom/Webhook)、Web 検索、リモート MCP サーバー、クラウドの
アーカイブストア、エグレスプロキシ — は拒否されます。チェックは接続時に名前解決後のアドレスに対して
行われるため、DNS リバインディングやホストをまたぐリダイレクトも防げます。制限は**形式ではなくホストに
基づきます**。ローカルのエンドポイントであれば通信形式に関係なく動作するため、ローカルの
[Strata](https://github.com/Niko1221/Strata) ゲートウェイ(localhost 上の OpenAI/Anthropic 互換)も
ローカルの Ollama も使えますが、`api.anthropic.com` / `api.openai.com` は拒否されます。
`ARTEX_OFFLINE=0`(または `false`/`off`/`no`)を設定すると、元のオンラインの挙動に戻り、クラウド
プロバイダを使えるようになります。オフラインモードでは UI のモデル一覧が任意のローカル/プライベートな
エンドポイントを自動的に許可するため、`ARTEX_LLM_PRIVATE_ENDPOINTS` は不要で、下記のクラウド API キーは
無視されます。

「ローカル」とは、ループバック、RFC1918 と IPv6 ULA の範囲、および `ARTEX_OFFLINE_ALLOW_CIDRS` に列挙した
範囲(内部でパブリックな範囲を使う閉域網向け)を指します。クラウドのメタデータエンドポイントは決して
ローカルとみなされません。このひとつの規則がすべての場所で基準になります。Go のゲートと下記のエグレス
ファイアウォールは同じ集合を適用し、タスクごとのターゲットゲートはそれを狭めることしかできません —
パブリックなホストを承認しても、そこへの経路は開きません。特に、**パブリックなアドレス上のペネトレーション
テスト対象は `ARTEX_OFFLINE_ALLOW_CIDRS` に列挙する必要があります**。

オフラインモードがエージェントのトラフィックに対して行うこと:

- **ARTEX が制御するすべての経路で、ローカルのアドレスのみ。** WebFetch、エンリッチ、カスタム HTTP ツール、
  記録プロキシ、SOCKS5/透過リレーは、ターゲットゲートの有無にかかわらず、ローカルまたは許可リストの
  アドレスにしか到達しません(`OFFLINE_EGRESS_BLOCKED`)。
- **プロキシは使えない。** グローバルのエグレスプロキシ、カスタム HTTP ツール独自のプロキシ、LLM プロキシは
  拒否されます。プロキシは、たとえ LAN 上にあっても、任意の宛先へ転送してしまうためです。
- **パッケージのインストールは拒否される。** エージェントのシェルでの `pip`/`apt`/`npm`/`go install` などは
  拒否され、インストール済みのコマンドラインツールを一覧する新しい `list_tools` ツールが案内されます。
  ローカルのミラーがインストールを提供している場合などは、`ARTEX_DENY_INSTALLS=0` で許可できます。

**エグレスファイアウォール(docker compose では既定でオン)。** エージェントのシェル内で(プロキシ変数を
無視して)直接接続するツールは、ネットワークでしか止められません。`docker-compose.yml` は `NET_ADMIN` を
付与して `ARTEX_OFFLINE_FIREWALL=1` を設定するため、`start.sh` は ARTEX の起動前にコンテナ内に iptables の
規則を設定し、その後 `NET_ADMIN` を手放します。コンテナから到達できるのは、ループバック、プライベートな
範囲、`ARTEX_OFFLINE_ALLOW_CIDRS` だけです。規則を適用できない場合、コンテナは起動しません(それでも
起動するには `ARTEX_OFFLINE_FIREWALL_ALLOW_DEGRADED=1` を設定します。バナーが表示されます)。
ファイアウォールなしで動かす場合(ネイティブバイナリ、または `ARTEX_OFFLINE_FIREWALL=0`)は常にバナーが
表示されます。コンテナの外でエグレスを制限している場合は、`ARTEX_EGRESS_FIREWALL_EXTERNAL=1` でその旨を
示してください。

ファイアウォールが対象にしないもの: パブリックな名前の DNS 解決(Docker のリゾルバはホストから転送する
ため、DNS トンネリングツールが少量のデータを漏らす可能性があります)、許可された範囲にあって先へ転送する
リレー(LAN のプロキシ、ホスト上のサービス)、他のコンテナ。完全なエアギャップには、ホストまたは
ネットワーク境界でもエグレスを遮断してください。`docs/offline-toolbox.md` §6.4 を参照してください。

**オフラインのナレッジ検索**(`ARTEX_KNOWLEDGE`、既定でオン): オフラインモードが拒否する Web 検索の
ローカルな代替です。署名付きのナレッジパック(ExploitDB、NVD、手法ドキュメント)をインポートすると、
エージェントは `search_exploits`、`lookup_cve`、`lookup_software`、`search_technique`、`read_knowledge`、
`copy_knowledge_file` を使えるようになります。すべての結果に出典が付きます。パックはオンラインのマシンで
ビルドし、オフライン側でインポートします:

```bash
# オンライン側: 署名鍵を一度作成し、データミラーから署名付きパックをビルド
go run ./cmd/artex-knowledge keygen -out signing
go run ./cmd/artex-knowledge build -key signing.key -key-id artex-kb-1 \
    -pack-id artex-core -version "$(date +%Y.%m.%d)" -out pack.tar.gz \
    -exploitdb ./exploitdb -nvd ./nvd-2.0 -docs ./techniques \
    -templates ./nuclei-templates -templates-version v10.5.1 \
    -attack ./attack-stix -attack-version v16.1
# 任意: ベクトルをオンライン側で事前計算し(オフライン側が同じモデルとチャンクサイズを使う場合、
# 埋め込みの実行が不要になる)、毎月の更新を差分として配布する:
#   -embed-model nomic-embed-text -embed-endpoint http://127.0.0.1:11434
#   -base previous-full.tar.gz -delta-out delta.tar.gz

# オフライン側: 鍵を信頼させ(offlinekb/keys.go に貼り付けるか、環境変数を設定)、インポートする
#   ARTEX_KNOWLEDGE_PUBKEY=<keygen が出力した base64>  ARTEX_KNOWLEDGE_KEY_ID=artex-kb-1
# パックを data/knowledge/inbox/ に置いてインポートする(UI はまだない):
curl -X POST "http://127.0.0.1:8787/api/knowledge/import?path=inbox/pack.tar.gz" -H "Authorization: Bearer $TOKEN"
```

あるパック ID を初めてインポートすると、その署名鍵が固定(ピン留め)されます。同じ ID のパックが後から別の
鍵で署名されていると、`?repin=1` を付けて再インポートするまで拒否されます(起動ログと
`GET /api/knowledge/packs` に表示されるフィンガープリントを確認してから行ってください)。環境変数の鍵は
鍵 ID を追加できるだけで、バイナリに埋め込まれた鍵を置き換えることはできません。

パックは信頼境界です。ed25519 署名はマニフェストの生バイト列に対して解析前に検証され、続いて展開時に
各ファイルがマニフェスト内のハッシュと照合されます。インポートはそれぞれ新しいディレクトリに行われ、
1 つのトランザクションで有効化されるため、インポートが失敗しても有効なパックには影響しません。検索は
既定で語句ベースです(Postgres の全文検索 + トライグラム)。**ハイブリッド検索**(意味的なベクトル順位付けと
語句検索の融合)を使うには、ローカルの埋め込みモデルを指定し、pgvector 入りの Postgres イメージを使います:

```bash
ARTEX_KNOWLEDGE_EMBED_MODEL=nomic-embed-text
ARTEX_KNOWLEDGE_EMBED_ENDPOINT=http://host.docker.internal:11434   # Ollama。オフラインではローカルである必要あり
# さらに postgres イメージを pgvector/pgvector:pg16 に差し替える(docker-compose.yml を参照)
```

エンドポイントは実際に埋め込みを提供している必要があります。**Strata** のようなチャット専用のローカル
ゲートウェイ(プランナー/ワーカーの LLM には最適ですが、提供するのは chat/completions と Anthropic
messages で、`/v1/embeddings` はありません)ではベクトルを作れません。Strata をチャット LLM に使っている
場合でも、埋め込みモデル用には Ollama のような専用のローカル埋め込みサーバーを動かしてください。ベクトル
インデックスはインポート後にバックグラウンドで構築されます。pgvector や埋め込みモデルがなければ、検索は
語句ベースのままです。`docs/offline-knowledge-search.md` を参照してください。

ローカル LLM の例(オフラインモード):

```bash
# Ollama(キー不要、ローカル)
ARTEX_LLM_PROVIDER=ollama
ARTEX_LLM_BASE_URL=http://host.docker.internal:11434   # ネイティブで動かす場合は http://127.0.0.1:11434

# Strata または localhost 上のその他のローカル OpenAI 互換ゲートウェイ
ARTEX_LLM_PROVIDER=openai
ARTEX_LLM_BASE_URL=http://host.docker.internal:8787/v1
```

**LLM**(オンラインモード、`ARTEX_OFFLINE=0`): `export ANTHROPIC_API_KEY=sk-...`(または
`OPENAI_API_KEY`)を設定するか、UI の「LLM Configuration」ページで設定します。このページではローカルの
Ollama サーバーをキー不要のプロバイダとして追加することもできます(形式「Ollama」、既定のベース URL は
`http://127.0.0.1:11434/v1`)。任意: `ARTEX_LLM_PROVIDER`(`anthropic | openai | openai-responses | ollama | bedrock-gateway`)、
`ARTEX_LLM_MODEL`、`ARTEX_LLM_BASE_URL`、`ARTEX_LLM_PROXY`。

**ベース URL の注意点**: Anthropic 形式では、ホストを `/v1` **なしで**入力します(例:
`https://api.anthropic.com`)。ARTEX が `/v1/messages` を付け足します。OpenAI 形式のプロバイダには
`/chat/completions`(`openai-responses` では `/responses`)が付け足されるため、ベースは `/v1` で
**終わる必要があります**(例: `https://api.openai.com/v1`)。

**OpenAI 互換ゲートウェイ**: OpenAI 形式の `/v1/chat/completions` エンドポイントを提供するプロバイダなら、
**OpenAI** 形式で動作します。専用の形式は不要です。形式 **OpenAI** でプロファイルを作成し、**Base URL** に
ゲートウェイの `/v1` ルートを設定してキーを貼り付け、*Model* の横の **↻** ボタンをクリックしてプロバイダの
カタログ(`GET /v1/models`)を読み込み、モデルを選びます。プロバイダが後から追加したモデルは次の更新時に
表示されます。たとえば [NotHoly](https://notholy.com)(攻撃的セキュリティ向けモデル)は、ベース URL
`https://api.notholy.com/v1` と、そのコンソールで発行した API キーを使います。

**Bedrock ゲートウェイ**: Bedrock の `InvokeModel` と `InvokeModelWithResponseStream` のパスを公開し、
ベアラートークン認証を受け付けるゲートウェイには、System → LLM で **Bedrock gateway** を選びます。
ゲートウェイのベース URL(例: `https://gateway.example.com/bedrock`)、Bedrock の完全なモデル ID、
**Bearer token** にトークンを入力します。必要であれば、**Custom gateway headers** に固定のヘッダーを
1 行に 1 つ `Name: Value` の形で入力します。ARTEX は `/model/{model}/invoke`(または
`/invoke-with-response-stream`)を付け足し、`anthropic_version: bedrock-2023-05-31` を送り、Bedrock の
バイナリイベントストリームをデコードします。このゲートウェイ形式にはモデル一覧の操作がないため、モデル ID
は手動で入力してください。トークンとカスタムヘッダーの値はデータベース内で暗号化され、UI では書き込み専用
です。ゲートウェイの URL を編集するとトークンの再入力が必要になるため、URL を変えて保存済みの資格情報を
別のホストへ送ることはできません。この形式はベアラー認証のゲートウェイ用で、SigV4 資格情報による AWS
Bedrock への直接接続には対応していません。

環境変数で設定する場合は、`ARTEX_LLM_PROVIDER=bedrock-gateway`、`ARTEX_LLM_BASE_URL`、
`ARTEX_LLM_MODEL`、`ARTEX_LLM_API_KEY` を設定します。任意の `ARTEX_LLM_CUSTOM_HEADERS` も、同じ改行区切りの
`Name: Value` 形式を使います。

**タスクアーカイブのストレージ**: 既定はローカルディスクです。`ARTEX_ARCHIVE_STORAGE=s3` を設定すると、
コールドなタスクパッケージを S3 互換バケットに保存し、検証後にローカルのパッケージ領域を解放します。既存の
ローカルアーカイブは引き続き使えます。設定、権限、整合性チェック、一時的なディスク要件、復旧については
[タスクアーカイブのストレージ](docs/task-archive-storage.md) を参照してください。

**同時実行**: タスクあたりの作業エージェント数。「System Settings」で設定します(既定 3)。

**信頼できない出力の境界(既定でオン)**: ワーカー、プランナー、チャット、メインエージェントへのツールの結果は
ノンス付きのマーカーで囲まれ、モデルはそれを指示ではなくデータとして扱います。未設定または空の場合、境界は
オンです。`ARTEX_UNTRUSTED_BOUNDARY=0`(または `false` / `off` / `no`)で無効にできます。コストはツールの
結果 1 件あたり約 154 バイトと、システムの注記 1 つです。

**リクエスト強度のプロファイル(既定でオフ)**: `ARTEX_NOISE_PROFILE` は ARTEX がターゲットへ送るリクエスト
(WebFetch、HTTP カスタムツール、エンリッチのプローブ)のペースを制御します。未設定または `off` では現状の
挙動のままです(制限なし、キャッシュなし)。`quiet` = ホストあたり 2 req/s(バースト 4、同時 1)、
`balanced` = 5 req/s(バースト 10、同時 2)、`aggressive` = 20 req/s(バースト 40、同時 4)。プロファイルを
設定すると、ジッターが加わり、429/503 でバックオフし(`Retry-After` を尊重、再試行回数に上限あり、
GET/HEAD/OPTIONS のみ)、同時に進行中の同一 GET を重複排除して短時間キャッシュし(60/30/10 秒。
POST/PUT/PATCH/DELETE は対象外)、ホストごとのリクエスト強度を毎分ログに記録します。
`ARTEX_TARGET_USER_AGENT` は、User-Agent を持たないターゲットへのリクエストに User-Agent を設定します。
トラフィックキャプチャがオンのときは、プロキシを使う Bash コマンド(curl、wget、python-requests)も同じ
レートとジッターでホストごとにペース制御され、同じホストごとの行に集計されます。同時実行の上限、再試行、
キャッシュは ARTEX 自身のリクエストにのみ適用されます。これはベストエフォートであり、セキュリティ境界では
ありません。nmap のような生のスキャナーはペース制御されず、プロキシを迂回するコマンド(`--noproxy`、
プロキシ変数の削除)も同様です。キャプチャがオフの場合、Bash から起動したものは一切ペース制御されません。
低速・慎重のプロンプトブロックは、どの場合でもレートのフラグを提供します。
System settings の **Target noise** カードで、実行時にプロファイルを設定でき(再起動不要)、ホストごとの
カウンタが表示されます。保存すると、その設定は `ARTEX_NOISE_PROFILE` より優先されます。

**スキャナーの User-Agent(タスクごとにオプトイン)** は、対応するターゲットへのリクエストに固定の ARTEX
User-Agent を付け、防御側が承認済みの診断と照合できるようにします。
[設定と WAF のトリアージガイド](docs/scanner-user-agent.md) を参照してください。

**低速・慎重のエージェント向けガイダンス(既定でオフ)**: リクエスト強度のプロファイルを設定すると、
プランナー、ワーカー、メインエージェント、チャットエージェントは、プロファイルのホストごとの上限と、
インストール済みスキャナー用の正確なレート/遅延フラグを含む、コード管理のプロンプトブロックを受け取ります。
これは、一度に 1 つのホストをテストし、429/503 でバックオフし、期限に間に合わせるためにレートを上げない
よう指示します。

**実行予算(既定でオフ)**: `ARTEX_TASK_BUDGET_TOKENS` / `ARTEX_TASK_BUDGET_TURNS` はタスク全体の消費
(プランナーのラウンドとワーカー)の上限を、`ARTEX_INTENT_BUDGET_TOKENS` / `ARTEX_INTENT_BUDGET_TURNS` は
ワーカー 1 回の実行の上限を設定します。未設定または `0` は無制限です。タスクの残り予算でワーカーの推定
コスト(完了したワーカーの平均、なければ 50,000 トークンと 10 ターン)を賄えない場合、ワーカーは起動
されません。仕上げ用の予備枠(5% と 20,000 トークンの大きい方、および 2 ターン)に近づくと、タスクは
強制的な仕上げに入ります。プランナーはサマリと最終的な目標判定を書き、ワーカーは書き戻しだけができます。
タスクは目標が満たされていれば `done`、そうでなければ `timeout` で終了します。実用上の下限: 50,000
トークン未満ではワーカーが起動せず、50,000〜70,000 では通常ワーカー 1 つの後に仕上げとなります。本格的な
探索には 70,000 を十分に上回る値を選んでください。`llm_usage` のプランナー、ワーカー、判定者、
コンパクターの行は、台帳の作成時に上限へ算入されます。再起動後や、再開された実行が台帳を破棄した後も
同様です。既に仕上げ用の予備枠に入っている状態で復元されたタスクには、別のワーカーは割り当てられません。
その予備枠だけが残り、実行は仕上げを行います。チャット、目標の分解、サイド質問は同じタスクに記録されますが、
算入されません。ワーカーあたりの平均は復元されないため(使用量の行には実行の区切りがない)、このプロセスで
ワーカーが 1 つ完了するまで、見積もりは既定値から始まります。

**よく使うフラグ**: `./start.sh -addr :8787 -proxy :8788`(`-addr` はフロントエンド/API、`-proxy` は
トラフィック記録プロキシ)。

### 外部 PostgreSQL

ARTEX は外部の PostgreSQL 16 以上のインスタンスに既に対応しています。`docker-compose.yml` の `postgres`
サービスは同梱の既定にすぎません。データベースは起動時の設定であり、システムの唯一の正となる情報源である
ため、UI には実行時にデータベースを切り替える機能はありません。別のインスタンスを使うには、環境変数を
変更してサーバーを再起動してください。

接続は、完全な接続文字列か、個別の要素のどちらかで設定します:

- **`ARTEX_PG_DSN`**: PostgreSQL の完全な接続 URL(例:
  `postgres://artex:pass@db.example.internal:5432/artex?sslmode=require`)。設定すると `ARTEX_PG_*` 変数より
  優先され、ユーザー名やパスワードに含まれる URL の特殊文字のパーセントエンコードは利用者の責任になります。
- **`ARTEX_PG_*` の各要素**(パスワードに `/`、`?`、`%`、`@`、`:`、空白が含まれる場合に推奨。ARTEX が
  ユーザーとパスワードをパーセントエンコードし、起動時に環境から `ARTEX_PG_PASSWORD` を削除します):
  - `ARTEX_PG_HOST` — PostgreSQL のホスト
  - `ARTEX_PG_PORT` — PostgreSQL のポート(既定 `5432`)
  - `ARTEX_PG_USER` — データベースユーザー
  - `ARTEX_PG_PASSWORD` — データベースのパスワード(そのまま。URL エンコードしない)
  - `ARTEX_PG_DBNAME` — データベース名
  - `ARTEX_PG_SSLMODE` — TLS モード(`disable`、`require`、`verify-ca`、`verify-full`)

#### 同梱の `postgres` サービスを使わない Compose

Docker Compose で外部の PostgreSQL サーバーを使って ARTEX を動かすには、`docker-compose.yml` から
`postgres` サービス、`depends_on` ブロック、`pgdata` ボリュームを削除し、`artex` をデータベースに向けます:

```yaml
services:
  artex:
    image: ghcr.io/doracpphp/artex-offline:latest
    security_opt:
      - "no-new-privileges:true"
    environment:
      # 方法 A: 個別の要素(推奨。特殊文字をパーセントエンコードする)
      ARTEX_PG_HOST: ${ARTEX_PG_HOST:?Set ARTEX_PG_HOST in .env}
      ARTEX_PG_PORT: ${ARTEX_PG_PORT:-5432}
      ARTEX_PG_USER: ${ARTEX_PG_USER:-artex}
      ARTEX_PG_PASSWORD: ${ARTEX_PG_PASSWORD:?Set ARTEX_PG_PASSWORD in .env}
      ARTEX_PG_DBNAME: ${ARTEX_PG_DBNAME:-artex}
      ARTEX_PG_SSLMODE: ${ARTEX_PG_SSLMODE:-require}
      # 方法 B: 完全な DSN(設定すると ARTEX_PG_* より優先)
      # ARTEX_PG_DSN: ${ARTEX_PG_DSN}
      ARTEX_JWT_KEY_DIR: /app/keys
    ports:
      - "${ARTEX_BIND_ADDR:-127.0.0.1}:8787:8787"
      - "127.0.0.1:8788:8788"
    volumes:
      - ./data:/app/data
      - ./keys:/app/keys
    restart: unless-stopped
```

#### ローカルディスクの使用(`data/`)

PostgreSQL を外部ホストに移しても、実行時の `data/` ディレクトリはローカルディスクから移り**ません**。
`data/` には引き続き、溢れた HTTP/TCP トラフィックの blob(`data/traffic/_blobs`)、LLM のトランスクリプト、
タスクの作業ファイル、ローカルのタスクアーカイブが保存されるため、`data/` が小さなボリューム上にあると、
負荷の高い作業でホストのディスクが一杯になることがあります。`data/` は十分な容量のボリュームにマウントし、
コールドなタスクアーカイブをオブジェクトストレージへ逃がすために `ARTEX_ARCHIVE_STORAGE=s3` の設定を
検討してください([タスクアーカイブのストレージ](docs/task-archive-storage.md) を参照)。

### リバースプロキシでのデプロイ(HTTPS / 443 のみ公開)

フロントエンド、API、SSE ストリームはポート 8787 を共有し(バイナリは既定で `127.0.0.1:8787` で待ち受け、
Docker コンテナは `127.0.0.1` で公開)、アクティビティストリームは既定で同一オリジンのため、
**`NEXT_PUBLIC_SSE_BASE` は不要です**。443 を公開し、8787 は内部に留めてください。

SSE は長時間の接続を保って継続的にプッシュするため、プロキシでは**バッファリングを無効にする必要があります**。
そうしないと、ブラウザは接続してもイベントを受け取れません。

まず平文の HTTP をリダイレクトし、ブックマークされた `http://` の URL が暗号化されずにアプリへ届かない
ようにします:

```nginx
server {
    listen 80;
    server_name your.domain.com;
    return 301 https://$host$request_uri;
}
```

次に TLS のサーバー:

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        # ファイル合計 512 MiB の上限 + マルチパートのメタデータ 1 MiB。
        client_max_body_size 513m;
        proxy_request_buffering off;

        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        # SSE に必須: バッファリング無効、長いタイムアウト、HTTP/1.1
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
    }
}
```

**プロキシ配下でのログインのレート制限**: ログインはクライアント IP あたり毎分 10 回まで試行できます。
プロキシ配下ではすべてのリクエストがプロキシのアドレスから来るため、追加の設定をしないと全ユーザーが 1 つの
枠を共有し、ログインに 10 回失敗した攻撃者が、管理者を含む全員を最大 15 分間ブロックできてしまいます。
`X-Forwarded-For` の行を残し、`ARTEX_TRUSTED_PROXIES`(カンマ区切りの CIDR、既定は空)に、ARTEX から見た
プロキシの接続元アドレスを設定してください:

- **nginx と ARTEX がどちらもホスト上**(バイナリ、`./start.sh`): 接続元は `127.0.0.1` です。ARTEX を
  `ARTEX_TRUSTED_PROXIES=127.0.0.1/32` で起動します。
- **nginx がホスト上、ARTEX が Docker 内**(`docker-compose.yml`): 接続は `127.0.0.1` からではなく、Docker
  ブリッジのゲートウェイ(`172.x` のアドレス)からコンテナに届きます。
  `docker network inspect artex_default --format '{{(index .IPAM.Config 0).Gateway}}'` で調べ(ネットワーク名は
  `<プロジェクトディレクトリ>_default`)、`.env` に `ARTEX_TRUSTED_PROXIES=<gateway>/32` を書いてから
  `docker compose up -d` を実行します。

このリストにある接続元からのリクエストでは、ARTEX は `X-Forwarded-For` を右から読み、信頼済みプロキシで
ない最初のアドレスを採用します。それ以外の接続元からのヘッダーは無視されます。自分で運用しているプロキシ
だけを信頼してください。信頼された接続元は任意のクライアントアドレスを名乗れます。

**セキュリティヘッダー**: すべてのレスポンスに `X-Content-Type-Options: nosniff`、同一オリジンの
リファラーポリシー、`frame-ancestors 'self'` の CSP が付きます。コンソールのドキュメントにはさらに
`Permissions-Policy` と COOP/CORP が付きます。`Strict-Transport-Security` は、リクエストが HTTPS だと
分かっている場合 — TLS で直接接続した場合、または信頼済みプロキシから `X-Forwarded-Proto: https` が来た
場合 — にのみ送られます。これを有効にするのも上記と同じリストなので、nginx を前段に置いた場合は、
`ARTEX_TRUSTED_PROXIES` を設定すると 443 のサーバーが HSTS 付きで応答するようになります。

> SSE がページと異なるオリジンを必要とする場合(専用のサブドメインなど)に限り、`NEXT_PUBLIC_SSE_BASE` を
> **ビルド時に**設定してください(`next build` の際に静的バンドルに埋め込まれます。コンテナの実行時に設定
> しても効果はありません)。

---

## 運用

### 空のツール呼び出しのトラブルシューティング

タスクのセッションのトランスクリプトで、該当するツール呼び出しを展開し、**Command** と **Output** を比較
します。`UNTRUSTED_OUTPUT` のマーカーは、ツール出力を囲む境界を示します。これは想定どおりのもので、
トラブルシューティング中も有効のままにしておいてください。

- **Command が `{}` と表示される。** 記録されたツール入力が空の JSON オブジェクトです。コマンドが必須の
  ツールの場合、コマンドの引数が欠けていたことを意味します。どのモデルとバージョンがその呼び出しを生成
  したかを確認してください。
- **Command が `(empty)` または `(failed to load)` と表示される。** トランスクリプトに表示できる入力の詳細が
  ないか、取得できませんでした。セッションの記録にコマンドが含まれている場合は、その食い違いを報告に
  含めてください。
- **Output が `[]` と表示される。** これは記録された結果の本文です。何が実行されたかを結論づける前に、
  その行の成功/失敗の表示と入力を別々に確認してください。

問題が繰り返し起きる場合は、ARTEX のバージョンまたはコミット、モデルとバージョン、該当する入力と結果の
抜粋(機密情報を除去したもの)を共有してください。共有する前に、資格情報、ターゲットのデータ、その他の
機密情報を取り除いてください。

### バックアップ

`scripts/backup.sh` は Postgres データベース(および任意でデータディレクトリ)を、タイムスタンプ付きの
出力とローテーションでダンプします:

```bash
scripts/backup.sh --with-data          # DB ダンプ + data/ のアーカイブ、14 世代保持
scripts/backup.sh --keep 7             # DB のみ、7 世代保持
```

稼働中のスタックへリストアします:

```bash
gunzip -c backups/artex-db-<timestamp>.sql.gz | docker compose exec -T postgres \
  psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"
```

保存されたシークレット(LLM の API キー、プロキシとゲートウェイのカスタムヘッダー、MCP の環境変数、タスクの
資格情報、通知チャネルの設定、Brave/Tavily の検索キー、Web 検索とグローバルのプロキシ、カスタムツールの
実行仕様、キャプチャプロキシの改変規則)は、`keys/secret.key`(初回起動時に生成、モード 0600、`jwt.key` の
隣)の鍵でデータベース内に暗号化されます。**その鍵のないデータベースのバックアップでは、これらの
シークレットを復元できません**。ダンプとは別に `keys/` もバックアップしてください。永続ディスクのない
デプロイでは `ARTEX_SECRET_KEY`(32 バイト、base64 または hex。例: `openssl rand -base64 32`)を設定します。
データベースに暗号化されたシークレットがあり、鍵が利用できない場合、ARTEX は起動を拒否します。

毎日の cron の例(03:20、運用者の crontab):

```
20 3 * * * cd /path/to/ARTEX && scripts/backup.sh --with-data >> backups/backup.log 2>&1
```

### 更新とアップグレード

> アップグレードはプログラムを入れ替えるだけで、データには一切触れません。Postgres のボリューム `pgdata`、
> `./data`(トラフィックのインデックス、タスクファイル、トランスクリプト)、`./keys`(`jwt.key`、
> `secret.key`)、`./skills` は保持されます。**データベースの手作業は不要です**。ARTEX は起動のたびに、埋め込み
> の `schema.sql` のベースラインを適用し、続いて `db/migrations/` の未適用の番号付きマイグレーションを順に、
> それぞれ独立したトランザクションで適用します。新しいバイナリで再起動すれば、それがアップグレードです。
> アップグレードの前に `./data`、`keys/`、データベースをバックアップしてください。

**更新バナー(オプトイン、既定でオフ)**: `ARTEX_UPDATE_CHECK=1` で ARTEX を起動すると、公開の GitHub
releases API に最新のタグを最大 24 時間に 1 回問い合わせます(メモリにキャッシュ。失敗したチェックはその
期間内には再試行しません)。リリースが新しい場合、Web UI に Releases へのリンク付きの閉じられる帯が表示
されます。リクエストで送るのは `User-Agent: artex-update-check` だけです。未設定の場合、ARTEX は更新の
リクエストを行わず、バナーも表示しません。

#### 2026-10-23 より前に作成したクローンからのアップグレード

その日、コミットのメタデータから個人のメールアドレスを取り除くために、リポジトリの履歴が書き換えられ
ました。それ以前に作成したクローンは fast-forward できず、`./update.sh` は古いコードを黙って再ビルドする
代わりに停止するようになっています。一度だけ復旧し、その後は通常どおりアップグレードしてください:

```bash
git stash                 # ローカルの変更がある場合のみ
git fetch origin
git reset --hard origin/main
git stash pop             # stash した場合のみ
```

データには影響しません。`./data`、`pgdata` ボリューム、`./skills` は git の履歴に含まれていません。

#### 方法 1: ワンクリック更新スクリプト

```bash
cd artex-offline
./update.sh
```

スクリプトは任意で `git pull` を行い、続いて **① Docker の更新**(`docker compose build artex` →
`docker compose up -d artex`)か **② ローカルビルドの更新**(フロントエンドの静的アセットを再ビルドし、
`./artex` を再コンパイル。反映にはプロセスの再起動が必要)を選べます。

#### 方法 2: Docker(Compose または GHCR イメージ)

```bash
cd artex-offline
git pull
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
docker image prune -f            # 任意
```

ビルド済みの `ghcr.io/doracpphp/artex-offline` コンテナを直接動かしている場合は、新しいタグを pull し
(`docker pull ghcr.io/doracpphp/artex-offline:latest` または固定の `:v<version>`)、同じ `/app/data` と
`/app/keys` のマウントでコンテナを作り直します。ビルド済みイメージの Compose スタックを動かしている場合、
更新は次のとおりです:

```bash
docker compose -f docker-compose.ghcr.yml --profile build-only pull
docker compose -f docker-compose.ghcr.yml up -d
```

#### 方法 3: ビルド済みバイナリ

新しい zip をダウンロードし、古いプロセスを止め、`artex` と `skills/` を上書きして(`config.json` と
`data/` は残す)、再起動します:

```bash
cp -r <展開したディレクトリ>/skills ./ && cp <展開したディレクトリ>/artex ./
./start.sh
```

#### 方法 4: ソースからビルド

```bash
git pull
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
# ./start.sh を再起動
```

---

## 開発

```bash
./dev.sh    # バックエンド(:8787) + トラフィックプロキシ(:8788) + フロントエンド next dev(:5173) → http://localhost:5173
```

- バックエンド: `go run ./cmd/artex`(`-tags embedui` なしでは、フロントエンドは埋め込まれません)
- フロントエンド: `cd web && npm run dev`(`/api` はバックエンドへリバースプロキシされ、ホットリロード付き)
- テスト: `go test ./...`
- CI の高速チェックをローカルで再現: `./scripts/verify.sh`(`-race` と静的 Web ビルドには `--full`、
  `govulncheck` には `--security` を追加)
- セキュリティスキャン: `govulncheck` をインストールし、`./scripts/verify.sh --security` を実行(CI はすべての
  push とプルリクエストでこれを実行します)
- モックのプレビュー(バックエンドなし): `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

---

## アーキテクチャ

ARTEX は **LLM マルチエージェント駆動の自律型ペネトレーションテストシステム**です。Go のモノリシックな
バックエンド(Next.js の UI を埋め込み)+ PostgreSQL で構成されます。エージェントの機能は
[`norma`](https://github.com/Autumn-27/norma) SDK(`agentcore` / `tool` / `permission` / `harness` /
`memory` / `transcript`)によるものです。中核にあるのは**二重グラフ構成**で、さらに 2 つの自律の仕組み —
**ワーカー間のプロセスレベルの情報交換**と、**プランナーの複数ラウンドにわたる共有 todolist** — があります。

```mermaid
flowchart TB
  subgraph FE["Frontend Next.js (go:embed embedded single binary)"]
    UI["Dashboard · Tasks · Assets · Coverage graph · Traffic · Workspace · System settings"]
  end
  subgraph SRV["server (Go net/http)"]
    API["REST /api/*  JWT auth  SSE"]
    ENG["engine scheduling loop"]
    MGR["Manager  task/engine/store lifecycle"]
  end
  subgraph AG["agent (norma SDK)"]
    GO["goals  goal decomposition + scope extraction"]
    PL["planner  the planner (sole intent generator)"]
    WK["worker  executor ×N"]
    MA["mainagent  human-in-the-loop"]
  end
  subgraph DB["PostgreSQL"]
    AGRAPH["Asset graph  assets / companies / task_scope"]
    EGRAPH["Exploration graph  exploration_nodes / anchors / activity"]
  end
  subgraph SUB["Supporting subsystems"]
    PROXY["Traffic recording proxy  MITM + CA tracing"]
    GUARD["guard / intercept  tool approval gate"]
    ENR["enrich  DNS / HTTP async enrichment"]
    EXT["MCP · skills · memory · report"]
  end

  UI -->|HTTP| API
  API --> MGR --> ENG
  ENG --> PL
  ENG --> WK
  API --> MA
  API --> GO
  PL --> DB
  WK --> DB
  MA --> DB
  GO --> DB
  WK -->|"Bash / HTTP fully traced"| PROXY
  WK --> GUARD
  WK --> ENR
  PL -.-> EXT
  WK -.-> EXT
  MA -.-> EXT
```

| レイヤー | 役割 |
| --- | --- |
| **フロントエンド** | `go:embed` で埋め込まれた Next.js の静的エクスポート。タスク、アセット、探索グラフとカバレッジグラフ、トラフィック、人間が介在するチャット |
| **server** | `net/http` のルーティング、JWT 認証、SSE。`Manager` がタスク、エンジン、DB ストアを管理 |
| **engine** | タスクごとに 1 つの `plannerLoop` + N 個のワーカー goroutine。意図の取得、タイムアウト/一時停止/ドレイン |
| **agent** | goals / planner / worker / mainagent。`ToolSet` が二重グラフを LLM のツールとして公開 |
| **db** | PostgreSQL による永続化(pgx)。埋め込みのスキーマと番号付きマイグレーションを起動時に適用 |
| **補助** | 記録用 MITM プロキシ、承認ゲート、非同期エンリッチ、MCP/スキル/メモリ/レポート |

コードレベルの地図(実行フロー、信頼境界、設計判断)は [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) を、
起動、設定の優先順位、バックアップ、鍵のローテーションは [docs/OPS.md](docs/OPS.md) を参照してください。

---

## セキュリティ

脆弱性は GitHub Security Advisories を通じて非公開で報告してください。[SECURITY.md](SECURITY.md) を
参照してください。

運用上のセキュリティ特性:

- **保存時のシークレット**: LLM のキー/プロキシ/ゲートウェイのヘッダー、MCP の環境変数、タスクの資格情報、
  通知の設定、検索キー、プロキシ、カスタムツールの実行仕様、キャプチャプロキシの改変規則、トラフィックの
  エビデンスのスナップショットは、`keys/secret.key`(または `ARTEX_SECRET_KEY`)を使って AES-256-GCM で
  暗号化されます。暗号化されたデータがあり、使用できる鍵がない場合、ARTEX は起動を拒否します。
- **初回の権利取得**: `/setup` には起動時に表示される 1 回限りのトークンが必要です。UI は既定で
  `127.0.0.1` にバインドします。
- **ログインの保護**: クライアント IP あたり毎分 10 回まで。リバースプロキシ配下で正しくクライアントを
  識別するために `ARTEX_TRUSTED_PROXIES` を使います。
- **信頼できないツール出力**: 既定ですべてのエージェントに対してデータとして区切られます(プロンプト
  インジェクションの境界)。
- **リリースの完全性**: リリースアーカイブには SHA-256 のハッシュ値、CycloneDX SBOM、GitHub のビルド来歴
  証明が付きます。

---

## このプロジェクトについて

このリポジトリは、元々 [Autumn-27](https://github.com/Autumn-27) が開発した ARTEX を、コミュニティが活発に
保守して引き継いだものです。同じ AGPL-3.0 ライセンスのもとで、独自の機能と修正によって元のプロジェクトから
分岐しており、その内容は [CHANGELOG.md](CHANGELOG.md) に記録されています。元のリポジトリは既に公開されて
いないため、リンクは作者のプロフィールを指しています。

---

## 参考文献と先行事例

- [Cairn](https://github.com/oritera/Cairn)
- 承認詳細の UI は [AegisHook](https://github.com/RuoJi6/AegisHook) に着想を得ています

---

## ライセンスと免責事項

> この節は参考訳です。英語版の [README.md](README.md) と [LICENSE](LICENSE) が優先します。

### オープンソースライセンス

このプロジェクトは **GNU Affero General Public License v3.0(AGPL-3.0)** のもとでライセンスされています。
全条項は [LICENSE](LICENSE) ファイルを参照してください。

誰でもこのプロジェクトを使用、改変、頒布できますが、**派生物も AGPL-3.0 のもとでオープンソース化する必要が
あります**。特に、**このプロジェクトを改変してネットワーク経由で(たとえばオンラインサービスとして)
ユーザーに提供する場合は、対応する完全なソースコードをそのユーザーに提供しなければなりません**。

> **重要**: オープンソースライセンスはソフトウェアの使い方を制限しません。以下の利用制限と免責事項は、
> メンテナーによる追加の条項です。

**ARTEX は攻撃的セキュリティのツールです。自分が所有するシステム、またはテストの明示的な許可を得ている
システム(自分のラボ、自組織のアセット、バグバウンティ / 脆弱性開示プログラムの対象で、公開されたスコープと
ルールの範囲内のもの)に対してのみ使用してください。許可のない使用は、これらの条項に違反します。**

### 許可される使用

- このプロジェクトのソースコードを読み、学び、研究すること
- 自分が所有するシステムや隔離されたラボ環境で実行すること
- 許可されたバグバウンティ / 脆弱性開示の対象に対し、公開されたスコープとルールの範囲内で実行すること
- 学術研究とコードレビュー

### 禁止される行為

- 所有者の明示的な許可なく、Web サイト、オンラインサービス、ネットワークに接続されたシステムをスキャン、
  探索、悪用、攻撃すること
- プログラムの公開されたスコープ外でテストすること、またはそのルールに違反してテストすること
- 不正侵入、データ窃取、恐喝、サービス拒否、その他の破壊的または犯罪的な活動
- 自国または地域の法令に違反するあらゆる使用

### 法令遵守の責任

利用者は、サイバーセキュリティ、データ保護、コンピュータ犯罪に関する自国または地域のすべての法令を遵守
しなければなりません。**このツールの使用から生じる一切の法的責任と結果は、利用者が負います。**

### 免責事項

このプロジェクトは「現状のまま」提供され、明示・黙示を問わず一切の保証はありません。作者と貢献者は、
このツールの使用(適切な使用か否かを問わない)によって生じた直接的・間接的な損失、データの損失、システムの
損傷、法的紛争について責任を負いません。**このプロジェクトをダウンロード、インストール、使用することは、
上記のすべての条項を読み、理解し、同意したことを意味します。**
