# GitHub SBOM Analyzer

GitHubリポジトリのSBOM（Software Bill of Materials）を再帰的に分析し、完全な依存関係マップを生成するPythonツールです。

## ✨ 特徴

- 🌊 **完全探索モード**: 新しい依存関係が見つからなくなるまで無制限に探索
- 📊 **深度制限モード**: 指定した深度まで効率的に分析
- 🔄 **SBOM API活用**: GitHub公式のSBOM APIを使用した高精度分析
- 📈 **統計・可視化**: 深度別・エコシステム別の詳細な分析結果
- 💾 **多形式出力**: JSON、CSV、Markdownレポートの自動生成
- �️ **SBOMアーカイブ**: 調査に使用したすべてのSBOMファイルを自動保存
- 🚀 **高性能**: 並列処理、メモリ最適化、レート制限対応
- ⚡ **最適化版**: 非同期処理による大幅な高速化とメモリ効率化

## 🔧 利用可能なツール

### `analyze_sbom_optimized.py` - 高性能SBOM分析ツール
- **並列処理**: 最大同時接続数を指定可能（デフォルト10、推奨15）
- **メモリ効率**: 重複除去による大幅なメモリ削減
- **高速処理**: 非同期I/Oによる高スループット
- **SBOM保存**: 取得したSBOMファイルを自動アーカイブ
- **完全探索**: 新しい依存関係が見つからなくなるまで探索
- **深度制限**: 指定した深度まで効率的に分析

## 🚀 クイックスタート

### 1. セットアップ

```bash
# リポジトリをクローン
git clone <このリポジトリ>
cd github2sbom

# 仮想環境の作成・有効化
python3 -m venv venv
source venv/bin/activate  # Linux/Mac
# または venv\Scripts\activate  # Windows

# 依存関係のインストール
pip install -r requirements.txt
```

**重要**: このツールは仮想環境（venv）の使用を強く推奨します。システム全体のPythonライブラリとの競合を避けるため、必ず仮想環境を有効化してから実行してください。

### 2. GitHub Token設定（推奨）

```bash
# .envファイルをコピー（まだ存在しない場合）
echo "GITHUB_TOKEN=your_token_here" > .env

# .envファイルを編集してGITHUB_TOKENを設定
# GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
```

**GitHub Token作成方法:**
1. [GitHub Settings > Developer settings > Personal access tokens](https://github.com/settings/tokens)
2. "Generate new token (classic)" をクリック
3. 権限: `public_repo` にチェック
4. 生成されたトークンを `.env` ファイルに設定

### 3. 基本的な使用方法

**重要**: コマンドを実行する前に、必ず仮想環境を有効化してください：

```bash
# 仮想環境を有効化（毎回実行前に必要）
source venv/bin/activate  # Linux/Mac
# または venv\Scripts\activate  # Windows
```

#### 基本的な使用方法

```bash
# 完全探索モード（推奨）- 新しい依存関係が見つからなくなるまで探索
python analyze_sbom_optimized.py golang/go --complete

# 並列処理数を指定して高速化
python analyze_sbom_optimized.py ethereum/go-ethereum --complete --concurrent 15

# 深度制限モード
python analyze_sbom_optimized.py kubernetes/kubernetes --max-depth 3 --concurrent 10

# 小規模プロジェクトの基本分析
python analyze_sbom_optimized.py google/mozc --complete
```

# 小さなリポジトリでテスト
python analyze_sbom_fast.py golang/sync --complete
```

## 📊 使用例と結果

### 最適化版による完全探索の例

```bash
# Ethereumの完全分析（並列処理）
python analyze_sbom_optimized.py ethereum/go-ethereum --complete --concurrent 15
```

**結果例:**
```
🎯 最適化分析結果サマリー:
📊 総依存関係数: 36,407
� 処理したリポジトリ数: 3,081
🔍 最大到達深度: 13
⏱️  実行時間: 18.1分
� API呼び出し数: 3,744
💾 メモリ効率: 36,407 個の重複除去済み依存関係

� SBOM: 3,081個のファイルをoutput/ethereum:go-ethereum/SBOMディレクトリに保存
```

### 効率的な深度制限分析

```bash
# Kubernetesを深度3まで分析（最適化版）
python analyze_sbom_optimized.py kubernetes/kubernetes --max-depth 3 --concurrent 10
```

## 📋 コマンドオプション

| オプション | 説明 | 例 |
|------------|------|-----|
| `--complete` | 完全探索モード（深度制限なし） | `--complete` |
| `--max-depth N` | 最大分析深度を指定 | `--max-depth 5` |

## 📁 出力ファイル

分析結果は `output/owner:repo/` ディレクトリに自動保存されます：

## 📁 出力ファイル構造

分析結果は `output/` ディレクトリ下に保存されます：

```
output/ethereum:go-ethereum/
├── sbom_analysis_optimized_20250903_051343.json  # 最適化版分析結果
├── sbom_dependencies_20250902_140000.csv         # 依存関係一覧（CSV形式）
├── sbom_report_20250902_140000.md                # 分析レポート（Markdown形式）
└── SBOM/                                          # 🆕 取得したSBOMファイル
    ├── sbom_ethereum_go-ethereum.json            # メインリポジトリのSBOM
    ├── sbom_golang_crypto.json                   # 依存関係のSBOM
    ├── sbom_golang_net.json                      # 依存関係のSBOM
    └── ... (3,081個のSBOMファイル)
```

### ファイル形式

#### 分析結果（JSON形式）
```json
{
  "metadata": {
    "analysis_time": "2025-09-03T05:13:43",
    "repository": "ethereum/go-ethereum",
    "optimization_version": "1.0",
    "total_dependencies": 36407,
    "unique_repos_processed": 3081
  },
  "dependencies": [
    {
      "name": "github.com/golang/crypto",
      "version": "v0.1.0",
      "ecosystem": "go",
      "source_repo": "ethereum/go-ethereum"
    }
  ]
}
```

#### SBOMファイル（生データ）
```json
{
  "sbom": {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "packages": [
      {
        "name": "github.com/golang/crypto",
        "versionInfo": "v0.1.0",
        "downloadLocation": "NOASSERTION"
      }
    ]
  }
}
```

## 🔧 高度な使用方法

### 大規模プロジェクトの分析

```bash
# Kubernetesの完全分析（時間がかかります）
python analyze_sbom.py kubernetes/kubernetes --complete

# Docker/Mobyの分析
python analyze_sbom.py moby/moby --max-depth 4

# Reactの分析
## 📋 コマンドオプション

| オプション | 説明 | 例 |
|------------|------|-----|
| `repository` | 分析対象リポジトリ（owner/repo形式） | `ethereum/go-ethereum` |
| `--complete` | 完全探索モード（推奨） | `--complete` |
| `--max-depth N` | 最大探索深度を指定 | `--max-depth 5` |
| `--concurrent N` | 最大同時接続数（デフォルト10） | `--concurrent 15` |

### 使用例

```bash
# 基本的な完全探索
python analyze_sbom_optimized.py golang/go --complete

# 高速並列処理
python analyze_sbom_optimized.py kubernetes/kubernetes --complete --concurrent 20

# 深度制限付き分析
python analyze_sbom_optimized.py large-project --max-depth 3 --concurrent 10
```

### パフォーマンス最適化

- **並列処理**: `--concurrent`オプションで同時接続数を調整
- **API制限**: 自動的にレート制限を検出し、適切に待機
- **メモリ効率**: 重複排除により大規模分析でもメモリ使用量を最適化
- **プログレス表示**: リアルタイムで進行状況を表示

## ⚠️ 注意事項

### API制限
- **認証あり**: 5,000 requests/hour
- **認証なし**: 60 requests/hour
- **推奨**: 大規模分析にはGitHub Tokenが必須

### SBOM対応
- SBOMが有効でないリポジトリは分析できません
- プライベートリポジトリは適切なアクセス権限が必要

### 実行時間
- **小規模** (golang/sync): ~1秒
- **中規模** (golang/tools): ~35分
- **大規模** (kubernetes/kubernetes): 数時間

## 🛠️ トラブルシューティング

### 一般的な問題

**API制限エラー**
```bash
# トークンが正しく設定されているか確認
cat .env | grep GITHUB_TOKEN

# 制限に達した場合は時間をおいて再実行
```

**SBOMが見つからない**
```bash
# 対象リポジトリでDependency graphが有効か確認
# GitHub > Settings > Security & analysis > Dependency graph
```

**メモリ不足**
```bash
# 深度を制限して分析
python analyze_sbom_optimized.py large-repo --max-depth 3

# 同時接続数を減らす
python analyze_sbom_optimized.py large-repo --complete --concurrent 5
```

**パフォーマンスが遅い**
```bash
# 同時接続数を増やす（推奨: 10-20）
python analyze_sbom_optimized.py repo --complete --concurrent 15

# 深度制限で範囲を絞る
python analyze_sbom_optimized.py repo --max-depth 5 --concurrent 15
```

## 📚 技術詳細

### SBOM API
- **エンドポイント**: `https://api.github.com/repos/{owner}/{repo}/dependency-graph/sbom`
- **形式**: SPDX JSON
- **内容**: 直接依存関係とそのメタデータ

### 分析アルゴリズム
1. **幅優先探索**: 各深度レベルごとに並列処理
2. **重複排除**: 同一リポジトリの重複分析を防止
3. **エラーハンドリング**: 失敗したリポジトリをスキップして継続

## 📄 ライセンス

MIT License

## 🤝 貢献

Issue、Pull Requestをお待ちしています！

## 🔗 関連リンク

- [GitHub SBOM API Documentation](https://docs.github.com/en/rest/dependency-graph/sboms)
- [SPDX Specification](https://spdx.github.io/spdx-spec/)
- [Software Bill of Materials (SBOM)](https://www.ntia.gov/SBOM)
