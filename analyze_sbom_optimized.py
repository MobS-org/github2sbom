#!/usr/bin/env python3
"""
GitHub SBOM API 依存関係分析ツール（最適化版）
SBOM (Software Bill of Materials) を取得して依存関係数をカウント
最適化ポイント：メモリ効率、並列処理、重複除去、データ構造改善
"""

import asyncio
import aiohttp
import json
import sys
import argparse
from collections import defaultdict, Counter
from dataclasses import dataclass
from typing import Set, Dict, List, Optional, Tuple
from dotenv import load_dotenv
import os
from datetime import datetime
import time
import weakref

@dataclass
class SBOMDependency:
    name: str
    version: str
    ecosystem: str
    source_repo: str = ""
    
    def __hash__(self):
        return hash((self.name, self.version, self.ecosystem))

class OptimizedGitHubSBOMAnalyzer:
    def __init__(self, max_depth: int = None, complete_exploration: bool = False, max_concurrent: int = 10):
        """
        最適化されたGitHubSBOM分析クラス
        
        Args:
            max_depth: 最大分析深度
            complete_exploration: 完全探索モード
            max_concurrent: 最大同時API呼び出し数
        """
        load_dotenv()
        self.token = os.getenv('GITHUB_TOKEN')
        
        self.max_depth = max_depth
        self.complete_exploration = complete_exploration
        self.max_concurrent = max_concurrent
        
        # 効率的なデータ構造
        self.processed_repos: Set[str] = set()
        self.dependency_cache: Dict[str, SBOMDependency] = {}  # 重複除去用
        self.repo_dependency_count: Counter = Counter()  # リポジトリ別依存関係数
        
        # SBOM保存用
        self.sbom_cache: Dict[str, Dict] = {}  # 取得したSBOMデータを保存
        
        # 統計情報
        self.api_calls = 0
        self.cache_hits = 0
        self.current_status = ""
        
        # セマフォで同時接続数を制限
        self.semaphore = asyncio.Semaphore(max_concurrent)
        
    def create_output_directory(self, owner: str, repo: str) -> str:
        """出力ディレクトリを作成"""
        output_path = f"output/{owner}:{repo}"
        os.makedirs(output_path, exist_ok=True)
        
        # SBOMディレクトリも作成
        sbom_path = f"{output_path}/SBOM"
        os.makedirs(sbom_path, exist_ok=True)
        
        return output_path
    
    def save_sbom_files(self, output_path: str) -> int:
        """取得したSBOMファイルを保存"""
        sbom_dir = f"{output_path}/SBOM"
        saved_count = 0
        
        for repo_key, sbom_data in self.sbom_cache.items():
            # ファイル名として使える形式に変換
            safe_filename = repo_key.replace("/", "_").replace(":", "_")
            sbom_file = f"{sbom_dir}/sbom_{safe_filename}.json"
            
            try:
                with open(sbom_file, 'w', encoding='utf-8') as f:
                    json.dump(sbom_data, f, indent=2, ensure_ascii=False)
                saved_count += 1
            except Exception as e:
                self.log_static(f"⚠️ SBOM保存エラー ({repo_key}): {e}")
        
        return saved_count
        
    def update_status(self, message: str):
        """効率的なステータス更新"""
        try:
            import shutil
            terminal_width = shutil.get_terminal_size().columns
        except:
            terminal_width = 80
        
        if len(message) > terminal_width - 5:
            message = message[:terminal_width - 8] + "..."
        
        if self.current_status:
            print(f"\r{' ' * terminal_width}\r", end="", flush=True)
        
        print(f"\r{message}", end="", flush=True)
        self.current_status = message

    def log_static(self, message: str, level: str = "INFO"):
        """静的ログ出力"""
        try:
            import shutil
            terminal_width = shutil.get_terminal_size().columns
        except:
            terminal_width = 80
        
        if self.current_status:
            print(f"\r{' ' * terminal_width}\r", end="", flush=True)
            self.current_status = ""
        
        timestamp = datetime.now().strftime("%H:%M:%S")
        print(f"[{timestamp}] {level}: {message}")
        sys.stdout.flush()

    async def get_sbom_async(self, session: aiohttp.ClientSession, owner: str, repo: str) -> Optional[Dict]:
        """非同期SBOM取得（レート制限対応）"""
        async with self.semaphore:  # 同時接続数制限
            max_retries = 3
            retry_count = 0
            
            while retry_count <= max_retries:
                try:
                    url = f"https://api.github.com/repos/{owner}/{repo}/dependency-graph/sbom"
                    headers = {
                        'Authorization': f'token {self.token}',
                        'Accept': 'application/vnd.github+json',
                        'X-GitHub-Api-Version': '2022-11-28',
                        'User-Agent': 'SBOM-Analyzer-Optimized/1.0'
                    }
                    
                    async with session.get(url, headers=headers) as response:
                        self.api_calls += 1
                        
                        if response.status == 200:
                            sbom_data = await response.json()
                            # SBOMデータをキャッシュ
                            self.sbom_cache[f"{owner}/{repo}"] = sbom_data
                            return sbom_data
                        elif response.status == 404:
                            return None
                        elif response.status == 429:
                            retry_count += 1
                            if retry_count <= max_retries:
                                wait_time = min(2 ** retry_count, 10)
                                await asyncio.sleep(wait_time)
                                continue
                            else:
                                return None
                        else:
                            return None
                            
                except Exception as e:
                    retry_count += 1
                    if retry_count <= max_retries:
                        await asyncio.sleep(min(2 ** retry_count, 10))
                        continue
                    else:
                        return None

    def parse_sbom_dependencies_optimized(self, sbom_data: Dict, source_repo: str) -> List[Tuple[str, str, str]]:
        """最適化された依存関係抽出（軽量データ構造）"""
        dependencies = []
        packages = sbom_data.get('sbom', {}).get('packages', []) or sbom_data.get('packages', [])
        
        for package in packages:
            if 'name' not in package:
                continue
                
            name = package['name']
            version = package.get('versionInfo', 'unknown')
            
            # 高速エコシステム推定
            ecosystem = "unknown"
            if 'externalRefs' in package:
                for ref in package['externalRefs']:
                    if ref.get('referenceType') == 'purl':
                        locator = ref.get('referenceLocator', '')
                        if locator.startswith('pkg:'):
                            ecosystem = locator.split(':', 2)[1]
                            break
            
            # Goパッケージの高速判定
            if ecosystem == "unknown" and ('github.com/' in name or 'golang.org/' in name):
                ecosystem = "go"
            
            dependencies.append((name, version, ecosystem))
        
        return dependencies

    def extract_github_repo_optimized(self, package_name: str) -> Optional[Tuple[str, str]]:
        """最適化されたGitHubリポジトリ抽出"""
        if package_name.startswith("github.com/"):
            parts = package_name.split("/")
            if len(parts) >= 3:
                return (parts[1], parts[2])
        return None

    async def analyze_complete_exploration_async(self, initial_owner: str, initial_repo: str) -> Dict:
        """非同期完全探索"""
        start_time = time.time()
        self.log_static(f"🚀 最適化完全探索開始: {initial_owner}/{initial_repo}")
        
        # 非同期HTTPセッション
        connector = aiohttp.TCPConnector(limit=self.max_concurrent, limit_per_host=self.max_concurrent)
        timeout = aiohttp.ClientTimeout(total=30)
        
        async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
            # 探索キューと統計
            repos_to_explore = [(initial_owner, initial_repo, 0)]
            depth_stats = defaultdict(int)
            ecosystem_stats = defaultdict(int)
            total_processed = 0
            
            # バッチ処理用
            batch_size = min(self.max_concurrent, 5)
            current_batch = []
            
            while repos_to_explore or current_batch:
                # バッチを準備
                while len(current_batch) < batch_size and repos_to_explore:
                    owner, repo, depth = repos_to_explore.pop(0)
                    repo_key = f"{owner}/{repo}"
                    
                    if repo_key not in self.processed_repos:
                        current_batch.append((owner, repo, depth, repo_key))
                
                if not current_batch:
                    break
                
                # バッチを並列処理
                tasks = []
                for owner, repo, depth, repo_key in current_batch:
                    tasks.append(self.get_sbom_async(session, owner, repo))
                
                # 全てのタスクを並列実行
                results = await asyncio.gather(*tasks, return_exceptions=True)
                
                # 結果を処理
                for i, (owner, repo, depth, repo_key) in enumerate(current_batch):
                    sbom_data = results[i] if not isinstance(results[i], Exception) else None
                    
                    self.processed_repos.add(repo_key)
                    total_processed += 1
                    
                    self.update_status(f"🔄 処理中: {repo_key} (深度 {depth}, 処理済み: {total_processed}, API: {self.api_calls})")
                    
                    if sbom_data:
                        # 依存関係を効率的に処理
                        dependencies = self.parse_sbom_dependencies_optimized(sbom_data, repo_key)
                        depth_stats[depth] += len(dependencies)
                        
                        for name, version, ecosystem in dependencies:
                            ecosystem_stats[ecosystem] += 1
                            
                            # 重複除去で効率的に保存
                            dep_key = f"{name}:{version}:{ecosystem}"
                            if dep_key not in self.dependency_cache:
                                self.dependency_cache[dep_key] = SBOMDependency(
                                    name=name, version=version, ecosystem=ecosystem, source_repo=repo_key
                                )
                            
                            # GitHubリポジトリを効率的に抽出
                            github_repo = self.extract_github_repo_optimized(name)
                            if github_repo:
                                child_owner, child_repo = github_repo
                                child_key = f"{child_owner}/{child_repo}"
                                
                                if child_key not in self.processed_repos:
                                    repos_to_explore.append((child_owner, child_repo, depth + 1))
                
                # バッチをクリア
                current_batch = []
        
        # 最終結果を生成
        total_dependencies = len(self.dependency_cache)
        unique_repos = len(self.processed_repos)
        max_depth = max(depth_stats.keys()) if depth_stats else 0
        
        # ステータスクリア
        if self.current_status:
            try:
                import shutil
                terminal_width = shutil.get_terminal_size().columns
            except:
                terminal_width = 80
            print(f"\r{' ' * terminal_width}\r", end="", flush=True)
        
        return {
            'total_dependencies': total_dependencies,
            'unique_repos_processed': unique_repos,
            'max_depth_reached': max_depth,
            'execution_time': time.time() - start_time,
            'api_calls_made': self.api_calls,
            'depth_statistics': dict(depth_stats),
            'ecosystem_statistics': dict(ecosystem_stats),
            'dependencies': list(self.dependency_cache.values())
        }

    def print_summary(self, result: Dict):
        """結果サマリー表示"""
        self.log_static("=" * 50)
        self.log_static("🎯 最適化分析結果サマリー")
        self.log_static("=" * 50)
        self.log_static(f"📊 総依存関係数: {result['total_dependencies']:,}")
        self.log_static(f"📦 処理したリポジトリ数: {result['unique_repos_processed']:,}")
        self.log_static(f"🔍 最大到達深度: {result['max_depth_reached']}")
        self.log_static(f"⏱️  実行時間: {result['execution_time']:.2f}秒")
        self.log_static(f"🌐 API呼び出し数: {result['api_calls_made']:,}")
        self.log_static(f"💾 メモリ効率: {len(self.dependency_cache):,} 個の重複除去済み依存関係")
        
        if result['depth_statistics']:
            self.log_static("\n📈 深度別統計:")
            for depth in sorted(result['depth_statistics'].keys()):
                count = result['depth_statistics'][depth]
                self.log_static(f"  深度 {depth}: {count:,} 個")
        
        if result['ecosystem_statistics']:
            self.log_static("\n🌍 エコシステム別統計:")
            sorted_ecosystems = sorted(result['ecosystem_statistics'].items(), key=lambda x: x[1], reverse=True)
            for ecosystem, count in sorted_ecosystems:
                self.log_static(f"  {ecosystem}: {count:,} 個")

    def export_results(self, output_path: str, owner: str, repo: str, result: Dict) -> Dict[str, str]:
        """結果エクスポート"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        files = {}
        
        # JSON出力
        json_file = f"{output_path}/sbom_analysis_optimized_{timestamp}.json"
        with open(json_file, 'w', encoding='utf-8') as f:
            export_data = {
                "metadata": {
                    "repository": f"{owner}/{repo}",
                    "analysis_time": datetime.now().isoformat(),
                    "optimization_version": "1.0",
                    **{k: v for k, v in result.items() if k != 'dependencies'}
                },
                "statistics": {
                    "depth_statistics": result.get('depth_statistics', {}),
                    "ecosystem_statistics": result.get('ecosystem_statistics', {})
                },
                "dependencies": [
                    {
                        "name": dep.name,
                        "version": dep.version,
                        "ecosystem": dep.ecosystem,
                        "source_repo": dep.source_repo
                    } for dep in result['dependencies']
                ]
            }
            json.dump(export_data, f, indent=2, ensure_ascii=False)
        files['json'] = json_file
        
        # SBOMファイルを保存
        saved_sbom_count = self.save_sbom_files(output_path)
        files['sbom_count'] = saved_sbom_count
        
        return files

def main():
    parser = argparse.ArgumentParser(description='最適化されたGitHub SBOM依存関係分析ツール')
    parser.add_argument('repository', help='分析するリポジトリ (owner/repo)')
    parser.add_argument('--complete', action='store_true', help='完全探索モード')
    parser.add_argument('--max-depth', type=int, help='最大探索深度')
    parser.add_argument('--concurrent', type=int, default=10, help='最大同時接続数')
    
    args = parser.parse_args()
    
    if '/' not in args.repository:
        print("エラー: リポジトリは 'owner/repo' 形式で指定してください")
        sys.exit(1)
    
    owner, repo = args.repository.split('/', 1)
    
    analyzer = OptimizedGitHubSBOMAnalyzer(
        max_depth=args.max_depth,
        complete_exploration=args.complete,
        max_concurrent=args.concurrent
    )
    
    try:
        # 非同期実行
        result = asyncio.run(analyzer.analyze_complete_exploration_async(owner, repo))
        
        # 結果表示
        analyzer.print_summary(result)
        
        # 結果エクスポート
        analyzer.log_static("📊 結果をエクスポート中...")
        output_path = analyzer.create_output_directory(owner, repo)
        files = analyzer.export_results(output_path, owner, repo, result)
        
        analyzer.log_static("💾 出力ファイル:")
        for file_type, file_value in files.items():
            if file_type == 'sbom_count':
                analyzer.log_static(f"  📁 SBOM: {file_value}個のファイルを{output_path}/SBOMディレクトリに保存")
            else:
                analyzer.log_static(f"  📄 {file_type.upper()}: {file_value}")
        
    except KeyboardInterrupt:
        print("\n分析が中断されました")
        sys.exit(1)
    except Exception as e:
        print(f"エラーが発生しました: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
