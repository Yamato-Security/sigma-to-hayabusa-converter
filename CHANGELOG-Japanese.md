# 変更点

変更点は `main` にマージされた日付ごとに記載する。hayabusa-rules は毎日、最新の `main` で Sigma ルールを変換するため、変更は次のルール更新から反映される。新しい項目は `## Unreleased` の下に追加し、プルリクエストをマージするときに見出しを日付に置き換える。

## Unreleased

- `wmi_event` のスクリプト検知ルール 2 件の検索対象を、Sysmon 20 と WMI-Activity 5861 のコンシューマーに設定された処理に絞った。フィルターのクエリやオブジェクト名だけにキーワードが含まれる場合の誤検知を防ぐ。日英両方のフィールド比較表も追加した。(@YamatoSecurity)
- `|fieldref`、`|equalsfield`、`|startswithfield`、`|endswithfield` の値に指定されたフィールドも、キーと同じように変換先イベントとの互換性を確認するようにした。`Image|fieldref: OriginalFileName` のように Sysmon にしかないフィールドと比較する `process_creation` ルールから、一致することのない、または除外条件が機能しないセキュリティログのイベント ID 4688 用ルールを出力しないようにした。(#63) (@and910805)

## 2026/12/23

- カテゴリ変換におけるフィールド参照を修正。`|fieldref`、`|equalsfield`、`|startswithfield`、`|endswithfield` の値に指定されたフィールド名も、キーと同じマッピングで変換するようにした。これにより、セキュリティログのイベント ID 4688 用のルールは、Sysmon にしかない `ParentImage` ではなく `NewProcessName|fieldref: ParentProcessName` で比較する。参照先のフィールド名をリテラル値として変換しないようにした。(#60) (@and910805)

## 2026/12/19

- レジストリ値のルールをセキュリティログのイベント ID 4657 用に変換する処理を修正。キーと値名の組み合わせや除外条件を維持し、番号付きの ControlSet と DWORD の型・10 進数表記に対応する。値の書き込みと削除を区別する。(@YamatoSecurity)

- Azorult のレジストリ検知など、カテゴリルールにハードコードされた変換元イベント ID を修正。既知のログ間マッピングと変換先の ID 制約で検知範囲を保持できる場合に限り、冗長な変換元 ID を削除する。有効な変換先 ID、Sysmon の ID による絞り込み、除外条件を保持し、互換性がないと証明できる変換先は検知範囲を広げずにスキップする。 (#50) (@YamatoSecurity)

- Defender と Service Control Manager 固有のフィールド変換を修正。Defender の値フィールドはイベント 5007、SCM のプロセス ID は System 7045 に限定し、Security/SMB のフィールド、モディファイア、フィールド参照、行末コメントを保持する。未検知、除外条件、複数イベントを含む条件の回帰テストを追加。(#57) (@YamatoSecurity)

## 2026/10/20

- バグ修正: 複数行の`detection.condition`を変換時に単一行の式へ正規化するようにした。これにより、YAMLブロックスカラーの改行が現在のHayabusaでパースエラーを引き起こす問題を防止する。 (#55) (@YamatoSecurity)

## 2026/10/14

- バグ修正: `services-mapping.yaml`の`dns-client`サービスが、登録されているチャンネル名`Microsoft-Windows-DNS-Client/Operational`ではなく、イベントビューアーの表示名`Microsoft-Windows-DNS Client Events/Operational`にマッピングされていた。そのため、変換後のDNSクライアントルールが一致せず、Hayabusaのチャンネルフィルターもスキャン前にログを除外していた。(#49) (@YamatoSecurity)
- バグ修正: ユニットテスト(`test_sigma-to-hayabusa-converter.py`)が実行できなかった。存在しない`logsource_mapping`モジュールをインポートし、`create_obj()`の戻り値をインデックスせずに渡していたためである。ハイフンを含む変換スクリプトをインポートできるよう`logsource_mapping`モジュールのエイリアスを追加し、テストの呼び出しを修正し、古くなった件数のアサーションを更新し、コミットされていた古い`.pyc`を削除し、`__pycache__/`を追跡対象から除外した。また、プッシュおよびプルリクエストごとにテストを実行するGitHub Actionsワークフローを追加した。(#52) (#53) (@YamatoSecurity)

## 2025/09/16

- ルール更新日および作成日をすべてパースしやすい`yyyy-MM-dd`形式に変換する。 (hayabusa-rules (#915)) (@fukusuket)

## 2024/10/15

- 相関ルールが正しく変換されないバグを修正した。 (#28) (@fukusuket)

## 2024/09/22

- `|fieldref`のモディファイア名は、Hayabusaの現在のバージョンで使用できるように、一時的に`|equalsfield`に変換される。(#24) (@fukusuket)

## 2024/09/18

- ビルトインのWMIイベント変換に対応した。 (#12) (@fukusuket)
  - これで、`wmi_event`のカテゴリーを持つSigmaルールは、以下のように変換される:
    - 次の条件が追加される。
    ```
    EventID: 5861
    Channel: Microsoft-Windows-WMI-Activity/Operational
    ```
    - `Destination`のフィールドは、`UserDataPossibleCause`に名前変更される。

## 2024/09/16

- バグ修正: Windowsのビルトインイベントログのルールに、誤って`sysmon`タグが追加されていた。(#21) (@fukusuket)

## 2024/08/15

- `depcrecated`および`unsupported`ルールについて、Sigma v1タグフォーマット(`_`)をv2フォーマット(`-`)に変換するようにした。(#18) (@fukusuket)

## 2024/08/02

- 設定ファイルを統合し、名前を変更した。 #11 (@fukusuket)
- 派生ルールIDを修正した。 #13 (@fukusuket)
- "Placeholder"ルールを無視するようにした。 #14 (@fukusuket)

## 2024/07/30

- 現在、Windowsビルトインの`Security 5156`イベントの`category: network_connection`ルールを作成している。 #10 (@fukusuket)

## 2024/06/25

- `.yml`ファイル内に複数のルールを持つSigma相関ルールの変換に対応した。 #9 (@fukusuket)
  
## 2024/06/05

- 無視リスト`ignore-uuid-list.txt`が追加され、Windows Defenderで過検知を引き起こすルールを無視するようにした。(#672) (@fukusuket)

## 2024/06/04

- windash修飾子(例: `|windash|contains`)は、Hayabusaのバージョン2.15.0からwindashをネイティブにサポートしたため、互換性のあるルールに変換せず、そのままにしている。 (#646) (@fukusuket)

## 2024/03/27

- `proven_rules.txt`を更新した。 (@YamatoSecurity)

## 2024/03/24

- 新しく作成されたルールには、新しいUUIDv4 IDが割り当てられる。(#629) (@fukusuket)
- `logsource_mapping.py`が、`near`条件でルールを作成していたバグを修正した。(#632) (@fukusuket)
- `logsource_mapping.py`のリファクタリングとユニットテストの追加。(#627) (@fukusuket)
- `exclude_rules.txt`の更新。(@fukusuket)

## 2024/03/22

- 変換後ルールに、新しいUUIDv4を割り当てるようにした。 (#629) (@fukusuket)
- コメントを残すように修正したときのリグレッションで、`null` が空文字に変換されていた。`null`を正しく変換するようにした。
- `|contains|windash` を利用可能な形式に変換するようにした。

## 2024/01/19

- Sigmaルールのコメントを残すようにした。以前は変換後に削除されていた。(#568) (@fukusuket)
- Sigma変換バックエンドのパッケージ管理は [Poetry](https://python-poetry.org/) 、静的コード分析は [Ruff](https://github.com/astral-sh/ruff) で実行するようにした。(#567) (@fukusuket)

## 2023/12/19

- ビルトインWindowsイベントログ (`Security EID 4657`) を検出するために、レジストリ ルール (`service:`: `registry_add`、`registry_set`、`registry_event`) のフィールドマッピングサポートを追加した。以前は、Sysmon (「EID 12、13、14」) ログのみが検出していた。 (#476) (@fukusuket)
- Hayabusa がまだサポートしていないフィールド修飾子を使用するルールを無視するためのチェックも追加した。 (例: `|expand`) (#553, #554) (@fukusuket)

## 2023/07/06

- `category: antivirus`に対応した。 (#456) (@fukusuket)

## 2023/07/02

`process_creation`ルールのフィールドマッピングがチェックされるようになった。
`Security 4688`イベント用に作成されていた`process_creation`ルールのうち60個が`Sysmon 1`にしか存在しないフィールドを探していたので、必要なかった。
これらの互換性のない`Security 4688`ルールは作成されなくなり、処理時間が短縮される。
また、`IntegrityLevel`、`User`などのフィールドが正しいフィールド名とデータ型にマッピングされるようになり、より正確な結果が得られるようになった。
貢献者: Fukusuke Takahashi

詳細: https://github.com/Yamato-Security/hayabusa-rules/pull/445

## 2023/05/14

ルールコンバータを完全に書き換え、`logsource`を`Channel`と`EventID`に変換するだけで、他は元のSigmaルールのままとした。 (#396) (@fukusuket)
これにより、変換されたルールを読むのが非常に楽になり、処理の速度も向上する。

## 2023/04/28

Sigmaからルールを変換する際、sigmacツールが非推奨で更新されなくなったため、設定ファイルを本レポジトリでホスティングするようにした。

## 2023/03/24

`deprecated`と`unsupported`のSigmaルールも、hayabusa-rulesリポジトリに追加されるようになった。

## 2023/02/22

`base64offset|contains`を使用するルールに対応した。

## 2022/12/14

`null`値を持つフィールドが入っているルールが正しく変換されない不具合を修正した。

## 2022/12/06

上流で正規表現を修正したため、regex crateで動作するようにSigmaルール変換時の`|re`フィールドの正規表現の修正を行わないようにした。

## 2022/10/04

Simgaルールを毎日自動で更新。

## 2022/07/20

ルールのファイル名にチャンネル名を記載する。

## 2022/05/21

日本語フィールドを廃止した: `title_jp`, `details_jp`, `description_jp`
