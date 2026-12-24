# Changes

Changes are listed by the date they were merged into `main`. hayabusa-rules converts the Sigma rules with the latest `main` every day, so a change takes effect with the next rule update. Add new entries under `## Unreleased`, and replace that heading with the date when the pull request is merged.

## Unreleased

- Limit the two `wmi_event` scripting rules to Sysmon 20 and the configured consumer action in WMI-Activity 5861. This prevents matches caused by a keyword in a filter query or object name alone. Add a field comparison in English and Japanese. (@YamatoSecurity)
- Check fields named in `|fieldref`, `|equalsfield`, `|startswithfield` and `|endswithfield` values for compatibility with the target event, the same way as keys. A `process_creation` rule that compares with a Sysmon-only field, such as `Image|fieldref: OriginalFileName`, no longer produces a Security 4688 rule that can never match or whose exclusion never applies. (#63) (@and910805)

## 2026/12/23

- Fix field references in category conversions. The field named in the value of `|fieldref`, `|equalsfield`, `|startswithfield` or `|endswithfield` is now renamed with the same mapping as the key, so a Security 4688 rule compares `NewProcessName|fieldref: ParentProcessName` instead of the Sysmon-only `ParentImage`. Referenced field names are no longer rewritten as literal values. (#60) (@and910805)

## 2026/12/19

- Fix Security 4657 conversion for registry value rules. Keep keys paired with their value names, match numbered control sets, and compare DWORDs as typed decimal values. Preserve exclusions and distinguish writes from deletions. (@YamatoSecurity)

- Fix hardcoded source Event IDs in category rules, including Azorult registry detection. Remove redundant source IDs only when a known cross-log mapping and the injected target restriction preserve the supported scope. Keep valid target IDs, narrower Sysmon subsets and exclusion filters; skip provably incompatible targets instead of broadening them. (#50) (@YamatoSecurity)

- Fix provider-specific field conversions for Defender and Service Control Manager. Scope Defender value fields to Event 5007 and SCM process IDs to System 7045; preserve unrelated Security/SMB fields, modifiers, field references and inline comments. Add regression tests for missing detections, exclusions and mixed-event conditions. (#57) (@YamatoSecurity)

## 2026/10/20

- Bug fix: Multiline `detection.condition` values are now normalized to single-line expressions during conversion. This prevents YAML block scalar line breaks from causing parse errors in current versions of Hayabusa. (#55) (@YamatoSecurity)

## 2026/10/14

- Bug fix: the `dns-client` service in `services-mapping.yaml` mapped to the Event Viewer display name `Microsoft-Windows-DNS Client Events/Operational` instead of the registered channel name `Microsoft-Windows-DNS-Client/Operational`, so none of the converted DNS Client rules matched. Hayabusa compares the `Channel` field exactly, and its channel filter also dropped the log before scanning. (#49) (@YamatoSecurity)
- Bug fix: the unit tests (`test_sigma-to-hayabusa-converter.py`) could not run — they imported a nonexistent `logsource_mapping` module and passed un-indexed `create_obj()` results. Added an importable `logsource_mapping` module alias for the hyphen-named converter, corrected the test calls, updated a stale count assertion, removed a stale committed `.pyc`, and stopped tracking `__pycache__/`. Also added a GitHub Actions workflow that runs the tests on every push and pull request. (#52) (#53) (@YamatoSecurity)

## 2025/09/16

- We now convert all rule modified and creation dates to the `yyyy-MM-dd` format to make parsing easier. (hayabusa-rules (#915)) (@fukusuket)

## 2024/10/15

- Fixed a bug where correlation rules would not get converted correctly. (#28) (@fukusuket)

## 2024/09/22

- `|fieldref` modifier names are temporarily renamed to `equalsfield` in order to be used by the current versions of Hayabusa. (#24) (@fukusuket)

## 2024/09/18

- Support for built-in WMI event converstion. (#12) (@fukusuket)
  - Now, sigma rules with a category of `wmi_event` will have the following conversion take place:
    - The following condition is added
    ```
    EventID: 5861
    Channel: Microsoft-Windows-WMI-Activity/Operational
    ```
    - The field `Destination` will be renamed to `UserDataPossibleCause`.

## 2024/09/16

- Bug fix: Rules for built-in Windows event logs had the `sysmon` tag added to them by mistake. (#21) (@fukusuket)

## 2024/08/15

- Convert Sigma v1 tag format (`_`) to v2 format (`-`) for `deprecated` and `unsupported` rules. (#18) (@fukusuket)

## 2024/08/02

- Config files were consolidated and renamed. #11 (@fukusuket)
- Fixed derived rule IDs. #13 (@fukusuket)
- "Placeholder" rules are now ignored. #14 (@fukusuket)

## 2024/07/30

- We are now creating built-in Windows `Security 5156` rules for `category: network_connection` rules. Before, the rules would only detect `Sysmon 3` events. #10 (@fukusuket) 

## 2024/06/25

- Support for converting Sigma correlation rules with multiple rules inside a single `.yml` file. #9 (@fukusuket)

## 2024/06/05

- An ignore list `ignore-uuid-list.txt` was added to ignore the rules that cause false positives with Windows Defender. (#672) (@fukusuket)

## 2024/06/04

- The windash modifier (ex: `|windash|contains`) is now left as is and we do not convert these to more compatible rules now that Hayabusa supports windash natively as of version 2.15.0. (#646) (@fukusuket)

## 2024/03/27

- Updated the `proven_rules.txt` file. (@YamatoSecurity)

## 2024/03/24

- Newly created rules are assigned with new UUIDv4 IDs. (#629) (@fukusuket)
- Fixed a bug where `logsource_mapping.py` was creating rules with `near` conditions. (#632) (@fukusuket)
- Refactored `logsource_mapping.py` and adding unit tests. (#627) (@fukusuket)
- Updated `exclude_rules.txt`. (@fukusuket)

## 2024/03/22

- Bug fix: the `null` keyword was converted to an empty string. This may have been a regression when comments were left as is. Now `null` keywords are being convert correctly. (#620) (@fukusuket)
- `|contains|windash` modifier is now being converted to a usable form. (#622) (@fukusuket)

## 2024/01/19

- Comments in Sigma rules are left as is. Before, they would be stripped after conversion. (#568) (@fukusuket)
- Package management for the sigma conversion backend is now handled by [Poetry](https://python-poetry.org/) and static code analysis is performed by [Ruff](https://github.com/astral-sh/ruff). (#567) (@fukusuket)

## 2023/12/19

- Added field mapping support for registry rules (`service:`: `registry_add`, `registry_set`, `registry_event`) to detect built-in Windows event logs (`Security EID 4657`). Before, only Sysmon (`EID 12, 13, 14`) logs would be able to be detected. (#476) (@fukusuket)
- Added checks for ignoring rules that use field modifiers that Hayabusa does yet not support. (Ex: `|expand`) (#553, #554) (@fukusuket)

## 2023/07/06

- Added support for `category: antivirus`. (#456) (@fukusuket)

## 2023/07/02

There is now a field mapping check for `process_creation` rules.
There were about 60 `process_creation` rules that were being generated for `Security 4688` events, however, they were looking for fields that only exist in `Sysmon 1` so there was no need for them.
These incompatible `Security 4688` rules are no longer being created which will speed up processing time.
Also, `IntegrityLevel`, `User` and other fields are now being mapped to the correct field name and data type providing more accurate results.
This was all done thanks to Fukusuke Takahashi.

Details: https://github.com/Yamato-Security/hayabusa-rules/pull/445

## 2023/05/14

Rule converter was completely rewritten to only convert the `logsource` to `Channel` and `EventID` and leave everything else as the original sigma rule. (#396) (@fukusuket)
This makes reading the converted rules much easier as well as improves speed.

## 2023/04/28

Started to self host config files when converting rules from Sigma as the sigmac tool is deprecated and not updated anymore.

## 2023/03/24

`deprecated` and `unsupported` sigma rules are now also being added to the hayabusa-rules repository.

## 2023/02/22

Hayabusa now supports rules that use `base64offset|contains`.

## 2022/12/14

Fixed a bug when rules with fields with `null` values would not be converted properly.

## 2022/12/06

Stopped fixing regular expressions in `|re` fields during sigma rule conversion to work with the regex crate as we fixed the regular expressions upstream.

## 2022/10/04

Automatically update sigma rules daily.

## 2022/07/20

Include Channel in rule filename.

## 2022/05/21

Deprecated Japanese localization support: `title_jp`, `details_jp`, `description_jp`
