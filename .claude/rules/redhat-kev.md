---
paths:
  - "src/**/RedHat*.ps1"
  - "src/**/CisaKev.ps1"
  - "tests/Test-RealStreams.ps1"
  - "tests/Test-RealCisaKev.ps1"
---

# Red Hat と、CISA KEV

この2つの取得元を読む部品を直す、AI と人のための注意点です。公開元の一覧と突き合わせて分かりました（`docs/design.md` 15章の実験 AE）。用語は `docs/code-guide.md` にあります。

- Red Hat の、すべての CVE の文書（VEX）の書庫（`csaf_vex_….tar.zst`、約500 MB、文書は約8万個）は、広げずに、約4分で読める。Windows 11 の `tar.exe` は、zstd という縮め方を解ける。そこで、`tar.exe -cf - @<書庫>` の出力を、Python の書庫を読む部品 `tarfile`（`mode='r|'`）に流す。収集に使う一括のファイル（`cvemap.xml`）に抜けが無いかを、すべての CVE で確かめられる（実験 BC）。
- Red Hat の公開の検索（`cve.json`）の `affected_packages`（影響するパッケージの欄）には、別の製品のパッケージも並ぶ。`.el8` の後に英字が続くもの（`.el8sat`、`.el8jbcs`、`.el8ost`、`.el8sso`）は、RHEL 8 のものではない。
- CISA KEV の GitHub の写しは、CISA の公式サイトより、数時間から半日遅れる。そのため、収集は公式サイトから取る。写しや、二次の置き場（元から写して配る所）を使うときは、元の置き場との時刻の差を、先に測る。
