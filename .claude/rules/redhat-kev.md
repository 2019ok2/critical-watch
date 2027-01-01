---
paths:
  - "src/**/RedHat*.ps1"
  - "src/**/CisaKev.ps1"
  - "tests/Test-RealStreams.ps1"
  - "tests/Test-RealCisaKev.ps1"
---

# Red Hat と、CISA KEV

公開元の一覧と突き合わせて分かったことです（15章の実験 AE）。

- Red Hat の、すべての CVE の文書（VEX）の書庫（`csaf_vex_….tar.zst`、約500 MB、約8万個）は、広げずに、約4分で読める。Windows 11 の `tar.exe` は zstd を解けるので、`tar.exe -cf - @<書庫>` を、Python の `tarfile`（`mode='r|'`）に流す。収集に使う一括のファイル（`cvemap.xml`）に抜けが無いかを、すべての CVE で確かめられる（15章の実験 BC）。
- Red Hat の公開の検索（`cve.json`）の `affected_packages` で、`.el8` の後に字が続くもの（`.el8sat`、`.el8jbcs`、`.el8ost`、`.el8sso`）は、RHEL 8 ではなく、別の製品のパッケージ。
- CISA KEV の GitHub の写しは、CISA の公式サイトより、数時間から半日遅れる。収集は、公式サイトから取る。写しや二次の置き場を使うときは、元の置き場との時刻の差を、先に測る。
