# CVSS 4.0 の基本値を計算する部品です。
#
# 基本値は、CVSS の点数のうち、脆弱性そのものの性質だけで決まる値です。このシステムは、基本値などを使って、
# すぐに知らせるかどうかを決めます（設計書 5.1）。
# ところが、NVD と Red Hat が書く CVSS 4.0 の点数（baseScore）は、基本値より低いことがあります。
# ベクトル（点数の内訳を記号で表したもの）に、悪用の状況（E）が書いてあると、それも入れて計算した点数を
# 書くためです。たとえば「悪用の報告は無い」（E:U）と書いてあれば、点数は下がります。
# そのまま使うと、重大なものを見逃します。2027-01-01 に NVD の全体を調べると、基本値が 9.0 以上なのに、
# 9.0 より低い点数が書いてある CVE が、179件ありました（実験 BB）。そこで、ベクトルから基本値を計算し直します。
#
# 使うのは、Red Hat のファイルを読む部品（src\sources\RedHatCveMap.ps1）と、NVD の答えを読む部品
# （src\sources\Nvd.ps1 と NvdScores.ps1）です。ベクトルと、公開元の書いた点数を渡すと、
# 判定に使う点数を返します。ファイルを読むことも、残すこともしません。
#
# 計算の流れ
# 1. ベクトルから、基本の11個の指標（性質を1つずつ表す記号。AV:N など）を読みます。
# 2. 指標を、下の6つの組に分け、組ごとに、悪さの段を決めます。いちばん悪い段が 0 です。
# 3. 段の組み合わせで表を引き、もとになる点数を決めます。表にあるのは、同じ段の中で、
#    いちばん悪いものの点数です。
# 4. いちばん悪いものから離れている分だけ、点数を下げます。
# 5. 小数1桁に四捨五入します。
#
# 組（EQ1 から EQ6 は、仕様書での名前）
# - EQ1: 攻撃の届きやすさ。AV、PR、UI で決まります。
# - EQ2: 攻撃が成り立つ条件。AC、AT で決まります。
# - EQ3: 脆弱性のあるソフトそのものへの影響。VC、VI、VA で決まります。
# - EQ4: ほかのシステムへの影響。SC、SI、SA で決まります。
# - EQ5: 悪用の状況。基本値では、いつも、いちばん悪い段とします。
# - EQ6: 使う側が求める安全さと、影響の組み合わせ。基本値では、いちばん高く求めるものとするので、VC、VI、
#   VA だけで決まります。EQ3 と同じ指標で決まるので、仕様書では、EQ3 と合わせて、1つの組として扱います。
#
# 計算の仕方と表は、CVSS を決めている FIRST の仕様書（https://www.first.org/cvss/v4-0/specification-document）
# の8章のものです。基本値の計算に要る分だけを持っています。悪用の状況などを書いていないベクトルの 3,634通りで、
# NVD の点数と比べると、答えは、すべて同じでした（実験 BB）。
#
# 「設計書」は docs/design.md です。くわしい決まりは、その 5.1 と、7.1 の「CVSS 4.0 の基本値」にあります。
# 記号と用語の読み方は、docs/code-guide.md にあります。

# 基本の11個の指標と、その値です。値は、悪い順に並べてあります。並びの中の位置を、「いちばん悪い値から、
# どれだけ離れているか」に使います。1つ目が 0、2つ目が 1 です。例: AV:N は 0、AV:P は 3
# 次の説明は、短く言い換えたものです。正確な意味は、仕様書にあります。
#   AV: どこから攻撃できるか。N はネットワークの先、A は近くのネットワーク、L はその機器の中（利用者に悪い
#     ファイルを開かせる攻撃も、ここに入る）、P は機器に直接触れる所
#   AC: 攻撃の難しさ。L は低い、H は高い（守りの仕組みを避ける手間が要る）
#   AT: 攻撃が成り立つために要る、相手の側の条件（設定や、動いているときの状態など）。N は無い、P はある
#   PR: 攻撃の前に要る権限。N は要らない、L は低い権限、H は高い権限（管理者など）
#   UI: 攻撃する人のほかの、利用者の操作。N は要らない、P はふだんどおりに使うだけで足りる、
#     A は利用者が意識してする、決まった操作が要る
#   VC、VI、VA: 脆弱性のあるソフトそのものでの、情報の漏れ、書き換え、停止。H は大きい、L は小さい、N は無い
#   SC、SI、SA: そこから影響が及ぶ、ほかのシステムでの、情報の漏れ、書き換え、停止。H、L、N の意味は、上と同じ
$script:CWCvss4Levels = [ordered]@{ AV = 'NALP'; AC = 'LH'; AT = 'NP'; PR = 'NLH'; UI = 'NPA'; VC = 'HLN'; VI = 'HLN'; VA = 'HLN'; SC = 'HLN'; SI = 'HLN'; SA = 'HLN' }
# 段の組み合わせごとの点数の表です。数は、仕様書のものです。
# - 左の2文字は、EQ1 の段（0、1、2）と、EQ2 の段（0、1）です。「10」なら、EQ1 が段1、EQ2 が段0です。
# - 右の10個の数は、2つずつの組です。左から順に、EQ3 と EQ6 の段が 00、01、10、11、21 のときの点数です。
# - その2つの数は、左が EQ4 の段1、右が EQ4 の段2のときの点数です。段0は、基本値では使いません。
# - EQ5 は、いつも、いちばん悪い段（0）です。
# 例: EQ1 と EQ2 が段0、EQ3 と EQ6 が 10、EQ4 が段2なら、「00」の右の6つ目で、8.8
$script:CWCvss4Table = @{
    '00' = [decimal[]]@(10, 9.3, 9.6, 9, 9.3, 8.8, 9.2, 8, 7.9, 6.9)
    '01' = [decimal[]]@(9.5, 9.2, 9.1, 8.1, 9.2, 8.4, 8.2, 7, 7.1, 6.3)
    '10' = [decimal[]]@(9.4, 8.7, 8.9, 7.5, 8.6, 7.2, 7.6, 5.7, 6.5, 5.3)
    '11' = [decimal[]]@(9, 7.7, 7.7, 6.6, 7.4, 6.1, 5.9, 5.2, 5.8, 2.3)
    '20' = [decimal[]]@(8.6, 7, 7.4, 5.4, 7.2, 5.3, 5.7, 3.6, 4.7, 2.4)
    '21' = [decimal[]]@(7.3, 5.4, 5.5, 4.3, 6.1, 4.6, 5.1, 1.8, 2.4, 1)
}
# 点数を変えるほかの指標が書いてあるベクトルを見つけるための、文字の並びの型（正規表現）です。
# src\sources\NvdScores.ps1 も使います。
# 当たる例: 「/E:U」（悪用の状況）、「/CR:L」（使う側が求める安全さ）、「/MAV:L」（使う側の環境に合わせた値）
# 当たらない例: 「/E:X」。X は「書いていない」と同じ意味で、点数を変えないためです。
$script:CWCvss4Other = [regex]::new('/(?:E|[CIA]R|M[A-Z]{2}):(?!X)', [Text.RegularExpressions.RegexOptions]::CultureInvariant)

function Get-CWCvss4Base {
    # CVSS 4.0 のベクトルから、基本値を計算します。計算の流れと、組の意味は、このファイルの初めにあります。
    # 例: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N なら 8.7。ネットワークの先から、
    #     だれでもサービスを止められる脆弱性です。下のコメントの「例では」は、このベクトルのことです。
    #
    # 受け取る値
    #   Vector: ベクトル
    #   Where: どの記載のベクトルか。エラーの文に入れる
    # 返す値: 基本値
    param([Parameter(Mandatory = $true)][string]$Vector, [Parameter(Mandatory = $true)][string]$Where)
    # 1. 指標を読みます。
    # ベクトルを「/」で分け、さらに「:」で分けて、指標ごとに、いちばん悪い値からの離れ方を調べます。
    # 基本の11個でないもの（初めの「CVSS:4.0」や、E など）は、とばします。
    # 例では、AV:N が 0、VC:N が 2、VA:H が 0
    $far = @{}
    foreach ($part in $Vector.Split('/')) {
        $pair = $part.Split(':')
        if ($pair.Length -eq 2 -and $pair[1].Length -eq 1 -and $script:CWCvss4Levels.Contains($pair[0])) { $far[$pair[0]] = $script:CWCvss4Levels[$pair[0]].IndexOf($pair[1], [StringComparison]::Ordinal) }
    }
    # 11個のうち、1つでも無いか、知らない値なら、エラーとして止めます。間違った点数で判定しないためです。
    foreach ($name in $script:CWCvss4Levels.Keys) {
        if (-not $far.ContainsKey($name) -or $far[$name] -lt 0) { throw ($Where + ': CVSS 4.0 のベクトルに、読めない指標があります（' + $name + '）: ' + $Vector) }
    }
    # 組ごとに、離れ方を合計します。reach は攻撃の届きやすさ、own は脆弱性のあるソフトそのものへの影響、
    # others はほかのシステムへの影響です。
    # 例では、reach が 0、own が 4、others が 6
    $reach = $far.AV + $far.PR + $far.UI
    $own = $far.VC + $far.VI + $far.VA
    $others = $far.SC + $far.SI + $far.SA
    # 影響の6つの指標が、すべて「無い」（N）なら、合計は 12 です。このときの基本値は 0 と決まっています。
    if ($own + $others -eq 12) { return [decimal]0 }

    # 2. 組ごとに、段を決めます。[int] は、「はい」を 1、「いいえ」を 0 にする印です。
    #   one: EQ1 の段。AV、PR、UI が、すべていちばん悪い値なら 0。どれかがいちばん悪い値で、
    #     AV が P でなければ 1。そのほかは 2
    #   two: EQ2 の段。AC が L で、AT が N なら 0。そのほかは 1
    #   three: EQ3 と EQ6 の段の、表の中の位置。VC と VI が、どちらも H なら 0（段は 00）。そうでなくて、VC、
    #     VI、VA のどれかが H なら 2（段は 10）。H が1つも無ければ 4（段は 21）
    #   four: EQ4 の段の、表の中の位置。SC、SI、SA のどれかが H なら 0（段1）。H が1つも無ければ 1（段2）
    # 例では、one が 0、two が 0、three が 2、four が 1
    $one = 2
    if ($reach -eq 0) { $one = 0 } elseif ($far.AV -ne 3 -and ($far.AV -eq 0 -or $far.PR -eq 0 -or $far.UI -eq 0)) { $one = 1 }
    $two = [int]($far.AC + $far.AT -gt 0)
    $three = 4
    if ($far.VC + $far.VI -eq 0) { $three = 0 } elseif ($far.VC -eq 0 -or $far.VI -eq 0 -or $far.VA -eq 0) { $three = 2 }
    $four = [int]($far.SC -ne 0 -and $far.SI -ne 0 -and $far.SA -ne 0)

    # 3. 表を引きます。
    # one と two をつないだ2文字の行から、at 番目の数を使います（初めの数を 0 番目と数えます）。
    # 例では、「00」の行の5番目で、8.8
    $row = $script:CWCvss4Table["$one$two"]
    $at = 2 * $three + $four

    # 4. 点数を下げる分を求めます。
    # 表の点数は、同じ段の中で、いちばん悪いものの点数です。そこから離れている分だけ、次の段（1つ軽い段）
    # の点数に近づけます。
    # 組ごとに、「次の段との点数の差」に「離れている割合」を掛けます。割合は、離れ方を、
    # その段の幅で割ったものです。幅（4、7、8、5）は、仕様書にある数です。
    # これを、次の段がある組について合計し（drop）、その組の数（count）で割って、平均にします。
    # いちばん軽い段の組には、次の段が無いので、数えません。
    # EQ5 は、いつも段0で、次の段があります。離れてはいないので、数にだけ入れます。
    # count を 1 から始めるのは、このためです。
    $count = 1
    $drop = [decimal]0
    # EQ1 です。段0では、離れていることが無いので、数にだけ入れます。段1では、次の段は、表の「2」
    # で始まる行です。段1の中でいちばん悪いものは reach が 1 なので、離れ方は、reach から 1 を引いた数です。
    if ($one -eq 0) { $count++ } elseif ($one -eq 1) { $count++; $drop += ($row[$at] - $script:CWCvss4Table["2$two"][$at]) * ($reach - 1) / 4 }
    # EQ2 です。段0では、離れていることが無いので、数にだけ入れます。
    if ($two -eq 0) { $count++ }
    # EQ3 と EQ6 です。段 00 の次の段は、01 と 10 の2つなので、点数の高いほうを使います。
    # 段 10 の次の段は 11 です。段 10 の中でいちばん悪いものは own が 1 なので、離れ方は、
    # own から 1 を引いた数です。
    # 例では、差が 8.8 − 8 = 0.8、離れ方が 4 − 1 = 3 なので、0.8 × 3 ÷ 8 = 0.3
    if ($three -eq 0) { $count++; $drop += ($row[$at] - [Math]::Max($row[2 + $four], $row[4 + $four])) * $own / 7 }
    elseif ($three -eq 2) { $count++; $drop += ($row[$at] - $row[6 + $four]) * ($own - 1) / 8 }
    # EQ4 です。段1の次の段は 2 で、点数は、表の1つ右にあります。
    if ($four -eq 0) { $count++; $drop += ($row[$at] - $row[$at + 1]) * $others / 5 }

    # 5. 下げる分の平均を引いて、小数1桁に四捨五入します。
    # 例では、0.3 を4つの組で割って 0.075。8.8 − 0.075 = 8.725 なので、8.7
    return [Math]::Round($row[$at] - $drop / $count, 1, [MidpointRounding]::AwayFromZero)
}

function Get-CWCvss4Score {
    # 判定に使う点数を決めます。公開元の書いた点数が、基本値より低いかもしれないときだけ、基本値を計算して、
    # 高いほうを返します。
    # 低いかもしれないのは、CVSS 4.0 のベクトルに、点数を変えるほかの指標（E など）が書いてあるときです。
    # そのほかでは、公開元の書いた点数が基本値なので、そのまま返します。CVSS 3.x と 2.0 も同じです。
    # 例: glibc の CVE-2026-6791 は、NVD の点数が 6.6、基本値が 9.0 なので、9.0 を返します（実験 BB）
    #
    # 受け取る値
    #   Vector: ベクトル。書いていなければ、空の文
    #   Score: 公開元の書いた点数
    #   Where: どの記載のものか。エラーの文に入れる
    # 返す値: 判定に使う点数
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Vector, [Parameter(Mandatory = $true)][decimal]$Score, [Parameter(Mandatory = $true)][string]$Where)
    if (-not $Vector.StartsWith('CVSS:4.0/', [StringComparison]::Ordinal) -or -not $script:CWCvss4Other.IsMatch($Vector)) { return $Score }
    return [Math]::Max($Score, (Get-CWCvss4Base -Vector $Vector -Where $Where))
}
