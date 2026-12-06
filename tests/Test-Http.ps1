$ErrorActionPreference='Stop'
Set-StrictMode -Version 2.0
. (Join-Path $PSScriptRoot '../src/Core.ps1')

function Assert-Http($Condition,[string]$Message) { if (-not $Condition) {throw ('FAIL: '+$Message)} }
$fixture=@{Content=$null;Mode='Success';Calls=0;Sleeps=0}
function Invoke-WebRequest {
    param($Uri,$Headers,$UserAgent,[switch]$UseBasicParsing,$TimeoutSec,$ErrorAction)
    $fixture.Calls++
    if ($fixture.Mode -eq 'Failure') {throw [InvalidOperationException]::new('Identifiable original transport failure')}
    [pscustomobject]@{StatusCode=200;Content=$fixture.Content;Headers=@{'Content-Type'='application/json; charset=utf-8'}}
}
function Start-Sleep {param($Seconds,$Milliseconds) $fixture.Sleeps++}
$client=@{NvdApiKey=$null;LastNvdRequestUtc=$null;TimeoutSeconds=10}
$expected='{"title":"日本語の説明","score":9.8}'
$wire=[Text.Encoding]::UTF8.GetBytes($expected)
$response=[pscustomobject]@{
    Content=[Text.Encoding]::GetEncoding(28591).GetString($wire)
    RawContentStream=[IO.MemoryStream]::new($wire)
    Headers=@{'Content-Type'='application/json'}
}
try {
    $response.RawContentStream.Position=$wire.Length
    Assert-Http ((ConvertFrom-CWHttpResponse $response) -ceq $expected) 'JSON without a charset must use the original UTF-8 bytes'
    $response.Headers=[Net.WebHeaderCollection]::new()
    $response.Headers['Content-Type']='text/html; charset=iso-8859-1'
    Assert-Http ((ConvertFrom-CWHttpResponse $response) -ceq $response.Content) 'An explicit alternative charset must retain the HTTP client decoding'
} finally { $response.RawContentStream.Dispose() }
# Oracle's cpuapr2026csaf.json is ASCII except one Latin-1 byte (0xFC) and has no
# charset. It must read as Latin-1 on both engines, not fail the source.
$latin1=[byte[]]([Text.Encoding]::ASCII.GetBytes('{"names":["Joakim B')+@(0xfc)+[Text.Encoding]::ASCII.GetBytes('low"]}'))
$response=[pscustomobject]@{
    Content=[Text.Encoding]::UTF8.GetString($latin1)
    RawContentStream=[IO.MemoryStream]::new($latin1)
    Headers=@{'Content-Type'='application/json'}
}
try {
    $oracleUrl='https://www.oracle.com/docs/tech/security-alerts/cpuapr2026csaf.json'
    $decoded=ConvertFrom-CWHttpResponse $response -Url $oracleUrl
    Assert-Http ($decoded -ceq ('{"names":["Joakim B'+[char]0xfc+'low"]}') -and (ConvertFrom-CWJsonText $decoded).names[0] -ceq ('Joakim B'+[char]0xfc+'low')) 'The published Oracle name must decode identically on both engines'
    $otherName = 'Marcos D' + [char]0xed + 'az Casti' + [char]0xf1 + 'eiras'
    $otherUrl = 'https://www.oracle.com/docs/tech/security-alerts/cpuoct2024csaf.json'
    $otherBytes = [Text.Encoding]::GetEncoding(28591).GetBytes($otherName)
    Assert-Http ((ConvertFrom-CWHttpResponse @{Content=$otherBytes} -Url $otherUrl) -ceq $otherName) 'The two Latin-1 bytes in the October 2024 document must decode together.'
    foreach ($case in @(
        @{ Url='https://example.invalid/fixture.json'; Type='application/json'; Bytes=$latin1 }
        @{ Url=$oracleUrl; Type='application/json; charset=utf-8'; Bytes=$latin1 }
        @{ Url=$oracleUrl; Type='application/json'; Bytes=[byte[]]@($latin1 + 0xff) }
    )) {
        $failed=$false
        try { $null=ConvertFrom-CWHttpResponse @{Content=$case.Bytes;Headers=@{'Content-Type'=$case.Type}} -Url $case.Url } catch { $failed=$true }
        Assert-Http $failed 'Other sources, declared UTF-8, and additional corruption in the Oracle file must fail decoding.'
    }
} finally { $response.RawContentStream.Dispose() }
$fixture.Content=[Text.Encoding]::UTF8.GetBytes($expected)
$actual=Invoke-CWHttpText -Url 'https://example.invalid/fixture.json' -ClientState $client
Assert-Http ($actual -ceq $expected) 'UTF-8 byte responses must decode to text, not decimal byte numbers'
Assert-Http ((ConvertFrom-CWJsonText $actual).score -eq 9.8) 'decoded HTTP JSON must remain parseable'

$fixture.Content=[byte[]](@(0xef,0xbb,0xbf)+[Text.Encoding]::UTF8.GetBytes($expected))
Assert-Http ((Invoke-CWHttpText -Url 'https://example.invalid/fixture.json' -ClientState $client) -ceq $expected) 'UTF-8 BOM bytes must not break JSON parsing'
$fixture.Content=([string][char]0xfeff)+$expected
Assert-Http ((Invoke-CWHttpText -Url 'https://example.invalid/fixture.json' -ClientState $client) -ceq $expected) 'a decoded BOM string must normalize identically'

# An undecoded compressed response must fail explicitly, including truncated gzip.
$memory=New-Object IO.MemoryStream
$gzip=New-Object IO.Compression.GZipStream($memory,[IO.Compression.CompressionMode]::Compress,$true)
try {
    $bytes=[Text.Encoding]::UTF8.GetBytes($expected)
    $gzip.Write($bytes,0,$bytes.Length)
} finally {$gzip.Dispose()}
$fixture.Content=$memory.ToArray();$memory.Dispose()
$gzipRejected=$false
try {Invoke-CWHttpText -Url 'https://example.invalid/fixture.json' -ClientState $client | Out-Null} catch {$gzipRejected=$_.Exception.Message -match 'gzip'}
Assert-Http $gzipRejected 'raw gzip must not bypass the HTTP text response contract'
$fixture.Content=[byte[]]@(0x1f,0x8b,0x08)
. (Join-Path $PSScriptRoot '../src/RedHat.ps1')
$fetchJson={param($Url) ConvertFrom-CWJsonText (Invoke-CWHttpText -Url $Url -ClientState $client)}
$truncatedRejected=$false
try {Get-RedHatCandidates -FetchJson $fetchJson | Out-Null} catch {$truncatedRejected=$_.Exception.Message -match 'gzip'}
Assert-Http $truncatedRejected 'truncated raw gzip must not become a successful empty Red Hat snapshot'

$fixture.Content=$expected
Assert-Http ((Invoke-CWHttpText -Url 'https://example.invalid/fixture.json' -ClientState $client) -ceq $expected) 'ordinary string responses must be preserved'

$fixture.Mode='Failure';$fixture.Calls=0;$fixture.Sleeps=0
$message=''
try {Invoke-CWHttpText -Url 'https://example.invalid/fixture.json' -ClientState $client | Out-Null} catch {$message=$_.Exception.Message}
Assert-Http ($message -eq 'Identifiable original transport failure') 'exceptions without Response must preserve the original error'
Assert-Http ($fixture.Calls -eq 4 -and $fixture.Sleeps -eq 3) 'retryable transport errors must make bounded retries without masking the error'
Write-Host 'PASS: HTTP decoding, scoped Oracle charset exception, raw gzip rejection, BOM handling and original exception preservation'
