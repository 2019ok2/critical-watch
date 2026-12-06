function ConvertFrom-CWResponseBytes {
    param([byte[]]$Bytes, [uri]$Url, [string]$ContentType)
    $utf8 = [Text.UTF8Encoding]::new($false, $true)
    try { return $utf8.GetString($Bytes) }
    catch {
        $errorDetail = $_.Exception.GetBaseException()
        if ($errorDetail -isnot [Text.DecoderFallbackException] -or $null -eq $Url -or
            $Url.AbsoluteUri -cnotmatch '^https://www\.oracle\.com/(?:docs/tech|a/tech/docs)/security-alerts/(cpuapr2026csaf|cpuoct2024csaf)\.json$' -or
            $ContentType -match 'charset\s*=') { throw }
        # The two published CSAFs each contain one Latin-1 name. Locate its
        # exact byte sequence, then decode every other byte strictly as UTF-8.
        $name = if ($Matches[1] -ceq 'cpuapr2026csaf') { 'Joakim B' + [char]0xfc + 'low' }
            else { 'Marcos D' + [char]0xed + 'az Casti' + [char]0xf1 + 'eiras' }
        $index = [Text.Encoding]::GetEncoding(28591).GetString($Bytes).IndexOf($name, [StringComparison]::Ordinal)
        if ($index -lt 0) { throw }
        $end = $index + $name.Length
        return $utf8.GetString($Bytes, 0, $index) + $name + $utf8.GetString($Bytes, $end, $Bytes.Length - $end)
    }
}

function ConvertFrom-CWHttpResponse {
    param([Parameter(Mandatory=$true)]$Response, [uri]$Url)

    if ($Response -is [Collections.IDictionary]) {
        if (-not $Response.Contains('Content')) {throw 'HTTP response did not contain a Content value.'}
        $content=$Response['Content']
        $stream=$Response['RawContentStream']
        $headers=$Response['Headers']
    }
    else {
        $property=$Response.PSObject.Properties['Content']
        if ($null -eq $property) {throw 'HTTP response did not contain a Content value.'}
        $content=$property.Value
        $streamProperty=$Response.PSObject.Properties['RawContentStream']
        $stream=$null
        if ($streamProperty) { $stream=$streamProperty.Value }
        $headerProperty=$Response.PSObject.Properties['Headers']
        $headers=$null
        if ($headerProperty) { $headers=$headerProperty.Value }
    }
    if ($null -eq $content) {return ''}

    # Windows PowerShell may decode UTF-8 JSON as Latin-1 when charset is
    # absent. ToArray reads the full response without moving the stream.
    $contentType=if ($headers) { $headers['Content-Type'] -join ';' }
    if ($content -is [string] -and $stream -is [IO.MemoryStream]) {
        if ($contentType -notmatch 'charset\s*=' -or $contentType -match 'charset\s*=\s*["'']?utf-?8\b') {
            $content=$stream.ToArray()
        }
    }
    if ($content -is [byte[]]) {
        if ($content.Length -ge 2 -and $content[0] -eq 0x1f -and $content[1] -eq 0x8b) {
            # Invoke-WebRequest normally handles HTTP Content-Encoding. Do not
            # independently accept a partial gzip stream as a successful empty body.
            throw [IO.InvalidDataException]::new('Received undecoded gzip bytes. Expected an HTTP-decoded text response; check Content-Encoding or request isCompressed=false.')
        }
        else {$text=ConvertFrom-CWResponseBytes $content -Url $Url -ContentType $contentType}
    }
    elseif ($content -is [string]) {$text=[string]$content}
    else {throw ('Unsupported HTTP content type: '+$content.GetType().FullName)}

    # Encoding.GetString retains a UTF-8 BOM; JSON readers need the text without it.
    return $text.TrimStart([char[]]@([char]0xfeff))
}
