function ConvertFrom-CWResponseBytes {
    param([byte[]]$Bytes)
    try { return (New-Object Text.UTF8Encoding($false,$true)).GetString($Bytes) }
    catch {
        if ($_.Exception.GetBaseException() -isnot [Text.DecoderFallbackException]) { throw }
        # Oracle's cpuapr2026csaf.json is ASCII except one Latin-1 byte (0xFC in a
        # name) and declares no charset. Latin-1 maps every byte, so such a body
        # reads the same on both engines instead of failing the whole source.
        return [Text.Encoding]::GetEncoding(28591).GetString($Bytes)
    }
}

function ConvertFrom-CWHttpResponse {
    param([Parameter(Mandatory=$true)]$Response)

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
    if ($content -is [string] -and $stream -is [IO.MemoryStream]) {
        $contentType=if ($headers) { $headers['Content-Type'] -join ';' }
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
        else {$text=ConvertFrom-CWResponseBytes $content}
    }
    elseif ($content -is [string]) {$text=[string]$content}
    else {throw ('Unsupported HTTP content type: '+$content.GetType().FullName)}

    # Encoding.GetString retains a UTF-8 BOM; JSON readers need the text without it.
    return $text.TrimStart([char[]]@([char]0xfeff))
}
