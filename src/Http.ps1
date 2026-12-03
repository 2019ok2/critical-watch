function ConvertFrom-CWHttpResponse {
    param([Parameter(Mandatory=$true)]$Response)

    if ($Response -is [Collections.IDictionary]) {
        if (-not $Response.Contains('Content')) {throw 'HTTP response did not contain a Content value.'}
        $content=$Response['Content']
    }
    else {
        $property=$Response.PSObject.Properties['Content']
        if ($null -eq $property) {throw 'HTTP response did not contain a Content value.'}
        $content=$property.Value
    }
    if ($null -eq $content) {return ''}

    if ($content -is [byte[]]) {
        $utf8=New-Object Text.UTF8Encoding($false,$true)
        if ($content.Length -ge 2 -and $content[0] -eq 0x1f -and $content[1] -eq 0x8b) {
            # Invoke-WebRequest normally handles HTTP Content-Encoding. Do not
            # independently accept a partial gzip stream as a successful empty body.
            throw [IO.InvalidDataException]::new('Received undecoded gzip bytes. Expected an HTTP-decoded text response; check Content-Encoding or request isCompressed=false.')
        }
        else {$text=$utf8.GetString($content)}
    }
    elseif ($content -is [string]) {$text=[string]$content}
    else {throw ('Unsupported HTTP content type: '+$content.GetType().FullName)}

    # Encoding.GetString retains a UTF-8 BOM; JSON readers need the text without it.
    return $text.TrimStart([char[]]@([char]0xfeff))
}
