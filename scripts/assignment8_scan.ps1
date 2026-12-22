# Assignment 8 evidence scan. Run from the project root while `php artisan serve` is running:
#   powershell -ExecutionPolicy Bypass -File scripts\assignment8_scan.ps1
# Output is shown on screen and saved to assignment8_scan_output.txt (do NOT submit it without redacting secrets).
param([string]$BaseUrl = "http://127.0.0.1:8000")
$out = "assignment8_scan_output.txt"
"Assignment 8 scan - $(Get-Date -Format s) - $BaseUrl" | Out-File $out -Encoding utf8
function Log($t) { $t | Tee-Object -FilePath $out -Append }
function Show($matches) {
    if (-not $matches) { Log "  (no matches)"; return }
    $matches | ForEach-Object { Log ("  {0}:{1}: {2}" -f ($_.Path -replace [regex]::Escape((Get-Location).Path + "\"), ""), $_.LineNumber, $_.Line.Trim()) }
}

Log "`n=== PHASE 1.1  Hardcoded credential patterns in application code ==="
$code = Get-ChildItem app, config, routes, bootstrap, database, resources -Recurse -File -Include *.php, *.js, *.sql -ErrorAction SilentlyContinue
$patterns = @(
    'password\s*=\s*["''][^"'']{4,}["'']',
    'secret\s*=\s*["''][^"'']{4,}["'']',
    'api[_-]?key\s*=\s*["'']',
    'base64:[A-Za-z0-9+/=]{20,}',
    'IDENTIFIED BY\s+''(?!CHANGE_ME|__)[^'']+'''
)
foreach ($p in $patterns) { Log "pattern: $p"; Show ($code | Select-String -Pattern $p) }

Log "`n=== PHASE 1.1  How configuration is read (env() only inside config/, config() elsewhere) ==="
Log "env() calls outside config/ (expect none):"
Show (Get-ChildItem app, routes, resources -Recurse -File -Include *.php -ErrorAction SilentlyContinue | Select-String -Pattern '\benv\(')
Log "config() calls in app/:"
Show (Get-ChildItem app -Recurse -File -Include *.php | Select-String -Pattern 'config\(')

Log "`n=== PHASE 1.2  Backup / dump / temp files anywhere in the project (excluding vendor, node_modules) ==="
$bk = Get-ChildItem -Recurse -Force -File -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notmatch '\\(vendor|node_modules|\.git)\\' -and $_.Name -match '(\.(bak|old|orig|save|swp|zip|tar|gz|7z|rar|dump)|~)$' -or $_.Name -match '^backup' }
if ($bk) { $bk | ForEach-Object { Log "  $($_.FullName)" } } else { Log "  (none)" }
Log "SQL files (should only be in database\):"
Get-ChildItem -Recurse -File -Filter *.sql -ErrorAction SilentlyContinue | Where-Object { $_.FullName -notmatch '\\vendor\\' } | ForEach-Object { Log "  $($_.FullName)" }
Log "Files under public\ that look like backups or secrets (expect none):"
$pb = Get-ChildItem public -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '(\.(bak|old|orig|save|swp|sql|zip|tar|gz|7z|rar|dump|log|env)|~)$' -or $_.Name -eq '.env' }
if ($pb) { $pb | ForEach-Object { Log "  $($_.FullName)" } } else { Log "  (none)" }
Log ".gitignore lines for .env / backups:"
Show (Select-String -Path .gitignore -Pattern '^\.env|\*\.bak|\*\.zip|\*\.swp|\*~')

Log "`n=== PHASE 1.3  Secrets and comments in static content ==="
Log "Secret patterns under public\ (expect none):"
Show (Get-ChildItem public -Recurse -File -Include *.html, *.js, *.css -ErrorAction SilentlyContinue | Select-String -Pattern 'password|secret|api[_-]?key|APP_KEY|DB_PASSWORD|base64:' -CaseSensitive:$false)
Log "HTML comments in our own Blade views (expect none):"
Show (Get-ChildItem resources\views\transfer.blade.php, resources\views\stepup.blade.php, resources\views\admin\review.blade.php, resources\views\errors -Recurse -File -ErrorAction SilentlyContinue | Select-String -Pattern '<!--')

Log "`n=== PHASE 2.2/2.3  File and path handling with variable input in app code (expect none) ==="
$fileOps = 'Storage::', 'file_get_contents', 'fopen\(', 'readfile', 'file_put_contents', 'unlink\(', 'response\(\)->download', '->file\(', '\binclude(_once)?\b', '\brequire(_once)?\s*\(?\s*\$', 'move\(', 'storeAs\(', 'getClientOriginalName'
foreach ($p in $fileOps) { Log "pattern: $p"; Show (Get-ChildItem app, routes -Recurse -File -Include *.php | Select-String -Pattern $p) }

Log "`n=== PHASE 3.1  Client-side scripts in our own views (expect none) ==="
Show (Get-ChildItem resources\views\transfer.blade.php, resources\views\stepup.blade.php, resources\views\admin\review.blade.php -ErrorAction SilentlyContinue | Select-String -Pattern '<script|\son(click|submit|change)\s*=')

Log "`n=== PHASE 2.1 / 1.2  HTTP probes against $BaseUrl (expect 404 or 403, never 200) ==="
$paths = '/.env', '/.env.example', '/.git/config', '/composer.json', '/composer.lock', '/artisan', '/phpunit.xml',
    '/vendor/', '/vendor/autoload.php', '/app/', '/app/Models/User.php', '/config/database.php', '/storage', '/storage/',
    '/storage/logs/laravel.log', '/resources/views', '/resources/views/transfer.blade.php', '/database/',
    '/database/hardening/mysql_least_privilege.sql', '/app.zip', '/backup.zip', '/backup.sql', '/index.php.bak', '/index.php~',
    '/transfer/..%2f..%2f.env/verify', '/%2e%2e/%2e%2e/.env'
foreach ($p in $paths) {
    $u = $BaseUrl + $p
    try { $r = Invoke-WebRequest -Uri $u -UseBasicParsing -MaximumRedirection 0 -ErrorAction Stop; $code = [int]$r.StatusCode; $body = $r.Content }
    catch {
        if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode; $body = "" }
        else { $code = "no-response"; $body = "" }
    }
    $flag = if ($code -eq 200) { "  <-- CHECK" } else { "" }
    $leak = if ($body -match 'DB_PASSWORD|APP_KEY|<\?php') { "  <-- CONTENT LEAK" } else { "" }
    Log ("  {0,-48} {1}{2}{3}" -f $p, $code, $flag, $leak)
}

Log "`n=== PHASE 1.3  View-source check of public pages (secrets / comments) ==="
foreach ($p in '/', '/login', '/register') {
    try {
        $r = Invoke-WebRequest -Uri ($BaseUrl + $p) -UseBasicParsing -ErrorAction Stop
        $c = ([regex]::Matches($r.Content, '<!--')).Count
        $s = [regex]::IsMatch($r.Content, 'DB_PASSWORD|APP_KEY|base64:[A-Za-z0-9+/=]{20,}')
        Log ("  {0,-12} status {1}  html-comments: {2}  secret-like text: {3}" -f $p, $r.StatusCode, $c, $s)
    } catch { Log "  $p : could not fetch ($($_.Exception.Message))" }
}
Log "`nScan complete. Output saved to $out"
