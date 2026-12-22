# Applies database\hardening\mysql_least_privilege.sql WITHOUT storing passwords in any file.
# Run from the project root:   powershell -ExecutionPolicy Bypass -File scripts\apply_db_privileges.ps1
# Needs the mysql client on PATH (Laragon: $env:Path = "C:\laragon\bin\mysql\mysql-8.4.3-winx64\bin;" + $env:Path)

function Read-Secret([string]$prompt) {
    $s = Read-Host $prompt -AsSecureString
    $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
    try { [Runtime.InteropServices.Marshal]::PtrToStringAuto($b) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b) }
}
function Sql-Escape([string]$v) { $v.Replace('\', '\\').Replace("'", "''") }

$app = Read-Secret "New password for secure_tx_app"
$mig = Read-Secret "New password for secure_tx_migrator"
if ($app.Length -lt 10 -or $mig.Length -lt 10) { Write-Error "Use passwords of at least 10 characters."; exit 1 }

$sql = (Get-Content database\hardening\mysql_least_privilege.sql -Raw).
    Replace('__APP_PASSWORD__', (Sql-Escape $app)).
    Replace('__MIGRATOR_PASSWORD__', (Sql-Escape $mig))
$sql | mysql -u root
if ($LASTEXITCODE -eq 0) { Write-Host "Done. Now put the new app password in .env as DB_PASSWORD=`"...`" and run: php artisan config:clear" }
else { Write-Error "mysql returned an error." }
