# Helper PowerShell script để chạy tlsobs client kết nối vào local API
param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ArgsList
)

docker run --rm -i --network tls-observatory_default mozilla/tls-observatory:1.3.20 tlsobs -observatory http://api:8083 @ArgsList
