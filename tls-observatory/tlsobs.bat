@echo off
REM Helper script để chạy tlsobs client kết nối vào local API
docker run --rm -i --network tls-observatory_default mozilla/tls-observatory:1.3.20 tlsobs -observatory http://api:8083 %*
