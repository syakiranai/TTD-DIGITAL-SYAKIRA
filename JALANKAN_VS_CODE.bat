@echo off
cd /d "%~dp0"
echo Memasang dependensi VeriSignCV...
call npm.cmd install --legacy-peer-deps
if errorlevel 1 (
  echo Gagal memasang dependensi. Anda tetap bisa membuka VeriSignCV_Offline.html langsung di browser!
  pause
  exit /b 1
)
echo Menjalankan server di http://localhost:3000 ...
start http://localhost:3000
call npm.cmd run dev
pause
