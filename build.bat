@echo off
rem Builds dist\Ark.exe. Bump VERSION in app.py first (date + number, e.g. 2026.12.03.02).
cd /d "%~dp0"
python -m pip install -q pyinstaller pystray pillow openpyxl
python make_icons.py
for %%t in (test_*.py) do python %%t || exit /b 1
python -m PyInstaller --noconfirm --onefile --noconsole --name Ark --icon favicon.ico ^
  --hidden-import convert --hidden-import report --hidden-import sanitize --hidden-import model --hidden-import migrate --hidden-import fortigate_ir --hidden-import sophos --hidden-import asa --hidden-import paloalto --hidden-import huawei --hidden-import sonicwall --hidden-import names --hidden-import analyze --hidden-import support --hidden-import fgt --hidden-import refs --hidden-import batch --hidden-import errors --hidden-import simulate --hidden-import limits --hidden-import project ^
  --exclude-module numpy --exclude-module PIL._avif --exclude-module PIL.AvifImagePlugin ^
  --add-data "index.html;." --add-data "guide.html;." --add-data "logo.svg;." --add-data "logo-64.png;." --add-data "favicon.ico;." ^
  --add-data "schema\fortios_schema.json;schema" --add-data "schema\timezones.json;schema" ^
  launcher.py
echo.
echo Built dist\Ark.exe
