$ErrorActionPreference = 'Stop'
$version = '1.4.0'
$url = "https://github.com/nguyenthanhnhatphat/vibecodesecurity/archive/refs/tags/v$version.zip"

python -m pip install --no-cache-dir $url
