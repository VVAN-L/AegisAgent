param(
  [ValidateSet('python','node','go','go124','go125','rust','java','universal','all')]
  [string]$Name = 'all'
)

$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..')

$images = [ordered]@{
  python    = @{ Path = 'python';    Tag = 'aegisagent-python:3.12-bookworm' }
  node      = @{ Path = 'node';      Tag = 'aegisagent-node:22-bookworm' }
  go124     = @{ Path = 'go';        Tag = 'aegisagent-go:1.24-bookworm'; Args = @('GO_VERSION=1.24') }
  go125     = @{ Path = 'go';        Tag = 'aegisagent-go:1.25-bookworm'; Args = @('GO_VERSION=1.25') }
  rust      = @{ Path = 'rust';      Tag = 'aegisagent-rust:1-bookworm' }
  java      = @{ Path = 'java';      Tag = 'aegisagent-java:21-bookworm' }
  universal = @{ Path = 'universal'; Tag = 'aegisagent-universal:linux' }
}

$selected = if ($Name -eq 'all') {
  $images.Keys
} elseif ($Name -eq 'go') {
  @('go124', 'go125')
} else {
  @($Name)
}

foreach ($key in $selected) {
  $item = $images[$key]
  $context = Join-Path $root $item.Path
  Write-Host "Building $($item.Tag) from $context"
  $buildArgs = @()
  if ($item.ContainsKey('Args')) {
    foreach ($arg in @($item.Args)) {
      if ($arg) {
        $buildArgs += @('--build-arg', $arg)
      }
    }
  }
  docker build @buildArgs -t $item.Tag $context
}