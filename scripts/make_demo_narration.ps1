# 用 SAPI 把 shots.json 的解说逐段合成 16bit/22.05kHz 单声道 wav
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Speech

$root = "E:\工作\graphrag-vuln"
$shots = Get-Content -Raw -Encoding UTF8 (Join-Path $root "_video\shots.json") | ConvertFrom-Json
$aud = Join-Path $root "_video\audio"
New-Item -ItemType Directory -Force -Path $aud | Out-Null

$synth = New-Object System.Speech.Synthesis.SpeechSynthesizer
$voice = $synth.GetInstalledVoices() | Where-Object { $_.VoiceInfo.Name -like "*Huihui*" } | Select-Object -First 1
if (-not $voice) { $voice = $synth.GetInstalledVoices() | Where-Object { $_.Enabled } | Select-Object -First 1 }
$synth.SelectVoice($voice.VoiceInfo.Name)
$synth.Rate = 0
$synth.Volume = 100
$fmt = New-Object System.Speech.AudioFormat.SpeechAudioFormatInfo(
  22050,
  [System.Speech.AudioFormat.AudioBitsPerSample]::Sixteen,
  [System.Speech.AudioFormat.AudioChannel]::Mono)

"voice = $($voice.VoiceInfo.Name)"
foreach ($s in $shots) {
  $p = Join-Path $aud ("s{0:d2}.wav" -f [int]$s.i)
  if (Test-Path $p) { Remove-Item $p -Force }
  $synth.SetOutputToWaveFile($p, $fmt)
  $synth.Speak([string]$s.narration)
  $synth.SetOutputToNull()
  $fi = Get-Item $p
  "{0}  {1,7:N1} KB  {2} 字" -f $fi.Name, ($fi.Length / 1kb), $s.narration.Length
}
$synth.Dispose()
"---- 完成 ----"