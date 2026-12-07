param(
    [string]$OutputRoot = ("H:\dga\processed\training-batch-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss')),
    [int]$MaltrailPerYear = 10000,
    [int]$KasperskyTrain = 5000,
    [int]$KasperskyHoldout = 1250,
    [int]$Seed = 27,
    [int]$DatasetVersion = 1,
    [int]$CandidateVersion = 1,
    [switch]$SkipKasperskyExport,
    [switch]$SkipDatasetPreparation,
    [switch]$SkipTraining,
    [switch]$Tune
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$processedRoot = (Resolve-Path 'H:\dga\processed').Path
$resolvedOutput = [System.IO.Path]::GetFullPath($OutputRoot)
if (-not $resolvedOutput.StartsWith($processedRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "OutputRoot must stay under H:\dga\processed: $resolvedOutput"
}
$relative = $resolvedOutput.Substring($processedRoot.Length).TrimStart('\') -replace '\\', '/'
$containerRoot = "/hdata/processed/$relative"
$kasperskyHosts = Join-Path $resolvedOutput 'kaspersky_latest_hosts.tsv'
$datasetDir = Join-Path $resolvedOutput "dataset-v$DatasetVersion"
$modelDir = Join-Path $resolvedOutput "model-candidates-v$CandidateVersion"
$comparisonDir = 'H:\dga\processed\2026-existing-model-baseline-20261202\data'

function Invoke-DockerStage([string[]]$Arguments) {
    & docker @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Docker stage failed with exit code $LASTEXITCODE"
    }
}

if (-not (Test-Path -LiteralPath $resolvedOutput)) {
    New-Item -ItemType Directory -Path $resolvedOutput | Out-Null
}
if (-not (Test-Path -LiteralPath $comparisonDir)) {
    throw "Frozen 2026 baseline comparison set is missing: $comparisonDir"
}

if (-not $SkipKasperskyExport) {
    if (Test-Path -LiteralPath $kasperskyHosts) { throw "Refusing to overwrite $kasperskyHosts" }
    Write-Host 'Exporting only hostnames from the newest Kaspersky URL feed files (SSH host verification stays enabled).'
    & python (Join-Path $PSScriptRoot 'export_latest_kaspersky_hosts.py') --output $kasperskyHosts
    if ($LASTEXITCODE -ne 0) { throw "Kaspersky export failed with exit code $LASTEXITCODE" }
} elseif (-not (Test-Path -LiteralPath $kasperskyHosts)) {
    throw "SkipKasperskyExport requires an existing host export: $kasperskyHosts"
}

$mounts = @(
    'run', '--rm',
    '-v', "$($repo -replace '\\','/'):/app",
    '-v', 'H:/dga:/hdata',
    '-w', '/app', 'nkamg-dga:27d-v1'
)

if (-not $SkipDatasetPreparation) {
    if (Test-Path -LiteralPath $datasetDir) { throw "Refusing to overwrite dataset output: $datasetDir" }
    Write-Host 'Building full-year, domain-deduplicated 2025/2026 and latest-Kaspersky datasets.'
    $dockerArguments = $mounts + @(
        'python3', '-u', 'scripts/prepare_training_batch.py',
        '--maltrail-2025', '/hdata/processed/2025-domain-candidates/domain_candidates_2025.csv.gz',
        '--maltrail-2026', '/hdata/processed/2026-domain-candidates/domain_candidates_2026.csv.gz',
        '--kaspersky-hosts', ("$containerRoot/kaspersky_latest_hosts.tsv"),
        '--tranco', '/hdata/top-1m.csv',
        '--cisco', '/hdata/white_sources/cisco_umbrella_top1m.csv',
        '--majestic', '/hdata/white_sources/majestic_million.csv',
        '--frozen-comparison-raw', '/hdata/processed/2026-existing-model-baseline-20261202/data/holdout_raw.csv',
        '--maltrail-per-year', "$MaltrailPerYear",
        '--kaspersky-train', "$KasperskyTrain",
        '--kaspersky-holdout', "$KasperskyHoldout",
        '--seed', "$Seed",
        '--output', ("$containerRoot/dataset-v$DatasetVersion")
    )
    Invoke-DockerStage $dockerArguments
} elseif (-not (Test-Path -LiteralPath (Join-Path $datasetDir 'manifest.json'))) {
    throw "SkipDatasetPreparation requires a completed dataset manifest: $datasetDir"
}

if (-not $SkipTraining) {
    if (Test-Path -LiteralPath $modelDir) { throw "Refusing to overwrite candidate model output: $modelDir" }
    Write-Host 'Freshly training all ten models; writing isolated candidates and comparing on the frozen 2026 baseline set.'
    $dockerArguments = $mounts + @(
        'python3', '-u', 'scripts/train_all_models_pilot.py',
        '--train-features', ("$containerRoot/dataset-v$DatasetVersion/train_features_27d.csv"),
        '--holdout-features', ("$containerRoot/dataset-v$DatasetVersion/holdout_features_27d.csv"),
        '--train-lstm', ("$containerRoot/dataset-v$DatasetVersion/train_lstm.csv"),
        '--holdout-lstm', ("$containerRoot/dataset-v$DatasetVersion/holdout_lstm.csv"),
        '--holdout-groups', ("$containerRoot/dataset-v$DatasetVersion/holdout_groups.csv"),
        '--comparison-holdout-features', '/hdata/processed/2026-existing-model-baseline-20261202/data/holdout_features_27d.csv',
        '--comparison-holdout-lstm', '/hdata/processed/2026-existing-model-baseline-20261202/data/holdout_lstm.csv',
        '--output', ("$containerRoot/model-candidates-v$CandidateVersion"),
        '--seed', "$Seed"
    )
    if ($Tune) { $dockerArguments += '--tune' }
    Invoke-DockerStage $dockerArguments
} elseif (-not (Test-Path -LiteralPath (Join-Path $modelDir 'metrics.json'))) {
    throw "SkipTraining requires completed model metrics: $modelDir"
}

Write-Host "Training batch finished. Dataset: $datasetDir ; model candidates: $modelDir"
