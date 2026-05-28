# ===============================================================
# McHarkBusa - Hayabusa Filter
# Filters a single Hayabusa CSV using built-in rules below.
# No baseline CSV needed.
#
# Columns (by letter reference):
#   A = Timestamp      B = RuleTitle     C = Level
#   D = Computer       E = Channel       F = EventID
#   G = RecordID       H = Details       I = ExtraFieldInfo
#
# Usage:
#   .\McHarkBusa.ps1
#   .\McHarkBusa.ps1 -InputCSV ".\hayabusa_results.csv"
# ===============================================================

param(
    [string]$InputCSV    = ".\hayabusa_results.csv",
    [string]$OutputCSV   = ".\needs_review.csv",
    [string]$FilteredCSV = ".\filtered_out.csv"
)

# ===============================================================
#
#   FILTER RULES - EDIT THIS SECTION
#
#   Each rule is a hashtable with:
#     Column  - Column letter (A-I) or column name
#                 A=Timestamp  B=RuleTitle  C=Level  D=Computer
#                 E=Channel    F=EventID    G=RecordID
#                 H=Details    I=ExtraFieldInfo
#     Pattern - The value to match. Supports wildcards:
#                 *CyberCNS*        = contains CyberCNS anywhere
#                 *Program Files*   = contains Program Files anywhere
#                 CyberCNS*         = starts with CyberCNS
#                 *CyberCNS         = ends with CyberCNS
#                 CyberCNS          = exact match only
#     Note    - Description of why this is filtered (shown in output)
#
#   A row is filtered out if ANY rule matches.
#   Matching is case-insensitive.
#
# ===============================================================
$FilterRules = @(

    # ---------------------------
    # CyberCNS - Known good agent
    # ---------------------------
    @{ Column = "H"; Pattern = "*CyberCNS*";                    Note = "CyberCNS agent activity" }
    @{ Column = "I"; Pattern = "*CyberCNS*";                    Note = "CyberCNS agent activity" }
    @{ Column = "H"; Pattern = "*cybercns*";                    Note = "CyberCNS agent activity (lowercase)" }

    # ---------------------------
    # Windows Defender - Legitimate scheduled scans
    # ---------------------------
    @{ Column = "B"; Pattern = "Windows Defender*";             Note = "Windows Defender scheduled activity" }

    # ---------------------------
    # Ntdsutil - Known backup process (hourly scheduled task)
    # ---------------------------
    @{ Column = "H"; Pattern = "*ntds.dit*";                    Note = "Ntdsutil scheduled backup - known good" }

    # ---------------------------
    # Azure / Microsoft cloud agents
    # ---------------------------
    @{ Column = "H"; Pattern = "*WindowsAzure*";                Note = "Azure monitoring agent" }
    @{ Column = "H"; Pattern = "*MicrosoftAzure*";              Note = "Azure monitoring agent" }
    @{ Column = "H"; Pattern = "*AzureAD*";                     Note = "Azure AD sync activity" }

    # ---------------------------
    # Google Chrome updates
    # ---------------------------
    @{ Column = "H"; Pattern = "*GoogleUpdater*";               Note = "Google Chrome updater" }
    @{ Column = "H"; Pattern = "*Google\Update*";               Note = "Google Update service" }
    # @{ Column = "H"; Pattern = "*Scriptblock*";                 Note = "TESTER MCTESTER" }
    
    # ---------------------------
    # Example: Filter specific EventID
    # Uncomment and edit as needed
    # ---------------------------
    # @{ Column = "F"; Pattern = "4688";                        Note = "Process creation noise" }

    # ---------------------------
    # Example: Filter specific computer
    # Uncomment and edit as needed
    # ---------------------------
    # @{ Column = "D"; Pattern = "COMPUTER-DC01*";                Note = "COMPUTER-DC01 baseline noise" }

    # ---------------------------
    # Example: Filter specific rule title
    # Uncomment and edit as needed
    # ---------------------------
    # @{ Column = "B"; Pattern = "NTLMv1 Logon*";              Note = "NTLMv1 known legacy device" }

)
# ===============================================================
#   END OF FILTER RULES
# ===============================================================


Write-Host @"

 ██╗  ██╗ █████╗ ██████╗ ██╗  ██╗██╗███╗   ██╗███████╗
 ██║  ██║██╔══██╗██╔══██╗██║ ██╔╝██║████╗  ██║██╔════╝
 ███████║███████║██████╔╝█████╔╝ ██║██╔██╗ ██║███████╗
 ██╔══██║██╔══██║██╔══██╗██╔═██╗ ██║██║╚██╗██║╚════██║
 ██║  ██║██║  ██║██║  ██║██║  ██╗██║██║ ╚████║███████║
 ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝╚═╝  ╚═══╝╚══════╝

   Hayabusa Filter // Harkins Collector
   Built-in rules. One CSV in. Two CSVs out.

"@ -ForegroundColor Cyan

# -------------------------------------------------------
# Column letter to name map
# -------------------------------------------------------
$ColumnMap = @{
    "A" = "Timestamp"
    "B" = "RuleTitle"
    "C" = "Level"
    "D" = "Computer"
    "E" = "Channel"
    "F" = "EventID"
    "G" = "RecordID"
    "H" = "Details"
    "I" = "ExtraFieldInfo"
}

function Resolve-ColumnName {
    param([string]$Col)
    $upper = $Col.Trim().ToUpper()
    if ($ColumnMap.ContainsKey($upper)) {
        return $ColumnMap[$upper]
    }
    # Passed as a column name directly
    return $Col.Trim()
}

# -------------------------------------------------------
# Validate input
# -------------------------------------------------------
Write-Host "[*] Loading input CSV..." -ForegroundColor Yellow

if (!(Test-Path $InputCSV)) {
    Write-Host "[-] Input CSV not found: $InputCSV" -ForegroundColor Red
    Write-Host "    Usage: .\McHarkBusa.ps1 -InputCSV `".\yourfile.csv`"" -ForegroundColor Yellow
    exit 1
}

$AllRows = Import-Csv $InputCSV
Write-Host "[+] Rows loaded: $($AllRows.Count)" -ForegroundColor Green

# -------------------------------------------------------
# Print active filter rules summary
# -------------------------------------------------------
Write-Host "`n[*] Active filter rules: $($FilterRules.Count)" -ForegroundColor Cyan
foreach ($rule in $FilterRules) {
    $colName = Resolve-ColumnName -Col $rule.Column
    Write-Host ("    Col {0,-18} Pattern: {1,-40} // {2}" -f "[$($rule.Column)=$colName]", $rule.Pattern, $rule.Note) -ForegroundColor DarkGray
}

# -------------------------------------------------------
# Context extractor
# Strips wildcards from the pattern to get the literal
# search term, then finds it in the cell value and returns
# 20 characters before and after the match.
# -------------------------------------------------------
function Get-MatchContext {
    param(
        [string]$CellValue,
        [string]$Pattern,
        [int]$ContextChars = 20
    )

    # Strip leading/trailing wildcards to get the literal needle
    $needle = $Pattern.TrimStart('*').TrimEnd('*')

    if ([string]::IsNullOrWhiteSpace($needle)) {
        # Wildcard-only pattern — just return truncated cell value
        if ($CellValue.Length -le ($ContextChars * 2)) { return $CellValue }
        return $CellValue.Substring(0, $ContextChars * 2) + "..."
    }

    # Case-insensitive search for the needle in the cell
    $idx = $CellValue.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase)

    if ($idx -lt 0) {
        # Pattern didn't match as a simple substring (e.g. mid-wildcard pattern)
        # Fall back to returning the first 40 chars of the cell
        if ($CellValue.Length -le ($ContextChars * 2)) { return $CellValue }
        return $CellValue.Substring(0, $ContextChars * 2) + "..."
    }

    # Calculate start/end with boundary checks
    $start  = [Math]::Max(0, $idx - $ContextChars)
    $end    = [Math]::Min($CellValue.Length, $idx + $needle.Length + $ContextChars)
    $length = $end - $start

    $excerpt = $CellValue.Substring($start, $length)

    # Add ellipsis indicators if we truncated
    if ($start -gt 0)                    { $excerpt = "..." + $excerpt }
    if ($end -lt $CellValue.Length)      { $excerpt = $excerpt + "..." }

    return $excerpt
}

# -------------------------------------------------------
# Apply filters
# -------------------------------------------------------
Write-Host "`n[*] Applying filters..." -ForegroundColor Yellow

$NeedsReview  = [System.Collections.Generic.List[object]]::new()
$FilteredOut  = [System.Collections.Generic.List[object]]::new()

foreach ($row in $AllRows) {
    $matched       = $false
    $matchedRule   = $null
    $matchedCol    = $null
    $matchedValue  = $null

    foreach ($rule in $FilterRules) {
        $colName = Resolve-ColumnName -Col $rule.Column

        # Skip if column doesn't exist in this CSV
        if ($null -eq $row.PSObject.Properties[$colName]) { continue }

        $cellValue = $row.$colName

        if ($cellValue -like $rule.Pattern) {
            $matched      = $true
            $matchedRule  = $rule
            $matchedCol   = $colName
            $matchedValue = $cellValue
            break
        }
    }

    if ($matched) {
        # Build context snippet — 20 chars before/after the matched pattern
        $context = Get-MatchContext -CellValue $matchedValue -Pattern $matchedRule.Pattern

        # Capture values for calculated columns before Select-Object
        $reasonText  = "$($matchedRule.Note) [Col:$matchedCol Pattern:$($matchedRule.Pattern)]"
        $contextText = $context

        $rowCopy = $row | Select-Object *,
            @{ Name = "FilterReason";  Expression = { $reasonText  } },
            @{ Name = "FilterContext"; Expression = { $contextText } }

        $FilteredOut.Add($rowCopy)
    } else {
        $NeedsReview.Add($row)
    }
}

# -------------------------------------------------------
# Export
# -------------------------------------------------------
Write-Host "`n[*] Exporting results..." -ForegroundColor Yellow

if ($NeedsReview.Count -gt 0) {
    $NeedsReview | Export-Csv -Path $OutputCSV -NoTypeInformation
    Write-Host "[+] Needs review  --> $OutputCSV ($($NeedsReview.Count) rows)" -ForegroundColor Green
} else {
    Write-Host "[+] All rows matched a filter rule - nothing left to review" -ForegroundColor Green
}

if ($FilteredOut.Count -gt 0) {
    $FilteredOut | Export-Csv -Path $FilteredCSV -NoTypeInformation
    Write-Host "[+] Filtered out  --> $FilteredCSV ($($FilteredOut.Count) rows)" -ForegroundColor Gray
}

# -------------------------------------------------------
# Breakdown: what rules triggered the most
# -------------------------------------------------------
if ($FilteredOut.Count -gt 0) {
    Write-Host "`n[*] Filter Rule Hit Breakdown:" -ForegroundColor Cyan
    $FilteredOut | Group-Object FilterReason | Sort-Object Count -Descending | ForEach-Object {
        Write-Host ("    [{0,5}]  {1}" -f $_.Count, $_.Name) -ForegroundColor DarkGray
    }
}

# -------------------------------------------------------
# Breakdown: what needs review by RuleTitle
# -------------------------------------------------------
if ($NeedsReview.Count -gt 0) {
    Write-Host "`n[!] Needs Review - Breakdown by Rule Title:" -ForegroundColor Red
    $NeedsReview | Group-Object RuleTitle | Sort-Object Count -Descending | ForEach-Object {
        Write-Host ("    [{0,5}]  {1}" -f $_.Count, $_.Name) -ForegroundColor Yellow
    }
}

# -------------------------------------------------------
# Summary
# -------------------------------------------------------
$pct = if ($AllRows.Count -gt 0) { [math]::Round(($FilteredOut.Count / $AllRows.Count) * 100, 1) } else { 0 }

Write-Host "`n============================================" -ForegroundColor Cyan
Write-Host "  FILTER SUMMARY" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  Total input rows     : $($AllRows.Count)"
Write-Host "  Filtered out (noise) : $($FilteredOut.Count)" -ForegroundColor Gray
Write-Host "  Needs review         : $($NeedsReview.Count)" -ForegroundColor $(if ($NeedsReview.Count -gt 0) {"Red"} else {"Green"})
Write-Host "  Noise reduction      : $pct%" -ForegroundColor Gray
Write-Host "============================================`n" -ForegroundColor Cyan
