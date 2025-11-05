<# This PowerShell script automates the extraction of user details (User Principal Name, Employee ID, Job Title, Department, Location) from 
a specified Azure AD group using Microsoft Graph API, handling batch requests to mitigate rate limits and ensure scalability. It exports results 
to CSV files, logs failures separately, and integrates with Devo's API to update two lookup tables (keyed on UPN and Employee ID) for SIEM log 
enrichment, enhancing security investigations and alerting with identity context. #>

# Graph Config
$clientId = ""
$tenantId = ""
$thumbprint = ""
$groupId = "[AD Security Group ID]"
$outputPath = "GroupMembers.csv"
$failedPath = "MissingUsers.csv"
$batchSize = 20

# Devo Configuration
$domain = ""
$lookupName = ""
$token = ""
$uri = "https://api-us.devo.com/lookup-api/lookup/$domain/$lookupName/deploy-csv"

# Import modules
Import-Module Microsoft.Graph.Users
Import-Module Microsoft.Graph.Groups
Import-Module Microsoft.Graph.DirectoryObjects

# Connect to Graph
Write-Host "Connecting to Microsoft Graph..." -ForegroundColor Cyan

Connect-MgGraph `
	-ClientId $clientId `
	-TenantId $tenantId `
	-CertificateThumbprint $thumbprint

# Get group members
Write-Host "Getting members from group..." -ForegroundColor Cyan
$rawMembers = Get-MgGroupMember -GroupId $groupId -All

# Filter for user IDs
$userIds = $rawMembers | Where-Object { $_.AdditionalProperties["@odata.type"] -eq "#microsoft.graph.user" } | Select-Object -ExpandProperty Id

$total = $userIds.Count
$results = @()
$failedIds = @()

Write-Host "Processing $total users in batches of $batchSize..." -ForegroundColor Cyan

# Batch requests to Graph to prevent rate limit
for ($i = 0; $i -lt $total; $i += $batchSize) {
    $currentBatch = [math]::Ceiling($i / $batchSize) + 1
    $totalBatches = [math]::Ceiling($total / $batchSize)
    $percent = [int](($i / $total) * 100)

    Write-Progress -Activity "Exporting Users" -Status "Batch $currentBatch of $totalBatches" -PercentComplete $percent
    Write-Host "Processing batch $currentBatch of $totalBatches..." -ForegroundColor DarkGray
    Start-Sleep -Milliseconds 300

    $batchIds = $userIds[$i..([math]::Min($i + $batchSize - 1, $total - 1))]
    $requests = @()
    $idMap = @{}
    $index = 1

    foreach ($id in $batchIds) {
        $escapedUrl = "/users/$id`?`$select=userPrincipalName,employeeId,jobTitle,department,officeLocation"
        $requests += @{
            id     = "$index"
            method = "GET"
            url    = $escapedUrl
        }
        $idMap["$index"] = $id
        $index++
    }

    try {
        $response = Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/$batch' -Body @{ requests = $requests }

        foreach ($res in $response.responses) {
            $resId = $res.id
            $userId = $idMap[$resId]

            if ($res.status -eq 200) {
                $userPrincipalName = $res.body.'userPrincipalName'
                $employeeId = $res.body.'employeeId'

                $results += [PSCustomObject]@{
                    UserPrincipalName = $userPrincipalName
                    EmployeeId        = $employeeId
                    JobTitle          = $res.body.'jobTitle'
                    Department        = $res.body.'department'
                    Location          = $res.body.'officeLocation'
                }
            } else {
                Write-Warning "Error for user $userId (status $($res.status))"
                $failedIds += [PSCustomObject]@{ UserId = $userId; Status = $res.status }
            }
        }
    }
    catch {
        Write-Warning "Batch request failed at batch starting index $i"
    }
}

Write-Host "Exporting successful results to CSV..." -ForegroundColor Cyan
$results | Export-Csv -Path $outputPath -NoTypeInformation

if ($failedIds.Count -gt 0) {
    Write-Host "Exporting failed user IDs to CSV..." -ForegroundColor Yellow
    $failedIds | Export-Csv -Path $failedPath -NoTypeInformation
    Write-Host "Missing users saved to: $failedPath"
}

Write-Host "Export complete"
Write-Host "Successful: $($results.Count)"
Write-Host "Failed:     $($failedIds.Count)"
Write-Host "Results saved to: $outputPath"

#Update Devo Lookup Tables

# Build deploy-config JSON for Devo employeeUPN Lookup table
$deployConfig = @{
    visibility = "creator-only"
    append = $false
    skipEmptyLines = $true
    hasHeader = $true
    columns = @(
        @{ from = 0; name = "UserPrincipalName"; type = "STRING" }
        @{ from = 1; name = "EmployeeId"; type = "STRING" }
        @{ from = 2; name = "JobTitle"; type = "STRING" }
        @{ from = 3; name = "Department"; type = "STRING" }
        @{ from = 4; name = "Location"; type = "STRING" }
    )
    key = @{
        type = "column"
        column = "UserPrincipalName"
    }
} | ConvertTo-Json -Depth 5

# Read file
$csvContent = Get-Content $outputPath -Raw
$boundary = [System.Guid]::NewGuid().ToString()
$LF = "`r`n"

# Build multipart body
$body = (
    "--$boundary",
    'Content-Disposition: form-data; name="deploy-config"',
    'Content-Type: application/json',
    '',
    $deployConfig,
    "--$boundary",
    'Content-Disposition: form-data; name="csv"; filename="employees.csv"',
    'Content-Type: text/csv',
    '',
    $csvContent,
    "--$boundary--"
) -join $LF

# Convert to bytes
$bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($body)
$contentType = "multipart/form-data; boundary=$boundary"
$headers = @{ "standAloneToken" = $token }

# Upload
try {
    Invoke-RestMethod -Method Put `
        -Uri $uri `
        -Headers $headers `
        -Body $bodyBytes `
        -ContentType $contentType

    Write-Host "$lookupName upload successful"
} catch {
    $stream = $_.Exception.Response.GetResponseStream()
    $reader = New-Object System.IO.StreamReader($stream)
    $responseText = $reader.ReadToEnd()
    Write-Warning "$lookupName upload failed: $responseText"
}

$lookupName = "employeesCNum"
$uri = "https://api-us.devo.com/lookup-api/lookup/$domain/$lookupName/deploy-csv"

# Build deploy-config JSON for Devo employeeUPN Lookup table
$deployConfig = @{
    visibility = "creator-only"
    append = $false
    skipEmptyLines = $true
    hasHeader = $true
    columns = @(
        @{ from = 0; name = "UserPrincipalName"; type = "STRING" }
        @{ from = 1; name = "EmployeeId"; type = "STRING" }
        @{ from = 2; name = "JobTitle"; type = "STRING" }
        @{ from = 3; name = "Department"; type = "STRING" }
        @{ from = 4; name = "Location"; type = "STRING" }
    )
    key = @{
        type = "column"
        column = "EmployeeId"
    }
} | ConvertTo-Json -Depth 5

# Read file
$csvContent = Get-Content $outputPath -Raw
$boundary = [System.Guid]::NewGuid().ToString()
$LF = "`r`n"

# Build multipart body
$body = (
    "--$boundary",
    'Content-Disposition: form-data; name="deploy-config"',
    'Content-Type: application/json',
    '',
    $deployConfig,
    "--$boundary",
    'Content-Disposition: form-data; name="csv"; filename="employees.csv"',
    'Content-Type: text/csv',
    '',
    $csvContent,
    "--$boundary--"
) -join $LF

# Convert to bytes
$bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($body)
$contentType = "multipart/form-data; boundary=$boundary"
$headers = @{ "standAloneToken" = $token }

# Upload
try {
    Invoke-RestMethod -Method Put `
        -Uri $uri `
        -Headers $headers `
        -Body $bodyBytes `
        -ContentType $contentType

    Write-Host "$lookupName upload successful"
} catch {
    $stream = $_.Exception.Response.GetResponseStream()
    $reader = New-Object System.IO.StreamReader($stream)
    $responseText = $reader.ReadToEnd()
    Write-Warning "$lookupName upload failed: $responseText"

}
