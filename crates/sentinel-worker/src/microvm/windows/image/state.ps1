$ErrorActionPreference = 'Stop'
$found = @(Get-CimInstance SoftwareLicensingProduct -Filter 'PartialProductKey IS NOT NULL AND ApplicationID=''55c92734-d682-4d71-983e-d6ec3f16059f''')
if ($found.Count -ne 1) { throw ('there are {0} licences' -f $found.Count) }
$edition = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
'state {0} {1} {2} {3}' -f $found[0].LicenseStatus, $found[0].GracePeriodRemaining, $edition, $found[0].ProductKeyChannel
