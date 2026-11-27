# Run on the Windows laptop (PowerShell, as the normal user). NOT yet tested on Windows.
# Creates a key INSIDE the TPM (non-exportable) and a signing request (.csr).
# Send only the .csr to the CA owner. The private key never leaves this machine.
param([Parameter(Mandatory)][string]$DeviceName)
$inf = Join-Path $env:TEMP "sm-device.inf"
$csr = Join-Path $PWD "$DeviceName.csr"
@"
[NewRequest]
Subject = "CN=$DeviceName"
KeyAlgorithm = ECDSA_P256
KeyLength = 256
Exportable = FALSE
MachineKeySet = FALSE
ProviderName = "Microsoft Platform Crypto Provider"
KeyUsage = 0x80
RequestType = PKCS10
"@ | Set-Content -Path $inf -Encoding ascii
certreq -new $inf $csr
Remove-Item $inf -Force
Write-Host "Created $csr. If certreq reported a provider error, this PC may have no TPM."
