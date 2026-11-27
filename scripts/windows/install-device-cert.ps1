# Run on the same laptop after the CA owner returns the signed certificate. NOT yet tested on Windows.
param([Parameter(Mandatory)][string]$CertFile)
certreq -accept $CertFile
Write-Host "Installed. Restart the browser, then open the app and choose this certificate."
