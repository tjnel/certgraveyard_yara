import "pe"

rule MAL_Compromised_Cert_WailsLoader_Sectigo_2F680622B2D3F682783A6B7331C21F3 {
   meta:
      description         = "Detects WailsLoader with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-01"
      version             = "1.0"

      hash                = "8d10f80dc4c1622dc22373f1b8ec206c842f5a27bcf8413fe384d2ebb51ee04e"
      malware             = "WailsLoader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "ATLET TRENING AS"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "2f:68:06:22:b2:d3:f6:82:78:3a:6b:73:31:c2:1f:3"
      cert_thumbprint     = "8ea2d3d16d44427b166532d4ccc2feb9dafee6e7"
      cert_valid_from     = "2026-10-01"
      cert_valid_to       = "2027-10-01"

      country             = "NO"
      state               = "Vestland"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "2f:68:06:22:b2:d3:f6:82:78:3a:6b:73:31:c2:1f:3"
      )
}
