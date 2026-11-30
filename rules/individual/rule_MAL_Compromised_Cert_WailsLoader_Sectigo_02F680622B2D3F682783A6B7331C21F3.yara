import "pe"

rule MAL_Compromised_Cert_WailsLoader_Sectigo_02F680622B2D3F682783A6B7331C21F3 {
   meta:
      description         = "Detects WailsLoader with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-10-01"
      version             = "1.0"

      hash                = "f531f118aa87cb69d41a61ac3a7f08ad0e1104ff3154cae5624ef07ab6f2f4ed"
      malware             = "WailsLoader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "ATLET TRENING AS"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "02:f6:80:62:2b:2d:3f:68:27:83:a6:b7:33:1c:21:f3"
      cert_thumbprint     = "bf8a4582fa8380358ee804feec34676c78a49d9f8b895ff258b7b5ece3c3fa9c"
      cert_valid_from     = "2026-10-01"
      cert_valid_to       = "2027-10-01"

      country             = "NO"
      state               = "Vestland"
      locality            = "???"
      email               = "???"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "02:f6:80:62:2b:2d:3f:68:27:83:a6:b7:33:1c:21:f3"
      )
}
