import "pe"

rule MAL_Compromised_Cert_FakeDocument_Sectigo_DC082DCAB19314067C3EA1A84D0A1B82 {
   meta:
      description         = "Detects FakeDocument with compromised cert (Sectigo)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-09-14"
      version             = "1.0"

      hash                = "e1d7627caec1385ec50e91a8ba4dec25813d11534bf49a80bd4d3dcec9e12ebc"
      malware             = "FakeDocument"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Pelican Finland Holding Oy"
      cert_issuer_short   = "Sectigo"
      cert_issuer         = "Sectigo Public Code Signing CA EV R36"
      cert_serial         = "dc:08:2d:ca:b1:93:14:06:7c:3e:a1:a8:4d:0a:1b:82"
      cert_thumbprint     = "74fccb81199aef70d612867d04abba5840ca46de"
      cert_valid_from     = "2026-09-14"
      cert_valid_to       = "2027-09-14"

      country             = "FI"
      state               = "Uusimaa"
      locality            = "---"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Sectigo Public Code Signing CA EV R36" and
         sig.serial == "dc:08:2d:ca:b1:93:14:06:7c:3e:a1:a8:4d:0a:1b:82"
      )
}
