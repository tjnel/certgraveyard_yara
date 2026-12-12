import "pe"

rule MAL_Compromised_Cert_FakeDocument_Microsoft_33000EB4847516050FF2DAEB120000000EB484 {
   meta:
      description         = "Detects FakeDocument with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-09"
      version             = "1.0"

      hash                = "eaa1b3f0b938f4155690e0c68a1221b2554b474ff7618210cf021c24c12a7031"
      malware             = "FakeDocument"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "KEVIN HOLLOWAY"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 04"
      cert_serial         = "33:00:0e:b4:84:75:16:05:0f:f2:da:eb:12:00:00:00:0e:b4:84"
      cert_thumbprint     = "d3f47d112bf2957c8426a50009976f8cf010db66"
      cert_valid_from     = "2026-12-09"
      cert_valid_to       = "2026-12-12"

      country             = "US"
      state               = "fl"
      locality            = "Winter Springs"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 04" and
         sig.serial == "33:00:0e:b4:84:75:16:05:0f:f2:da:eb:12:00:00:00:0e:b4:84"
      )
}
