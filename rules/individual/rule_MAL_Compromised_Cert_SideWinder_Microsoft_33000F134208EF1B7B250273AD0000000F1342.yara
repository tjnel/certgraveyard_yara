import "pe"

rule MAL_Compromised_Cert_SideWinder_Microsoft_33000F134208EF1B7B250273AD0000000F1342 {
   meta:
      description         = "Detects SideWinder with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-11"
      version             = "1.0"

      hash                = "71cf2ee12e794014d312df4b5aa60c9b8c1d60cbe29124be8a738808e817ab67"
      malware             = "SideWinder"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "JYCELIA ANNTAESHA MCKINLEY"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 03"
      cert_serial         = "33:00:0f:13:42:08:ef:1b:7b:25:02:73:ad:00:00:00:0f:13:42"
      cert_thumbprint     = "859674ec382bedff60a8dc760aa167835fa1172e"
      cert_valid_from     = "2026-12-11"
      cert_valid_to       = "2026-12-14"

      country             = "US"
      state               = "ms"
      locality            = "Starkville"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 03" and
         sig.serial == "33:00:0f:13:42:08:ef:1b:7b:25:02:73:ad:00:00:00:0f:13:42"
      )
}
