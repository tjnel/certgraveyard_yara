import "pe"

rule MAL_Compromised_Cert_SideWinder_Microsoft_33000E95935FCBD8B6166F8B970000000E9593 {
   meta:
      description         = "Detects SideWinder with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-08"
      version             = "1.0"

      hash                = "1b7fdc8c367e436a44fe60b0b2a8e628e0138c76a59e0805bc44c9dafce8d9a7"
      malware             = "SideWinder"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "JYCELIA ANNTAESHA MCKINLEY"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 03"
      cert_serial         = "33:00:0e:95:93:5f:cb:d8:b6:16:6f:8b:97:00:00:00:0e:95:93"
      cert_thumbprint     = "4def038c3639133a5c98be782f45891ae9fa1b0b"
      cert_valid_from     = "2026-12-08"
      cert_valid_to       = "2026-12-11"

      country             = "US"
      state               = "ms"
      locality            = "Starkville"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 03" and
         sig.serial == "33:00:0e:95:93:5f:cb:d8:b6:16:6f:8b:97:00:00:00:0e:95:93"
      )
}
