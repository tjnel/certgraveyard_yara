import "pe"

rule MAL_Compromised_Cert_SideWinder_Microsoft_33000F99EF5BE314EA549533C90000000F99EF {
   meta:
      description         = "Detects SideWinder with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-15"
      version             = "1.0"

      hash                = "d05dfd66de48efa8f957f0a5a693702f98a1ae1c47920d60eb54ba8555382774"
      malware             = "SideWinder"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "JYCELIA ANNTAESHA MCKINLEY"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 04"
      cert_serial         = "33:00:0f:99:ef:5b:e3:14:ea:54:95:33:c9:00:00:00:0f:99:ef"
      cert_thumbprint     = "ad323f3806be5563e687861b661086094131d301"
      cert_valid_from     = "2026-12-15"
      cert_valid_to       = "2026-12-18"

      country             = "US"
      state               = "ms"
      locality            = "Starkville"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 04" and
         sig.serial == "33:00:0f:99:ef:5b:e3:14:ea:54:95:33:c9:00:00:00:0f:99:ef"
      )
}
