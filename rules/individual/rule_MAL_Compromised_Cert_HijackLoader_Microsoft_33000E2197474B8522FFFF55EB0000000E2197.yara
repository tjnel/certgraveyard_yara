import "pe"

rule MAL_Compromised_Cert_HijackLoader_Microsoft_33000E2197474B8522FFFF55EB0000000E2197 {
   meta:
      description         = "Detects HijackLoader with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-02"
      version             = "1.0"

      hash                = "036e8aa1cc7c9e869a19e4879af4e0f6a96cc0c1c0a661b114a32ab337880fce"
      malware             = "HijackLoader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "BG Sound"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 03"
      cert_serial         = "33:00:0e:21:97:47:4b:85:22:ff:ff:55:eb:00:00:00:0e:21:97"
      cert_thumbprint     = "e0a260f6c626cfe87682ab64ac09766b7b0ebdd0"
      cert_valid_from     = "2026-12-02"
      cert_valid_to       = "2026-12-05"

      country             = "NL"
      state               = "Noord-Holland"
      locality            = "Purmerend"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 03" and
         sig.serial == "33:00:0e:21:97:47:4b:85:22:ff:ff:55:eb:00:00:00:0e:21:97"
      )
}
