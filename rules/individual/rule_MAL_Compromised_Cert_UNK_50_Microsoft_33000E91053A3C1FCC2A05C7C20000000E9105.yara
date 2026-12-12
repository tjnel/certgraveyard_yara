import "pe"

rule MAL_Compromised_Cert_UNK_50_Microsoft_33000E91053A3C1FCC2A05C7C20000000E9105 {
   meta:
      description         = "Detects UNK-50 with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-08"
      version             = "1.0"

      hash                = "657de9dfe850d1cbab1d4f7913cec7b253c53260024e75d6d7d7b6d8ad492a46"
      malware             = "UNK-50"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "KEVIN HOLLOWAY"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 03"
      cert_serial         = "33:00:0e:91:05:3a:3c:1f:cc:2a:05:c7:c2:00:00:00:0e:91:05"
      cert_thumbprint     = "9484512c20351d8398834deffbe78b89909b2ea4"
      cert_valid_from     = "2026-12-08"
      cert_valid_to       = "2026-12-11"

      country             = "US"
      state               = "fl"
      locality            = "Winter Springs"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 03" and
         sig.serial == "33:00:0e:91:05:3a:3c:1f:cc:2a:05:c7:c2:00:00:00:0e:91:05"
      )
}
