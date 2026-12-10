import "pe"

rule MAL_Compromised_Cert_Unknown_Microsoft_33000CF28C4532536D83EB95640000000CF28C {
   meta:
      description         = "Detects Unknown with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-22"
      version             = "1.0"

      hash                = "4235bf52866cdd6c3ed73217a207ebfb0de50e843c57e0583e4b1aac5b1a7903"
      malware             = "Unknown"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Listenmaa Consulting Oy"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 04"
      cert_serial         = "33:00:0c:f2:8c:45:32:53:6d:83:eb:95:64:00:00:00:0c:f2:8c"
      cert_thumbprint     = "4bddebd5bbbe61daca7f7520faa823058c509762"
      cert_valid_from     = "2026-11-22"
      cert_valid_to       = "2026-11-25"

      country             = "FI"
      state               = "Uusimaa"
      locality            = "Tampere"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 04" and
         sig.serial == "33:00:0c:f2:8c:45:32:53:6d:83:eb:95:64:00:00:00:0c:f2:8c"
      )
}
