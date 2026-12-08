import "pe"

rule MAL_Compromised_Cert_Nizlo_RMM_Loader_Microsoft_33000DA388576B3F791F611CC20000000DA388 {
   meta:
      description         = "Detects Nizlo RMM Loader with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-28"
      version             = "1.0"

      hash                = "69e4276e63316e8c8b074b721c818753167d4980208903b57f62956b4f550ef6"
      malware             = "Nizlo RMM Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "CLOUD 84 HOLDINGS, LLC"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 03"
      cert_serial         = "33:00:0d:a3:88:57:6b:3f:79:1f:61:1c:c2:00:00:00:0d:a3:88"
      cert_thumbprint     = "6cac76d1a85f82b67381b6cc62468a15a0d7c20d"
      cert_valid_from     = "2026-11-28"
      cert_valid_to       = "2026-12-01"

      country             = "US"
      state               = "Florida"
      locality            = "Ocala"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 03" and
         sig.serial == "33:00:0d:a3:88:57:6b:3f:79:1f:61:1c:c2:00:00:00:0d:a3:88"
      )
}
