import "pe"

rule MAL_Compromised_Cert_Nizlo_RMM_Loader_Microsoft_33000DD7D8E86CC69220BAA1240000000DD7D8 {
   meta:
      description         = "Detects Nizlo RMM Loader with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-30"
      version             = "1.0"

      hash                = "684becaced70fafc36a5bf7b83c68a80575d51987a0db40904b158d60db52449"
      malware             = "Nizlo RMM Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "CLOUD 84 HOLDINGS, LLC"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 03"
      cert_serial         = "33:00:0d:d7:d8:e8:6c:c6:92:20:ba:a1:24:00:00:00:0d:d7:d8"
      cert_thumbprint     = "94e49e7af54c3baa3fe17d26d801269b078cdef0"
      cert_valid_from     = "2026-11-30"
      cert_valid_to       = "2026-12-03"

      country             = "US"
      state               = "Florida"
      locality            = "Ocala"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 03" and
         sig.serial == "33:00:0d:d7:d8:e8:6c:c6:92:20:ba:a1:24:00:00:00:0d:d7:d8"
      )
}
