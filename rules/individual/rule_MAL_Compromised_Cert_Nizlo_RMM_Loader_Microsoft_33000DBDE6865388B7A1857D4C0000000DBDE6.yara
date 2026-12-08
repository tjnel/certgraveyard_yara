import "pe"

rule MAL_Compromised_Cert_Nizlo_RMM_Loader_Microsoft_33000DBDE6865388B7A1857D4C0000000DBDE6 {
   meta:
      description         = "Detects Nizlo RMM Loader with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-29"
      version             = "1.0"

      hash                = "1e890c024a5d7981be9c63e305609a5923ef1cf30ffeb62d39a6dd08d13090e2"
      malware             = "Nizlo RMM Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "CLOUD 84 HOLDINGS, LLC"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 03"
      cert_serial         = "33:00:0d:bd:e6:86:53:88:b7:a1:85:7d:4c:00:00:00:0d:bd:e6"
      cert_thumbprint     = "39cf52de7928b4d139324bb82f3f5a17ba39d1ce"
      cert_valid_from     = "2026-11-29"
      cert_valid_to       = "2026-12-02"

      country             = "US"
      state               = "Florida"
      locality            = "Ocala"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 03" and
         sig.serial == "33:00:0d:bd:e6:86:53:88:b7:a1:85:7d:4c:00:00:00:0d:bd:e6"
      )
}
