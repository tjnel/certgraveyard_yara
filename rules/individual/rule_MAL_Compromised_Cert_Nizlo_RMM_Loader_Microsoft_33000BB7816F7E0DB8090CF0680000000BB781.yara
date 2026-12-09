import "pe"

rule MAL_Compromised_Cert_Nizlo_RMM_Loader_Microsoft_33000BB7816F7E0DB8090CF0680000000BB781 {
   meta:
      description         = "Detects Nizlo RMM Loader with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-01"
      version             = "1.0"

      hash                = "d3ed0c2f2bb3f06177437105b96747dca95e93fe88457c43eccf62df06a7c56b"
      malware             = "Nizlo RMM Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "CLOUD 84 HOLDINGS, LLC"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS EOC CA 03"
      cert_serial         = "33:00:0b:b7:81:6f:7e:0d:b8:09:0c:f0:68:00:00:00:0b:b7:81"
      cert_thumbprint     = "27815a5be7a4e0dd0f0ad6d3d22f3d62928965df"
      cert_valid_from     = "2026-12-01"
      cert_valid_to       = "2026-12-04"

      country             = "US"
      state               = "Florida"
      locality            = "Ocala"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS EOC CA 03" and
         sig.serial == "33:00:0b:b7:81:6f:7e:0d:b8:09:0c:f0:68:00:00:00:0b:b7:81"
      )
}
