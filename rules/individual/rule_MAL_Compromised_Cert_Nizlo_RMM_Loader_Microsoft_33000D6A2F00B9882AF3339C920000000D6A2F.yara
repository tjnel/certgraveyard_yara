import "pe"

rule MAL_Compromised_Cert_Nizlo_RMM_Loader_Microsoft_33000D6A2F00B9882AF3339C920000000D6A2F {
   meta:
      description         = "Detects Nizlo RMM Loader with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-11-26"
      version             = "1.0"

      hash                = "ec9fc963a5f4f2554e8a5fe316406a2b90dc4afa4c17ef435ecf14cdc9b03437"
      malware             = "Nizlo RMM Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "CLOUD 84 HOLDINGS, LLC"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 04"
      cert_serial         = "33:00:0d:6a:2f:00:b9:88:2a:f3:33:9c:92:00:00:00:0d:6a:2f"
      cert_thumbprint     = "cb75e25b582f9ab67458138edf1ba84e790d78d7"
      cert_valid_from     = "2026-11-26"
      cert_valid_to       = "2026-11-29"

      country             = "US"
      state               = "Florida"
      locality            = "Ocala"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 04" and
         sig.serial == "33:00:0d:6a:2f:00:b9:88:2a:f3:33:9c:92:00:00:00:0d:6a:2f"
      )
}
