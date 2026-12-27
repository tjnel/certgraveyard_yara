import "pe"

rule MAL_Compromised_Cert_FakeRMM_Microsoft_33000FE769F522B793C1D5290D0000000FE769 {
   meta:
      description         = "Detects FakeRMM with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-18"
      version             = "1.0"

      hash                = "aba76fc4529aaa9cbeb73521a0a9d3246df1acd6ef0188b38a077cfba8624ecd"
      malware             = "FakeRMM"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Randall Johnson"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 04"
      cert_serial         = "33:00:0f:e7:69:f5:22:b7:93:c1:d5:29:0d:00:00:00:0f:e7:69"
      cert_thumbprint     = "d1bd89119fc9890a3f7a1c6dc0caddd9275a91e1"
      cert_valid_from     = "2026-12-18"
      cert_valid_to       = "2026-12-21"

      country             = "US"
      state               = "fl"
      locality            = "Pinellas Park"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 04" and
         sig.serial == "33:00:0f:e7:69:f5:22:b7:93:c1:d5:29:0d:00:00:00:0f:e7:69"
      )
}
