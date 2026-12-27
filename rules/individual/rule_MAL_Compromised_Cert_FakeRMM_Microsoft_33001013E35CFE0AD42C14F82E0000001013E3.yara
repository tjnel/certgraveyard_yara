import "pe"

rule MAL_Compromised_Cert_FakeRMM_Microsoft_33001013E35CFE0AD42C14F82E0000001013E3 {
   meta:
      description         = "Detects FakeRMM with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-19"
      version             = "1.0"

      hash                = "ab6d103167c413f55277f61df3b0c9e5f87eea755dfd6292494d8ac49a7fad89"
      malware             = "FakeRMM"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Randall Johnson"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 03"
      cert_serial         = "33:00:10:13:e3:5c:fe:0a:d4:2c:14:f8:2e:00:00:00:10:13:e3"
      cert_thumbprint     = "8863f646317eede183b62ebee266fb62d220219d"
      cert_valid_from     = "2026-12-19"
      cert_valid_to       = "2026-12-22"

      country             = "US"
      state               = "fl"
      locality            = "Pinellas Park"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 03" and
         sig.serial == "33:00:10:13:e3:5c:fe:0a:d4:2c:14:f8:2e:00:00:00:10:13:e3"
      )
}
