import "pe"

rule MAL_Compromised_Cert_ScreenConnect_Loader_Microsoft_3300105830C6F3FF45480FDFB4000000105830 {
   meta:
      description         = "Detects ScreenConnect Loader with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-21"
      version             = "1.0"

      hash                = "a2f59bc92519466fda8566279fc33e21e0117f81ed503c43503c65c60765a513"
      malware             = "ScreenConnect Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Randall Johnson"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 03"
      cert_serial         = "33:00:10:58:30:c6:f3:ff:45:48:0f:df:b4:00:00:00:10:58:30"
      cert_thumbprint     = "4e36a04f336142bcbed5bfa0ea2c628a66bd1b8c"
      cert_valid_from     = "2026-12-21"
      cert_valid_to       = "2026-12-24"

      country             = "US"
      state               = "fl"
      locality            = "Pinellas Park"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 03" and
         sig.serial == "33:00:10:58:30:c6:f3:ff:45:48:0f:df:b4:00:00:00:10:58:30"
      )
}
