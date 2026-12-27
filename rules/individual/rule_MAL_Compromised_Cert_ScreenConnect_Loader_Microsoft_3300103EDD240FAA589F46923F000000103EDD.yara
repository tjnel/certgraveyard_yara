import "pe"

rule MAL_Compromised_Cert_ScreenConnect_Loader_Microsoft_3300103EDD240FAA589F46923F000000103EDD {
   meta:
      description         = "Detects ScreenConnect Loader with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-20"
      version             = "1.0"

      hash                = "446cf2ba5352d883a7f157960e658133d75744418c5465b8d44a00f25e2e2fa4"
      malware             = "ScreenConnect Loader"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "Randall Johnson"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 03"
      cert_serial         = "33:00:10:3e:dd:24:0f:aa:58:9f:46:92:3f:00:00:00:10:3e:dd"
      cert_thumbprint     = "87caae1e00a7c94bc03db75be03db36154c03d98"
      cert_valid_from     = "2026-12-20"
      cert_valid_to       = "2026-12-23"

      country             = "US"
      state               = "fl"
      locality            = "Pinellas Park"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 03" and
         sig.serial == "33:00:10:3e:dd:24:0f:aa:58:9f:46:92:3f:00:00:00:10:3e:dd"
      )
}
