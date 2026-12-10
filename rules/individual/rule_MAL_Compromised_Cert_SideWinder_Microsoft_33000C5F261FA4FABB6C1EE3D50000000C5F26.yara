import "pe"

rule MAL_Compromised_Cert_SideWinder_Microsoft_33000C5F261FA4FABB6C1EE3D50000000C5F26 {
   meta:
      description         = "Detects SideWinder with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-06"
      version             = "1.0"

      hash                = "bc3a5d8919412298383ec82edebd06a94a7f087e1eb7e3f73c53b01ae6a0f8b9"
      malware             = "SideWinder"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "JYCELIA ANNTAESHA MCKINLEY"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS EOC CA 03"
      cert_serial         = "33:00:0c:5f:26:1f:a4:fa:bb:6c:1e:e3:d5:00:00:00:0c:5f:26"
      cert_thumbprint     = "9b840876d459730c0d2bf333b21e1ec60e796813"
      cert_valid_from     = "2026-12-06"
      cert_valid_to       = "2026-12-09"

      country             = "US"
      state               = "ms"
      locality            = "Starkville"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS EOC CA 03" and
         sig.serial == "33:00:0c:5f:26:1f:a4:fa:bb:6c:1e:e3:d5:00:00:00:0c:5f:26"
      )
}
