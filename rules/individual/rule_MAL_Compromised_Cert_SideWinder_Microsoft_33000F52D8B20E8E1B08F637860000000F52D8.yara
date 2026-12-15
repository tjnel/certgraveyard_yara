import "pe"

rule MAL_Compromised_Cert_SideWinder_Microsoft_33000F52D8B20E8E1B08F637860000000F52D8 {
   meta:
      description         = "Detects SideWinder with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-13"
      version             = "1.0"

      hash                = "8b61bf10b7a7fe7a74e680c7870e90bc704fbd83c76077947ae4318b6aea9fd5"
      malware             = "SideWinder"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "JYCELIA ANNTAESHA MCKINLEY"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS AOC CA 03"
      cert_serial         = "33:00:0f:52:d8:b2:0e:8e:1b:08:f6:37:86:00:00:00:0f:52:d8"
      cert_thumbprint     = "a864623a9c4c267406ac5ad53bde6b75467be95c"
      cert_valid_from     = "2026-12-13"
      cert_valid_to       = "2026-12-16"

      country             = "US"
      state               = "ms"
      locality            = "Starkville"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS AOC CA 03" and
         sig.serial == "33:00:0f:52:d8:b2:0e:8e:1b:08:f6:37:86:00:00:00:0f:52:d8"
      )
}
