import "pe"

rule MAL_Compromised_Cert_SideWinder_Microsoft_33000C371A086039860ED5E1350000000C371A {
   meta:
      description         = "Detects SideWinder with compromised cert (Microsoft)"
      author              = "TNEL (https://github.com/tjnel/certgraveyard_yara)"
      reference           = "https://certgraveyard.org"
      date                = "2026-12-05"
      version             = "1.0"

      hash                = "571d5cfa103af9137491e9a0c5df551c51fdc37ea6430ca2007c2391b46aebed"
      malware             = "SideWinder"
      malware_type        = "Unknown"
      malware_notes       = ""

      signer              = "JYCELIA ANNTAESHA MCKINLEY"
      cert_issuer_short   = "Microsoft"
      cert_issuer         = "Microsoft ID Verified CS EOC CA 03"
      cert_serial         = "33:00:0c:37:1a:08:60:39:86:0e:d5:e1:35:00:00:00:0c:37:1a"
      cert_thumbprint     = "0e6c07e0d1c16f65df2a263ebf587eb77afc2546"
      cert_valid_from     = "2026-12-05"
      cert_valid_to       = "2026-12-08"

      country             = "US"
      state               = "ms"
      locality            = "Starkville"
      email               = "---"
      rdn_serial_number   = ""

   condition:
      uint16(0) == 0x5a4d and
      for any sig in pe.signatures : (
         sig.issuer contains "Microsoft ID Verified CS EOC CA 03" and
         sig.serial == "33:00:0c:37:1a:08:60:39:86:0e:d5:e1:35:00:00:00:0c:37:1a"
      )
}
